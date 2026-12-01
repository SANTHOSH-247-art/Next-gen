"""Watchdog folder monitor with download-stability verification and duplicate-event suppression."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from watchdog.events import FileMovedEvent, FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from privacyguard.config import AppConfig
from privacyguard.database.db import PrivacyDatabase
from privacyguard.models import ScanResult
from privacyguard.protection.parsers import ALL_SUPPORTED_EXTENSIONS, FileScannerService
from privacyguard.protection.quarantine import QuarantineManager
from privacyguard.security.dpapi import LocalVaultCrypto

TEMP_DOWNLOAD_SUFFIXES = {
    ".crdownload",
    ".part",
    ".tmp",
    ".partial",
    ".download",
    ".opdownload",
    ".pgvault",
}


def wait_for_file_stability(
    file_path: Path,
    *,
    poll_interval: float = 0.25,
    stable_checks_required: int = 2,
    timeout_seconds: float = 12.0,
) -> bool:
    """Wait until a newly created/downloaded file stops changing size and is readable."""
    deadline = time.monotonic() + timeout_seconds
    last_sig: Optional[Tuple[int, int]] = None
    stable_count = 0

    while time.monotonic() < deadline:
        if not file_path.exists() or not file_path.is_file():
            return False
        try:
            st = file_path.stat()
            sig = (st.st_size, st.st_mtime_ns)
            # Check file is not locked exclusively by browser downloader
            with file_path.open("rb") as fh:
                fh.read(16)
        except OSError:
            stable_count = 0
            time.sleep(poll_interval)
            continue

        if st.st_size > 0 and sig == last_sig:
            stable_count += 1
            if stable_count >= stable_checks_required:
                return True
        else:
            last_sig = sig
            stable_count = 0

        time.sleep(poll_interval)

    # Allow 0-byte or fast-written small files if readable at deadline
    return file_path.exists() and file_path.is_file()


class _FolderEventHandler(FileSystemEventHandler):
    def __init__(self, coordinator: "FileProtectionWatcher") -> None:
        super().__init__()
        self.coordinator = coordinator

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.coordinator.enqueue_candidate(Path(str(event.src_path)))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.coordinator.enqueue_candidate(Path(str(event.src_path)))

    def on_moved(self, event: FileMovedEvent) -> None:
        # Browsers typically download to *.crdownload and rename (move) to final filename!
        if not event.is_directory:
            self.coordinator.enqueue_candidate(Path(str(event.dest_path)))


class FileProtectionWatcher:
    """Monitors configured folders in the background and quarantines risky files."""

    def __init__(
        self,
        config: AppConfig,
        db: PrivacyDatabase,
        scanner: FileScannerService,
        quarantine: QuarantineManager,
        on_event_callback: Optional[Callable[[Dict[str, object]], None]] = None,
    ) -> None:
        self.config = config
        self.db = db
        self.scanner = scanner
        self.quarantine = quarantine
        self.on_event_callback = on_event_callback

        self._lock = threading.RLock()
        self._observer: Optional[Observer] = None
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="pg-filewatch")
        self._in_flight: Set[str] = set()
        self._recent_events: Dict[str, Tuple[int, int, float]] = {}
        self._watched_dirs: List[str] = []
        self._running = False
        self._stability_poll_interval = 0.25

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def watched_directories(self) -> List[str]:
        with self._lock:
            return list(self._watched_dirs)

    def start(self, folders: Optional[Iterable[str]] = None) -> List[str]:
        with self._lock:
            self.stop()
            target_folders = list(folders) if folders is not None else list(self.config.monitored_folders)
            handler = _FolderEventHandler(self)
            active: List[str] = []
            observers: List[Observer] = []
            for folder in target_folders:
                p = Path(folder)
                if not (p.exists() and p.is_dir()):
                    continue
                obs = Observer()
                try:
                    obs.schedule(handler, str(p), recursive=False)
                    obs.start()
                    observers.append(obs)
                    active.append(str(p.resolve()))
                except Exception:
                    try:
                        obs.stop()
                    except Exception:
                        pass
            if observers:
                self._observers = observers
                self._watched_dirs = active
                self._running = True
            return active

    def stop(self) -> None:
        with self._lock:
            observers = getattr(self, "_observers", [])
            self._observers = []
            self._running = False
            self._watched_dirs = []
        for obs in observers:
            try:
                obs.stop()
                obs.join(timeout=2.0)
            except Exception:
                pass

    def shutdown(self) -> None:
        self.stop()
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _should_ignore_path(self, p: Path) -> bool:
        name = p.name
        if not name or name.startswith("~$") or name.startswith("."):
            return True
        ext = p.suffix.lower()
        if ext in TEMP_DOWNLOAD_SUFFIXES:
            return True
        if p.stem.endswith("_sanitized") or p.stem.endswith("_restored"):
            return True
        try:
            resolved = p.resolve()
            if resolved.is_relative_to(self.config.quarantine_dir.resolve()):
                return True
            if resolved.is_relative_to(self.config.sanitized_output_dir.resolve()):
                return True
        except Exception:
            pass
        if ext not in ALL_SUPPORTED_EXTENSIONS:
            return True
        return False

    def enqueue_candidate(self, file_path: Path) -> None:
        if self._should_ignore_path(file_path):
            return
        try:
            key = str(file_path.resolve())
        except Exception:
            key = str(file_path)

        with self._lock:
            if key in self._in_flight:
                return
            self._in_flight.add(key)

        self._executor.submit(self._process_candidate, Path(key), key)

    def process_file_synchronously(self, file_path: Path) -> Optional[Dict[str, object]]:
        """Deterministic synchronous entry point (also useful in automated tests)."""
        if self._should_ignore_path(file_path):
            return None
        key = str(file_path.resolve())
        return self._inspect_and_act(Path(key), key, poll_interval=0.05)

    def _process_candidate(self, file_path: Path, key: str) -> None:
        try:
            self._inspect_and_act(file_path, key, poll_interval=self._stability_poll_interval)
        finally:
            with self._lock:
                self._in_flight.discard(key)

    def _inspect_and_act(
        self, file_path: Path, key: str, poll_interval: float = 0.25
    ) -> Optional[Dict[str, object]]:
        if not wait_for_file_stability(file_path, poll_interval=poll_interval):
            return None
        if not file_path.exists():
            return None

        try:
            st = file_path.stat()
        except OSError:
            return None

        now_ts = time.monotonic()
        with self._lock:
            prev = self._recent_events.get(key)
            if prev and prev[0] == st.st_size and prev[1] == st.st_mtime_ns and (now_ts - prev[2]) < 5.0:
                return None
            self._recent_events[key] = (st.st_size, st.st_mtime_ns, now_ts)

        # Check persistent SQLite scan cache for unchanged files (both safe and user-released)
        cached = self.db.get_cached_file_scan(key, st.st_mtime_ns, st.st_size)
        if cached:
            return None

        # Never re-quarantine a file that the user explicitly released from Quarantine!
        try:
            file_sha256 = LocalVaultCrypto.sha256_file(file_path)
            if self.db.is_sha256_user_released(file_sha256):
                self.db.upsert_cached_file_scan(
                    file_path=key,
                    sha256_hash=file_sha256,
                    mtime_ns=st.st_mtime_ns,
                    file_size=st.st_size,
                    had_sensitive_data=True,
                    risk_score=0,
                )
                return None
        except OSError:
            return None

        scan_res: ScanResult = self.scanner.scan_file(file_path, workflow="file_download")
        if scan_res.error:
            self.db.log_audit_event(
                event_type="FILE_SCAN_ERROR",
                workflow="file_download",
                source_ref=file_path.name,
                detected_categories=[],
                action_taken="SCAN_FAILED",
                processing_result="ERROR",
                details={"error": scan_res.error},
            )
            return {"status": "error", "file": file_path.name, "error": scan_res.error}

        threshold = int(
            self.db.get_setting(
                "quarantine_threshold_score", self.config.quarantine_threshold_score
            )
        )
        auto_quarantine = bool(self.db.get_setting("auto_quarantine_enabled", True))
        # Default True: move risky downloads into Quarantine Vault; user can release sanitized copy or original back to Downloads
        strict_isolate = bool(self.db.get_setting("strict_isolate_downloads", True))

        if scan_res.has_sensitive_data and auto_quarantine and scan_res.risk.score >= threshold:
            item_id = self.quarantine.quarantine_file(
                file_path,
                scan_res,
                move_original=strict_isolate,
                workflow="file_download",
            )
            if not strict_isolate and file_path.exists():
                self.db.upsert_cached_file_scan(
                    file_path=key,
                    sha256_hash=scan_res.file_hash_sha256,
                    mtime_ns=st.st_mtime_ns,
                    file_size=st.st_size,
                    had_sensitive_data=True,
                    risk_score=scan_res.risk.score,
                )
            payload: Dict[str, object] = {
                "status": "quarantined",
                "quarantine_id": item_id,
                "isolated_removed": strict_isolate,
                "file": file_path.name,
                "risk_score": scan_res.risk.score,
                "severity": scan_res.risk.severity.value,
                "categories": scan_res.detected_categories,
            }
            if self.on_event_callback:
                try:
                    self.on_event_callback(payload)
                except Exception:
                    pass
            return payload

        # Record clean / below-threshold scan & cache
        self.db.upsert_cached_file_scan(
            file_path=key,
            sha256_hash=scan_res.file_hash_sha256,
            mtime_ns=st.st_mtime_ns,
            file_size=st.st_size,
            had_sensitive_data=scan_res.has_sensitive_data,
            risk_score=scan_res.risk.score,
        )
        forbidden = [m.raw_value for m in scan_res.matches if m.raw_value]
        self.db.log_audit_event(
            event_type="FILE_SCANNED",
            workflow="file_download",
            source_ref=file_path.name,
            detected_categories=scan_res.detected_categories,
            detection_count=len(scan_res.matches) + scan_res.faces_detected,
            severity=scan_res.risk.severity.value,
            risk_score=scan_res.risk.score,
            action_taken="ALLOWED_CLEAN" if not scan_res.has_sensitive_data else "FLAGGED_BELOW_THRESHOLD",
            redaction_applied=False,
            user_override=False,
            processing_result="SUCCESS",
            forbidden_raw_values=forbidden,
        )
        payload = {
            "status": "scanned",
            "file": file_path.name,
            "risk_score": scan_res.risk.score,
            "severity": scan_res.risk.severity.value,
            "categories": scan_res.detected_categories,
        }
        if self.on_event_callback:
            try:
                self.on_event_callback(payload)
            except Exception:
                pass
        return payload
