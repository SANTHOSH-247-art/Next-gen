"""Central application service container wiring all PrivacyGuard AI local modules."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from privacyguard.config import AppConfig, get_default_appdata_dir
from privacyguard.database.db import PrivacyDatabase
from privacyguard.detection.engine import DetectionEngine
from privacyguard.protection.clipboard_monitor import ClipboardProtectionMonitor, ClipboardStatus
from privacyguard.protection.file_watcher import FileProtectionWatcher
from privacyguard.protection.parsers import FileScannerService
from privacyguard.protection.quarantine import QuarantineManager
from privacyguard.security.dpapi import LocalVaultCrypto


class PrivacyGuardCore:
    """Lifecycle and dependency container for all local PrivacyGuard AI services."""

    def __init__(
        self,
        config: Optional[AppConfig] = None,
        on_watcher_event: Optional[Callable[[Dict[str, object]], None]] = None,
        on_clipboard_warning: Optional[Callable[[ClipboardStatus], None]] = None,
        shared_ner=None,
        shared_vision=None,
    ) -> None:
        self.config = config or AppConfig()
        self.crypto = LocalVaultCrypto(
            self.config.master_key_path, quarantine_dir=self.config.quarantine_dir
        )
        self.db = PrivacyDatabase(self.config.db_path, crypto=self.crypto)

        # Load persisted monitored folders if configured
        saved_folders = self.db.get_setting("monitored_folders")
        if isinstance(saved_folders, list) and saved_folders:
            self.config.monitored_folders = [str(f) for f in saved_folders]

        self.engine = DetectionEngine(db=self.db, ner=shared_ner, vision=shared_vision)
        self.scanner = FileScannerService(
            self.engine, max_file_bytes=self.config.max_file_scan_bytes
        )
        self.quarantine = QuarantineManager(
            self.config, self.db, self.crypto, self.scanner
        )
        self.watcher = FileProtectionWatcher(
            self.config,
            self.db,
            self.scanner,
            self.quarantine,
            on_event_callback=on_watcher_event,
        )
        self.clipboard = ClipboardProtectionMonitor(
            self.db,
            self.engine,
            on_warning_callback=on_clipboard_warning,
        )

        # Track live browser extension heartbeats
        self._last_extension_ping: float = 0.0
        self._extension_version: str = ""
        self._bridge_running: bool = False
        self._demo_server_running: bool = False
        self.sync_extension_bootstrap()

    def sync_extension_bootstrap(self) -> None:
        """Provision local bridge token to unpacked extension dist folder ONLY for the real user profile."""
        try:
            if self.config.data_dir.resolve() != get_default_appdata_dir().resolve():
                return
            ext_dist = Path(__file__).resolve().parent.parent / "browser_extension" / "dist"
            if ext_dist.parent.exists():
                ext_dist.mkdir(parents=True, exist_ok=True)
                boot_path = ext_dist / "bridge_bootstrap.json"
                boot_path.write_text(
                    json.dumps(
                        {
                            "bridgeUrl": f"http://{self.config.bridge_host}:{self.config.bridge_port}",
                            "bridgeToken": self.bridge_token,
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
        except Exception:
            pass

    @property
    def bridge_token(self) -> str:
        return self.config.get_or_create_bridge_token()

    def record_extension_heartbeat(self, ext_version: str = "1.0.0") -> None:
        self._last_extension_ping = time.monotonic()
        self._extension_version = ext_version

    @property
    def extension_connected(self) -> bool:
        if self._last_extension_ping <= 0:
            return False
        return (time.monotonic() - self._last_extension_ping) < 45.0

    def set_bridge_running(self, running: bool) -> None:
        self._bridge_running = running

    def set_demo_server_running(self, running: bool) -> None:
        self._demo_server_running = running

    def get_system_protection_status(self) -> Dict[str, Any]:
        caps = self.engine.get_capabilities_status()
        return {
            "desktop_engine": True,
            "file_monitoring_active": self.watcher.is_running,
            "monitored_folders": self.watcher.watched_directories or list(self.config.monitored_folders),
            "clipboard_monitoring_active": self.clipboard.status.enabled and self.clipboard.is_running,
            "clipboard_status": self.clipboard.status.to_safe_dict(),
            "browser_bridge_active": self._bridge_running,
            "browser_bridge_endpoint": f"http://{self.config.bridge_host}:{self.config.bridge_port}",
            "browser_extension_connected": self.extension_connected,
            "extension_version": self._extension_version,
            "browser_agent_gateway_active": self._bridge_running,
            "demo_portal_active": self._demo_server_running,
            "demo_portal_url": f"http://{self.config.demo_host}:{self.config.demo_port}",
            "ocr_available": bool(caps["ocr_available"]),
            "ocr_detail": str(caps["ocr_detail"]),
            "local_ner_available": bool(caps["local_ner_available"]),
            "local_ner_detail": str(caps["local_ner_detail"]),
            "face_detection_available": bool(caps["face_detection_available"]),
            "face_detection_detail": str(caps["face_detection_detail"]),
            "offline_ready": bool(
                caps["ocr_available"]
                and caps["local_ner_available"]
                and caps["face_detection_available"]
            ),
            "cloud_transmission": False,
        }

    def start_background_monitors(self) -> None:
        if bool(self.db.get_setting("file_monitoring_enabled", True)):
            self.watcher.start(self.config.monitored_folders)
        clip_enabled = bool(self.db.get_setting("clipboard_monitoring_enabled", True))
        self.clipboard.set_enabled(clip_enabled)
        self.clipboard.start_background_polling()

    def shutdown(self) -> None:
        self.clipboard.stop()
        self.watcher.shutdown()
