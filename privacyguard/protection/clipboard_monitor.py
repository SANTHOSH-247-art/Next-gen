"""Local Clipboard Protection Monitor for Windows (Text + Screenshot Images).

Monitors both CF_UNICODETEXT and screenshot bitmaps (Win+Shift+S / PrtScn) locally using
Windows clipboard sequence numbers, runs local PII/secret + RapidOCR + YuNet face checks,
and lets users replace sensitive text or screenshots on the Windows clipboard in one click.
"""

from __future__ import annotations

import ctypes
import hashlib
import io
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional

from PIL import Image

from privacyguard.database.db import PrivacyDatabase
from privacyguard.detection.engine import DetectionEngine
from privacyguard.models import ScanResult, Severity


@dataclass
class ClipboardStatus:
    enabled: bool = True
    content_kind: str = "none"  # "none", "text", "image"
    last_checked_at: str = "Never"
    has_sensitive_content: bool = False
    detected_categories: List[str] = field(default_factory=list)
    detection_count: int = 0
    risk_score: int = 0
    severity: str = "NONE"
    masked_hints: List[str] = field(default_factory=list)
    sanitized_candidate: str = field(repr=False, default="")
    sanitized_image_png: Optional[bytes] = field(repr=False, default=None)

    def to_safe_dict(self) -> Dict[str, object]:
        return {
            "enabled": self.enabled,
            "content_kind": self.content_kind,
            "last_checked_at": self.last_checked_at,
            "has_sensitive_content": self.has_sensitive_content,
            "detected_categories": list(self.detected_categories),
            "detection_count": self.detection_count,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "masked_hints": list(self.masked_hints),
        }


def get_windows_clipboard_seq() -> int:
    try:
        return int(ctypes.windll.user32.GetClipboardSequenceNumber())
    except Exception:
        return 0


def read_windows_clipboard_text() -> Optional[str]:
    """Read CF_UNICODETEXT from Windows clipboard safely."""
    try:
        import win32clipboard
        import win32con

        win32clipboard.OpenClipboard()
        try:
            if win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
                data = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT)
                return str(data) if data is not None else ""
            return None
        finally:
            win32clipboard.CloseClipboard()
    except Exception:
        return None


def read_windows_clipboard_image_png() -> Optional[bytes]:
    """Read a screenshot/bitmap (CF_DIB) from the Windows clipboard as PNG bytes."""
    try:
        from PIL import ImageGrab

        grabbed = ImageGrab.grabclipboard()
        if isinstance(grabbed, Image.Image):
            buf = io.BytesIO()
            grabbed.convert("RGB").save(buf, format="PNG")
            return buf.getvalue()
        return None
    except Exception:
        return None


def write_windows_clipboard_text(text: str) -> bool:
    """Replace Windows clipboard text with sanitized text upon user request."""
    try:
        import win32clipboard
        import win32con

        win32clipboard.OpenClipboard()
        try:
            win32clipboard.EmptyClipboard()
            win32clipboard.SetClipboardData(win32con.CF_UNICODETEXT, text)
            return True
        finally:
            win32clipboard.CloseClipboard()
    except Exception:
        return False


def write_windows_clipboard_image_png(png_bytes: bytes) -> bool:
    """Replace Windows clipboard image with a blurred/sanitized CF_DIB bitmap."""
    try:
        import win32clipboard
        import win32con

        pil_img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
        bmp_buf = io.BytesIO()
        pil_img.save(bmp_buf, format="BMP")
        # Strip 14-byte BITMAPFILEHEADER to obtain raw BITMAPINFOHEADER + pixels for CF_DIB
        dib_data = bmp_buf.getvalue()[14:]

        win32clipboard.OpenClipboard()
        try:
            win32clipboard.EmptyClipboard()
            win32clipboard.SetClipboardData(win32con.CF_DIB, dib_data)
            return True
        finally:
            win32clipboard.CloseClipboard()
    except Exception:
        return False


class ClipboardProtectionMonitor:
    """Monitors copied text AND screenshots locally and alerts on sensitive content."""

    def __init__(
        self,
        db: PrivacyDatabase,
        engine: DetectionEngine,
        on_warning_callback: Optional[Callable[[ClipboardStatus], None]] = None,
        max_inspect_chars: int = 50_000,
    ) -> None:
        self.db = db
        self.engine = engine
        self.on_warning_callback = on_warning_callback
        self.max_inspect_chars = max_inspect_chars

        self._lock = threading.RLock()
        self._status = ClipboardStatus(enabled=True)
        self._last_payload_hash: str = ""
        self._last_seq: int = 0
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    @property
    def status(self) -> ClipboardStatus:
        with self._lock:
            return ClipboardStatus(
                enabled=self._status.enabled,
                content_kind=self._status.content_kind,
                last_checked_at=self._status.last_checked_at,
                has_sensitive_content=self._status.has_sensitive_content,
                detected_categories=list(self._status.detected_categories),
                detection_count=self._status.detection_count,
                risk_score=self._status.risk_score,
                severity=self._status.severity,
                masked_hints=list(self._status.masked_hints),
                sanitized_candidate=self._status.sanitized_candidate,
                sanitized_image_png=self._status.sanitized_image_png,
            )

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set()

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._status.enabled = enabled
            if not enabled:
                self._clear_status_locked()
        self.db.set_setting("clipboard_monitoring_enabled", enabled)

    def _clear_status_locked(self) -> None:
        self._status.content_kind = "none"
        self._status.has_sensitive_content = False
        self._status.detected_categories = []
        self._status.detection_count = 0
        self._status.risk_score = 0
        self._status.severity = Severity.NONE.value
        self._status.masked_hints = []
        self._status.sanitized_candidate = ""
        self._status.sanitized_image_png = None

    def start_background_polling(self, interval_seconds: float = 0.7) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        t = threading.Thread(
            target=self._poll_loop,
            args=(interval_seconds,),
            daemon=True,
            name="pg-clipboard-monitor",
        )
        self._thread = t
        t.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

    def _poll_loop(self, interval_seconds: float) -> None:
        with self._lock:
            self._last_seq = get_windows_clipboard_seq()

        while not self._stop_event.is_set():
            if self._status.enabled:
                seq = get_windows_clipboard_seq()
                if seq != self._last_seq:
                    self._last_seq = seq
                    txt = read_windows_clipboard_text()
                    if txt is not None:
                        self.inspect_copied_text(txt)
                    else:
                        img_png = read_windows_clipboard_image_png()
                        if img_png is not None:
                            self.inspect_copied_image(img_png)
            self._stop_event.wait(interval_seconds)

    def inspect_copied_text(self, text: str, force: bool = False) -> Optional[ScanResult]:
        """Inspect clipboard text locally. Leaves nonsensitive text untouched."""
        with self._lock:
            if not self._status.enabled and not force:
                return None

        clipped = (text or "")[: self.max_inspect_chars]
        text_hash = "txt:" + hashlib.sha256(clipped.encode("utf-8", errors="ignore")).hexdigest()

        with self._lock:
            if not force and text_hash == self._last_payload_hash:
                return None
            self._last_payload_hash = text_hash

        now_str = datetime.now().strftime("%H:%M:%S")
        if not clipped.strip():
            with self._lock:
                self._status.last_checked_at = now_str
                self._clear_status_locked()
            return ScanResult(source_type="clipboard", source_ref="system_clipboard", sanitized_text=clipped)

        res = self.engine.scan_text(
            clipped,
            source_type="clipboard",
            source_ref="system_clipboard",
            workflow="clipboard",
            enable_ner=True,
        )

        with self._lock:
            self._status.last_checked_at = now_str
            self._status.content_kind = "text"
            self._status.has_sensitive_content = res.has_sensitive_data
            self._status.detected_categories = res.detected_categories
            self._status.detection_count = len(res.matches)
            self._status.risk_score = res.risk.score
            self._status.severity = res.risk.severity.value
            self._status.masked_hints = [
                f"{m.category}: {m.masked_hint()}" for m in res.matches[:10]
            ]
            self._status.sanitized_candidate = res.sanitized_text or ""
            self._status.sanitized_image_png = None
            snapshot = self.status

        if res.has_sensitive_data:
            forbidden = [m.raw_value for m in res.matches if m.raw_value]
            self.db.log_audit_event(
                event_type="CLIPBOARD_SENSITIVE_DETECTED",
                workflow="clipboard",
                source_ref="windows_clipboard_text",
                detected_categories=res.detected_categories,
                detection_count=len(res.matches),
                severity=res.risk.severity.value,
                risk_score=res.risk.score,
                action_taken="WARNING_DISPLAYED",
                redaction_applied=False,
                user_override=False,
                processing_result="SUCCESS",
                details={"char_length": len(clipped)},
                forbidden_raw_values=forbidden,
            )
            if self.on_warning_callback:
                try:
                    self.on_warning_callback(snapshot)
                except Exception:
                    pass

        return res

    def inspect_copied_image(self, png_bytes: bytes, force: bool = False) -> Optional[ScanResult]:
        """Inspect a screenshot copied to the Windows clipboard via local OCR + Face Detection."""
        with self._lock:
            if not self._status.enabled and not force:
                return None

        img_hash = "img:" + hashlib.sha256(png_bytes).hexdigest()
        with self._lock:
            if not force and img_hash == self._last_payload_hash:
                return None
            self._last_payload_hash = img_hash

        now_str = datetime.now().strftime("%H:%M:%S")
        res, clean_png = self.engine.scan_image_bytes(
            png_bytes,
            source_type="clipboard",
            source_ref="windows_clipboard_screenshot",
            workflow="clipboard",
            enable_ner=True,
            detect_faces=True,
            mask_mode="blur",
            output_format="PNG",
        )

        hints = [f"{m.category}: {m.masked_hint()}" for m in res.matches[:8]]
        if res.faces_detected > 0:
            hints.append(f"FACE: {res.faces_detected} human face region(s)")

        with self._lock:
            self._status.last_checked_at = now_str
            self._status.content_kind = "image"
            self._status.has_sensitive_content = res.has_sensitive_data
            self._status.detected_categories = res.detected_categories
            self._status.detection_count = len(res.matches) + res.faces_detected
            self._status.risk_score = res.risk.score
            self._status.severity = res.risk.severity.value
            self._status.masked_hints = hints
            self._status.sanitized_candidate = ""
            self._status.sanitized_image_png = clean_png if res.has_sensitive_data else None
            snapshot = self.status

        if res.has_sensitive_data:
            forbidden = [m.raw_value for m in res.matches if m.raw_value]
            self.db.log_audit_event(
                event_type="CLIPBOARD_SCREENSHOT_SENSITIVE_DETECTED",
                workflow="clipboard",
                source_ref="windows_clipboard_screenshot",
                detected_categories=res.detected_categories,
                detection_count=len(res.matches) + res.faces_detected,
                severity=res.risk.severity.value,
                risk_score=res.risk.score,
                action_taken="SCREENSHOT_WARNING_DISPLAYED",
                redaction_applied=False,
                user_override=False,
                processing_result="SUCCESS",
                details={"faces_detected": res.faces_detected, "ocr_used": res.ocr_used},
                forbidden_raw_values=forbidden,
            )
            if self.on_warning_callback:
                try:
                    self.on_warning_callback(snapshot)
                except Exception:
                    pass

        return res

    def sanitize_active_clipboard(self) -> bool:
        """Replace sensitive text OR screenshot currently on the Windows clipboard with its redacted form."""
        with self._lock:
            kind = self._status.content_kind
            candidate_txt = self._status.sanitized_candidate
            candidate_img = self._status.sanitized_image_png
            cats = list(self._status.detected_categories)
            cnt = self._status.detection_count
            sev = self._status.severity
            score = self._status.risk_score

        if kind == "image" and candidate_img:
            ok = write_windows_clipboard_image_png(candidate_img)
            if ok:
                with self._lock:
                    self._last_payload_hash = "img:" + hashlib.sha256(candidate_img).hexdigest()
                    self._last_seq = get_windows_clipboard_seq()
                    self._clear_status_locked()
                self.db.log_audit_event(
                    event_type="CLIPBOARD_SCREENSHOT_SANITIZED",
                    workflow="clipboard",
                    source_ref="windows_clipboard_screenshot",
                    detected_categories=cats,
                    detection_count=cnt,
                    severity=sev,
                    risk_score=score,
                    action_taken="CLIPBOARD_IMAGE_BLURRED",
                    redaction_applied=True,
                    user_override=False,
                    processing_result="SUCCESS",
                )
            return ok

        if not candidate_txt:
            return False

        ok = write_windows_clipboard_text(candidate_txt)
        if ok:
            with self._lock:
                self._last_payload_hash = "txt:" + hashlib.sha256(
                    candidate_txt.encode("utf-8", errors="ignore")
                ).hexdigest()
                self._last_seq = get_windows_clipboard_seq()
                self._clear_status_locked()

            self.db.log_audit_event(
                event_type="CLIPBOARD_SANITIZED",
                workflow="clipboard",
                source_ref="windows_clipboard_text",
                detected_categories=cats,
                detection_count=cnt,
                severity=sev,
                risk_score=score,
                action_taken="CLIPBOARD_REPLACED_WITH_REDACTED",
                redaction_applied=True,
                user_override=False,
                processing_result="SUCCESS",
            )
        return ok
