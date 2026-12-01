"""Application-managed encrypted Quarantine Vault for risky local files."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from privacyguard.config import AppConfig
from privacyguard.database.db import PrivacyDatabase
from privacyguard.models import RedactionStyle, ScanResult
from privacyguard.protection.parsers import FileScannerService
from privacyguard.security.dpapi import LocalVaultCrypto, restrict_path_to_current_user


class QuarantineManager:
    """Manages encrypted-at-rest storage, safe previews, and controlled file release."""

    def __init__(
        self,
        config: AppConfig,
        db: PrivacyDatabase,
        crypto: LocalVaultCrypto,
        scanner: FileScannerService,
    ) -> None:
        self.config = config
        self.db = db
        self.crypto = crypto
        self.scanner = scanner
        self.vault_dir = self.config.quarantine_dir
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        restrict_path_to_current_user(self.vault_dir)

    def quarantine_file(
        self,
        file_path: Path,
        scan_result: ScanResult,
        *,
        move_original: bool = True,
        workflow: str = "file_protection",
    ) -> int:
        """Encrypt `file_path` into the protected quarantine vault and log the event safely."""
        src = Path(file_path).resolve()
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Cannot quarantine missing file: {src}")

        raw_bytes = src.read_bytes()
        sha256_hex = LocalVaultCrypto.sha256_bytes(raw_bytes)
        if workflow == "manual_scan":
            self.db.unmark_file_user_released(sha256_hex)
        vault_filename = f"{uuid.uuid4().hex}.pgvault"
        vault_path = self.vault_dir / vault_filename

        # Encrypt with AES-256-GCM bound to SHA-256 associated data; key sealed via Windows DPAPI
        encrypted_blob = self.crypto.encrypt_bytes(
            raw_bytes, associated_data=sha256_hex.encode("ascii")
        )
        vault_path.write_bytes(encrypted_blob)
        restrict_path_to_current_user(vault_path)

        # Verify encrypted vault file can be read before touching original file
        if not vault_path.exists() or vault_path.stat().st_size <= len(LocalVaultCrypto.MAGIC_HEADER):
            raise IOError("Failed to verify encrypted quarantine vault write.")

        safe_preview = self._build_safe_preview(scan_result)
        summary_dict = {
            "risk": scan_result.risk.to_dict(),
            "matches": [m.to_safe_dict() for m in scan_result.matches],
            "faces_detected": scan_result.faces_detected,
            "ocr_used": scan_result.ocr_used,
            "ner_used": scan_result.ner_used,
        }

        item_id = self.db.insert_quarantine_item(
            original_path=str(src),
            original_filename=src.name,
            vault_filename=vault_filename,
            file_type=scan_result.file_type or src.suffix.lower().lstrip("."),
            file_size=len(raw_bytes),
            sha256_hash=sha256_hex,
            risk_score=scan_result.risk.score,
            severity=scan_result.risk.severity.value,
            detected_categories=scan_result.detected_categories,
            detection_summary=summary_dict,
            safe_preview_text=safe_preview,
        )

        # Remove exposed file from original location ONLY after vault write & DB commit succeed
        removed_original = False
        if move_original:
            try:
                src.unlink()
                removed_original = True
            except OSError:
                removed_original = False

        forbidden = [m.raw_value for m in scan_result.matches if m.raw_value]
        self.db.log_audit_event(
            event_type="FILE_QUARANTINED",
            workflow=workflow,
            source_ref=src.name,
            detected_categories=scan_result.detected_categories,
            detection_count=len(scan_result.matches) + scan_result.faces_detected,
            severity=scan_result.risk.severity.value,
            risk_score=scan_result.risk.score,
            action_taken="MOVED_TO_QUARANTINE" if removed_original else "COPIED_TO_QUARANTINE",
            redaction_applied=False,
            user_override=False,
            processing_result="SUCCESS",
            details={
                "quarantine_id": item_id,
                "file_type": scan_result.file_type,
                "sha256": sha256_hex,
                "encrypted_at_rest": True,
                "original_removed": removed_original,
            },
            forbidden_raw_values=forbidden,
        )
        return item_id

    def release_original(
        self,
        item_id: int,
        *,
        user_confirmed: bool,
        destination_path: Optional[Path] = None,
    ) -> Path:
        """Restore the unredacted original file ONLY with explicit user confirmation."""
        if not user_confirmed:
            raise PermissionError(
                "Explicit user confirmation is required before releasing an unredacted quarantined file."
            )

        item = self._get_active_vault_item(item_id)
        plaintext = self._decrypt_vault_item(item)

        target = Path(destination_path) if destination_path else Path(item["original_path"])
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            try:
                same_content = LocalVaultCrypto.sha256_file(target) == item["sha256_hash"]
            except OSError:
                same_content = False
            if not same_content:
                target = target.with_name(f"{target.stem}_restored{target.suffix}")

        # Register user release BEFORE writing bytes to disk so Watchdog never races and re-quarantines!
        resolved_target = str(target.resolve())
        self.db.mark_file_user_released(item["sha256_hash"], resolved_target)
        self.db.upsert_cached_file_scan(
            file_path=resolved_target,
            sha256_hash=item["sha256_hash"],
            mtime_ns=0,
            file_size=len(plaintext),
            had_sensitive_data=True,
            risk_score=int(item["risk_score"]),
        )

        if not target.exists():
            target.write_bytes(plaintext)

        try:
            st = target.stat()
            self.db.upsert_cached_file_scan(
                file_path=resolved_target,
                sha256_hash=item["sha256_hash"],
                mtime_ns=st.st_mtime_ns,
                file_size=st.st_size,
                had_sensitive_data=True,
                risk_score=int(item["risk_score"]),
            )
        except OSError:
            pass

        note_msg = f"Original released with explicit user confirmation to {target}"
        self.db.update_quarantine_status(item_id, "RELEASED_ORIGINAL", note_msg)
        self.db.resolve_duplicate_quarantine_items(
            item["original_path"], item["sha256_hash"], "RELEASED_ORIGINAL", note_msg
        )
        self.db.log_audit_event(
            event_type="QUARANTINE_RELEASED_ORIGINAL",
            workflow="quarantine",
            source_ref=item["original_filename"],
            detected_categories=item["detected_categories_list"],
            detection_count=len(item["detection_summary"].get("matches", [])),
            severity=item["severity"],
            risk_score=item["risk_score"],
            action_taken="RELEASED_ORIGINAL_WITH_CONSENT",
            redaction_applied=False,
            user_override=True,
            processing_result="SUCCESS",
            details={"quarantine_id": item_id, "restored_to": str(target)},
        )
        return target

    def create_and_release_sanitized_copy(
        self,
        item_id: int,
        *,
        destination_dir: Optional[Path] = None,
        redaction_style: RedactionStyle = RedactionStyle.PLACEHOLDER,
        mask_mode: str = "blur",
    ) -> Tuple[Path, ScanResult]:
        """Create a sanitized copy of a quarantined file while keeping the original protected in vault."""
        item = self._get_active_vault_item(item_id)
        plaintext = self._decrypt_vault_item(item)

        scan_res, sanitized_bytes, sanitized_name = self.scanner.create_sanitized_bytes(
            plaintext,
            filename=item["original_filename"],
            workflow="quarantine_sanitize",
            redaction_style=redaction_style,
            mask_mode=mask_mode,
        )

        orig_parent = Path(item["original_path"]).parent
        if destination_dir:
            out_dir = Path(destination_dir)
        elif orig_parent.exists():
            out_dir = orig_parent
        else:
            out_dir = self.config.sanitized_output_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / sanitized_name
        if out_path.exists():
            out_path = out_dir / f"{Path(sanitized_name).stem}_{item_id}{Path(sanitized_name).suffix}"

        out_path.write_bytes(sanitized_bytes)

        # Keep original safely inside quarantine vault, note sanitized export
        if item["status"] == "QUARANTINED":
            self.db.update_quarantine_status(
                item_id,
                "QUARANTINED",
                f"Sanitized copy exported to {out_path} (original remains protected in vault)",
            )

        forbidden = [m.raw_value for m in scan_res.matches if m.raw_value]
        self.db.log_audit_event(
            event_type="QUARANTINE_SANITIZED_EXPORT",
            workflow="quarantine",
            source_ref=item["original_filename"],
            detected_categories=scan_res.detected_categories,
            detection_count=len(scan_res.matches) + scan_res.faces_detected,
            severity=scan_res.risk.severity.value,
            risk_score=scan_res.risk.score,
            action_taken="CREATED_SANITIZED_COPY",
            redaction_applied=True,
            user_override=False,
            processing_result="SUCCESS",
            details={
                "quarantine_id": item_id,
                "sanitized_path": str(out_path),
                "original_kept_safe": True,
            },
            forbidden_raw_values=forbidden,
        )
        return out_path, scan_res

    def delete_quarantined_file(self, item_id: int, *, user_confirmed: bool) -> bool:
        """Permanently shred and remove the encrypted vault copy after explicit confirmation."""
        if not user_confirmed:
            raise PermissionError("Explicit user confirmation is required to delete a quarantined file.")

        item = self.db.get_quarantine_item(item_id)
        if not item:
            return False

        vault_path = self.vault_dir / item["vault_filename"]
        if vault_path.exists():
            size = vault_path.stat().st_size
            vault_path.write_bytes(b"\x00" * min(size, 4 * 1024 * 1024))
            vault_path.unlink()

        self.db.update_quarantine_status(
            item_id, "DELETED", "Quarantined vault payload deleted by explicit user action."
        )
        self.db.log_audit_event(
            event_type="QUARANTINE_DELETED",
            workflow="quarantine",
            source_ref=item["original_filename"],
            detected_categories=item["detected_categories_list"],
            detection_count=len(item["detection_summary"].get("matches", [])),
            severity=item["severity"],
            risk_score=item["risk_score"],
            action_taken="DELETED_FROM_VAULT",
            redaction_applied=False,
            user_override=False,
            processing_result="SUCCESS",
            details={"quarantine_id": item_id},
        )
        return True

    def keep_quarantined(self, item_id: int, note: str = "Reviewed and retained in quarantine.") -> None:
        item = self.db.get_quarantine_item(item_id)
        if not item:
            raise KeyError(f"Quarantine item {item_id} not found.")
        self.db.update_quarantine_status(item_id, "QUARANTINED", note)
        self.db.log_audit_event(
            event_type="QUARANTINE_RETAINED",
            workflow="quarantine",
            source_ref=item["original_filename"],
            detected_categories=item["detected_categories_list"],
            detection_count=len(item["detection_summary"].get("matches", [])),
            severity=item["severity"],
            risk_score=item["risk_score"],
            action_taken="KEPT_IN_QUARANTINE",
            redaction_applied=False,
            user_override=False,
            processing_result="SUCCESS",
            details={"quarantine_id": item_id},
        )

    def isolate_original_on_disk(self, item_id: int) -> bool:
        """Remove the unencrypted file at `original_path` while keeping the encrypted vault copy."""
        item = self._get_active_vault_item(item_id)
        self.db.unmark_file_user_released(item["sha256_hash"])
        orig = Path(item["original_path"])
        if not orig.exists():
            return False
        orig.unlink()
        self.db.update_quarantine_status(
            item_id,
            "QUARANTINED",
            "Original file removed from source folder; encrypted copy retained in Quarantine Vault.",
        )
        self.db.log_audit_event(
            event_type="QUARANTINE_ISOLATED_ORIGINAL",
            workflow="quarantine",
            source_ref=item["original_filename"],
            detected_categories=item["detected_categories_list"],
            detection_count=len(item["detection_summary"].get("matches", [])),
            severity=item["severity"],
            risk_score=item["risk_score"],
            action_taken="ISOLATED_REMOVED_FROM_SOURCE_FOLDER",
            redaction_applied=False,
            user_override=False,
            processing_result="SUCCESS",
            details={"quarantine_id": item_id},
        )
        return True

    def get_sanitized_image_preview_bytes(self, item_id: int) -> Optional[bytes]:
        """For quarantined PNG/JPG files, generate an in-memory blurred preview without exposing raw pixels."""
        item = self._get_active_vault_item(item_id)
        if item["file_type"].lower() not in ("png", "jpg", "jpeg"):
            return None
        plaintext = self._decrypt_vault_item(item)
        _res, sanitized_bytes, _name = self.scanner.create_sanitized_bytes(
            plaintext,
            filename=item["original_filename"],
            workflow="quarantine_preview",
        )
        return sanitized_bytes

    def _get_active_vault_item(self, item_id: int) -> Dict[str, Any]:
        item = self.db.get_quarantine_item(item_id)
        if not item:
            raise KeyError(f"Quarantine item #{item_id} does not exist.")
        vault_path = self.vault_dir / item["vault_filename"]
        if not vault_path.exists():
            raise FileNotFoundError(
                f"Vault payload for item #{item_id} is no longer available (status: {item['status']})."
            )
        return item

    def _decrypt_vault_item(self, item: Dict[str, Any]) -> bytes:
        vault_path = self.vault_dir / item["vault_filename"]
        encrypted_blob = vault_path.read_bytes()
        plaintext = self.crypto.decrypt_bytes(
            encrypted_blob, associated_data=item["sha256_hash"].encode("ascii")
        )
        if LocalVaultCrypto.sha256_bytes(plaintext) != item["sha256_hash"]:
            raise ValueError("Vault integrity verification failed (SHA-256 mismatch).")
        return plaintext

    @staticmethod
    def _build_safe_preview(scan_result: ScanResult, max_len: int = 1600) -> str:
        if scan_result.sanitized_text:
            txt = scan_result.sanitized_text.strip()
            if len(txt) > max_len:
                return txt[:max_len] + "\n... [Preview truncated]"
            return txt
        if scan_result.faces_detected > 0 or scan_result.image_regions:
            return (
                f"[Image Asset — {scan_result.faces_detected} face(s) and "
                f"{len(scan_result.matches)} OCR sensitive text item(s) detected. "
                f"Safe blurred visual preview available.]"
            )
        return "[No text preview available]"
