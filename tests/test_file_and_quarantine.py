"""Tests for multi-format file scanning, download stability, watcher dedup, and encrypted quarantine."""

from __future__ import annotations

from pathlib import Path
import pytest

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.bridge.demo_portal import make_synthetic_aadhaar
from privacyguard.demo.seed_demo_files import generate_demo_sample_pack
from privacyguard.protection.file_watcher import wait_for_file_stability


def test_multiformat_scanning_and_unsupported_files(
    isolated_core: PrivacyGuardCore, tmp_path: Path
) -> None:
    samples = generate_demo_sample_pack(isolated_core, tmp_path / "samples")

    for key in ("kyc_txt", "vendor_csv", "handover_pdf", "memo_docx", "screenshot_png"):
        res = isolated_core.scanner.scan_file(samples[key])
        assert res.error is None, f"Unexpected error scanning {key}: {res.error}"
        assert res.has_sensitive_data is True, f"Expected sensitive detections in {key}"
        assert res.risk.score >= 25

    # Unsupported binary file must be cleanly reported as unsupported
    unsupported = tmp_path / "installer.exe"
    unsupported.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00")
    unsup_res = isolated_core.scanner.scan_file(unsupported)
    assert unsup_res.error is not None
    assert "Unsupported file format" in unsup_res.error
    assert unsup_res.has_sensitive_data is False


def test_watcher_stability_dedup_and_encrypted_quarantine_lifecycle(
    isolated_core: PrivacyGuardCore, tmp_path: Path
) -> None:
    dl_dir = Path(isolated_core.config.monitored_folders[0])

    # 1. Incomplete .crdownload file must be ignored by watcher
    partial_file = dl_dir / "statement.pdf.crdownload"
    partial_file.write_text("PAN: ABCDE1234F", encoding="utf-8")
    assert isolated_core.watcher.process_file_synchronously(partial_file) is None
    assert partial_file.exists()

    # 2. Safe file duplicate event suppression (second call hits cache & skips re-scan)
    safe_file = dl_dir / "readme_notes.txt"
    safe_file.write_text("Welcome to the local project documentation.", encoding="utf-8")
    assert wait_for_file_stability(safe_file, poll_interval=0.05) is True
    first = isolated_core.watcher.process_file_synchronously(safe_file)
    assert first is not None and first["status"] == "scanned"
    # Simulate immediate duplicate OS filesystem event
    second = isolated_core.watcher.process_file_synchronously(safe_file)
    assert second is None

    # 3. Sensitive downloaded file enters encrypted Quarantine Vault and is moved out of Downloads
    syn_aadhaar = make_synthetic_aadhaar("48291037462")
    secret_pan = "ABCDE1234F"
    risky_file = dl_dir / "kyc_download.txt"
    risky_file.write_text(
        f"Applicant: Rahul Sharma\nAadhaar: {syn_aadhaar}\nPAN: {secret_pan}\nEmail: rahul@example.com\n",
        encoding="utf-8",
    )
    q_outcome = isolated_core.watcher.process_file_synchronously(risky_file)
    assert q_outcome is not None
    assert q_outcome["status"] == "quarantined"
    item_id = int(q_outcome["quarantine_id"])

    # Original file was moved out of exposed Downloads directory into Quarantine Vault
    assert not risky_file.exists()

    # Verify vault payload on disk is genuinely AES-256-GCM encrypted (no plaintext secrets!)
    q_item = isolated_core.db.get_quarantine_item(item_id)
    assert q_item is not None
    vault_file = isolated_core.config.quarantine_dir / q_item["vault_filename"]
    assert vault_file.exists()
    vault_bytes = vault_file.read_bytes()
    assert vault_bytes.startswith(b"PGVAULT1")
    assert secret_pan.encode("utf-8") not in vault_bytes
    assert syn_aadhaar.encode("utf-8") not in vault_bytes

    # 4. Controlled release: releasing original WITHOUT explicit consent MUST raise PermissionError
    with pytest.raises(PermissionError):
        isolated_core.quarantine.release_original(item_id, user_confirmed=False)

    # 5. Create & release sanitized copy (keeps original safe in quarantine!)
    sanitized_path, _sres = isolated_core.quarantine.create_and_release_sanitized_copy(
        item_id, destination_dir=tmp_path / "exports"
    )
    assert sanitized_path.exists()
    sanitized_txt = sanitized_path.read_text(encoding="utf-8")
    assert secret_pan not in sanitized_txt
    assert syn_aadhaar not in sanitized_txt
    assert "[PAN_REDACTED]" in sanitized_txt
    assert "[AADHAAR_REDACTED]" in sanitized_txt

    # 6. Release original WITH explicit user confirmation
    restored_path = isolated_core.quarantine.release_original(
        item_id, user_confirmed=True, destination_path=tmp_path / "restored_kyc.txt"
    )
    assert restored_path.exists()
    assert secret_pan in restored_path.read_text(encoding="utf-8")

    # 7. Verify audit logs contain ZERO raw sensitive values
    logs_blob = str(isolated_core.db.query_audit_logs(limit=100))
    assert secret_pan not in logs_blob
    assert syn_aadhaar not in logs_blob


def test_released_file_is_not_requarantined_by_watcher(
    isolated_core: PrivacyGuardCore,
) -> None:
    """Regression test: releasing a quarantined file back to a monitored folder must NOT re-quarantine it."""
    dl_dir = Path(isolated_core.config.monitored_folders[0])
    isolated_core.db.set_setting("strict_isolate_downloads", True)

    target_file = dl_dir / "test_112_regression.txt"
    target_file.write_text("Customer Rahul Sharma | PAN: ABCDE1234F | Email: rahul@example.com\n", encoding="utf-8")

    # 1. File is quarantined & removed from Downloads
    first = isolated_core.watcher.process_file_synchronously(target_file)
    assert first is not None and first["status"] == "quarantined"
    qid = int(first["quarantine_id"])
    assert not target_file.exists()

    # 2. User clicks Release Original -> file is restored back into the monitored Downloads folder
    restored = isolated_core.quarantine.release_original(qid, user_confirmed=True)
    assert restored == target_file
    assert target_file.exists()

    # 3. Watchdog immediately sees the newly written file in Downloads — MUST NOT re-quarantine it!
    isolated_core.watcher._recent_events.clear()
    second = isolated_core.watcher.process_file_synchronously(target_file)
    assert second is None
    assert target_file.exists()
    active_quarantined = isolated_core.db.list_quarantine_items(status_filter="QUARANTINED")
    assert len(active_quarantined) == 0
