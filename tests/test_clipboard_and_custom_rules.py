"""Tests for clipboard monitoring and Personal Sensitivity Learning Engine ('Teach PrivacyGuard')."""

from __future__ import annotations

from pathlib import Path

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.config import AppConfig
from privacyguard.models import MatchMode


def test_clipboard_sensitive_vs_nonsensitive(isolated_core: PrivacyGuardCore) -> None:
    # Nonsensitive clipboard text -> no warning, clean status
    clean_res = isolated_core.clipboard.inspect_copied_text(
        "Meeting moved to 4:00 PM in Conference Room B.", force=True
    )
    assert clean_res is not None
    assert not clean_res.has_sensitive_data
    assert isolated_core.clipboard.status.has_sensitive_content is False

    # Sensitive clipboard text -> warning triggered, raw secret absent from audit log
    raw_secret = "sk-proj-ClipboardSecretToken998877665544"
    sens_res = isolated_core.clipboard.inspect_copied_text(
        f"Use staging key {raw_secret} for testing.", force=True
    )
    assert sens_res is not None
    assert sens_res.has_sensitive_data is True
    assert isolated_core.clipboard.status.has_sensitive_content is True
    assert "API_KEY" in isolated_core.clipboard.status.detected_categories

    logs_str = str(isolated_core.db.query_audit_logs(workflow="clipboard"))
    assert raw_secret not in logs_str

    # Sensitive screenshot copied to clipboard -> OCR + Face detection triggers warning & blurred PNG
    from privacyguard.bridge.demo_portal import (
        generate_synthetic_agent_screenshot_png,
        make_synthetic_aadhaar,
    )

    shot_png = generate_synthetic_agent_screenshot_png(
        isolated_core,
        synthetic_aadhaar=make_synthetic_aadhaar("48291037462"),
        synthetic_pan="ABCDE1234F",
    )
    img_res = isolated_core.clipboard.inspect_copied_image(shot_png, force=True)
    assert img_res is not None
    assert img_res.has_sensitive_data is True
    assert isolated_core.clipboard.status.content_kind == "image"
    assert isolated_core.clipboard.status.sanitized_image_png is not None
    assert "PAN" in isolated_core.clipboard.status.detected_categories


def test_personal_sensitivity_crud_and_restart_persistence(tmp_path: Path, shared_engine_core: PrivacyGuardCore) -> None:
    data_dir = tmp_path / "persist_appdata"
    cfg = AppConfig(data_dir=data_dir)
    core1 = PrivacyGuardCore(
        config=cfg,
        shared_ner=shared_engine_core.engine.ner,
        shared_vision=shared_engine_core.engine.vision,
    )

    sample_doc = "Architecture status for PRJ-TITAN-9042 is restricted."

    # Before teaching PrivacyGuard, custom project code is not flagged
    pre_scan = core1.engine.scan_text(sample_doc, enable_ner=False)
    assert not pre_scan.has_sensitive_data

    # 1. Add custom rule
    rule_id = core1.db.add_custom_rule(
        label="Project Titan Code",
        pattern="PRJ-TITAN-9042",
        category="PROJECT_CODE",
        match_mode=MatchMode.CASE_INSENSITIVE.value,
        sensitivity_level="CRITICAL",
    )

    # 2. Match custom rule
    hit_scan = core1.engine.scan_text(sample_doc, enable_ner=False)
    assert hit_scan.has_sensitive_data
    assert "CUSTOM:PROJECT_CODE" in hit_scan.detected_categories
    assert "PRJ-TITAN-9042" not in (hit_scan.sanitized_text or "")
    assert "[PROJECT_CODE_REDACTED]" in (hit_scan.sanitized_text or "")

    # 3. Simulate full application restart on the same data_dir
    core1.shutdown()

    core2 = PrivacyGuardCore(
        config=AppConfig(data_dir=data_dir),
        shared_ner=shared_engine_core.engine.ner,
        shared_vision=shared_engine_core.engine.vision,
    )
    try:
        persisted_scan = core2.engine.scan_text(sample_doc, enable_ner=False)
        assert persisted_scan.has_sensitive_data
        assert "CUSTOM:PROJECT_CODE" in persisted_scan.detected_categories

        # 4. Edit custom rule
        core2.db.update_custom_rule(rule_id, pattern="PRJ-OMEGA-7777")
        assert not core2.engine.scan_text(sample_doc, enable_ner=False).has_sensitive_data
        assert core2.engine.scan_text("Update on PRJ-OMEGA-7777", enable_ner=False).has_sensitive_data

        # 5. Disable custom rule
        core2.db.update_custom_rule(rule_id, enabled=False)
        assert not core2.engine.scan_text("Update on PRJ-OMEGA-7777", enable_ner=False).has_sensitive_data

        # 6. Delete custom rule
        assert core2.db.delete_custom_rule(rule_id) is True
        assert core2.db.get_custom_rule(rule_id) is None
    finally:
        core2.shutdown()


def test_teach_privacyguard_image_region_ocr_extraction(
    isolated_core: PrivacyGuardCore, tmp_path: Path
) -> None:
    from privacyguard.demo.seed_demo_files import generate_demo_sample_pack

    pack = generate_demo_sample_pack(isolated_core, tmp_path / "demo_pack")
    img_bytes = pack["screenshot_png"].read_bytes()

    # Region containing "PROJECT CODE: PRJ-TITAN-9042" at (255, 390, 365, 34)
    extracted = isolated_core.engine.vision.extract_text_from_region(
        img_bytes, 250, 385, 380, 44
    )
    assert "PRJ-TITAN-9042" in extracted
