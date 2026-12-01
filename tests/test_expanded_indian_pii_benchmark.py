"""Expanded 100-sample Indian PII/obfuscation benchmark, clean-restart demo verification, and MV3 dist audit."""

from __future__ import annotations

import json
from pathlib import Path

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.config import AppConfig
from privacyguard.demo.benchmark import evaluate_corpus
from privacyguard.demo.seed_demo_files import generate_demo_sample_pack


def test_100_sample_indian_pii_and_obfuscation_benchmark(
    isolated_core: PrivacyGuardCore,
) -> None:
    report = evaluate_corpus(isolated_core.engine)
    print(
        f"\n[100-SAMPLE BENCHMARK] Total={report['total_samples']} | "
        f"TP={report['tp']} FP={report['fp']} TN={report['tn']} FN={report['fn']} | "
        f"Precision={report['precision']:.3f} Recall={report['recall']:.3f} F1={report['f1']:.3f}\n"
        f"  Cohort Breakdown: {json.dumps(report['per_cohort'])}\n"
        f"  False Negatives ({len(report['false_negatives'])}): {report['false_negatives']}\n"
        f"  False Positives ({len(report['false_positives'])}): {report['false_positives']}"
    )
    assert report["total_samples"] == 100
    # Standard Indian PII & Credentials cohorts must achieve >= 95% recall
    indian_tp = report["per_cohort"]["indian_pii"]["tp"]
    indian_tot = report["per_cohort"]["indian_pii"]["total"]
    cred_tp = report["per_cohort"]["credentials_and_cards"]["tp"]
    cred_tot = report["per_cohort"]["credentials_and_cards"]["total"]
    assert (indian_tp / indian_tot) >= 0.95
    assert (cred_tp / cred_tot) >= 0.95
    # Overall precision across 35 hard negatives must remain >= 0.94, and overall recall < 1.0 (honest obfuscation limits)
    assert report["precision"] >= 0.94
    assert 0.82 <= report["recall"] < 1.0


def test_clean_application_restart_and_six_step_demo_readiness(
    tmp_path: Path, shared_engine_core: PrivacyGuardCore
) -> None:
    """Verify cold start (0 metrics), 6-step demo artifacts, and clean restart state preservation."""
    app_data = tmp_path / "clean_demo_appdata"
    dl_folder = tmp_path / "clean_downloads"
    dl_folder.mkdir(parents=True, exist_ok=True)

    # Boot #1: Clean initial state must report 0 across all scan counters
    core1 = PrivacyGuardCore(
        config=AppConfig(data_dir=app_data, monitored_folders=[str(dl_folder)]),
        shared_ner=shared_engine_core.engine.ner,
        shared_vision=shared_engine_core.engine.vision,
    )
    m0 = core1.db.get_dashboard_metrics()
    assert m0["files_scanned"] == 0
    assert m0["active_quarantined"] == 0
    assert m0["sensitive_items_detected"] == 0

    # Generate demo pack & execute Demo 1 (Download -> Quarantine) + Demo 6 (Teach Custom Rule)
    pack = generate_demo_sample_pack(core1, tmp_path / "demo_pack")
    assert len(pack) == 6

    dl_copy = dl_folder / pack["kyc_txt"].name
    dl_copy.write_bytes(pack["kyc_txt"].read_bytes())
    out1 = core1.watcher.process_file_synchronously(dl_copy)
    assert out1 is not None and out1["status"] == "quarantined"
    qid = int(out1["quarantine_id"])

    rule_id = core1.db.add_custom_rule(
        label="Titan Codename",
        pattern="PRJ-TITAN-9042",
        category="PROJECT_CODE",
        sensitivity_level="CRITICAL",
    )
    token_before = core1.bridge_token
    core1.shutdown()

    # Boot #2: Clean application restart on the same data directory
    core2 = PrivacyGuardCore(
        config=AppConfig(data_dir=app_data, monitored_folders=[str(dl_folder)]),
        shared_ner=shared_engine_core.engine.ner,
        shared_vision=shared_engine_core.engine.vision,
    )
    try:
        assert core2.bridge_token == token_before
        m1 = core2.db.get_dashboard_metrics()
        assert m1["active_quarantined"] == 1
        assert m1["custom_rules_enabled"] == 1

        # Demo 2 after restart: Create sanitized copy from quarantined vault item
        san_path, _ = core2.quarantine.create_and_release_sanitized_copy(
            qid, destination_dir=tmp_path / "sanitized_out"
        )
        assert san_path.exists()
        assert "ABCDE1234F" not in san_path.read_text(encoding="utf-8")

        # Demo 6 after restart: Taught rule detects PRJ-TITAN-9042 in roadmap document
        teach_scan = core2.scanner.scan_file(pack["teach_txt"])
        assert "CUSTOM:PROJECT_CODE" in teach_scan.detected_categories
        assert rule_id in {m.rule_id for m in teach_scan.matches}
    finally:
        core2.shutdown()


def test_compiled_chrome_extension_dist_integrity() -> None:
    """Verify unpacked Chrome MV3 extension manifest and compiled dist/*.js bundle."""
    ext_root = Path(__file__).resolve().parent.parent / "browser_extension"
    manifest_path = ext_root / "manifest.json"
    assert manifest_path.exists()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["host_permissions"] == ["http://127.0.0.1:18765/*"]

    sw_rel = manifest["background"]["service_worker"]
    sw_file = ext_root / sw_rel
    assert sw_file.exists() and sw_file.stat().st_size > 500

    cs_rel = manifest["content_scripts"][0]["js"][0]
    cs_file = ext_root / cs_rel
    assert cs_file.exists() and cs_file.stat().st_size > 1000
    cs_code = cs_file.read_text(encoding="utf-8")
    # Classic MV3 content scripts must not emit top-level ES module `export {}` syntax
    assert "\nexport " not in cs_code
    # Confirm both <input type="file"> change AND drag-and-drop `drop` listeners are compiled in dist
    assert '"drop"' in cs_code
    assert '"paste"' in cs_code
    assert "AbortSignal.timeout" in sw_file.read_text(encoding="utf-8")

    popup_js = ext_root / "dist" / "popup.js"
    assert popup_js.exists() and popup_js.stat().st_size > 500
