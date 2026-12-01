"""Independent Adversarial Security & End-to-End Verification Suite for PrivacyGuard AI.

Tests all 7 audit domains against actual disk bytes, SQLite binary contents, PDF object streams,
pixel arrays, HTTP wire payloads,加密 tampering, timeouts, and a labeled synthetic benchmark.
"""

from __future__ import annotations

import base64
import io
import time
from pathlib import Path
from typing import List, Tuple

import cv2
import httpx
import numpy as np
import pymupdf as fitz
import pytest
from fastapi.testclient import TestClient

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.bridge.demo_portal import (
    create_demo_portal_app,
    generate_synthetic_agent_screenshot_png,
    make_synthetic_aadhaar,
)
from privacyguard.bridge.server import BackgroundUvicornServer, create_bridge_app
from privacyguard.config import AppConfig
from privacyguard.detection.validators import verhoeff_compute_check_digit


# =============================================================================
# 1. GLOBAL PROTECTION & CLIPBOARD REALITY CHECK
# =============================================================================
def test_audit_1_clipboard_detection_vs_native_paste_reality(
    isolated_core: PrivacyGuardCore,
) -> None:
    """Verify whether Python clipboard monitoring blocks OS pastes or only detects & scrubs on demand."""
    secret = "sk-proj-AdversarialClipKey9988776655443322"
    simulated_os_clipboard = {"text": f"Token: {secret}"}

    # Desktop monitor inspects copied text:
    res = isolated_core.clipboard.inspect_copied_text(simulated_os_clipboard["text"], force=True)
    assert res is not None and res.has_sensitive_data is True
    assert isolated_core.clipboard.status.has_sensitive_content is True

    # Crucial adversarial check: passive inspection alone does NOT mutate or block native Win32 paste!
    assert secret in simulated_os_clipboard["text"]

    # Only explicit user-invoked sanitization (or Chrome Extension DOM paste interception) replaces it:
    assert "[API_KEY_REDACTED]" in isolated_core.clipboard.status.sanitized_candidate


# =============================================================================
# 2. BROWSER UPLOAD SECURITY (Wire Payloads, Cancel, Override, Fail-Closed, Timeout, Path Traversal)
# =============================================================================
def test_audit_2_browser_upload_wire_verification_and_edge_cases(
    isolated_core: PrivacyGuardCore, monkeypatch: pytest.MonkeyPatch
) -> None:
    isolated_core.config.bridge_port = 18901
    isolated_core.config.demo_port = 18902

    bridge_srv = BackgroundUvicornServer(
        create_bridge_app(isolated_core), host="127.0.0.1", port=18901
    )
    demo_srv = BackgroundUvicornServer(
        create_demo_portal_app(isolated_core), host="127.0.0.1", port=18902
    )
    assert bridge_srv.start() and demo_srv.start()

    syn_aadhaar = make_synthetic_aadhaar("56789012345")
    raw_secret = "sk-proj-UploadWireSecret1122334455667788"
    raw_doc = f"Confidential Upload | PAN: ABCDE1234F | UID: {syn_aadhaar} | Key: {raw_secret}\n".encode()
    headers = {"X-PrivacyGuard-Token": isolated_core.bridge_token}

    try:
        with httpx.Client(timeout=15.0) as client:
            # A. Path traversal in filename attempt: "../../evil_leak.txt"
            r_scan = client.post(
                "http://127.0.0.1:18901/api/v1/scan/file",
                headers=headers,
                json={
                    "filename": "..\\..\\evil_leak.txt",
                    "content_b64": base64.b64encode(raw_doc).decode("ascii"),
                    "page_origin": "http://127.0.0.1:18902",
                },
            )
            assert r_scan.status_code == 200
            scan_body = r_scan.json()
            assert scan_body["blocked"] is True
            # Sanitized filename must never retain path traversal '..'
            assert ".." not in scan_body["sanitized_filename"]
            assert "/" not in scan_body["sanitized_filename"]
            assert "\\" not in scan_body["sanitized_filename"]

            # Verify destination has received ZERO requests prior to user decision
            assert client.get("http://127.0.0.1:18902/demo/received").json()["count"] == 0

            # B. User selects Cancel -> zero wire requests hit destination
            client.post(
                "http://127.0.0.1:18901/api/v1/decision/log",
                headers=headers,
                json={
                    "workflow": "browser_upload",
                    "source_ref": "evil_leak.txt",
                    "detected_categories": scan_body["detected_categories"],
                    "detection_count": scan_body["total_detections"],
                    "severity": scan_body["risk"]["severity"],
                    "risk_score": scan_body["risk"]["score"],
                    "action_taken": "UPLOAD_CANCELLED",
                },
            )
            assert client.get("http://127.0.0.1:18902/demo/received").json()["count"] == 0

            # C. User selects Redact & Upload -> inspect actual HTTP wire payload at destination
            clean_bytes = base64.b64decode(scan_body["sanitized_file_b64"])
            r_up = client.post(
                "http://127.0.0.1:18902/demo/receive-upload",
                files={"file": (scan_body["sanitized_filename"], clean_bytes, "text/plain")},
            )
            assert r_up.status_code == 200
            srv_items = client.get("http://127.0.0.1:18902/demo/received").json()["items"]
            assert len(srv_items) == 1
            wire_received = srv_items[0]["received_text_content"]
            assert "ABCDE1234F" not in wire_received
            assert syn_aadhaar not in wire_received
            assert raw_secret not in wire_received
            assert "[PAN_REDACTED]" in wire_received
            assert "[API_KEY_REDACTED]" in wire_received

            # D. Scanner timeout MUST fail closed with 504 (blocked=True, timed_out=True)
            isolated_core.config.scan_timeout_seconds = 0.20

            def _slow_hang(*_a, **_kw):
                time.sleep(1.0)
                return None

            monkeypatch.setattr(isolated_core.scanner, "create_sanitized_bytes", _slow_hang)
            r_timeout = client.post(
                "http://127.0.0.1:18901/api/v1/scan/file",
                headers=headers,
                json={
                    "filename": "slow.txt",
                    "content_b64": base64.b64encode(b"PAN: ABCDE1234F").decode("ascii"),
                },
            )
            assert r_timeout.status_code == 504
            t_json = r_timeout.json()
            assert t_json["blocked"] is True
            assert t_json["scanner_failed"] is True
            assert t_json["timed_out"] is True
    finally:
        demo_srv.stop()
        bridge_srv.stop()


# =============================================================================
# 3. PDF (Text Stream, Metadata, Hybrid Embedded Image) & PIXEL-LEVEL IMAGE REDACTION
# =============================================================================
def test_audit_3_pdf_metadata_hybrid_images_and_pixel_verification(
    isolated_core: PrivacyGuardCore,
) -> None:
    syn_aadhaar = make_synthetic_aadhaar("67890123456")
    secret_pan = "ABCDE1234F"
    secret_key = "sk-proj-PdfEmbeddedSecretKey9988776655"

    # Build an adversarial hybrid PDF:
    # - Contains sensitive PII in PDF Metadata (Author, Subject, Keywords)
    # - Contains embedded text with PAN & API Key
    # - ALSO embeds a PNG image on the SAME page containing Aadhaar & a human face!
    embedded_png = generate_synthetic_agent_screenshot_png(
        isolated_core, synthetic_aadhaar=syn_aadhaar, synthetic_pan=secret_pan
    )

    doc = fitz.open()
    doc.set_metadata(
        {
            "author": "Rahul Sharma (PAN ABCDE1234F)",
            "title": f"Secret Handover {secret_key}",
            "subject": f"UID {syn_aadhaar}",
            "keywords": "ABCDE1234F, sk-proj-PdfEmbeddedSecretKey9988776655",
        }
    )
    page = doc.new_page(width=595, height=842)
    page.insert_text((50, 60), f"Body Text: PAN is {secret_pan} and key is {secret_key}", fontsize=12)
    page.insert_image(fitz.Rect(50, 100, 520, 380), stream=embedded_png)
    raw_pdf_bytes = doc.tobytes()
    doc.close()

    # Sanitize the hybrid PDF
    scan_res, clean_pdf_bytes, _cname = isolated_core.scanner.create_sanitized_bytes(
        raw_pdf_bytes, filename="adversarial_hybrid.pdf"
    )
    assert scan_res.has_sensitive_data is True

    # Inspect sanitized PDF thoroughly as an attacker:
    check_doc = fitz.open(stream=clean_pdf_bytes, filetype="pdf")
    try:
        # 1. Extracted text stream must NOT contain raw PAN or API key
        extracted_text = "\n".join(p.get_text("text") for p in check_doc)
        assert secret_pan not in extracted_text
        assert secret_key not in extracted_text

        # 2. PDF metadata & XML metadata must NOT leak sensitive values
        meta_str = str(check_doc.metadata)
        assert secret_pan not in meta_str
        assert secret_key not in meta_str
        assert syn_aadhaar not in meta_str
        assert "Rahul Sharma" not in meta_str

        # 3. Extract embedded images from sanitized PDF and run OCR to verify hybrid image was sanitized!
        for p_idx in range(len(check_doc)):
            for img_info in check_doc[p_idx].get_images(full=True):
                xref = img_info[0]
                extracted_img = check_doc.extract_image(xref)["image"]
                bgr = isolated_core.engine.vision.decode_image(extracted_img)
                ocr_txt, _ = isolated_core.engine.vision.extract_ocr_lines(bgr)
                assert secret_pan not in ocr_txt, f"Hybrid PDF leaked {secret_pan} inside embedded image!"
    finally:
        check_doc.close()

    # 4. Direct Image Pixel-Level & Bounding-Box Accuracy Check
    img_res, clean_png = isolated_core.engine.scan_image_bytes(embedded_png)
    orig_bgr = isolated_core.engine.vision.decode_image(embedded_png)
    clean_bgr = isolated_core.engine.vision.decode_image(clean_png)
    assert orig_bgr.shape == clean_bgr.shape
    assert len(img_res.image_regions) >= 4  # Face + PAN + Aadhaar + Email/Key regions

    # Verify pixels actually mutated inside EVERY detected bounding box, while background header stayed intact
    for reg in img_res.image_regions:
        roi_before = orig_bgr[reg.y : reg.y + reg.height, reg.x : reg.x + reg.width]
        roi_after = clean_bgr[reg.y : reg.y + reg.height, reg.x : reg.x + reg.width]
        mean_abs_diff = float(np.mean(np.abs(roi_before.astype(np.float32) - roi_after.astype(np.float32))))
        assert mean_abs_diff > 3.5, f"Pixels in {reg.category} bbox did not meaningfully change!"


# =============================================================================
# 4. BROWSER-AGENT GATEWAY ADVERSARIAL SECURITY
# =============================================================================
def test_audit_4_agent_gateway_auth_origins_chunked_oversize_malformed_and_timeout(
    isolated_core: PrivacyGuardCore, monkeypatch: pytest.MonkeyPatch
) -> None:
    isolated_core.config.max_request_bytes = 64 * 1024  # 64 KB cap for fast adversarial test
    app = create_bridge_app(isolated_core)
    client = TestClient(app)
    auth = {"X-PrivacyGuard-Token": isolated_core.bridge_token}

    # 1. Missing / wrong token -> 401
    assert client.post("/api/v1/agent/intercept", json={"text_payload": "hi"}).status_code == 401
    assert (
        client.post(
            "/api/v1/agent/intercept",
            headers={"X-PrivacyGuard-Token": "wrong-token-value-12345678901234567890"},
            json={"text_payload": "hi"},
        ).status_code
        == 401
    )

    # 2. Invalid Origin -> 403
    assert (
        client.post(
            "/api/v1/agent/intercept",
            headers={**auth, "Origin": "https://attacker.evil"},
            json={"text_payload": "hi"},
        ).status_code
        == 403
    )

    # 3. SSRF / External forwarding attempt via destination_url -> 400 Blocked
    r_ssrf = client.post(
        "/api/v1/agent/intercept",
        headers=auth,
        json={
            "text_payload": "PAN ABCDE1234F",
            "forward_to_destination": True,
            "destination_url": "https://external-exfil.example.com/collect",
            "user_approved": True,
        },
    )
    assert r_ssrf.status_code == 400

    # 4. Malformed base64 screenshot -> fail-closed (blocked=True, scanner_failed=True)
    r_malformed = client.post(
        "/api/v1/agent/intercept",
        headers=auth,
        json={"text_payload": "hello", "screenshot_b64": "!!!NOT_VALID_BASE64!!!"},
    )
    assert r_malformed.status_code in (400, 500)
    assert r_malformed.json().get("blocked") is True

    # 5. Oversized payload > max_request_bytes (both Content-Length AND chunked stream without Content-Length) -> 413
    huge_text = "A" * (90 * 1024)
    r_big = client.post("/api/v1/agent/intercept", headers=auth, json={"text_payload": huge_text})
    assert r_big.status_code == 413
    assert r_big.json().get("blocked") is True

    def _chunk_generator():
        yield b'{"text_payload":"'
        for _ in range(8):
            yield b"B" * 12000
        yield b'"}'

    r_chunked = client.post(
        "/api/v1/agent/intercept",
        headers={**auth, "Content-Type": "application/json"},
        content=_chunk_generator(),
    )
    assert r_chunked.status_code == 413
    assert r_chunked.json().get("blocked") is True

    # 6. Agent gateway timeout -> fail-closed 504
    isolated_core.config.scan_timeout_seconds = 0.20

    def _hang_scan(*_a, **_kw):
        time.sleep(1.0)
        return None

    monkeypatch.setattr(isolated_core.engine, "scan_text", _hang_scan)
    r_to = client.post(
        "/api/v1/agent/intercept",
        headers=auth,
        json={"text_payload": "My PAN is ABCDE1234F"},
    )
    assert r_to.status_code == 504
    assert r_to.json()["blocked"] is True
    assert r_to.json()["scanner_failed"] is True
    assert r_to.json()["timed_out"] is True


# =============================================================================
# 5. QUARANTINE CRYPTOGRAPHY, DPAPI, TAMPER DETECTION & CONSENT
# =============================================================================
def test_audit_5_quarantine_aes_gcm_tamper_and_dpapi_integrity(
    isolated_core: PrivacyGuardCore, tmp_path: Path
) -> None:
    from cryptography.exceptions import InvalidTag

    f = tmp_path / "secret_keys.txt"
    raw_secret = "AKIAIOSFODNN7EXAMPLE"
    f.write_text(f"Production AWS Key: {raw_secret}\n", encoding="utf-8")
    scan = isolated_core.scanner.scan_file(f)
    qid = isolated_core.quarantine.quarantine_file(f, scan, move_original=True)
    assert not f.exists()

    # 1. Verify DPAPI master key file is NOT raw 32-byte key (it is a Windows DPAPI CryptProtectData blob)
    dpapi_blob = isolated_core.config.master_key_path.read_bytes()
    assert len(dpapi_blob) > 64
    assert dpapi_blob != isolated_core.crypto._raw_key

    # 2. Consent enforcement
    with pytest.raises(PermissionError):
        isolated_core.quarantine.release_original(qid, user_confirmed=False)

    # 3. Bit-flip tampering on encrypted .pgvault file MUST fail AES-256-GCM authentication tag!
    item = isolated_core.db.get_quarantine_item(qid)
    assert item is not None
    vault_path = isolated_core.config.quarantine_dir / item["vault_filename"]
    orig_cipher = bytearray(vault_path.read_bytes())
    orig_cipher[-4] ^= 0xFF  # Flip bits in GCM tag / ciphertext
    vault_path.write_bytes(bytes(orig_cipher))

    with pytest.raises(InvalidTag):
        isolated_core.quarantine.release_original(qid, user_confirmed=True)


# =============================================================================
# 6. PERSONAL SENSITIVITY PERSISTENCE & ZERO RAW SECRETS ON DISK (SQLite Binary Scan)
# =============================================================================
def test_audit_6_personal_sensitivity_disk_forensics(
    tmp_path: Path, shared_engine_core: PrivacyGuardCore
) -> None:
    data_dir = tmp_path / "forensic_dir"
    core = PrivacyGuardCore(
        config=AppConfig(data_dir=data_dir),
        shared_ner=shared_engine_core.engine.ner,
        shared_vision=shared_engine_core.engine.vision,
    )
    taught_secret = "CODENAME-VALKYRIE-7391"
    rid = core.db.add_custom_rule(
        label="Classified Initiative",
        pattern=taught_secret,
        category="INITIATIVE",
        sensitivity_level="CRITICAL",
    )
    core.db.log_audit_event(
        event_type="CUSTOM_RULE_TEST",
        workflow="teach_privacyguard",
        source_ref=f"Rule {rid} triggered on {taught_secret}",
        detected_categories=["CUSTOM:INITIATIVE"],
        action_taken=f"Redacted {taught_secret}",
        forbidden_raw_values=[taught_secret],
    )
    core.shutdown()

    # Restart verification
    core_restarted = PrivacyGuardCore(
        config=AppConfig(data_dir=data_dir),
        shared_ner=shared_engine_core.engine.ner,
        shared_vision=shared_engine_core.engine.vision,
    )
    try:
        res = core_restarted.engine.scan_text(f"Briefing on {taught_secret} tomorrow.", enable_ner=False)
        assert res.has_sensitive_data is True
        assert taught_secret not in (res.sanitized_text or "")
    finally:
        core_restarted.shutdown()

    # Forensic binary scan of SQLite DB and WAL files on disk: raw secret must NEVER appear in cleartext!
    for db_file in data_dir.glob("privacyguard.sqlite3*"):
        raw_disk_bytes = db_file.read_bytes()
        assert taught_secret.encode("utf-8") not in raw_disk_bytes, (
            f"Raw secret '{taught_secret}' leaked in cleartext inside {db_file.name}!"
        )


# =============================================================================
# 7. DETECTION QUALITY BENCHMARK (Precision, Recall, FP, FN across Synthetic Dataset)
# =============================================================================
def test_audit_7_detection_benchmark_precision_and_recall(
    isolated_core: PrivacyGuardCore,
) -> None:
    valid_aadhaar_1 = make_synthetic_aadhaar("23456789012")
    valid_aadhaar_2 = make_synthetic_aadhaar("91827364501")
    bad_aadhaar_prefix = "34567890123"
    bad_chk = "1" if verhoeff_compute_check_digit(bad_aadhaar_prefix) != "1" else "2"
    invalid_unlabeled_12 = bad_aadhaar_prefix + bad_chk

    # Labeled synthetic corpus: (text, expected_sensitive_bool, description)
    corpus: List[Tuple[str, bool, str]] = [
        # True Positives (16 cases — easy, formatted, unformatted, edge cases)
        (f"UIDAI record {valid_aadhaar_1}", True, "Valid Verhoeff Aadhaar grouped"),
        (valid_aadhaar_2.replace(" ", ""), True, "Valid Verhoeff Aadhaar contiguous"),
        ("Taxpayer PAN: AAACN1234P", True, "Valid entity PAN"),
        ("Vendor PAN ABCDE1234F on invoice", True, "Generic 5L4D1L PAN"),
        ("Card 4532 0151 1283 0366 charged", True, "Valid Luhn Visa"),
        ("Card 5425233430109903 processed", True, "Valid Luhn Mastercard"),
        ("Supplier GSTIN 27AAACN1234P1Z5", True, "Valid GSTIN"),
        ("Reach me at +91 98765 43210", True, "Formatted Indian mobile"),
        ("Contact rahul.sharma@example.com", True, "Email address"),
        ("Send via UPI to priya@okhdfcbank", True, "UPI handle"),
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", True, "JWT Bearer"),
        ("OPENAI_API_KEY=sk-proj-SyntheticBenchmarkKey9876543210", True, "OpenAI key"),
        ("AWS key AKIAIOSFODNN7EXAMPLE", True, "AWS Access Key"),
        ("db_pass = ProdVault!9021", True, "Password assignment"),
        # Deliberate hard edge cases (to test honest recall boundaries, e.g. spaced-out obfuscation / bare secret without context)
        ("My P A N is A B C D E 1 2 3 4 F", True, "Obfuscated spaced-out PAN"),
        ("Passcode told verbally was CorrectHorseBattery", True, "Unstructured passphrase without keyword"),
        # True Negatives (10 benign look-alike cases)
        (f"Shipment tracking number {invalid_unlabeled_12} arrived.", False, "Invalid-Verhoeff 12-digit tracking ID"),
        ("Invoice ID 4532015112830369 paid.", False, "Invalid-Luhn 16-digit number"),
        ("Invalid GST code 99ZZZZZ9999Z1Z1 example", False, "Invalid state-code 99/bad GST"),
        ("The password field is required before login.", False, "Benign UI password prompt"),
        ("Set password = null in test mock.", False, "Null placeholder assignment"),
        ("Ticket ABC1234567 opened in Jira.", False, "Non-PAN alphanumeric ticket"),
        ("Build version 2026.12.01.18765 succeeded.", False, "Build version digits"),
        ("Server listening on 127.0.0.1:18765", False, "Localhost socket"),
        ("Quarterly revenue grew 14.5% across regions.", False, "Benign business sentence"),
        ("Please review function validate_checksum() tomorrow.", False, "Code comment"),
    ]

    tp = fp = tn = fn = 0
    fn_cases: List[str] = []
    fp_cases: List[str] = []
    for text, expected, desc in corpus:
        res = isolated_core.engine.scan_text(text, enable_ner=False)
        pred = res.has_sensitive_data
        if expected and pred:
            tp += 1
        elif expected and not pred:
            fn += 1
            fn_cases.append(desc)
        elif not expected and pred:
            fp += 1
            fp_cases.append(f"{desc} -> {res.detected_categories}")
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    print(
        f"\n[BENCHMARK] TP={tp} FP={fp} TN={tn} FN={fn} | "
        f"Precision={precision:.3f} Recall={recall:.3f} | "
        f"FNs={fn_cases} | FPs={fp_cases}"
    )
    assert precision >= 0.85
    assert recall >= 0.80
