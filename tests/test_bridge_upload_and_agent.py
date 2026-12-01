"""End-to-end tests for Local Bridge, Upload Protection, Paste Protection, OCR+Face Agent Gateway."""

from __future__ import annotations

import base64
from pathlib import Path
from fastapi.testclient import TestClient

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.bridge.demo_portal import (
    create_demo_portal_app,
    generate_synthetic_agent_screenshot_png,
    make_synthetic_aadhaar,
)
from privacyguard.bridge.server import create_bridge_app


def test_bridge_security_auth_and_origin_enforcement(isolated_core: PrivacyGuardCore) -> None:
    app = create_bridge_app(isolated_core)
    client = TestClient(app)

    # 1. Missing token -> 401
    r_no_tok = client.post("/api/v1/scan/text", json={"text": "PAN ABCDE1234F"})
    assert r_no_tok.status_code == 401

    # 2. Disallowed external web Origin -> 403 (prevents malicious websites probing localhost)
    r_bad_origin = client.post(
        "/api/v1/scan/text",
        headers={
            "X-PrivacyGuard-Token": isolated_core.bridge_token,
            "Origin": "https://malicious-site.example.com",
        },
        json={"text": "hello"},
    )
    assert r_bad_origin.status_code == 403

    # 3. Allowed Chrome MV3 extension origin -> 200 and no wildcard '*' CORS
    ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    r_ext = client.post(
        "/api/v1/scan/text",
        headers={
            "X-PrivacyGuard-Token": isolated_core.bridge_token,
            "Origin": ext_origin,
        },
        json={"text": "My PAN is ABCDE1234F", "workflow": "browser_paste"},
    )
    assert r_ext.status_code == 200
    assert r_ext.headers.get("access-control-allow-origin") == ext_origin
    data = r_ext.json()
    assert data["blocked"] is True
    assert "PAN" in data["detected_categories"]
    assert data["sanitized_text"] == "My PAN is [PAN_REDACTED]"


def test_upload_workflows_redacted_override_cancelled_and_fail_closed(
    isolated_core: PrivacyGuardCore,
) -> None:
    bridge_client = TestClient(create_bridge_app(isolated_core))
    demo_client = TestClient(create_demo_portal_app(isolated_core))
    auth = {"X-PrivacyGuard-Token": isolated_core.bridge_token}

    syn_aadhaar = make_synthetic_aadhaar("48291037462")
    raw_content = f"Applicant Rahul Sharma | PAN: ABCDE1234F | Aadhaar: {syn_aadhaar}\n".encode("utf-8")

    # 1. Pre-upload scan detects sensitive file and produces sanitized replacement
    r_scan = bridge_client.post(
        "/api/v1/scan/file",
        headers=auth,
        json={
            "filename": "onboarding.txt",
            "content_b64": base64.b64encode(raw_content).decode("ascii"),
            "page_origin": "http://127.0.0.1:18766",
        },
    )
    assert r_scan.status_code == 200
    scan_json = r_scan.json()
    assert scan_json["blocked"] is True
    assert scan_json["sanitized_file_b64"] is not None

    # 2. User chooses Redact & Upload -> destination server receives ONLY sanitized payload
    sanitized_bytes = base64.b64decode(scan_json["sanitized_file_b64"])
    bridge_client.post(
        "/api/v1/decision/log",
        headers=auth,
        json={
            "workflow": "browser_upload",
            "source_ref": "onboarding.txt",
            "detected_categories": scan_json["detected_categories"],
            "detection_count": scan_json["total_detections"],
            "severity": scan_json["risk"]["severity"],
            "risk_score": scan_json["risk"]["score"],
            "action_taken": "UPLOAD_REDACTED",
            "redaction_applied": True,
            "user_override": False,
        },
    )
    r_dest = demo_client.post(
        "/demo/receive-upload",
        files={"file": (scan_json["sanitized_filename"], sanitized_bytes, "text/plain")},
    )
    assert r_dest.status_code == 200
    received_text = r_dest.json()["server_record"]["received_text_content"]
    assert "ABCDE1234F" not in received_text
    assert syn_aadhaar not in received_text
    assert "[PAN_REDACTED]" in received_text
    assert "[AADHAAR_REDACTED]" in received_text

    # 3. Cancelled upload & Explicit override audit recording
    r_cancel = bridge_client.post(
        "/api/v1/decision/log",
        headers=auth,
        json={
            "workflow": "browser_upload",
            "source_ref": "cancelled_doc.txt",
            "detected_categories": ["PAN"],
            "detection_count": 1,
            "severity": "HIGH",
            "risk_score": 50,
            "action_taken": "UPLOAD_CANCELLED",
            "redaction_applied": False,
            "user_override": False,
        },
    )
    assert r_cancel.status_code == 200

    r_override = bridge_client.post(
        "/api/v1/decision/log",
        headers=auth,
        json={
            "workflow": "browser_upload",
            "source_ref": "override_doc.txt",
            "detected_categories": ["PAN"],
            "detection_count": 1,
            "severity": "HIGH",
            "risk_score": 50,
            "action_taken": "UPLOAD_ORIGINAL_OVERRIDE",
            "redaction_applied": False,
            "user_override": True,
        },
    )
    assert r_override.status_code == 200

    # 4. Scanner failure on corrupted PDF MUST fail closed (blocked=True, scanner_failed=True)
    corrupted_pdf = b"%PDF-1.7 CORRUPTED STREAM WITHOUT TRAILER"
    r_fail = bridge_client.post(
        "/api/v1/scan/file",
        headers=auth,
        json={
            "filename": "corrupted.pdf",
            "content_b64": base64.b64encode(corrupted_pdf).decode("ascii"),
            "page_origin": "http://127.0.0.1:18766",
        },
    )
    assert r_fail.status_code == 500
    fail_json = r_fail.json()
    assert fail_json["blocked"] is True
    assert fail_json["scanner_failed"] is True


def test_browser_agent_multimodal_ocr_face_blur_and_transmission(
    isolated_core: PrivacyGuardCore,
) -> None:
    bridge_client = TestClient(create_bridge_app(isolated_core))
    demo_client = TestClient(create_demo_portal_app(isolated_core))
    auth = {"X-PrivacyGuard-Token": isolated_core.bridge_token}

    syn_aadhaar = make_synthetic_aadhaar("48291037462")
    raw_shot = generate_synthetic_agent_screenshot_png(
        isolated_core,
        synthetic_aadhaar=syn_aadhaar,
        synthetic_pan="ABCDE1234F",
        synthetic_email="rahul@example.com",
    )

    raw_agent_text = (
        f"My name is Rahul. My PAN is ABCDE1234F, Aadhaar is {syn_aadhaar}, "
        "email is rahul@example.com, and key is sk-proj-SyntheticDemoSecretKey9876543210."
    )

    r_agent = bridge_client.post(
        "/api/v1/agent/intercept",
        headers=auth,
        json={
            "agent_name": "TestBrowserAgent",
            "task_description": "Extract customer profile & screenshot",
            "page_url": "http://127.0.0.1:18766/kyc",
            "text_payload": raw_agent_text,
            "screenshot_b64": base64.b64encode(raw_shot).decode("ascii"),
            "mask_mode": "blur",
            "forward_to_destination": False,
        },
    )
    assert r_agent.status_code == 200
    body = r_agent.json()
    assert body["ok"] is True
    assert body["ocr_used"] is True
    assert body["faces_detected"] >= 1
    assert {"PAN", "AADHAAR", "EMAIL", "API_KEY"}.issubset(set(body["detected_categories"]))

    san_payload = body["sanitized_payload"]
    san_text = san_payload["sanitized_text"]
    assert "ABCDE1234F" not in san_text
    assert syn_aadhaar not in san_text
    assert "rahul@example.com" not in san_text
    assert "sk-proj-SyntheticDemoSecretKey9876543210" not in san_text

    # Re-scan sanitized screenshot with OCR to prove sensitive text in image was genuinely blurred!
    clean_img_bytes = base64.b64decode(san_payload["sanitized_screenshot_b64"])
    bgr_after = isolated_core.engine.vision.decode_image(clean_img_bytes)
    ocr_after, _ = isolated_core.engine.vision.extract_ocr_lines(bgr_after)
    assert "ABCDE1234F" not in ocr_after
    assert "rahul@example.com" not in ocr_after

    # Forward sanitized envelope to destination test server and verify receipt
    r_dest = demo_client.post("/demo/receive-agent", json=san_payload)
    assert r_dest.status_code == 200
    srv_items = demo_client.get("/demo/received").json()["items"]
    assert len(srv_items) == 1
    assert "ABCDE1234F" not in srv_items[0]["received_text_content"]

    # Audit log must never contain raw secrets
    audit_dump = str(isolated_core.db.query_audit_logs(workflow="browser_agent"))
    assert "ABCDE1234F" not in audit_dump
    assert syn_aadhaar not in audit_dump
    assert "sk-proj-SyntheticDemoSecretKey9876543210" not in audit_dump


def test_live_localhost_servers_end_to_end(isolated_core: PrivacyGuardCore) -> None:
    """Start actual 127.0.0.1 HTTP listeners for Bridge + Demo Portal and verify live forwarding."""
    import httpx
    from privacyguard.bridge.server import BackgroundUvicornServer

    isolated_core.config.bridge_port = 18865
    isolated_core.config.demo_port = 18866

    bridge_srv = BackgroundUvicornServer(
        create_bridge_app(isolated_core), host="127.0.0.1", port=18865
    )
    demo_srv = BackgroundUvicornServer(
        create_demo_portal_app(isolated_core), host="127.0.0.1", port=18866
    )
    assert bridge_srv.start() is True
    assert demo_srv.start() is True
    try:
        with httpx.Client(timeout=25.0) as client:
            r = client.post(
                "http://127.0.0.1:18866/demo/trigger-agent-simulation",
                json={
                    "raw_text": "My name is Rahul. My PAN is ABCDE1234F and my email is rahul@example.com.",
                    "include_screenshot": True,
                    "mask_mode": "blur",
                },
            )
            assert r.status_code == 200
            sim_res = r.json()
            assert sim_res["forwarded"] is True
            assert sim_res["faces_detected"] >= 1

            received = client.get("http://127.0.0.1:18866/demo/received").json()
            assert received["count"] == 1
            srv_text = received["items"][0]["received_text_content"]
            assert srv_text == "My name is [PERSON_1]. My PAN is [PAN_REDACTED] and my email is [EMAIL_REDACTED]."
    finally:
        demo_srv.stop()
        bridge_srv.stop()
