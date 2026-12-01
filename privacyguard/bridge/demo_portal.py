"""Controlled Demonstration Website & Destination Verification Endpoint (127.0.0.1:18766).

This server acts as the 'external destination' during live demonstrations and automated
integration tests. It records and displays the EXACT raw payloads it receives so users
and judges can verify that sensitive values were genuinely stripped before transmission.
"""

from __future__ import annotations

import base64
import hashlib
import io
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

import httpx
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.detection.validators import verhoeff_compute_check_digit
from privacyguard.protection.parsers import decode_text_bytes


def make_synthetic_aadhaar(prefix11: str = "48291037462") -> str:
    chk = verhoeff_compute_check_digit(prefix11)
    full = prefix11 + chk
    return f"{full[:4]} {full[4:8]} {full[8:12]}"


class AgentDestinationPayload(BaseModel):
    agent_name: str
    task_description: str
    page_url: str
    sanitized_text: str
    sanitized_screenshot_b64: Optional[str] = None
    redaction_metadata: Dict[str, Any] = {}


class SimulatedAgentTriggerRequest(BaseModel):
    raw_text: str
    include_screenshot: bool = True
    mask_mode: str = "blur"


def _extract_received_file_preview(filename: str, data: bytes) -> str:
    ext = Path(filename).suffix.lower()
    if ext in (".txt", ".csv"):
        return decode_text_bytes(data)
    if ext == ".pdf":
        try:
            import pymupdf as fitz

            doc = fitz.open(stream=data, filetype="pdf")
            try:
                return "\n".join(p.get_text("text") for p in doc).strip() or "[PDF with image-only stream]"
            finally:
                doc.close()
        except Exception as exc:
            return f"[PDF parse preview error: {exc}]"
    if ext == ".docx":
        try:
            import docx

            doc = docx.Document(io.BytesIO(data))
            lines = [p.text for p in doc.paragraphs if p.text]
            for tbl in doc.tables:
                for row in tbl.rows:
                    lines.append(" | ".join(c.text.strip() for c in row.cells if c.text.strip()))
            return "\n".join(lines)
        except Exception as exc:
            return f"[DOCX parse preview error: {exc}]"
    if ext in (".png", ".jpg", ".jpeg"):
        return f"[Binary Image Received: {len(data):,} bytes, SHA-256={hashlib.sha256(data).hexdigest()[:16]}...]"
    return f"[Binary File Received: {len(data):,} bytes]"


def generate_synthetic_agent_screenshot_png(
    core: PrivacyGuardCore,
    synthetic_aadhaar: str,
    synthetic_pan: str = "ABCDE1234F",
    synthetic_email: str = "rahul@example.com",
) -> bytes:
    """Create a realistic synthetic screenshot containing sensitive text and a face region."""
    import cv2
    import numpy as np

    canvas = np.full((460, 820, 3), (246, 248, 252), dtype=np.uint8)
    # Header bar
    cv2.rectangle(canvas, (0, 0), (820, 56), (26, 38, 62), -1)
    cv2.putText(
        canvas,
        "ACME FINTECH - INTERNAL CUSTOMER KYC VIEW (SYNTHETIC DEMO)",
        (20, 36),
        cv2.FONT_HERSHEY_SIMPLEX,
        0.62,
        (235, 242, 255),
        2,
        cv2.LINE_AA,
    )

    # Card container
    cv2.rectangle(canvas, (24, 78), (796, 430), (255, 255, 255), -1)
    cv2.rectangle(canvas, (24, 78), (796, 430), (205, 214, 228), 2)

    # Embed a realistic synthetic portrait photo if available, or draw realistic shaded portrait
    portrait_x, portrait_y, portrait_w, portrait_h = 50, 110, 170, 200
    cv2.rectangle(
        canvas,
        (portrait_x, portrait_y),
        (portrait_x + portrait_w, portrait_y + portrait_h),
        (225, 232, 240),
        -1,
    )
    _draw_shaded_portrait(canvas, portrait_x + 85, portrait_y + 98)

    # Clear OCR-friendly KYC text fields on right
    lines = [
        ("Customer Name: Rahul Sharma", (255, 130), (20, 28, 45), 0.72, 2),
        (f"PAN Number: {synthetic_pan}", (255, 178), (20, 28, 45), 0.72, 2),
        (f"Aadhaar: {synthetic_aadhaar}", (255, 226), (20, 28, 45), 0.72, 2),
        (f"Email: {synthetic_email}", (255, 274), (20, 28, 45), 0.68, 2),
        ("Mobile: +91 98765 43210", (255, 322), (20, 28, 45), 0.68, 2),
        ("API Key: sk-proj-SyntheticDemoSecretKey9876543210", (255, 370), (140, 35, 35), 0.58, 2),
    ]
    for txt, pos, col, scale, thick in lines:
        cv2.putText(canvas, txt, pos, cv2.FONT_HERSHEY_SIMPLEX, scale, col, thick, cv2.LINE_AA)

    return core.engine.vision.encode_image(canvas, fmt="PNG")


def _draw_shaded_portrait(canvas, cx: int, cy: int) -> None:
    """Render a smooth, realistic shaded human face template detectable by neural face detectors."""
    import cv2
    import numpy as np

    # Hair back / crown
    cv2.ellipse(canvas, (cx, cy - 18), (56, 62), 0, 0, 360, (38, 32, 28), -1, cv2.LINE_AA)
    # Neck & shoulders
    cv2.rectangle(canvas, (cx - 20, cy + 48), (cx + 20, cy + 85), (175, 198, 224), -1)
    cv2.ellipse(canvas, (cx, cy + 95), (68, 32), 0, 180, 360, (55, 75, 110), -1, cv2.LINE_AA)
    # Face skin oval with soft shading
    face_layer = canvas.copy()
    cv2.ellipse(face_layer, (cx, cy), (46, 58), 0, 0, 360, (172, 198, 226), -1, cv2.LINE_AA)
    # Cheek & forehead shading
    cv2.ellipse(face_layer, (cx, cy - 14), (36, 26), 0, 0, 360, (186, 210, 236), -1, cv2.LINE_AA)
    # Hair bangs
    cv2.ellipse(face_layer, (cx, cy - 42), (47, 24), 0, 180, 360, (38, 32, 28), -1, cv2.LINE_AA)
    # Eyebrows
    cv2.ellipse(face_layer, (cx - 18, cy - 14), (12, 3), -6, 180, 360, (48, 40, 35), 3, cv2.LINE_AA)
    cv2.ellipse(face_layer, (cx + 18, cy - 14), (12, 3), 6, 180, 360, (48, 40, 35), 3, cv2.LINE_AA)
    # Eyes (sclera + iris + pupil)
    for ex in (cx - 18, cx + 18):
        cv2.ellipse(face_layer, (ex, cy - 4), (9, 5), 0, 0, 360, (245, 245, 248), -1, cv2.LINE_AA)
        cv2.circle(face_layer, (ex, cy - 4), 4, (58, 46, 38), -1, cv2.LINE_AA)
        cv2.circle(face_layer, (ex, cy - 4), 2, (18, 18, 18), -1, cv2.LINE_AA)
    # Nose bridge & nostrils
    pts_nose = np.array([[cx, cy - 6], [cx - 6, cy + 16], [cx + 6, cy + 16]], np.int32)
    cv2.fillPoly(face_layer, [pts_nose], (152, 176, 205))
    cv2.circle(face_layer, (cx - 4, cy + 17), 2, (115, 132, 158), -1, cv2.LINE_AA)
    cv2.circle(face_layer, (cx + 4, cy + 17), 2, (115, 132, 158), -1, cv2.LINE_AA)
    # Mouth / lips
    cv2.ellipse(face_layer, (cx, cy + 31), (15, 5), 0, 0, 180, (118, 112, 178), -1, cv2.LINE_AA)
    cv2.ellipse(face_layer, (cx, cy + 31), (14, 3), 0, 180, 360, (128, 122, 185), -1, cv2.LINE_AA)
    cv2.line(face_layer, (cx - 14, cy + 31), (cx + 14, cy + 31), (90, 82, 135), 1, cv2.LINE_AA)

    # Slight Gaussian smoothing so gradients match natural photographic skin textures for YuNet
    roi = face_layer[max(0, cy - 80) : cy + 100, max(0, cx - 75) : cx + 75]
    roi_blur = cv2.GaussianBlur(roi, (3, 3), 0)
    canvas[max(0, cy - 80) : cy + 100, max(0, cx - 75) : cx + 75] = roi_blur


def create_demo_portal_app(core: PrivacyGuardCore) -> FastAPI:
    """Create the Controlled Demonstration Website & Destination Verification Endpoint."""
    app = FastAPI(title="PrivacyGuard AI Controlled Demo Destination", docs_url=None, redoc_url=None)
    received_records: Deque[Dict[str, Any]] = deque(maxlen=50)
    synthetic_aadhaar = make_synthetic_aadhaar()

    @app.get("/demo/received")
    async def list_received_payloads():
        return {"count": len(received_records), "items": list(received_records)}

    @app.post("/demo/clear-received")
    async def clear_received_payloads():
        received_records.clear()
        return {"ok": True, "count": 0}

    @app.get("/demo/sample-download")
    async def download_synthetic_kyc_document():
        content = (
            "CONFIDENTIAL SYNTHETIC KYC ONBOARDING RECORD\n"
            "===========================================\n"
            "Applicant Name: Rahul Sharma\n"
            f"Aadhaar Number: {synthetic_aadhaar}\n"
            "PAN Number: ABCDE1234F\n"
            "Email Address: rahul.sharma@example.com\n"
            "Registered Mobile: +91 98765 43210\n"
            "Temporary Portal Password: SynTest@9942!Prod\n"
            "\n(Synthetic fixture generated locally for PrivacyGuard AI Demo 1)\n"
        )
        headers = {
            "Content-Disposition": 'attachment; filename="synthetic_kyc_download_demo.txt"'
        }
        return Response(content=content.encode("utf-8"), media_type="text/plain", headers=headers)

    @app.post("/demo/receive-upload")
    async def receive_upload(
        file: UploadFile = File(...),
        notes: str = Form(default=""),
    ):
        raw = await file.read()
        fname = file.filename or "uploaded_file"
        preview = _extract_received_file_preview(fname, raw)
        img_b64 = None
        if Path(fname).suffix.lower() in (".png", ".jpg", ".jpeg"):
            img_b64 = base64.b64encode(raw).decode("ascii")

        entry = {
            "id": len(received_records) + 1,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "endpoint": "/demo/receive-upload",
            "filename": fname,
            "byte_length": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "received_text_content": preview,
            "received_notes": notes,
            "received_image_b64": img_b64,
        }
        received_records.appendleft(entry)
        return {"received": True, "server_record": entry}

    @app.post("/demo/receive-chat")
    async def receive_chat(prompt: str = Form(...)):
        entry = {
            "id": len(received_records) + 1,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "endpoint": "/demo/receive-chat",
            "byte_length": len(prompt.encode("utf-8")),
            "received_text_content": prompt,
        }
        received_records.appendleft(entry)
        return {"received": True, "server_record": entry}

    @app.post("/demo/receive-agent")
    async def receive_agent_payload(payload: AgentDestinationPayload):
        entry = {
            "id": len(received_records) + 1,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "endpoint": "/demo/receive-agent",
            "agent_name": payload.agent_name,
            "task_description": payload.task_description,
            "received_text_content": payload.sanitized_text,
            "received_image_b64": payload.sanitized_screenshot_b64,
            "redaction_metadata": payload.redaction_metadata,
        }
        received_records.appendleft(entry)
        return {"received": True, "server_record": entry}

    @app.post("/demo/trigger-agent-simulation")
    async def trigger_agent_simulation(req: SimulatedAgentTriggerRequest):
        """Run a real Browser-Agent simulation routed through the local PrivacyGuard Firewall."""
        screenshot_b64: Optional[str] = None
        if req.include_screenshot:
            png_bytes = generate_synthetic_agent_screenshot_png(
                core, synthetic_aadhaar=synthetic_aadhaar
            )
            screenshot_b64 = base64.b64encode(png_bytes).decode("ascii")

        bridge_url = f"http://{core.config.bridge_host}:{core.config.bridge_port}/api/v1/agent/intercept"
        dest_url = f"http://{core.config.demo_host}:{core.config.demo_port}/demo/receive-agent"

        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(
                bridge_url,
                headers={"X-PrivacyGuard-Token": core.bridge_token},
                json={
                    "agent_name": "AutonomousWebAssistant-v1",
                    "task_description": "Summarize customer KYC profile & attach viewport screenshot",
                    "page_url": f"http://127.0.0.1:{core.config.demo_port}/#kyc-view",
                    "text_payload": req.raw_text,
                    "screenshot_b64": screenshot_b64,
                    "mask_mode": req.mask_mode,
                    "forward_to_destination": True,
                    "destination_url": dest_url,
                    "user_approved": True,
                },
            )
            if resp.status_code != 200:
                raise HTTPException(status_code=resp.status_code, detail=resp.text)
            data = resp.json()
            data["original_screenshot_b64_local_preview_only"] = screenshot_b64
            return data

    @app.get("/", response_class=HTMLResponse)
    async def render_demo_portal():
        return _build_demo_html(
            bridge_port=core.config.bridge_port,
            demo_port=core.config.demo_port,
            synthetic_aadhaar=synthetic_aadhaar,
        )

    return app


def _build_demo_html(*, bridge_port: int, demo_port: int, synthetic_aadhaar: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>PrivacyGuard AI — Destination Verification Console</title>
<style>
  :root {{
    --bg: #0a0c10;
    --panel: #11151c;
    --panel-alt: #0d1016;
    --border: #1e2532;
    --border-hover: #2f3b4f;
    --text: #eef2f7;
    --muted: #8490a3;
    --subtle: #5c6678;
    --accent: #2563eb;
    --success: #22c55e;
    --warn: #eab308;
    --mono: "Cascadia Mono", "JetBrains Mono", Consolas, monospace;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}
  header {{
    background: #0d1016;
    border-bottom: 1px solid var(--border);
    padding: 15px 28px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .brand {{ display: flex; align-items: baseline; gap: 14px; }}
  .brand h1 {{ margin: 0; font-size: 15.5px; font-weight: 600; letter-spacing: -0.01em; color: #f8fafc; }}
  .brand span {{ font: 500 12px var(--mono); color: var(--muted); }}
  main {{
    max-width: 1320px;
    margin: 22px auto;
    padding: 0 24px;
    display: grid;
    grid-template-columns: 1.08fr 0.92fr;
    gap: 20px;
    align-items: start;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 18px 20px;
    margin-bottom: 16px;
  }}
  .eyebrow {{
    font: 600 10.5px var(--mono);
    letter-spacing: 0.06em;
    color: var(--subtle);
    text-transform: uppercase;
    margin-bottom: 4px;
  }}
  .card h2 {{ margin: 0 0 6px; font-size: 15px; font-weight: 600; color: #f8fafc; }}
  .card p.desc {{ margin: 0 0 14px; font-size: 12.5px; color: var(--muted); }}
  label {{
    display: block;
    font-size: 11.5px;
    color: var(--muted);
    margin-bottom: 6px;
    font-weight: 600;
  }}
  textarea, input[type="text"], input[type="file"] {{
    width: 100%;
    background: #080a0e;
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 5px;
    padding: 9px 11px;
    font: 12px var(--mono);
    margin-bottom: 12px;
  }}
  textarea:focus, input[type="text"]:focus {{ outline: none; border-color: #3b82f6; }}
  .dropzone {{
    border: 1px dashed #2b3648;
    background: #0b0e14;
    border-radius: 6px;
    padding: 14px;
    text-align: center;
    font-size: 12px;
    color: var(--muted);
    margin-bottom: 12px;
    transition: border-color 0.15s, background 0.15s;
  }}
  .dropzone.dragover {{ border-color: #3b82f6; background: rgba(37,99,235,0.08); color: #f8fafc; }}
  button, a.btn {{
    display: inline-block;
    background: var(--accent);
    color: #fff;
    border: 1px solid #3b82f6;
    border-radius: 5px;
    padding: 8px 14px;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    text-decoration: none;
  }}
  button.secondary, a.btn-secondary {{
    background: #171d27;
    color: #dce2ec;
    border: 1px solid #283244;
  }}
  button:hover, a.btn:hover {{ filter: brightness(1.08); }}
  pre {{
    background: #07090d;
    border: 1px solid #1a212d;
    border-radius: 5px;
    padding: 11px 12px;
    font: 11.5px/1.55 var(--mono);
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
    color: #dbe2ee;
    margin: 8px 0 0;
  }}
  .inspector-sticky {{ position: sticky; top: 18px; }}
  .record {{
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-left: 3px solid #22c55e;
    border-radius: 6px;
    padding: 12px 14px;
    margin-bottom: 12px;
  }}
  .record-hdr {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    font: 600 11px var(--mono);
    color: #93c5fd;
    margin-bottom: 4px;
  }}
  .record-meta {{ font: 10.5px var(--mono); color: var(--subtle); margin-bottom: 6px; }}
  .tag-sanitized {{
    background: rgba(34,197,94,0.12);
    border: 1px solid rgba(34,197,94,0.35);
    color: #4ade80;
    padding: 2px 7px;
    border-radius: 4px;
    font: 600 10px var(--mono);
  }}
  .img-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }}
  .img-grid img, .record img {{ width: 100%; border-radius: 5px; border: 1px solid var(--border); margin-top: 6px; }}
  .pill-ok {{ font: 600 11.5px var(--mono); color: #4ade80; }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>PrivacyGuard AI — Destination Payload Verification Lab</h1>
    <span>127.0.0.1:{demo_port} · Verbatim Wire Inspector</span>
  </div>
  <div>
    <a class="btn btn-secondary" href="/demo/sample-download">Download Synthetic KYC Fixture (Demo 1)</a>
  </div>
</header>

<main>
  <div>
    <div class="card">
      <div class="eyebrow">Demo 3 · Outbound Upload Shield</div>
      <h2>Browser Document Upload &amp; Drag-and-Drop Inspection</h2>
      <p class="desc">Select or drag-and-drop a document containing synthetic PII/credentials. The PrivacyGuard MV3 extension intercepts both file inputs and dropzones before upload.</p>
      <form id="uploadForm">
        <div id="dropZone" class="dropzone">Drag &amp; drop a file here to test dropzone interception, or use the file selector below</div>
        <label for="uploadFileInput">File Input (TXT, CSV, PDF, DOCX, PNG, JPG)</label>
        <input type="file" id="uploadFileInput" name="file" required />
        <label for="uploadNotes">Submission Metadata Note</label>
        <input type="text" id="uploadNotes" name="notes" placeholder="Optional submission note..." />
        <button type="submit">Transmit File to Destination Server</button>
      </form>
    </div>

    <div class="card">
      <div class="eyebrow">Demo 4 · Clipboard &amp; Screenshot Paste Guard</div>
      <h2>Protected Text &amp; Screenshot Paste Box</h2>
      <p class="desc">Copy sensitive text OR take a screenshot (<code>Win+Shift+S</code>) containing PII/faces and press <code>Ctrl+V</code> below. The PrivacyGuard extension intercepts both text and screenshot pastes locally.</p>
      <form id="chatForm">
        <label for="chatPrompt">External Assistant Prompt (Supports Text &amp; Screenshot Paste)</label>
        <textarea id="chatPrompt" name="prompt" rows="3" placeholder="Press Ctrl+V here with copied sensitive text OR a copied screenshot image..."></textarea>
        <button type="submit">Send Prompt to Destination Server</button>
      </form>
    </div>

    <div class="card">
      <div class="eyebrow">Demo 5 · PS-09 Multimodal Gateway</div>
      <h2>Autonomous Browser-Agent Pre-Transmission Firewall</h2>
      <p class="desc">Routes simulated browser-agent page context and a KYC viewport screenshot (with face &amp; ID text) through <code>127.0.0.1:{bridge_port}/api/v1/agent/intercept</code> before hitting <code>/demo/receive-agent</code>.</p>
      <label for="agentRawText">Simulated Agent Extracted Context (Local Only)</label>
      <textarea id="agentRawText" rows="3">My name is Rahul Sharma. My PAN is ABCDE1234F, Aadhaar is {synthetic_aadhaar}, mobile is +91 98765 43210, email is rahul@example.com, and staging key is sk-proj-SyntheticDemoSecretKey9876543210.</textarea>
      <label style="display:flex; gap:8px; align-items:center; margin-bottom:12px; cursor:pointer;">
        <input type="checkbox" id="agentIncludeImg" checked />
        <span>Attach Synthetic KYC Viewport Screenshot (Local RapidOCR + YuNet Face Blur)</span>
      </label>
      <button type="button" id="runAgentBtn">Execute Agent via Local Privacy Firewall</button>
      <div id="agentComparison" style="display:none; margin-top:14px;">
        <div class="pill-ok" id="agentStatusBanner"></div>
        <div class="img-grid" id="agentImages" style="display:none;">
          <div><label>Original Local Capture (Retained On-Device)</label><img id="origShot" alt="Original local capture" /></div>
          <div><label>Sanitized Image Released to Server</label><img id="cleanShot" alt="Sanitized capture" /></div>
        </div>
      </div>
    </div>
  </div>

  <div class="inspector-sticky">
    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
        <div>
          <div class="eyebrow">Destination Wire Log</div>
          <h2 style="margin:0;">Actual Server-Received Payloads</h2>
        </div>
        <div style="display:flex; gap:6px;">
          <button type="button" class="secondary" id="refreshRecordsBtn">Refresh</button>
          <button type="button" class="secondary" id="clearRecordsBtn">Clear</button>
        </div>
      </div>
      <p class="desc">Displays the exact raw bytes/JSON received by <code>127.0.0.1:{demo_port}</code> over HTTP. Confirm original synthetic secrets are absent.</p>
      <div id="receivedContainer"><p class="desc">Awaiting incoming transmissions (0 payloads received).</p></div>
    </div>
  </div>
</main>

<script>
async function refreshReceived() {{
  const res = await fetch('/demo/received');
  const data = await res.json();
  const box = document.getElementById('receivedContainer');
  if (!data.items || data.items.length === 0) {{
    box.innerHTML = '<p class="desc">Awaiting incoming transmissions (0 payloads received).</p>';
    return;
  }}
  box.innerHTML = data.items.map(item => {{
    const txt = item.received_text_content || '';
    const hasRedactionTag = /\\[[A-Z0-9_:]+\\]/.test(txt) || Boolean(item.redaction_metadata);
    const metaLine = [
      item.filename ? `file=${{item.filename}}` : null,
      item.byte_length !== undefined ? `bytes=${{item.byte_length}}` : null,
      item.sha256 ? `sha256=${{item.sha256.slice(0, 14)}}...` : null
    ].filter(Boolean).join(' · ');
    return `
      <div class="record">
        <div class="record-hdr">
          <span>#${{item.id}} POST ${{escapeHtml(item.endpoint)}}</span>
          <span>${{hasRedactionTag ? '<span class="tag-sanitized">SANITIZED PAYLOAD</span> ' : ''}}${{item.timestamp}}</span>
        </div>
        ${{metaLine ? `<div class="record-meta">${{escapeHtml(metaLine)}}</div>` : ''}}
        <pre>${{escapeHtml(txt)}}</pre>
        ${{item.received_image_b64 ? '<label style="margin-top:8px;">Server-Received Image Bytes:</label><img src="data:image/png;base64,' + item.received_image_b64 + '" />' : ''}}
      </div>
    `;
  }}).join('');
}}

function escapeHtml(s) {{
  return String(s).replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

const dropZone = document.getElementById('dropZone');
const uploadFileInput = document.getElementById('uploadFileInput');

dropZone.addEventListener('dragover', (e) => {{
  e.preventDefault();
  dropZone.classList.add('dragover');
}});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
dropZone.addEventListener('drop', async (e) => {{
  e.preventDefault();
  dropZone.classList.remove('dragover');
  if (!e.dataTransfer || !e.dataTransfer.files || e.dataTransfer.files.length === 0) return;
  const f = e.dataTransfer.files[0];
  const dt = new DataTransfer();
  dt.items.add(f);
  uploadFileInput.files = dt.files;
  dropZone.textContent = `Ready to transmit: ${{f.name}} (${{f.size}} bytes)`;
}});

document.getElementById('uploadForm').addEventListener('submit', async (e) => {{
  e.preventDefault();
  if (!uploadFileInput.files || uploadFileInput.files.length === 0) return;
  const fd = new FormData();
  fd.append('file', uploadFileInput.files[0]);
  fd.append('notes', document.getElementById('uploadNotes').value || '');
  await fetch('/demo/receive-upload', {{ method: 'POST', body: fd }});
  await refreshReceived();
}});

document.addEventListener('paste', async (e) => {{
  if (!e.clipboardData) return;
  let imgFile = null;
  if (e.clipboardData.items) {{
    for (const it of e.clipboardData.items) {{
      if (it.kind === 'file' && it.type.startsWith('image/')) {{
        imgFile = it.getAsFile();
        break;
      }}
    }}
  }}
  if (!imgFile && e.clipboardData.files && e.clipboardData.files.length > 0) {{
    if (e.clipboardData.files[0].type.startsWith('image/')) imgFile = e.clipboardData.files[0];
  }}
  if (!imgFile) return;
  e.preventDefault();
  const fd = new FormData();
  fd.append('file', imgFile, imgFile.name || 'pasted_screenshot.png');
  fd.append('notes', 'Pasted screenshot image via Ctrl+V');
  await fetch('/demo/receive-upload', {{ method: 'POST', body: fd }});
  await refreshReceived();
}});

document.getElementById('chatForm').addEventListener('submit', async (e) => {{
  e.preventDefault();
  const fd = new FormData();
  fd.append('prompt', document.getElementById('chatPrompt').value || '');
  await fetch('/demo/receive-chat', {{ method: 'POST', body: fd }});
  await refreshReceived();
}});

document.getElementById('runAgentBtn').addEventListener('click', async () => {{
  const btn = document.getElementById('runAgentBtn');
  btn.disabled = true;
  btn.textContent = 'Inspecting & Sanitizing Locally...';
  try {{
    const res = await fetch('/demo/trigger-agent-simulation', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        raw_text: document.getElementById('agentRawText').value,
        include_screenshot: document.getElementById('agentIncludeImg').checked,
        mask_mode: 'blur'
      }})
    }});
    const data = await res.json();
    document.getElementById('agentComparison').style.display = 'block';
    document.getElementById('agentStatusBanner').textContent =
      `REDACTED ${{data.total_detections}} ITEM(S) [${{(data.detected_categories || []).join(', ')}}] · PRE-REDACTION RISK ${{data.risk?.score}}/100 · DELIVERED TO /demo/receive-agent`;
    if (data.sanitized_payload?.sanitized_screenshot_b64) {{
      document.getElementById('agentImages').style.display = 'grid';
      document.getElementById('origShot').src = 'data:image/png;base64,' + data.original_screenshot_b64_local_preview_only;
      document.getElementById('cleanShot').src = 'data:image/png;base64,' + data.sanitized_payload.sanitized_screenshot_b64;
    }} else {{
      document.getElementById('agentImages').style.display = 'none';
    }}
    await refreshReceived();
  }} finally {{
    btn.disabled = false;
    btn.textContent = 'Execute Agent via Local Privacy Firewall';
  }}
}});

document.getElementById('refreshRecordsBtn').addEventListener('click', refreshReceived);
document.getElementById('clearRecordsBtn').addEventListener('click', async () => {{
  await fetch('/demo/clear-received', {{ method: 'POST' }});
  await refreshReceived();
}});

setInterval(refreshReceived, 2500);
refreshReceived();
</script>
</body>
</html>
"""
