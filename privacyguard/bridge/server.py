"""Authenticated localhost-only bridge (127.0.0.1:18765) and Browser-Agent Privacy Firewall."""

from __future__ import annotations

import asyncio
import base64
import re
import secrets
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
import uvicorn
from fastapi import FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.models import RedactionStyle

_ALLOWED_EXT_ORIGIN_RE = re.compile(r"^chrome-extension://[a-p]{32}$")


def is_allowed_bridge_origin(origin: Optional[str], demo_port: int = 18766) -> bool:
    """Validate request Origin strictly (no wildcard CORS)."""
    if not origin:
        # Non-browser local desktop / test client
        return True
    if _ALLOWED_EXT_ORIGIN_RE.match(origin):
        return True
    if origin in (f"http://127.0.0.1:{demo_port}", f"http://localhost:{demo_port}"):
        return True
    return False


class HeartbeatRequest(BaseModel):
    extension_version: str = Field(default="1.0.0", max_length=32)


class TextScanRequest(BaseModel):
    text: str = Field(..., max_length=200_000)
    workflow: str = Field(default="browser_paste", max_length=64)
    page_origin: str = Field(default="unknown_origin", max_length=256)
    redaction_style: str = Field(default="placeholder", max_length=32)


class FileBase64ScanRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=255)
    content_b64: str = Field(..., max_length=22_000_000)
    workflow: str = Field(default="browser_upload", max_length=64)
    page_origin: str = Field(default="unknown_origin", max_length=256)
    generate_sanitized: bool = True
    mask_mode: str = Field(default="blur", max_length=16)


class DecisionLogRequest(BaseModel):
    workflow: str = Field(..., max_length=64)
    source_ref: str = Field(..., max_length=256)
    detected_categories: List[str] = Field(default_factory=list)
    detection_count: int = Field(default=0, ge=0)
    severity: str = Field(default="NONE", max_length=32)
    risk_score: int = Field(default=0, ge=0, le=100)
    action_taken: str = Field(..., max_length=64)
    redaction_applied: bool = False
    user_override: bool = False


class AgentInterceptRequest(BaseModel):
    agent_name: str = Field(default="BrowserAgent-Sim", max_length=80)
    task_description: str = Field(default="Summarize page context", max_length=256)
    page_url: str = Field(default="http://127.0.0.1:18766", max_length=512)
    text_payload: str = Field(default="", max_length=200_000)
    screenshot_b64: Optional[str] = Field(default=None, max_length=20_000_000)
    mask_mode: str = Field(default="blur", max_length=16)
    forward_to_destination: bool = False
    destination_url: Optional[str] = Field(default=None, max_length=512)
    user_approved: bool = True


class _StreamSizeExceeded(BaseException):
    pass


class LocalBridgeSecurityMiddleware:
    """Pure ASGI middleware enforcing strict Origin validation, no wildcard CORS, and streaming size limits."""

    def __init__(self, app, core: PrivacyGuardCore) -> None:
        self.app = app
        self.core = core

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        origin = headers.get("origin")

        if not is_allowed_bridge_origin(origin, demo_port=self.core.config.demo_port):
            resp = JSONResponse(
                status_code=403,
                content={"error": "Origin rejected by PrivacyGuard local firewall policy.", "blocked": True},
            )
            await resp(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        if method == "OPTIONS":
            resp = Response(status_code=204)
            if origin:
                resp.headers["Access-Control-Allow-Origin"] = origin
                resp.headers["Vary"] = "Origin"
                resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
                resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-PrivacyGuard-Token"
            await resp(scope, receive, send)
            return

        max_bytes = self.core.config.max_request_bytes
        content_length = headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > max_bytes:
                    resp = JSONResponse(
                        status_code=413,
                        content={
                            "error": "Payload exceeds maximum local bridge size limit.",
                            "blocked": True,
                        },
                    )
                    await resp(scope, receive, send)
                    return
            except ValueError:
                resp = JSONResponse(status_code=400, content={"error": "Malformed Content-Length.", "blocked": True})
                await resp(scope, receive, send)
                return

        seen_bytes = 0
        response_started = False

        async def counted_receive():
            nonlocal seen_bytes
            msg = await receive()
            if msg.get("type") == "http.request":
                seen_bytes += len(msg.get("body", b""))
                if seen_bytes > max_bytes:
                    raise _StreamSizeExceeded()
            return msg

        async def send_with_cors(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                if origin:
                    raw_headers = list(message.get("headers", []))
                    raw_headers.append((b"access-control-allow-origin", origin.encode("latin-1")))
                    raw_headers.append((b"vary", b"Origin"))
                    message = {**message, "headers": raw_headers}
            await send(message)

        try:
            await self.app(scope, counted_receive, send_with_cors)
        except _StreamSizeExceeded:
            if not response_started:
                resp = JSONResponse(
                    status_code=413,
                    content={
                        "error": "Streamed request body exceeded maximum local bridge size limit.",
                        "blocked": True,
                    },
                )
                await resp(scope, receive, send_with_cors)


def create_bridge_app(core: PrivacyGuardCore) -> FastAPI:
    """Create the FastAPI application bound strictly to 127.0.0.1."""
    app = FastAPI(
        title="PrivacyGuard AI Local Security Bridge",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(LocalBridgeSecurityMiddleware, core=core)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={
                "blocked": True,
                "scanner_failed": True,
                "error": "Malformed request rejected (fail-closed).",
                "details": exc.errors(),
            },
        )

    def verify_auth(token_header: Optional[str]) -> None:
        expected = core.bridge_token
        if not token_header or not secrets.compare_digest(token_header.strip(), expected):
            raise HTTPException(
                status_code=401,
                detail="Invalid or missing X-PrivacyGuard-Token.",
            )

    @app.get("/api/v1/health")
    async def health_check(x_privacyguard_token: Optional[str] = Header(default=None)):
        authenticated = bool(
            x_privacyguard_token
            and secrets.compare_digest(x_privacyguard_token.strip(), core.bridge_token)
        )
        return {
            "service": "PrivacyGuard AI Local Bridge",
            "alive": True,
            "authenticated": authenticated,
            "localhost_only": True,
        }

    @app.post("/api/v1/heartbeat")
    async def extension_heartbeat(
        payload: HeartbeatRequest,
        x_privacyguard_token: Optional[str] = Header(default=None),
    ):
        verify_auth(x_privacyguard_token)
        core.record_extension_heartbeat(payload.extension_version)
        return {
            "ok": True,
            "status": core.get_system_protection_status(),
        }

    @app.post("/api/v1/scan/text")
    async def scan_text_endpoint(
        payload: TextScanRequest,
        x_privacyguard_token: Optional[str] = Header(default=None),
    ):
        verify_auth(x_privacyguard_token)
        try:
            style_map = {
                "placeholder": RedactionStyle.PLACEHOLDER,
                "full_mask": RedactionStyle.FULL_MASK,
                "partial_mask": RedactionStyle.PARTIAL_MASK,
            }
            style = style_map.get(payload.redaction_style, RedactionStyle.PLACEHOLDER)
            res = await asyncio.wait_for(
                asyncio.to_thread(
                    core.engine.scan_text,
                    payload.text,
                    source_type="text",
                    source_ref=payload.page_origin,
                    workflow=payload.workflow,
                    enable_ner=True,
                    redaction_style=style,
                ),
                timeout=core.config.scan_timeout_seconds,
            )
            if res.has_sensitive_data:
                forbidden = [m.raw_value for m in res.matches if m.raw_value]
                core.db.log_audit_event(
                    event_type="BROWSER_TEXT_INSPECTED",
                    workflow=payload.workflow,
                    source_ref=payload.page_origin,
                    detected_categories=res.detected_categories,
                    detection_count=len(res.matches),
                    severity=res.risk.severity.value,
                    risk_score=res.risk.score,
                    action_taken="WARNING_INTERCEPTED",
                    redaction_applied=False,
                    user_override=False,
                    processing_result="HELD_FOR_USER_DECISION",
                    forbidden_raw_values=forbidden,
                )
            out = res.to_safe_dict()
            out["blocked"] = res.has_sensitive_data
            out["scanner_failed"] = False
            return out
        except asyncio.TimeoutError:
            core.db.log_audit_event(
                event_type="SCANNER_TIMEOUT",
                workflow=payload.workflow,
                source_ref=payload.page_origin,
                detected_categories=[],
                action_taken="BLOCKED_ON_SCANNER_TIMEOUT",
                processing_result="TIMEOUT",
            )
            return JSONResponse(
                status_code=504,
                content={
                    "blocked": True,
                    "scanner_failed": True,
                    "timed_out": True,
                    "error": "Local text scanner timed out (fail-closed).",
                },
            )
        except Exception as exc:
            # Fail-closed: never silently allow sensitive text through on scanner failure
            core.db.log_audit_event(
                event_type="SCANNER_FAILURE",
                workflow=payload.workflow,
                source_ref=payload.page_origin,
                detected_categories=[],
                action_taken="BLOCKED_ON_SCANNER_ERROR",
                processing_result="ERROR",
                details={"error": str(exc)},
            )
            return JSONResponse(
                status_code=500,
                content={
                    "blocked": True,
                    "scanner_failed": True,
                    "error": f"Local scanner error (fail-closed): {exc}",
                },
            )

    @app.post("/api/v1/scan/file")
    async def scan_file_b64_endpoint(
        payload: FileBase64ScanRequest,
        x_privacyguard_token: Optional[str] = Header(default=None),
    ):
        verify_auth(x_privacyguard_token)
        try:
            raw_bytes = base64.b64decode(payload.content_b64, validate=True)
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"blocked": True, "scanner_failed": True, "error": "Invalid base64 file content."},
            )

        safe_filename = Path(payload.filename).name or "upload.bin"
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(
                    _handle_preupload_bytes,
                    core=core,
                    raw_bytes=raw_bytes,
                    filename=safe_filename,
                    workflow=payload.workflow,
                    page_origin=payload.page_origin,
                    generate_sanitized=payload.generate_sanitized,
                    mask_mode=payload.mask_mode,
                ),
                timeout=core.config.scan_timeout_seconds,
            )
        except asyncio.TimeoutError:
            core.db.log_audit_event(
                event_type="UPLOAD_SCANNER_TIMEOUT",
                workflow=payload.workflow,
                source_ref=f"{safe_filename} ({payload.page_origin})",
                detected_categories=[],
                action_taken="UPLOAD_BLOCKED_FAIL_CLOSED_TIMEOUT",
                processing_result="TIMEOUT",
            )
            return JSONResponse(
                status_code=504,
                content={
                    "supported": True,
                    "blocked": True,
                    "scanner_failed": True,
                    "timed_out": True,
                    "error": f"Scanner timed out on '{safe_filename}'. Upload blocked (fail-closed).",
                },
            )

    @app.post("/api/v1/scan/file-multipart")
    async def scan_file_multipart_endpoint(
        file: UploadFile = File(...),
        workflow: str = Form(default="browser_upload"),
        page_origin: str = Form(default="unknown_origin"),
        mask_mode: str = Form(default="blur"),
        x_privacyguard_token: Optional[str] = Header(default=None),
    ):
        verify_auth(x_privacyguard_token)
        raw_bytes = await file.read()
        if len(raw_bytes) > core.config.max_request_bytes:
            return JSONResponse(
                status_code=413,
                content={"blocked": True, "scanner_failed": True, "error": "File exceeds size limit."},
            )
        safe_filename = Path(file.filename or "upload.bin").name or "upload.bin"
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(
                    _handle_preupload_bytes,
                    core=core,
                    raw_bytes=raw_bytes,
                    filename=safe_filename,
                    workflow=workflow,
                    page_origin=page_origin,
                    generate_sanitized=True,
                    mask_mode=mask_mode,
                ),
                timeout=core.config.scan_timeout_seconds,
            )
        except asyncio.TimeoutError:
            return JSONResponse(
                status_code=504,
                content={
                    "supported": True,
                    "blocked": True,
                    "scanner_failed": True,
                    "timed_out": True,
                    "error": "Multipart file scan timed out (fail-closed).",
                },
            )

    @app.post("/api/v1/decision/log")
    async def record_user_decision(
        payload: DecisionLogRequest,
        x_privacyguard_token: Optional[str] = Header(default=None),
    ):
        verify_auth(x_privacyguard_token)
        event_id = core.db.log_audit_event(
            event_type="USER_SECURITY_DECISION",
            workflow=payload.workflow,
            source_ref=payload.source_ref,
            detected_categories=payload.detected_categories,
            detection_count=payload.detection_count,
            severity=payload.severity,
            risk_score=payload.risk_score,
            action_taken=payload.action_taken,
            redaction_applied=payload.redaction_applied,
            user_override=payload.user_override,
            processing_result="SUCCESS",
        )
        return {"ok": True, "audit_id": event_id}

    @app.post("/api/v1/agent/intercept")
    async def intercept_browser_agent_payload(
        payload: AgentInterceptRequest,
        x_privacyguard_token: Optional[str] = Header(default=None),
    ):
        """Core Module D: Pre-transmission Privacy Firewall for Browser Agents (PS-09)."""
        verify_auth(x_privacyguard_token)
        try:
            def _run_agent_local_pipeline():
                t_res = core.engine.scan_text(
                    payload.text_payload,
                    source_type="agent_payload",
                    source_ref=f"{payload.agent_name}@{payload.page_url}",
                    workflow="browser_agent",
                    enable_ner=True,
                )
                s_shot_b64: Optional[str] = None
                i_cats: List[str] = []
                i_matches_safe: List[Dict[str, Any]] = []
                i_regions_safe: List[Dict[str, Any]] = []
                f_detected = 0
                o_used = False
                forb = [m.raw_value for m in t_res.matches if m.raw_value]

                if payload.screenshot_b64:
                    raw_img = base64.b64decode(payload.screenshot_b64, validate=True)
                    img_res, clean_img_bytes = core.engine.scan_image_bytes(
                        raw_img,
                        source_type="screenshot",
                        source_ref=f"{payload.agent_name}#screenshot",
                        workflow="browser_agent",
                        enable_ner=True,
                        detect_faces=True,
                        mask_mode=payload.mask_mode,
                        output_format="PNG",
                    )
                    s_shot_b64 = base64.b64encode(clean_img_bytes).decode("ascii")
                    i_cats = img_res.detected_categories
                    i_matches_safe = [m.to_safe_dict() for m in img_res.matches]
                    i_regions_safe = [r.to_dict() for r in img_res.image_regions]
                    f_detected = img_res.faces_detected
                    o_used = img_res.ocr_used
                    forb.extend(m.raw_value for m in img_res.matches if m.raw_value)
                    c_matches = t_res.matches + img_res.matches
                    c_regions = img_res.image_regions
                else:
                    c_matches = t_res.matches
                    c_regions = []
                return (
                    t_res,
                    s_shot_b64,
                    i_cats,
                    i_matches_safe,
                    i_regions_safe,
                    f_detected,
                    o_used,
                    forb,
                    c_matches,
                    c_regions,
                )

            (
                text_res,
                sanitized_screenshot_b64,
                img_categories,
                img_matches_safe,
                img_regions_safe,
                faces_detected,
                ocr_used,
                forbidden_values,
                combined_matches,
                combined_regions,
            ) = await asyncio.wait_for(
                asyncio.to_thread(_run_agent_local_pipeline),
                timeout=core.config.scan_timeout_seconds,
            )

            unified_risk = core.engine.risk_engine.evaluate(
                combined_matches,
                combined_regions,
                faces_detected=faces_detected,
                workflow="browser_agent",
            )
            all_categories = sorted(set(text_res.detected_categories) | set(img_categories))
            total_detections = len(combined_matches) + faces_detected
            had_sensitive = total_detections > 0

            sanitized_payload_envelope = {
                "agent_name": payload.agent_name,
                "task_description": payload.task_description,
                "page_url": payload.page_url,
                "sanitized_text": text_res.sanitized_text or "",
                "sanitized_screenshot_b64": sanitized_screenshot_b64,
                "redaction_metadata": {
                    "redacted_by": "PrivacyGuard AI Local Firewall",
                    "categories_masked": all_categories,
                    "entities_redacted": len(combined_matches),
                    "faces_blurred": faces_detected,
                    "risk_score_before_redaction": unified_risk.score,
                },
            }

            destination_response: Optional[Dict[str, Any]] = None
            forwarded = False
            if payload.forward_to_destination and payload.user_approved and payload.destination_url:
                # Security restriction: only forward to localhost controlled endpoints from local bridge
                if not (
                    payload.destination_url.startswith("http://127.0.0.1:")
                    or payload.destination_url.startswith("http://localhost:")
                ):
                    raise HTTPException(
                        status_code=400,
                        detail="Local bridge forwarding is restricted to localhost test endpoints.",
                    )
                async with httpx.AsyncClient(timeout=10.0) as client:
                    dest_resp = await client.post(
                        payload.destination_url, json=sanitized_payload_envelope
                    )
                    dest_resp.raise_for_status()
                    destination_response = dest_resp.json()
                    forwarded = True

            action_label = (
                "SANITIZED_AND_TRANSMITTED"
                if forwarded
                else ("SANITIZED_LOCALLY" if had_sensitive else "INSPECTED_CLEAN")
            )
            audit_id = core.db.log_audit_event(
                event_type="AGENT_PAYLOAD_INTERCEPTED",
                workflow="browser_agent",
                source_ref=f"{payload.agent_name} ({payload.page_url})",
                detected_categories=all_categories,
                detection_count=total_detections,
                severity=unified_risk.severity.value,
                risk_score=unified_risk.score,
                action_taken=action_label,
                redaction_applied=had_sensitive,
                user_override=False,
                processing_result="SUCCESS",
                details={
                    "task": payload.task_description,
                    "ocr_used": ocr_used,
                    "faces_blurred": faces_detected,
                    "forwarded": forwarded,
                },
                forbidden_raw_values=forbidden_values,
            )

            return {
                "ok": True,
                "audit_id": audit_id,
                "has_sensitive_data": had_sensitive,
                "detected_categories": all_categories,
                "total_detections": total_detections,
                "faces_detected": faces_detected,
                "ocr_used": ocr_used,
                "risk": unified_risk.to_dict(),
                "text_matches": [m.to_safe_dict() for m in text_res.matches],
                "image_matches": img_matches_safe,
                "image_regions": img_regions_safe,
                "sanitized_payload": sanitized_payload_envelope,
                "forwarded": forwarded,
                "destination_receipt": destination_response,
            }
        except HTTPException:
            raise
        except asyncio.TimeoutError:
            core.db.log_audit_event(
                event_type="AGENT_GATEWAY_TIMEOUT",
                workflow="browser_agent",
                source_ref=payload.agent_name,
                detected_categories=[],
                action_taken="BLOCKED_ON_GATEWAY_TIMEOUT",
                processing_result="TIMEOUT",
            )
            return JSONResponse(
                status_code=504,
                content={
                    "ok": False,
                    "blocked": True,
                    "scanner_failed": True,
                    "timed_out": True,
                    "error": "Agent gateway timed out (fail-closed).",
                },
            )
        except Exception as exc:
            core.db.log_audit_event(
                event_type="AGENT_GATEWAY_ERROR",
                workflow="browser_agent",
                source_ref=payload.agent_name,
                detected_categories=[],
                action_taken="BLOCKED_ON_GATEWAY_FAILURE",
                processing_result="ERROR",
                details={"error": str(exc)},
            )
            return JSONResponse(
                status_code=500,
                content={
                    "ok": False,
                    "blocked": True,
                    "scanner_failed": True,
                    "error": f"Agent gateway failed closed: {exc}",
                },
            )

    return app


def _handle_preupload_bytes(
    *,
    core: PrivacyGuardCore,
    raw_bytes: bytes,
    filename: str,
    workflow: str,
    page_origin: str,
    generate_sanitized: bool,
    mask_mode: str,
):
    ext_supported = core.scanner.is_supported_extension(
        "." + filename.rsplit(".", 1)[-1] if "." in filename else ""
    )
    if not ext_supported:
        core.db.log_audit_event(
            event_type="UPLOAD_UNSUPPORTED_FORMAT",
            workflow=workflow,
            source_ref=f"{filename} ({page_origin})",
            detected_categories=[],
            action_taken="UNSUPPORTED_FORMAT_WARNING",
            processing_result="UNSUPPORTED",
        )
        return {
            "supported": False,
            "blocked": False,
            "scanner_failed": False,
            "has_sensitive_data": False,
            "warning": (
                f"File '{filename}' uses an unsupported format. PrivacyGuard upload scanning "
                f"supports TXT, CSV, PDF, PNG, JPG/JPEG, and DOCX."
            ),
        }

    try:
        if generate_sanitized:
            scan_res, sanitized_bytes, sanitized_filename = core.scanner.create_sanitized_bytes(
                raw_bytes,
                filename=filename,
                workflow=workflow,
                mask_mode=mask_mode,
            )
            if scan_res.error:
                raise RuntimeError(scan_res.error)
            sanitized_b64 = (
                base64.b64encode(sanitized_bytes).decode("ascii")
                if scan_res.has_sensitive_data
                else None
            )
        else:
            scan_res = core.scanner.scan_bytes(raw_bytes, filename=filename, workflow=workflow)
            if scan_res.error:
                raise RuntimeError(scan_res.error)
            sanitized_b64 = None
            sanitized_filename = filename

        if scan_res.has_sensitive_data:
            forbidden = [m.raw_value for m in scan_res.matches if m.raw_value]
            core.db.log_audit_event(
                event_type="UPLOAD_SENSITIVE_INTERCEPTED",
                workflow=workflow,
                source_ref=f"{filename} ({page_origin})",
                detected_categories=scan_res.detected_categories,
                detection_count=len(scan_res.matches) + scan_res.faces_detected,
                severity=scan_res.risk.severity.value,
                risk_score=scan_res.risk.score,
                action_taken="UPLOAD_HELD_FOR_CONSENT",
                redaction_applied=False,
                user_override=False,
                processing_result="HELD",
                forbidden_raw_values=forbidden,
            )
        else:
            core.db.log_audit_event(
                event_type="UPLOAD_SCANNED_CLEAN",
                workflow=workflow,
                source_ref=f"{filename} ({page_origin})",
                detected_categories=[],
                detection_count=0,
                severity="NONE",
                risk_score=0,
                action_taken="UPLOAD_ALLOWED_CLEAN",
                processing_result="SUCCESS",
            )

        out = scan_res.to_safe_dict()
        out.update(
            {
                "supported": True,
                "blocked": scan_res.has_sensitive_data,
                "scanner_failed": False,
                "sanitized_filename": sanitized_filename,
                "sanitized_file_b64": sanitized_b64,
            }
        )
        return out
    except Exception as exc:
        # Critical engineering rule: NEVER silently upload an original file after scanner failure!
        core.db.log_audit_event(
            event_type="UPLOAD_SCANNER_FAILURE",
            workflow=workflow,
            source_ref=f"{filename} ({page_origin})",
            detected_categories=[],
            action_taken="UPLOAD_BLOCKED_FAIL_CLOSED",
            processing_result="ERROR",
            details={"error": str(exc)},
        )
        return JSONResponse(
            status_code=500,
            content={
                "supported": True,
                "blocked": True,
                "scanner_failed": True,
                "error": f"Scanner failed on '{filename}'. Upload blocked for safety: {exc}",
            },
        )


class BackgroundUvicornServer:
    """Runs a FastAPI app on a background daemon thread bound strictly to 127.0.0.1."""

    def __init__(self, app: FastAPI, host: str = "127.0.0.1", port: int = 18765) -> None:
        self.app = app
        self.host = host
        self.port = port
        self._server: Optional[uvicorn.Server] = None
        self._thread: Optional[threading.Thread] = None
        self._reused_existing: bool = False

    @property
    def is_running(self) -> bool:
        if self._reused_existing:
            return self._is_port_listening()
        return bool(
            self._server is not None
            and self._server.started
            and self._thread is not None
            and self._thread.is_alive()
        )

    def _is_port_listening(self) -> bool:
        import socket

        try:
            with socket.create_connection((self.host, self.port), timeout=0.25):
                return True
        except OSError:
            return False

    def _is_existing_privacyguard_service(self) -> bool:
        try:
            with httpx.Client(timeout=0.6) as client:
                for path in ("/api/v1/health", "/demo/received"):
                    r = client.get(f"http://{self.host}:{self.port}{path}")
                    if r.status_code == 200:
                        return True
        except Exception:
            pass
        return False

    def start(self) -> bool:
        if self.is_running:
            return True
        if self._is_port_listening():
            if self._is_existing_privacyguard_service():
                self._reused_existing = True
                return True
            return False

        cfg = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            log_level="critical",
            access_log=False,
        )
        self._server = uvicorn.Server(cfg)
        self._thread = threading.Thread(
            target=self._server.run,
            daemon=True,
            name=f"pg-uvicorn-{self.port}",
        )
        self._thread.start()
        import time

        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            if self._server.started:
                return True
            if not self._thread.is_alive():
                return False
            time.sleep(0.05)
        return bool(self._server.started)

    def stop(self) -> None:
        self._reused_existing = False
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._server = None
        self._thread = None
