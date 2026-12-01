"""Unified local multimodal Detection & Redaction Engine for PrivacyGuard AI."""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple

from privacyguard.database.db import PrivacyDatabase
from privacyguard.detection.custom_recognizer import CustomRuleRecognizer
from privacyguard.detection.ner_recognizer import LocalNERRecognizer
from privacyguard.detection.redactor import TextRedactor, resolve_overlapping_matches
from privacyguard.detection.regex_recognizers import StructuredRecognizerSuite
from privacyguard.detection.risk_engine import RiskScoringEngine
from privacyguard.detection.vision_engine import LocalVisionEngine
from privacyguard.models import (
    BoundingBox,
    CustomSensitivityRule,
    DetectionMatch,
    RedactionStyle,
    ScanResult,
)


class DetectionEngine:
    """Coordinates structured recognizers, local NER, custom sensitivity rules, OCR, and CV."""

    def __init__(
        self,
        db: Optional[PrivacyDatabase] = None,
        ner: Optional[LocalNERRecognizer] = None,
        vision: Optional[LocalVisionEngine] = None,
    ) -> None:
        self.db = db
        self.structured = StructuredRecognizerSuite()
        self.ner = ner if ner is not None else LocalNERRecognizer()
        self.custom = CustomRuleRecognizer()
        self.vision = vision if vision is not None else LocalVisionEngine()
        self.risk_engine = RiskScoringEngine()
        self.redactor = TextRedactor()

    def get_active_custom_rules(self) -> List[CustomSensitivityRule]:
        if self.db is None:
            return []
        return self.db.list_custom_rules(enabled_only=True)

    def get_capabilities_status(self) -> Dict[str, object]:
        return {
            "structured_recognizers": True,
            "checksum_validators": True,
            "presidio_available": self.ner.presidio_available,
            "presidio_detail": self.ner.status_detail,
            "local_ner_available": self.ner.is_available,
            "local_ner_detail": self.ner.status_detail,
            "ocr_available": self.vision.ocr_available,
            "ocr_detail": self.vision.ocr_status_detail,
            "face_detection_available": self.vision.face_detection_available,
            "face_detection_detail": self.vision.face_status_detail,
            "cloud_transmission": False,
        }

    def scan_text(
        self,
        text: str,
        *,
        source_type: str = "text",
        source_ref: str = "inline_text",
        workflow: str = "manual_scan",
        enable_ner: bool = True,
        extra_rules: Optional[Iterable[CustomSensitivityRule]] = None,
        redaction_style: Optional[RedactionStyle] = None,
        record_rule_hits: bool = True,
    ) -> ScanResult:
        """Analyze text locally and produce detections, risk score, and sanitized text."""
        if not text:
            return ScanResult(
                source_type=source_type,
                source_ref=source_ref,
                sanitized_text=text,
            )

        raw_matches: List[DetectionMatch] = []
        raw_matches.extend(self.structured.analyze(text))

        ner_ran = False
        if enable_ner:
            raw_matches.extend(self.ner.analyze(text))
            ner_ran = self.ner.is_available

        rules = list(self.get_active_custom_rules())
        if extra_rules:
            rules.extend(extra_rules)
        if rules:
            raw_matches.extend(self.custom.analyze(text, rules))

        resolved = resolve_overlapping_matches(raw_matches)
        sanitized = self.redactor.redact_text(text, resolved, default_style=redaction_style)
        risk = self.risk_engine.evaluate(resolved, [], faces_detected=0, workflow=workflow)

        if record_rule_hits and self.db is not None:
            matched_rule_ids = {m.rule_id for m in resolved if m.rule_id is not None}
            for rid in matched_rule_ids:
                if rid is not None:
                    self.db.record_rule_match(rid, workflow, source_ref, "DETECTED")

        return ScanResult(
            source_type=source_type,
            source_ref=source_ref,
            matches=resolved,
            image_regions=[],
            risk=risk,
            sanitized_text=sanitized,
            faces_detected=0,
            ocr_used=False,
            ner_used=ner_ran,
        )

    def scan_image_bytes(
        self,
        image_bytes: bytes,
        *,
        source_type: str = "screenshot",
        source_ref: str = "image.png",
        workflow: str = "manual_scan",
        enable_ner: bool = True,
        detect_faces: bool = True,
        mask_mode: str = "blur",
        output_format: str = "PNG",
        record_rule_hits: bool = True,
    ) -> Tuple[ScanResult, bytes]:
        """Run local OCR + face detection on image bytes and return (ScanResult, sanitized_bytes)."""
        bgr = self.vision.decode_image(image_bytes)
        h_img, w_img = bgr.shape[:2]

        warnings: List[str] = []
        ocr_text = ""
        ocr_lines = []
        if self.vision.ocr_available:
            ocr_text, ocr_lines = self.vision.extract_ocr_lines(bgr)
        else:
            warnings.append("Local OCR engine unavailable; text inside image was not inspected.")

        text_scan = self.scan_text(
            ocr_text,
            source_type=source_type,
            source_ref=source_ref,
            workflow=workflow,
            enable_ner=enable_ner,
            record_rule_hits=record_rule_hits,
        )

        regions: List[BoundingBox] = []
        for match in text_scan.matches:
            mapped = self.vision.map_span_to_boxes(
                match.start,
                match.end,
                match.category,
                match.confidence,
                ocr_lines,
                w_img,
                h_img,
            )
            if mapped:
                match.bbox = mapped[0]
                regions.extend(mapped)

        face_boxes: List[BoundingBox] = []
        if detect_faces:
            if self.vision.face_detection_available:
                face_boxes = self.vision.detect_faces(bgr)
                regions.extend(face_boxes)
            else:
                warnings.append("Local face detector unavailable.")

        risk = self.risk_engine.evaluate(
            text_scan.matches,
            regions,
            faces_detected=len(face_boxes),
            workflow=workflow,
        )

        sanitized_bytes = self.vision.sanitize_image_bytes(
            image_bytes,
            regions,
            mode=mask_mode,
            output_format=output_format,
        )

        scan_res = ScanResult(
            source_type=source_type,
            source_ref=source_ref,
            matches=text_scan.matches,
            image_regions=regions,
            risk=risk,
            sanitized_text=text_scan.sanitized_text,
            faces_detected=len(face_boxes),
            ocr_used=self.vision.ocr_available,
            ner_used=text_scan.ner_used,
            file_type=output_format.lower(),
            warnings=warnings,
        )
        return scan_res, sanitized_bytes
