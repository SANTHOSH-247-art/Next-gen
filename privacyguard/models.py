"""Core data models for detections, risk scoring, custom rules, quarantine, and audit events."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class Severity(str, Enum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RedactionStyle(str, Enum):
    PLACEHOLDER = "placeholder"       # e.g., [PAN_REDACTED], [PERSON_1]
    FULL_MASK = "full_mask"           # e.g., ************
    PARTIAL_MASK = "partial_mask"     # e.g., ********1234


class MatchMode(str, Enum):
    EXACT = "exact"
    CASE_INSENSITIVE = "case_insensitive"
    WHOLE_WORD = "whole_word"
    PARTIAL = "partial"
    REGEX = "regex"


@dataclass
class BoundingBox:
    """Image region coordinates (x, y, width, height)."""

    x: int
    y: int
    width: int
    height: int
    region_type: str = "TEXT"  # "TEXT" or "FACE" or "USER_REGION"
    category: str = "SENSITIVE_REGION"
    confidence: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "x": self.x,
            "y": self.y,
            "width": self.width,
            "height": self.height,
            "region_type": self.region_type,
            "category": self.category,
            "confidence": round(self.confidence, 3),
        }


@dataclass
class DetectionMatch:
    """Represents a single sensitive item detected in text or OCR output.

    NOTE: `raw_value` is held ONLY in transient memory during active redaction/preview
    masking and MUST NEVER be persisted to SQLite audit logs or disk logs.
    """

    category: str
    start: int
    end: int
    confidence: float
    detector_source: str  # "regex", "checksum", "local_ner", "custom_rule", "ocr", "face_cv"
    raw_value: str = field(repr=False, default="")
    validator_passed: Optional[bool] = None
    rule_id: Optional[int] = None
    rule_name: Optional[str] = None
    sensitivity_level: Severity = Severity.HIGH
    redaction_style: RedactionStyle = RedactionStyle.PLACEHOLDER
    context_hint: str = ""
    bbox: Optional[BoundingBox] = None

    def masked_hint(self) -> str:
        """Return a safe structural hint without exposing the actual secret."""
        length = len(self.raw_value)
        if length == 0:
            return f"[{self.category}]"
        if length <= 4:
            return "*" * length
        return f"{'*' * min(8, length - 2)} ({length} chars)"

    def to_safe_dict(self) -> Dict[str, Any]:
        """Serialize metadata safely WITHOUT `raw_value`."""
        return {
            "category": self.category,
            "start": self.start,
            "end": self.end,
            "length": len(self.raw_value),
            "confidence": round(self.confidence, 3),
            "detector_source": self.detector_source,
            "validator_passed": self.validator_passed,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "sensitivity_level": self.sensitivity_level.value,
            "masked_hint": self.masked_hint(),
            "bbox": self.bbox.to_dict() if self.bbox else None,
        }


@dataclass
class RiskFactor:
    """Single explainable contributor to a scan's risk score."""

    factor: str
    points: int
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {"factor": self.factor, "points": self.points, "detail": self.detail}


@dataclass
class RiskAssessment:
    """Transparent heuristic risk score (0-100) and explanation."""

    score: int
    severity: Severity
    factors: List[RiskFactor] = field(default_factory=list)
    category_counts: Dict[str, int] = field(default_factory=dict)
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "severity": self.severity.value,
            "factors": [f.to_dict() for f in self.factors],
            "category_counts": dict(self.category_counts),
            "summary": self.summary,
            "calibration_note": (
                "Heuristic policy risk index (0-100) derived from entity sensitivity, "
                "checksum/context signals, volume, and workflow exposure; not a statistical probability."
            ),
        }


@dataclass
class ScanResult:
    """Complete result of scanning text, a file, or an image."""

    source_type: str  # "text", "file", "clipboard", "upload", "agent_payload", "screenshot"
    source_ref: str   # filename or workflow identifier (safe)
    matches: List[DetectionMatch] = field(default_factory=list)
    image_regions: List[BoundingBox] = field(default_factory=list)
    risk: RiskAssessment = field(
        default_factory=lambda: RiskAssessment(score=0, severity=Severity.NONE)
    )
    sanitized_text: Optional[str] = None
    faces_detected: int = 0
    ocr_used: bool = False
    ner_used: bool = False
    file_type: str = ""
    file_hash_sha256: str = ""
    error: Optional[str] = None
    warnings: List[str] = field(default_factory=list)

    @property
    def has_sensitive_data(self) -> bool:
        return bool(self.matches) or bool(self.image_regions) or self.faces_detected > 0

    @property
    def detected_categories(self) -> List[str]:
        cats = {m.category for m in self.matches}
        for reg in self.image_regions:
            cats.add(reg.category)
        return sorted(cats)

    def to_safe_dict(self) -> Dict[str, Any]:
        """Serialize scan metadata without exposing raw sensitive values."""
        return {
            "source_type": self.source_type,
            "source_ref": self.source_ref,
            "has_sensitive_data": self.has_sensitive_data,
            "detected_categories": self.detected_categories,
            "total_detections": len(self.matches) + self.faces_detected,
            "faces_detected": self.faces_detected,
            "ocr_used": self.ocr_used,
            "ner_used": self.ner_used,
            "file_type": self.file_type,
            "matches": [m.to_safe_dict() for m in self.matches],
            "image_regions": [r.to_dict() for r in self.image_regions],
            "risk": self.risk.to_dict(),
            "sanitized_text": self.sanitized_text,
            "error": self.error,
            "warnings": list(self.warnings),
        }


@dataclass
class CustomSensitivityRule:
    """User-defined personal sensitivity rule ('Teach PrivacyGuard')."""

    id: Optional[int]
    label: str
    pattern: str
    category: str
    match_mode: MatchMode = MatchMode.CASE_INSENSITIVE
    sensitivity_level: Severity = Severity.HIGH
    redaction_style: RedactionStyle = RedactionStyle.PLACEHOLDER
    enabled: bool = True
    source_method: str = "custom_text"  # "custom_text", "custom_image", "custom_rule"
    pattern_sha256: str = ""
    created_at: str = ""
    match_count: int = 0
    notes: str = ""
