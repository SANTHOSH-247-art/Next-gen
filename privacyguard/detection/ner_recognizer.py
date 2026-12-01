"""Local Presidio and spaCy NER using an offline spaCy model."""

from __future__ import annotations

import re
from typing import List, Optional

from privacyguard.models import DetectionMatch, Severity

# Common technical or label words that small NER models occasionally misclassify as PERSON/ORG
_NER_STOPWORDS = frozenset(
    {
        "pan",
        "aadhaar",
        "aadhar",
        "uidai",
        "gstin",
        "upi",
        "api",
        "jwt",
        "json",
        "xml",
        "html",
        "pdf",
        "csv",
        "docx",
        "txt",
        "png",
        "jpg",
        "jpeg",
        "windows",
        "chrome",
        "privacyguard",
        "privacyguard ai",
        "bearer",
        "password",
        "token",
        "secret",
        "email",
        "phone",
        "mobile",
        "passport",
        "true",
        "false",
        "null",
        "none",
        "localhost",
        "http",
        "https",
    }
)

_RE_CONTEXTUAL_PERSON = re.compile(
    r"(?:\b(?:my name is|name\s*[:\-]|full name\s*[:\-]|applicant\s*[:\-]|"
    r"employee\s*[:\-]|customer\s*[:\-]|patient\s*[:\-]|account holder\s*[:\-])\s*)"
    r"([A-Z][a-z]{1,24}(?:\s+[A-Z][a-z]{1,24}){0,2})"
)

_RE_CONTEXTUAL_ADDRESS = re.compile(
    r"(?:\b(?:address|residence|residing at|located at)\s*[:\-]\s*)"
    r"([^\n\r.;]{8,110})",
    re.IGNORECASE,
)

_PRESIDIO_ENTITY_MAP = {
    "PERSON": ("PERSON", Severity.MEDIUM),
    "LOCATION": ("LOCATION", Severity.LOW),
    "ORGANIZATION": ("ORGANIZATION", Severity.LOW),
    "EMAIL_ADDRESS": ("EMAIL", Severity.MEDIUM),
    "PHONE_NUMBER": ("PHONE_NUMBER", Severity.MEDIUM),
    "IP_ADDRESS": ("IP_ADDRESS", Severity.MEDIUM),
    "IBAN_CODE": ("IBAN", Severity.HIGH),
}


class LocalNERRecognizer:
    """Runs Presidio's local recognizers and spaCy NER without external API calls."""

    def __init__(self, model_name: str = "en_core_web_sm") -> None:
        self.model_name = model_name
        self._analyzer = None
        self._nlp = None
        self._load_error: Optional[str] = None
        self._load_model()

    def _load_model(self) -> None:
        try:
            from presidio_analyzer import AnalyzerEngine
            from presidio_analyzer.nlp_engine import NlpEngineProvider

            provider = NlpEngineProvider(
                nlp_configuration={
                    "nlp_engine_name": "spacy",
                    "models": [
                        {"lang_code": "en", "model_name": self.model_name},
                    ],
                }
            )
            nlp_engine = provider.create_engine()
            self._analyzer = AnalyzerEngine(
                nlp_engine=nlp_engine,
                supported_languages=["en"],
            )
            self._load_error = None
            return
        except Exception as presidio_error:
            try:
                import spacy

                self._nlp = spacy.load(
                    self.model_name, disable=["parser", "lemmatizer", "textcat"]
                )
                self._load_error = (
                    f"Presidio unavailable ({presidio_error}); using local spaCy NER only"
                )
            except Exception as spacy_error:
                self._nlp = None
                self._load_error = (
                    f"Presidio unavailable ({presidio_error}); "
                    f"spaCy unavailable ({spacy_error})"
                )

    @property
    def is_available(self) -> bool:
        return self._analyzer is not None or self._nlp is not None

    @property
    def presidio_available(self) -> bool:
        return self._analyzer is not None

    @property
    def status_detail(self) -> str:
        if self._analyzer is not None:
            return f"Ready (local Presidio Analyzer + spaCy model: {self.model_name})"
        if self._nlp is not None:
            return f"Ready (local spaCy model only; {self._load_error})"
        return f"Unavailable ({self._load_error or 'models not loaded'})"

    def analyze(self, text: str, max_chars: int = 100_000) -> List[DetectionMatch]:
        if not text:
            return []
        clipped = text[:max_chars]
        matches: List[DetectionMatch] = []
        seen_spans: list[tuple[int, int]] = []

        if self._analyzer is not None:
            results = self._analyzer.analyze(
                text=clipped,
                language="en",
                entities=list(_PRESIDIO_ENTITY_MAP),
            )
            for result in results:
                category_info = _PRESIDIO_ENTITY_MAP.get(result.entity_type)
                if category_info is None or result.start < 0 or result.end > len(clipped):
                    continue
                category, severity = category_info
                raw = clipped[result.start : result.end]
                if not raw.strip():
                    continue
                if result.entity_type in {"PERSON", "LOCATION", "ORGANIZATION"}:
                    if len(raw.strip()) < 2 or raw.strip().lower() in _NER_STOPWORDS:
                        continue
                    if any(ch in raw for ch in ("@", "://", "=", "_")):
                        continue
                    if raw.replace(" ", "").replace("-", "").isdigit():
                        continue
                seen_spans.append((result.start, result.end))
                matches.append(
                    DetectionMatch(
                        category=category,
                        start=result.start,
                        end=result.end,
                        confidence=max(0.0, min(1.0, float(result.score))),
                        detector_source="presidio",
                        raw_value=raw,
                        sensitivity_level=severity,
                    )
                )

        # Keep the existing spaCy-only path for installations without Presidio.
        if self._nlp is not None:
            doc = self._nlp(clipped)
            for ent in doc.ents:
                raw = ent.text.strip()
                if len(raw) < 2:
                    continue
                if raw.lower() in _NER_STOPWORDS:
                    continue
                if any(ch in raw for ch in ("@", "://", "=", "_")):
                    continue
                if raw.replace(" ", "").replace("-", "").isdigit():
                    continue

                lead_trim = len(ent.text) - len(ent.text.lstrip())
                start = ent.start_char + lead_trim
                end = start + len(raw)
                if ent.label_ == "PERSON":
                    cat = "PERSON"
                    sev = Severity.MEDIUM
                    conf = 0.82
                elif ent.label_ in ("GPE", "LOC", "FAC"):
                    cat = "LOCATION"
                    sev = Severity.LOW
                    conf = 0.78
                elif ent.label_ == "ORG":
                    cat = "ORGANIZATION"
                    sev = Severity.LOW
                    conf = 0.76
                else:
                    continue

                seen_spans.append((start, end))
                matches.append(
                    DetectionMatch(
                        category=cat,
                        start=start,
                        end=end,
                        confidence=conf,
                        detector_source="local_ner",
                        raw_value=raw,
                        sensitivity_level=sev,
                    )
                )

        # Contextual rules supplement model NER, including when a model is unavailable.
        for m in _RE_CONTEXTUAL_PERSON.finditer(clipped):
            name_val = m.group(1).strip()
            if name_val.lower() in _NER_STOPWORDS:
                continue
            s, e = m.start(1), m.end(1)
            overlapping = [
                existing
                for existing in matches
                if not (e <= existing.start or s >= existing.end)
            ]
            if overlapping:
                for existing in overlapping:
                    if existing.detector_source in ("local_ner", "presidio") and (
                        existing.category == "ORGANIZATION"
                    ):
                        existing.category = "PERSON"
                        existing.confidence = 0.88
                        existing.sensitivity_level = Severity.MEDIUM
            else:
                matches.append(
                    DetectionMatch(
                        category="PERSON",
                        start=s,
                        end=e,
                        confidence=0.88,
                        detector_source="local_ner" if self.is_available else "regex",
                        raw_value=name_val,
                        sensitivity_level=Severity.MEDIUM,
                    )
                )
                seen_spans.append((s, e))

        for m in _RE_CONTEXTUAL_ADDRESS.finditer(clipped):
            addr_val = m.group(1).strip()
            s, e = m.start(1), m.end(1)
            if not any(not (e <= start or s >= end) for start, end in seen_spans):
                matches.append(
                    DetectionMatch(
                        category="ADDRESS",
                        start=s,
                        end=e,
                        confidence=0.84,
                        detector_source="local_ner" if self.is_available else "regex",
                        raw_value=addr_val,
                        sensitivity_level=Severity.MEDIUM,
                    )
                )
                seen_spans.append((s, e))

        return matches
