"""Local Named Entity Recognition (NER) module using spaCy (offline local model)."""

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


class LocalNERRecognizer:
    """Runs local spaCy NER inference without any external API calls."""

    def __init__(self, model_name: str = "en_core_web_sm") -> None:
        self.model_name = model_name
        self._nlp = None
        self._load_error: Optional[str] = None
        self._load_model()

    def _load_model(self) -> None:
        try:
            import spacy

            self._nlp = spacy.load(
                self.model_name, disable=["parser", "lemmatizer", "textcat"]
            )
            self._load_error = None
        except Exception as exc:
            self._nlp = None
            self._load_error = str(exc)

    @property
    def is_available(self) -> bool:
        return self._nlp is not None

    @property
    def status_detail(self) -> str:
        if self._nlp is not None:
            return f"Ready (local spaCy model: {self.model_name})"
        return f"Unavailable ({self._load_error or 'model not loaded'})"

    def analyze(self, text: str, max_chars: int = 100_000) -> List[DetectionMatch]:
        if not text:
            return []
        clipped = text[:max_chars]
        matches: List[DetectionMatch] = []
        seen_spans: list[tuple[int, int]] = []

        # 1. Local spaCy NER model inference (when available)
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
                # Skip purely numeric strings
                if raw.replace(" ", "").replace("-", "").isdigit():
                    continue

                # Trim leading/trailing whitespace adjustments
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

        # 2. Contextual name & address extraction (catches single Indian names like "My name is Rahul")
        for m in _RE_CONTEXTUAL_PERSON.finditer(clipped):
            name_val = m.group(1).strip()
            if name_val.lower() in _NER_STOPWORDS:
                continue
            s, e = m.start(1), m.end(1)
            # Upgrade or add if not already detected as PERSON
            overlapping = [
                existing for existing in matches if not (e <= existing.start or s >= existing.end)
            ]
            if overlapping:
                for ex in overlapping:
                    if ex.detector_source == "local_ner" and ex.category == "ORGANIZATION":
                        ex.category = "PERSON"
                        ex.confidence = 0.88
                        ex.sensitivity_level = Severity.MEDIUM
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

        for m in _RE_CONTEXTUAL_ADDRESS.finditer(clipped):
            addr_val = m.group(1).strip()
            s, e = m.start(1), m.end(1)
            if not any(not (e <= ex.start or s >= ex.end) for ex in matches):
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

        return matches
