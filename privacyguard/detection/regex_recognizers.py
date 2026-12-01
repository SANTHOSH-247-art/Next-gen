"""Deterministic regex + checksum recognizers for Indian PII, financial data, and secrets."""

from __future__ import annotations

import re
from typing import List

from privacyguard.detection.validators import (
    is_plausible_secret_value,
    luhn_validate,
    shannon_entropy,
    validate_aadhaar_digits,
    validate_gstin_checksum,
    validate_pan_entity_char,
)
from privacyguard.models import DetectionMatch, RedactionStyle, Severity

# Known Indian UPI PSP handles to distinguish UPI IDs from regular email addresses
_UPI_HANDLES = frozenset(
    {
        "upi",
        "ybl",
        "ibl",
        "axl",
        "okaxis",
        "okhdfcbank",
        "okicici",
        "oksbi",
        "paytm",
        "ptyes",
        "ptaxis",
        "pthdfc",
        "ptsbi",
        "apl",
        "rapl",
        "kotak",
        "icici",
        "sbi",
        "hdfcbank",
        "axisbank",
        "barodampay",
        "fbl",
        "indus",
        "pnb",
        "cnrb",
        "sib",
        "uboi",
        "mahb",
        "freecharge",
        "mobikwik",
        "airtel",
        "jio",
        "slice",
        "naviaxis",
        "jupiteraxis",
        "waicici",
        "wahdfcbank",
    }
)

_COMMON_EMAIL_TLDS = frozenset(
    {
        "com",
        "org",
        "net",
        "edu",
        "gov",
        "in",
        "co",
        "io",
        "ai",
        "dev",
        "app",
        "me",
        "info",
        "biz",
        "us",
        "uk",
        "ca",
        "au",
        "de",
        "fr",
        "xyz",
        "tech",
        "cloud",
    }
)

# Pre-compiled patterns
_RE_EMAIL = re.compile(
    r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,18}\b"
)
_RE_UPI = re.compile(r"\b([A-Za-z0-9.\-_]{2,64})@([A-Za-z]{2,32})\b")
_RE_PAN = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_RE_GSTIN = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b")
_RE_AADHAAR_GROUPED = re.compile(r"(?<!\d)[2-9]\d{3}[\s\-]\d{4}[\s\-]\d{4}(?!\d)")
_RE_AADHAAR_CONTIGUOUS = re.compile(r"(?<!\d)[2-9]\d{11}(?!\d)")
_RE_INDIAN_MOBILE = re.compile(
    r"(?<!\d)(?:(?:\+91|91)[\s\-]?|0)?[6-9]\d{4}[\s\-]?\d{5}(?!\d)"
)
_RE_CARD_CANDIDATE = re.compile(
    r"(?<!\d)(?:\d{4}[\s\-]){3}\d{1,7}(?!\d)|(?<!\d)\d{13,19}(?!\d)"
)
_RE_INDIAN_PASSPORT = re.compile(r"\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b")

# Secrets, Tokens & Keys
_RE_PEM_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
    r"[\s\S]{16,8192}?"
    r"-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
_RE_PEM_HEADER_ONLY = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
_RE_AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_RE_GITHUB_TOKEN = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}\b|\bgithub_pat_[A-Za-z0-9_]{40,255}\b"
)
_RE_OPENAI_ANTHROPIC_KEY = re.compile(
    r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{20,200}\b"
)
_RE_GOOGLE_API_KEY = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
_RE_SLACK_TOKEN = re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{16,160}\b")
_RE_JWT = re.compile(
    r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"
)
_RE_BEARER_TOKEN = re.compile(
    r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{20,512}=*)"
)
_RE_CONN_STRING = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s\"'<>]{3,64}:[^\s\"'<>@]{4,128}@[^\s\"'<>]{3,128}"
)
_RE_GENERIC_API_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_\-\s]?key|access[_\-\s]?token|auth[_\-\s]?token|client[_\-\s]?secret|secret[_\-\s]?key)\b"
    r"\s*(?:[:=]|is)\s*[\"']?([A-Za-z0-9_\-\.~+/=]{12,180})[\"']?"
)
_RE_PASSWORD_ASSIGNMENT = re.compile(
    r"(?i)\b(?:password|passwd|pwd|passphrase|db[_\-]?pass)\b"
    r"\s*(?:[:=]|is)\s*[\"']?([^\s\"'`,;]{6,120})[\"']?"
)


def _window_context(text: str, start: int, end: int, radius: int = 45) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    return text[lo:hi].lower()


class StructuredRecognizerSuite:
    """Runs deterministic regex and mathematical checksum recognizers locally."""

    def analyze(self, text: str) -> List[DetectionMatch]:
        if not text:
            return []

        matches: List[DetectionMatch] = []

        # 1. PEM Private Keys (full block or standalone header)
        for m in _RE_PEM_PRIVATE_KEY.finditer(text):
            matches.append(
                DetectionMatch(
                    category="PRIVATE_KEY",
                    start=m.start(),
                    end=m.end(),
                    confidence=0.99,
                    detector_source="regex",
                    raw_value=m.group(0),
                    sensitivity_level=Severity.CRITICAL,
                )
            )
        if not any(x.category == "PRIVATE_KEY" for x in matches):
            for m in _RE_PEM_HEADER_ONLY.finditer(text):
                matches.append(
                    DetectionMatch(
                        category="PRIVATE_KEY",
                        start=m.start(),
                        end=m.end(),
                        confidence=0.96,
                        detector_source="regex",
                        raw_value=m.group(0),
                        sensitivity_level=Severity.CRITICAL,
                    )
                )

        # 2. Cloud / Platform API Keys & Tokens
        for regex, label in (
            (_RE_AWS_ACCESS_KEY, "API_KEY"),
            (_RE_GITHUB_TOKEN, "ACCESS_TOKEN"),
            (_RE_OPENAI_ANTHROPIC_KEY, "API_KEY"),
            (_RE_GOOGLE_API_KEY, "API_KEY"),
            (_RE_SLACK_TOKEN, "ACCESS_TOKEN"),
            (_RE_JWT, "ACCESS_TOKEN"),
            (_RE_CONN_STRING, "CREDENTIAL_URI"),
        ):
            for m in regex.finditer(text):
                matches.append(
                    DetectionMatch(
                        category=label,
                        start=m.start(),
                        end=m.end(),
                        confidence=0.96,
                        detector_source="regex",
                        raw_value=m.group(0),
                        sensitivity_level=Severity.CRITICAL,
                    )
                )

        for m in _RE_BEARER_TOKEN.finditer(text):
            tok = m.group(1)
            if shannon_entropy(tok) >= 2.8:
                matches.append(
                    DetectionMatch(
                        category="ACCESS_TOKEN",
                        start=m.start(1),
                        end=m.end(1),
                        confidence=0.92,
                        detector_source="regex",
                        raw_value=tok,
                        sensitivity_level=Severity.CRITICAL,
                    )
                )

        for m in _RE_GENERIC_API_ASSIGNMENT.finditer(text):
            val = m.group(1)
            if is_plausible_secret_value(val) and shannon_entropy(val) >= 2.5:
                matches.append(
                    DetectionMatch(
                        category="API_KEY",
                        start=m.start(1),
                        end=m.end(1),
                        confidence=0.89,
                        detector_source="regex",
                        raw_value=val,
                        sensitivity_level=Severity.CRITICAL,
                    )
                )

        # 3. Password Assignments
        for m in _RE_PASSWORD_ASSIGNMENT.finditer(text):
            val = m.group(1)
            if is_plausible_secret_value(val):
                matches.append(
                    DetectionMatch(
                        category="PASSWORD",
                        start=m.start(1),
                        end=m.end(1),
                        confidence=0.88,
                        detector_source="regex",
                        raw_value=val,
                        sensitivity_level=Severity.CRITICAL,
                    )
                )

        # 4. GSTIN (15 chars — run before PAN because GSTIN embeds a 10-char PAN!)
        gstin_spans: list[tuple[int, int]] = []
        for m in _RE_GSTIN.finditer(text):
            raw = m.group(0)
            state_ok, checksum_ok = validate_gstin_checksum(raw)
            ctx = _window_context(text, m.start(), m.end())
            has_gst_ctx = any(k in ctx for k in ("gstin", "gst no", "gst number", "taxpayer"))
            if state_ok and (checksum_ok or has_gst_ctx):
                gstin_spans.append((m.start(), m.end()))
                matches.append(
                    DetectionMatch(
                        category="GSTIN",
                        start=m.start(),
                        end=m.end(),
                        confidence=0.96 if checksum_ok else 0.82,
                        detector_source="checksum" if checksum_ok else "regex",
                        raw_value=raw,
                        validator_passed=checksum_ok,
                        sensitivity_level=Severity.HIGH,
                    )
                )

        # 5. PAN (10 chars: ABCDE1234F)
        for m in _RE_PAN.finditer(text):
            if any(gs <= m.start() and m.end() <= ge for gs, ge in gstin_spans):
                continue
            raw = m.group(0)
            entity_ok = validate_pan_entity_char(raw)
            ctx = _window_context(text, m.start(), m.end())
            has_pan_ctx = any(k in ctx for k in ("pan", "permanent account", "income tax", "tax id"))
            conf = 0.95 if (entity_ok and has_pan_ctx) else (0.91 if entity_ok else (0.88 if has_pan_ctx else 0.80))
            matches.append(
                DetectionMatch(
                    category="PAN",
                    start=m.start(),
                    end=m.end(),
                    confidence=conf,
                    detector_source="checksum" if entity_ok else "regex",
                    raw_value=raw,
                    validator_passed=entity_ok,
                    sensitivity_level=Severity.HIGH,
                )
            )

        # 6. Credit / Debit Cards (Luhn checksum enforced; invalid checksum rejected unless impossible)
        card_spans: list[tuple[int, int]] = []
        for m in _RE_CARD_CANDIDATE.finditer(text):
            raw = m.group(0)
            digits_only = "".join(ch for ch in raw if ch.isdigit())
            # 12-digit numbers are handled by Aadhaar recognizer unless 13-19 digits
            if not (13 <= len(digits_only) <= 19):
                continue
            if luhn_validate(digits_only):
                card_spans.append((m.start(), m.end()))
                matches.append(
                    DetectionMatch(
                        category="PAYMENT_CARD",
                        start=m.start(),
                        end=m.end(),
                        confidence=0.96,
                        detector_source="checksum",
                        raw_value=raw,
                        validator_passed=True,
                        sensitivity_level=Severity.CRITICAL,
                        redaction_style=RedactionStyle.PLACEHOLDER,
                    )
                )

        # 7. Aadhaar (12 digits: Verhoeff validated, plus labeled contextual Aadhaar-like fallback)
        seen_aadhaar_spans: list[tuple[int, int]] = []
        for pattern, is_grouped in ((_RE_AADHAAR_GROUPED, True), (_RE_AADHAAR_CONTIGUOUS, False)):
            for m in pattern.finditer(text):
                if any(cs <= m.start() and m.end() <= ce for cs, ce in card_spans):
                    continue
                if any(not (m.end() <= s or m.start() >= e) for s, e in seen_aadhaar_spans):
                    continue
                raw = m.group(0)
                fmt_ok, verhoeff_ok = validate_aadhaar_digits(raw)
                if not fmt_ok:
                    continue
                ctx = _window_context(text, m.start(), m.end())
                has_aadhaar_ctx = any(k in ctx for k in ("aadhaar", "aadhar", "uidai", "uid"))
                if verhoeff_ok:
                    seen_aadhaar_spans.append((m.start(), m.end()))
                    matches.append(
                        DetectionMatch(
                            category="AADHAAR",
                            start=m.start(),
                            end=m.end(),
                            confidence=0.97 if has_aadhaar_ctx else (0.92 if is_grouped else 0.86),
                            detector_source="checksum",
                            raw_value=raw,
                            validator_passed=True,
                            sensitivity_level=Severity.CRITICAL,
                        )
                    )
                elif has_aadhaar_ctx or is_grouped:
                    # Synthetic / OCR-imperfect Aadhaar-formatted identifier: flag when grouped or explicitly labeled
                    if has_aadhaar_ctx:
                        seen_aadhaar_spans.append((m.start(), m.end()))
                        matches.append(
                            DetectionMatch(
                                category="AADHAAR",
                                start=m.start(),
                                end=m.end(),
                                confidence=0.82,
                                detector_source="regex",
                                raw_value=raw,
                                validator_passed=False,
                                sensitivity_level=Severity.HIGH,
                                context_hint="Aadhaar context matched (Verhoeff checksum failed/synthetic)",
                            )
                        )

        # 8. Emails (run before UPI so emails are not mislabeled as UPI IDs)
        email_spans: list[tuple[int, int]] = []
        for m in _RE_EMAIL.finditer(text):
            raw = m.group(0)
            domain = raw.split("@", 1)[1].lower()
            # Check if someone wrote user@okaxis.upi (rare) vs regular domain
            tld = domain.rsplit(".", 1)[-1]
            if tld in _COMMON_EMAIL_TLDS or "." in domain:
                email_spans.append((m.start(), m.end()))
                matches.append(
                    DetectionMatch(
                        category="EMAIL",
                        start=m.start(),
                        end=m.end(),
                        confidence=0.95,
                        detector_source="regex",
                        raw_value=raw,
                        sensitivity_level=Severity.MEDIUM,
                    )
                )

        # 9. UPI IDs (e.g., rahul.sharma@okicici, 9876543210@ybl)
        for m in _RE_UPI.finditer(text):
            if any(not (m.end() <= s or m.start() >= e) for s, e in email_spans):
                continue
            # Ensure there isn't a trailing dot immediately after handle (which would be an email domain)
            if m.end() < len(text) and text[m.end()] == ".":
                continue
            handle = m.group(2).lower()
            ctx = _window_context(text, m.start(), m.end())
            has_upi_ctx = any(k in ctx for k in ("upi", "vpa", "gpay", "phonepe", "paytm", "bhim"))
            if handle in _UPI_HANDLES or has_upi_ctx:
                matches.append(
                    DetectionMatch(
                        category="UPI_ID",
                        start=m.start(),
                        end=m.end(),
                        confidence=0.93 if handle in _UPI_HANDLES else 0.83,
                        detector_source="regex",
                        raw_value=m.group(0),
                        sensitivity_level=Severity.HIGH,
                    )
                )

        # 10. Indian Mobile Numbers
        for m in _RE_INDIAN_MOBILE.finditer(text):
            if any(not (m.end() <= s or m.start() >= e) for s, e in seen_aadhaar_spans + card_spans):
                continue
            # Also skip if inside a UPI handle like 9876543210@ybl
            if m.end() < len(text) and text[m.end()] == "@":
                continue
            raw = m.group(0)
            matches.append(
                DetectionMatch(
                    category="PHONE_NUMBER",
                    start=m.start(),
                    end=m.end(),
                    confidence=0.90 if ("+91" in raw or "-" in raw or " " in raw) else 0.85,
                    detector_source="regex",
                    raw_value=raw,
                    sensitivity_level=Severity.MEDIUM,
                )
            )

        # 11. Passport-like Identifiers
        for m in _RE_INDIAN_PASSPORT.finditer(text):
            ctx = _window_context(text, m.start(), m.end())
            has_pp_ctx = any(k in ctx for k in ("passport", "travel doc", "govt id"))
            matches.append(
                DetectionMatch(
                    category="PASSPORT",
                    start=m.start(),
                    end=m.end(),
                    confidence=0.91 if has_pp_ctx else 0.76,
                    detector_source="regex",
                    raw_value=m.group(0),
                    sensitivity_level=Severity.HIGH,
                )
            )

        return matches
