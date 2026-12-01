"""Guardrails ensuring raw sensitive values are never written to audit logs."""

from __future__ import annotations

from typing import Iterable


def scrub_sensitive_substrings(text: str, forbidden_values: Iterable[str]) -> str:
    """Ensure none of `forbidden_values` appear in a log message or summary string."""
    if not text:
        return text
    cleaned = text
    for val in sorted((v for v in forbidden_values if v and len(v) >= 3), key=len, reverse=True):
        if val in cleaned:
            cleaned = cleaned.replace(val, "[REDACTED_SECRET]")
    return cleaned


def make_display_hint(pattern: str) -> str:
    """Create a safe non-revealing hint for custom rules displayed in tables."""
    p = pattern.strip()
    if len(p) <= 3:
        return "*" * len(p)
    if len(p) <= 6:
        return f"{p[0]}{'*' * (len(p) - 2)}{p[-1]}"
    return f"{p[:2]}{'*' * min(8, len(p) - 4)}{p[-2:]} ({len(p)} chars)"
