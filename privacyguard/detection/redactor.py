"""Span resolution and reversible-context local redaction engine."""

from __future__ import annotations

from typing import Dict, List, Optional

from privacyguard.models import DetectionMatch, RedactionStyle

# Categories that receive numbered entity coreference placeholders: [PERSON_1], [PERSON_2]
_INDEXED_CATEGORIES = frozenset({"PERSON", "LOCATION", "ORGANIZATION"})

_SOURCE_PRIORITY = {
    "custom_rule": 5,
    "checksum": 4,
    "regex": 3,
    "presidio": 2,
    "ocr": 2,
    "local_ner": 1,
}


def resolve_overlapping_matches(matches: List[DetectionMatch]) -> List[DetectionMatch]:
    """Deduplicate and resolve overlapping character spans deterministically.

    Prefers custom rules first, then checksum/regex over NER, higher confidence,
    and longer spans.
    """
    if not matches:
        return []

    ranked = sorted(
        matches,
        key=lambda m: (
            -_SOURCE_PRIORITY.get(m.detector_source, 1),
            -m.confidence,
            -(m.end - m.start),
            m.start,
        ),
    )

    accepted: List[DetectionMatch] = []
    for candidate in ranked:
        if candidate.end <= candidate.start:
            continue
        overlaps = any(
            not (candidate.end <= ex.start or candidate.start >= ex.end)
            for ex in accepted
        )
        if not overlaps:
            accepted.append(candidate)

    return sorted(accepted, key=lambda m: m.start)


class TextRedactor:
    """Replaces detected sensitive spans with placeholders, full masks, or partial masks."""

    def redact_text(
        self,
        text: str,
        matches: List[DetectionMatch],
        default_style: Optional[RedactionStyle] = None,
    ) -> str:
        if not text or not matches:
            return text

        ordered = resolve_overlapping_matches(matches)
        if not ordered:
            return text

        # Maintain consistent coreference numbering within a document: "Rahul" -> [PERSON_1]
        entity_index_map: Dict[tuple[str, str], int] = {}
        category_counters: Dict[str, int] = {}

        out_parts: List[str] = []
        cursor = 0

        for m in ordered:
            if m.start < cursor or m.end > len(text):
                continue
            out_parts.append(text[cursor : m.start])
            style = default_style or m.redaction_style or RedactionStyle.PLACEHOLDER
            replacement = self._format_replacement(
                m, style, entity_index_map, category_counters
            )
            out_parts.append(replacement)
            cursor = m.end

        out_parts.append(text[cursor:])
        return "".join(out_parts)

    @staticmethod
    def _format_replacement(
        match: DetectionMatch,
        style: RedactionStyle,
        entity_index_map: Dict[tuple[str, str], int],
        category_counters: Dict[str, int],
    ) -> str:
        raw = match.raw_value
        if style == RedactionStyle.FULL_MASK:
            return "*" * max(6, min(16, len(raw)))

        if style == RedactionStyle.PARTIAL_MASK:
            if len(raw) <= 4:
                return "*" * len(raw)
            visible_tail = raw[-3:] if len(raw) >= 8 else raw[-2:]
            return f"{'*' * max(4, len(raw) - len(visible_tail))}{visible_tail}"

        # Default: meaningful placeholder replacement preserving context
        cat = match.category
        if cat in _INDEXED_CATEGORIES:
            norm_key = (cat, raw.strip().lower())
            if norm_key not in entity_index_map:
                category_counters[cat] = category_counters.get(cat, 0) + 1
                entity_index_map[norm_key] = category_counters[cat]
            idx = entity_index_map[norm_key]
            return f"[{cat}_{idx}]"

        if cat.startswith("CUSTOM:"):
            short_cat = cat.split("CUSTOM:", 1)[1]
            return f"[{short_cat}_REDACTED]"

        return f"[{cat}_REDACTED]"
