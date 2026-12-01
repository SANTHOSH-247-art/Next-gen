"""Personal Sensitivity Learning Engine ('Teach PrivacyGuard') rule matcher."""

from __future__ import annotations

import re
from typing import Iterable, List

from privacyguard.models import CustomSensitivityRule, DetectionMatch, MatchMode

MAX_CUSTOM_REGEX_LEN = 250


def validate_custom_regex(pattern: str) -> tuple[bool, str]:
    """Validate user-supplied regex safely, guarding against catastrophic backtracking."""
    if not pattern or not pattern.strip():
        return False, "Pattern cannot be empty."
    if len(pattern) > MAX_CUSTOM_REGEX_LEN:
        return False, f"Pattern exceeds maximum length of {MAX_CUSTOM_REGEX_LEN} characters."
    # Reject nested unbounded quantifiers like (a+)+ or (.*)* that cause ReDoS
    if re.search(r"\([^)]*[\+\*][^)]*\)[\+\*\{]", pattern):
        return False, "Nested repeating quantifiers are disallowed to prevent catastrophic backtracking."
    try:
        re.compile(pattern)
        return True, "Valid regular expression."
    except re.error as exc:
        return False, f"Invalid regular expression: {exc}"


class CustomRuleRecognizer:
    """Matches content against user-defined personal sensitivity rules stored locally."""

    def analyze(self, text: str, rules: Iterable[CustomSensitivityRule]) -> List[DetectionMatch]:
        if not text:
            return []
        matches: List[DetectionMatch] = []

        for rule in rules:
            if not rule.enabled or not rule.pattern:
                continue

            compiled = self._build_regex(rule)
            if compiled is None:
                continue

            for m in compiled.finditer(text):
                if m.start() == m.end():
                    continue
                matches.append(
                    DetectionMatch(
                        category=f"CUSTOM:{rule.category}",
                        start=m.start(),
                        end=m.end(),
                        confidence=0.98,
                        detector_source="custom_rule",
                        raw_value=m.group(0),
                        validator_passed=True,
                        rule_id=rule.id,
                        rule_name=rule.label,
                        sensitivity_level=rule.sensitivity_level,
                        redaction_style=rule.redaction_style,
                    )
                )
        return matches

    @staticmethod
    def _build_regex(rule: CustomSensitivityRule) -> re.Pattern[str] | None:
        pat = rule.pattern
        mode = rule.match_mode
        try:
            if mode == MatchMode.EXACT:
                return re.compile(re.escape(pat))
            if mode == MatchMode.CASE_INSENSITIVE:
                return re.compile(re.escape(pat), re.IGNORECASE)
            if mode == MatchMode.WHOLE_WORD:
                return re.compile(rf"(?<!\w){re.escape(pat)}(?!\w)", re.IGNORECASE)
            if mode == MatchMode.PARTIAL:
                return re.compile(re.escape(pat), re.IGNORECASE)
            if mode == MatchMode.REGEX:
                ok, _ = validate_custom_regex(pat)
                if not ok:
                    return None
                return re.compile(pat)
        except re.error:
            return None
        return None
