"""Deterministic mathematical checksums and structural validators for PII and credentials.

IMPORTANT NOTE: Mathematical checksum conformance (e.g., Verhoeff or Luhn) only verifies
digit-sequence structure against typographical errors. It NEVER establishes that an
identity document or payment card is genuine, active, or belongs to any individual.
"""

from __future__ import annotations

import math
from collections import Counter

# Verhoeff tables
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

_PAN_ENTITY_CHARS = frozenset({"P", "C", "H", "F", "A", "T", "B", "L", "J", "G"})
_GST_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def normalize_digits(text: str) -> str:
    return "".join(ch for ch in text if ch.isdigit())


def verhoeff_validate(number_str: str) -> bool:
    """Validate a numeric string using the Verhoeff dihedral group D5 checksum."""
    digits = normalize_digits(number_str)
    if not digits:
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def verhoeff_compute_check_digit(prefix_digits: str) -> str:
    """Compute the Verhoeff check digit for a given numeric prefix (used in synthetic tests)."""
    digits = normalize_digits(prefix_digits)
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def validate_aadhaar_digits(raw: str) -> tuple[bool, bool]:
    """Return (format_ok, verhoeff_ok) for a 12-digit Aadhaar candidate."""
    digits = normalize_digits(raw)
    if len(digits) != 12 or digits[0] in ("0", "1"):
        return False, False
    # Reject trivial repeated digits like 999999999999
    if len(set(digits)) == 1:
        return False, False
    return True, verhoeff_validate(digits)


def luhn_validate(number_str: str) -> bool:
    """Validate a 13-19 digit payment card number using the Luhn mod-10 checksum."""
    digits = normalize_digits(number_str)
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, ch in enumerate(reverse_digits):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return (total % 10) == 0


def validate_pan_entity_char(pan: str) -> bool:
    """Check whether the 4th character of a 10-char PAN matches standard ITD entity codes."""
    clean = pan.strip().upper()
    return len(clean) == 10 and clean[3] in _PAN_ENTITY_CHARS


def validate_gstin_checksum(gstin: str) -> tuple[bool, bool]:
    """Return (state_code_ok, mod36_checksum_ok) for a 15-character GSTIN candidate."""
    clean = gstin.strip().upper()
    if len(clean) != 15:
        return False, False
    try:
        state_code = int(clean[:2])
    except ValueError:
        return False, False
    state_ok = (1 <= state_code <= 38) or state_code in (97, 99)
    if not state_ok:
        return False, False

    total = 0
    for idx, ch in enumerate(clean[:14]):
        val = _GST_CHARS.find(ch)
        if val < 0:
            return state_ok, False
        factor = 2 if (idx % 2 == 1) else 1
        prod = val * factor
        quotient, remainder = divmod(prod, 36)
        total += quotient + remainder
    check_val = (36 - (total % 36)) % 36
    expected_char = _GST_CHARS[check_val]
    return state_ok, (clean[14] == expected_char)


def shannon_entropy(text: str) -> float:
    """Compute Shannon character entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


_BENIGN_PASSWORD_WORDS = frozenset(
    {
        "none",
        "null",
        "true",
        "false",
        "password",
        "passwords",
        "required",
        "optional",
        "changeme",
        "example",
        "placeholder",
        "your_password",
        "your_api_key",
        "undefined",
        "string",
        "input",
        "field",
        "reset",
        "policy",
        "hash",
    }
)


def is_plausible_secret_value(candidate: str) -> bool:
    """Determine if a captured credential assignment value looks like an actual secret."""
    val = candidate.strip().strip("\"'`;,")
    if len(val) < 6 or len(val) > 256:
        return False
    if val.lower() in _BENIGN_PASSWORD_WORDS:
        return False
    if " " in val and len(val.split()) > 2:
        return False
    if val.startswith(("[", "<", "${", "{{")) and val.endswith(("]", ">", "}")):
        return False
    return True
