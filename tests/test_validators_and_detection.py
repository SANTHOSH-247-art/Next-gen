"""Tests for structured recognizers, Verhoeff/Luhn/GSTIN checksums, local NER, and false positives."""

from __future__ import annotations

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.bridge.demo_portal import make_synthetic_aadhaar
from privacyguard.detection.validators import luhn_validate, verhoeff_compute_check_digit, verhoeff_validate


def test_verhoeff_and_aadhaar_detection(isolated_core: PrivacyGuardCore) -> None:
    syn_aadhaar = make_synthetic_aadhaar("48291037462")
    assert verhoeff_validate(syn_aadhaar) is True

    res = isolated_core.engine.scan_text(f"Applicant UID: {syn_aadhaar}")
    assert "AADHAAR" in res.detected_categories
    aadhaar_match = next(m for m in res.matches if m.category == "AADHAAR")
    assert aadhaar_match.validator_passed is True
    assert syn_aadhaar not in (res.sanitized_text or "")
    assert "[AADHAAR_REDACTED]" in (res.sanitized_text or "")


def test_pan_email_phone_upi_and_gstin(isolated_core: PrivacyGuardCore) -> None:
    sample = (
        "My name is Rahul. My PAN is ABCDE1234F, email is rahul@example.com, "
        "mobile is +91 98765 43210, UPI is rahul@okicici, and GSTIN is 27AAACN1234P1Z5."
    )
    res = isolated_core.engine.scan_text(sample)
    cats = set(res.detected_categories)
    assert {"PERSON", "PAN", "EMAIL", "PHONE_NUMBER", "UPI_ID", "GSTIN"}.issubset(cats)

    sanitized = res.sanitized_text or ""
    assert "ABCDE1234F" not in sanitized
    assert "rahul@example.com" not in sanitized
    assert "98765 43210" not in sanitized
    assert "rahul@okicici" not in sanitized
    assert "27AAACN1234P1Z5" not in sanitized
    assert "[PERSON_1]" in sanitized
    assert "[PAN_REDACTED]" in sanitized
    assert "[EMAIL_REDACTED]" in sanitized


def test_presidio_detects_and_redacts_ip_address(isolated_core: PrivacyGuardCore) -> None:
    assert isolated_core.engine.ner.presidio_available

    result = isolated_core.engine.scan_text("Client IP: 203.0.113.42")

    ip_match = next(match for match in result.matches if match.category == "IP_ADDRESS")
    assert ip_match.detector_source == "presidio"
    assert "203.0.113.42" not in (result.sanitized_text or "")


def test_payment_card_valid_vs_invalid_luhn(isolated_core: PrivacyGuardCore) -> None:
    valid_card = "4532 0151 1283 0366"  # Standard synthetic Visa Luhn test vector
    invalid_card = "4532 0151 1283 0369"
    assert luhn_validate(valid_card) is True
    assert luhn_validate(invalid_card) is False

    res_valid = isolated_core.engine.scan_text(f"Payment card: {valid_card}")
    assert "PAYMENT_CARD" in res_valid.detected_categories
    assert valid_card not in (res_valid.sanitized_text or "")

    res_invalid = isolated_core.engine.scan_text(f"Reference code: {invalid_card}")
    assert "PAYMENT_CARD" not in res_invalid.detected_categories


def test_credentials_api_keys_and_passwords(isolated_core: PrivacyGuardCore) -> None:
    text = (
        "Staging config:\n"
        "OPENAI_KEY = sk-proj-SyntheticTestSecretKey1234567890ABCD\n"
        "AWS_ID = AKIAIOSFODNN7EXAMPLE\n"
        "password = SynVaultPass#9921!\n"
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----"
    )
    res = isolated_core.engine.scan_text(text)
    cats = set(res.detected_categories)
    assert "API_KEY" in cats
    assert "PASSWORD" in cats
    assert "PRIVATE_KEY" in cats
    assert "SynVaultPass#9921!" not in (res.sanitized_text or "")
    assert "AKIAIOSFODNN7EXAMPLE" not in (res.sanitized_text or "")


def test_false_positive_resistance(isolated_core: PrivacyGuardCore) -> None:
    # Unlabeled 12-digit number with invalid Verhoeff checksum + benign password prose
    prefix = "39182746501"
    good_digit = verhoeff_compute_check_digit(prefix)
    bad_digit = "1" if good_digit != "1" else "2"
    unlabeled_invalid_12 = prefix + bad_digit

    benign_text = (
        f"The password field is required on login page. Order tracking ID #{unlabeled_invalid_12} "
        "was shipped yesterday at 10:30 AM."
    )
    res = isolated_core.engine.scan_text(benign_text, enable_ner=False)
    assert not res.has_sensitive_data
    assert res.risk.score == 0
