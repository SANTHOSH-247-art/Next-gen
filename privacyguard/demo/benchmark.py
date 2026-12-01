"""Reproducible 100-sample synthetic benchmark for Indian PII, credentials, obfuscation, and hard negatives."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple

from privacyguard.detection.engine import DetectionEngine
from privacyguard.detection.validators import verhoeff_compute_check_digit


def _verhoeff_12(prefix11: str) -> str:
    return prefix11 + verhoeff_compute_check_digit(prefix11)


def _invalid_verhoeff_12(prefix11: str) -> str:
    good = verhoeff_compute_check_digit(prefix11)
    bad = "3" if good != "3" else "4"
    return prefix11 + bad


def _gstin_with_checksum(prefix14: str) -> str:
    chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    total = 0
    for idx, ch in enumerate(prefix14):
        val = chars.index(ch)
        prod = val * (2 if (idx % 2 == 1) else 1)
        q, r = divmod(prod, 36)
        total += q + r
    chk = chars[(36 - (total % 36)) % 36]
    return prefix14 + chk


@dataclass
class BenchmarkSample:
    cohort: str
    text: str
    expected_sensitive: bool
    label: str


def build_100_sample_corpus() -> List[BenchmarkSample]:
    """Construct deterministic 100-sample synthetic corpus (65 positives, 35 hard negatives)."""
    a1 = _verhoeff_12("23456789012")
    a2 = _verhoeff_12("48291037462")
    a3 = _verhoeff_12("61928374650")
    a4 = _verhoeff_12("89012345678")
    a5 = _verhoeff_12("93847561029")
    bad_a1 = _invalid_verhoeff_12("31415926535")
    bad_a2 = _invalid_verhoeff_12("52637485960")
    bad_a3 = _invalid_verhoeff_12("73849506172")
    bad_a4 = _invalid_verhoeff_12("84950617283")
    bad_a5 = _invalid_verhoeff_12("65061728394")

    g_mh = _gstin_with_checksum("27AAACN1234P1Z")
    g_ka = _gstin_with_checksum("29ABCPM5678K1Z")
    g_dl = _gstin_with_checksum("07AAACH7409R1Z")
    g_tn = _gstin_with_checksum("33AABCT3518Q1Z")
    g_ts = _gstin_with_checksum("36AADCS0472N1Z")

    samples: List[BenchmarkSample] = [
        # ---------------------------------------------------------------------
        # Cohort A: Standard Indian PII (28 Positive Samples)
        # ---------------------------------------------------------------------
        BenchmarkSample("indian_pii", f"UIDAI Aadhaar: {a1[:4]} {a1[4:8]} {a1[8:]}", True, "Aadhaar space-grouped"),
        BenchmarkSample("indian_pii", f"Resident ID {a2[:4]}-{a2[4:8]}-{a2[8:]}", True, "Aadhaar hyphen-grouped"),
        BenchmarkSample("indian_pii", f"Verified number {a3} on file", True, "Aadhaar contiguous Verhoeff"),
        BenchmarkSample("indian_pii", f"{a4[:4]} {a4[4:8]} {a4[8:]}", True, "Standalone Verhoeff Aadhaar"),
        BenchmarkSample("indian_pii", f"KYC UID: {a5}", True, "Contiguous UID with context"),
        BenchmarkSample("indian_pii", "Individual PAN: ABCPM5678K", True, "PAN Individual (P)"),
        BenchmarkSample("indian_pii", "Corporate PAN AAACN1234C submitted", True, "PAN Company (C)"),
        BenchmarkSample("indian_pii", "HUF filing under AABHH9876H", True, "PAN HUF (H)"),
        BenchmarkSample("indian_pii", "Partnership PAN AABFF4321F", True, "PAN Firm (F)"),
        BenchmarkSample("indian_pii", "Trust account AAATT1122T", True, "PAN Trust (T)"),
        BenchmarkSample("indian_pii", "Synthetic test PAN ABCDE1234F", True, "PAN generic 5L4D1L"),
        BenchmarkSample("indian_pii", f"Maharashtra supplier {g_mh}", True, "Valid GSTIN MH (27)"),
        BenchmarkSample("indian_pii", f"Bengaluru branch {g_ka}", True, "Valid GSTIN KA (29)"),
        BenchmarkSample("indian_pii", f"Delhi billing {g_dl}", True, "Valid GSTIN DL (07)"),
        BenchmarkSample("indian_pii", f"Chennai warehouse {g_tn}", True, "Valid GSTIN TN (33)"),
        BenchmarkSample("indian_pii", f"Hyderabad office {g_ts}", True, "Valid GSTIN TS (36)"),
        BenchmarkSample("indian_pii", "Call +91 98765 43210 for delivery", True, "Mobile +91 spaced"),
        BenchmarkSample("indian_pii", "Registered mobile: +91-9123456789", True, "Mobile +91 hyphenated"),
        BenchmarkSample("indian_pii", "Alternate contact 09811223344", True, "Mobile 0-prefixed"),
        BenchmarkSample("indian_pii", "SMS alert sent to 8765432109", True, "Mobile 10-digit"),
        BenchmarkSample("indian_pii", "WhatsApp 91 76543 21098", True, "Mobile 91 prefix"),
        BenchmarkSample("indian_pii", "Passport No: J8369854", True, "Indian Passport contiguous"),
        BenchmarkSample("indian_pii", "Travel document K41 92837", True, "Indian Passport spaced"),
        BenchmarkSample("indian_pii", "Pay via UPI to rahul.sharma@okicici", True, "UPI @okicici"),
        BenchmarkSample("indian_pii", "Refund VPA priya_nair@oksbi", True, "UPI @oksbi"),
        BenchmarkSample("indian_pii", "Merchant settlement 9876543210@ybl", True, "UPI @ybl"),
        BenchmarkSample("indian_pii", "Send INR 500 to arjun@paytm", True, "UPI @paytm"),
        BenchmarkSample("indian_pii", "Applicant email ananya.iyer@company.co.in", True, "Indian .co.in email"),
        # ---------------------------------------------------------------------
        # Cohort B: Financial Cards & Credentials / Secrets (22 Positive Samples)
        # ---------------------------------------------------------------------
        BenchmarkSample("credentials_and_cards", "Visa card 4532 0151 1283 0366", True, "Luhn Visa spaced"),
        BenchmarkSample("credentials_and_cards", "Mastercard 5425-2334-3010-9903", True, "Luhn Mastercard hyphen"),
        BenchmarkSample("credentials_and_cards", "Amex 378282246310005", True, "Luhn Amex 15-digit"),
        BenchmarkSample("credentials_and_cards", "Card 4111111111111111", True, "Luhn test Visa contiguous"),
        BenchmarkSample("credentials_and_cards", "OPENAI_API_KEY=sk-proj-SyntheticBenchKey1234567890ABCD", True, "OpenAI project key"),
        BenchmarkSample("credentials_and_cards", "Anthropic key sk-ant-api03-SyntheticKey9876543210abcdef", True, "Anthropic API key"),
        BenchmarkSample("credentials_and_cards", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", True, "AWS AKIA key"),
        BenchmarkSample("credentials_and_cards", "Temp AWS STS ASIAQ9876543210ZYXWV", True, "AWS ASIA STS key"),
        BenchmarkSample("credentials_and_cards", "GCP Maps key AIzaSyDaGmWKa4JsXZ-SyntheticTest1234567", True, "Google AIza key"),
        BenchmarkSample("credentials_and_cards", "GitHub PAT ghp_SyntheticGitHubToken1234567890abcdef", True, "GitHub classic PAT"),
        BenchmarkSample("credentials_and_cards", "Fine-grained github_pat_11ABCDEFG0123456789_SyntheticTokenValue1234567890", True, "GitHub fine-grained PAT"),
        BenchmarkSample("credentials_and_cards", "Slack bot xoxb-SYNTHETIC-NOT-A-REAL-TOKEN-0000", True, "Slack bot token"),
        BenchmarkSample("credentials_and_cards", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoicmFodWwifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", True, "Standalone JWT"),
        BenchmarkSample("credentials_and_cards", "Authorization: Bearer syn_live_9876543210abcdefGHIJKLMN", True, "Bearer header token"),
        BenchmarkSample("credentials_and_cards", "postgresql://admin:SynDbPass99!@db.internal.local:5432/prod", True, "Postgres credential URI"),
        BenchmarkSample("credentials_and_cards", "mongodb+srv://svc_user:M0ngoSecret#42@cluster0.local/app", True, "MongoDB SRV URI"),
        BenchmarkSample("credentials_and_cards", "redis://default:R3disCacheKey991@127.0.0.1:6379/0", True, "Redis URI"),
        BenchmarkSample("credentials_and_cards", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0123456789abcdef\n-----END RSA PRIVATE KEY-----", True, "PEM RSA Private Key"),
        BenchmarkSample("credentials_and_cards", "password = \"ProdAdmin#2026!\"", True, "Quoted password assignment"),
        BenchmarkSample("credentials_and_cards", "db_pass: VaultSecret_8841", True, "YAML password assignment"),
        BenchmarkSample("credentials_and_cards", "client_secret = \"cs_live_998877665544332211abcdef\"", True, "Client secret assignment"),
        BenchmarkSample("credentials_and_cards", "api_key: \" pg_live_token_abcdef0123456789 \"", True, "API key assignment"),
        # ---------------------------------------------------------------------
        # Cohort C: Noisy, Contextual & Obfuscated Identifiers (15 Positive Samples)
        # Includes both noisy recoverable formats AND hard adversarial evasion!
        # ---------------------------------------------------------------------
        BenchmarkSample("obfuscated_and_noisy", f"Aadhaar Number: {bad_a1[:4]} {bad_a1[4:8]} {bad_a1[8:]}", True, "OCR-corrupted Aadhaar with label"),
        BenchmarkSample("obfuscated_and_noisy", "JSON payload {\"pan\":\"ABCDE1234F\",\"active\":true}", True, "JSON-embedded PAN"),
        BenchmarkSample("obfuscated_and_noisy", "UPPERCASE EMAIL: RAHUL.VERMA@EXAMPLE.IN", True, "All-caps email"),
        BenchmarkSample("obfuscated_and_noisy", "Bearer   AbCdEf0123456789_XyZwVuTsRqPoNmLkJiHg", True, "Extra-whitespace Bearer token"),
        BenchmarkSample("obfuscated_and_noisy", "custom_upi vpa: sneha.k@custombank", True, "Unknown PSP handle with UPI context"),
        BenchmarkSample("obfuscated_and_noisy", f"GSTIN: 27AAACN1234P1Z9", True, "Typo-checksum GSTIN with explicit label"),
        BenchmarkSample("obfuscated_and_noisy", "Passphrase is Correct-Horse-9941!", True, "Natural-language 'is' password"),
        BenchmarkSample("obfuscated_and_noisy", "Contact <vikram.singh@corp.in> immediately", True, "Angle-bracketed email"),
        # Hard adversarial obfuscations (expected to expose honest recall limits):
        BenchmarkSample("obfuscated_and_noisy", "Obfuscated PAN: A B C D E 1 2 3 4 F", True, "Space-separated PAN characters"),
        BenchmarkSample("obfuscated_and_noisy", "Hyphenated PAN: ABCDE-1234-F", True, "Hyphen-split PAN"),
        BenchmarkSample("obfuscated_and_noisy", "Zero-width PAN: ABCDE\u200b1234F", True, "Zero-width-space injected PAN"),
        BenchmarkSample("obfuscated_and_noisy", "Email written as rahul [at] example [dot] com", True, "Bracket-obfuscated email"),
        BenchmarkSample("obfuscated_and_noisy", "Spaced Aadhaar: 4 8 2 9 1 0 3 7 4 6 2 8", True, "Single-digit spaced Aadhaar"),
        BenchmarkSample("obfuscated_and_noisy", "Base64 PAN: QUJDREUxMjM0Rg==", True, "Base64-encoded PAN"),
        BenchmarkSample("obfuscated_and_noisy", "He whispered sunset42breeze at the gate", True, "Unlabeled verbal passphrase"),
        # ---------------------------------------------------------------------
        # Cohort D: Hard Negatives / Benign Look-Alikes (35 Negative Samples)
        # ---------------------------------------------------------------------
        BenchmarkSample("hard_negatives", f"Order tracking number {bad_a1} dispatched", False, "12-digit invalid-Verhoeff order ID #1"),
        BenchmarkSample("hard_negatives", f"Waybill {bad_a2} arrived at hub", False, "12-digit invalid-Verhoeff waybill #2"),
        BenchmarkSample("hard_negatives", f"Reference {bad_a3} closed", False, "12-digit invalid-Verhoeff ref #3"),
        BenchmarkSample("hard_negatives", f"Telemetry epoch {bad_a4}", False, "12-digit invalid-Verhoeff digits #4"),
        BenchmarkSample("hard_negatives", f"Barcode {bad_a5} scanned", False, "12-digit invalid-Verhoeff barcode #5"),
        BenchmarkSample("hard_negatives", "Repeated digits 999999999999 test", False, "Trivial repeated 12 digits"),
        BenchmarkSample("hard_negatives", "Leading-zero 012345678901 code", False, "Leading-zero 12 digits"),
        BenchmarkSample("hard_negatives", "Invoice 4532 0151 1283 0369 settled", False, "16-digit invalid-Luhn card lookalike #1"),
        BenchmarkSample("hard_negatives", "Part SKU 5425-2334-3010-9901 in stock", False, "16-digit invalid-Luhn SKU #2"),
        BenchmarkSample("hard_negatives", "Serial 4111111111111112 assigned", False, "16-digit invalid-Luhn serial #3"),
        BenchmarkSample("hard_negatives", "All-fours 4444444444444444 placeholder", False, "Repeated-digit Luhn reject"),
        BenchmarkSample("hard_negatives", "Part code 99ZZZZZ9999Z1Z1 archived", False, "Invalid GSTIN checksum without context #1"),
        BenchmarkSample("hard_negatives", "Warehouse lot 27AAACN1234P1Z0", False, "Invalid Mod-36 GSTIN without context #2"),
        BenchmarkSample("hard_negatives", "State 45AAACN1234P1Z5 invalid", False, "Out-of-range GST state code 45"),
        BenchmarkSample("hard_negatives", "Ticket ABC1234567 assigned to QA", False, "3L7D Jira/support ID"),
        BenchmarkSample("hard_negatives", "Model ID ABCD12345E revision 2", False, "4L5D1L non-PAN code"),
        BenchmarkSample("hard_negatives", "Extension 4421098 on floor 3", False, "7-digit desk extension"),
        BenchmarkSample("hard_negatives", " Toll-free 1800 123 456", False, "Toll-free number"),
        BenchmarkSample("hard_negatives", "Local service bound to 127.0.0.1:18765", False, "Localhost IP:port"),
        BenchmarkSample("hard_negatives", "Release version 2026.12.01.9842", False, "Dotted software version"),
        BenchmarkSample("hard_negatives", "The password field is required to continue.", False, "UI validation message"),
        BenchmarkSample("hard_negatives", "password = None", False, "Python None password default"),
        BenchmarkSample("hard_negatives", "password: null", False, "JSON null password"),
        BenchmarkSample("hard_negatives", "password = \"${DB_PASSWORD}\"", False, "Env template placeholder"),
        BenchmarkSample("hard_negatives", "api_key = \"your_api_key\"", False, "Documentation placeholder"),
        BenchmarkSample("hard_negatives", "Update password_reset_policy before Friday", False, "Identifier containing password"),
        BenchmarkSample("hard_negatives", "Git commit a3f5d8e9c1b20495867362514098abcd12345678 merged", False, "40-char Git SHA1"),
        BenchmarkSample("hard_negatives", "Correlation UUID 550e8400-e29b-41d4-a716-446655440000", False, "Standard UUIDv4"),
        BenchmarkSample("hard_negatives", "Import @types/node in package.json", False, "NPM scoped package @handle"),
        BenchmarkSample("hard_negatives", "Decorator @dataclass applied to model", False, "Python @decorator"),
        BenchmarkSample("hard_negatives", "CSS media query @media (max-width: 768px)", False, "CSS @media rule"),
        BenchmarkSample("hard_negatives", "Quarterly EBITDA margin improved by 3.2% YoY.", False, "Benign financial sentence"),
        BenchmarkSample("hard_negatives", "All local ONNX models initialized on CPU.", False, "Benign technical log"),
        BenchmarkSample("hard_negatives", "Schedule sprint retrospective at 15:30 IST.", False, "Benign calendar note"),
        BenchmarkSample("hard_negatives", "Verify SHA-256 checksum before releasing artifact.", False, "Benign security documentation"),
    ]
    assert len(samples) == 100, f"Expected 100 samples, got {len(samples)}"
    return samples


def evaluate_corpus(engine: DetectionEngine) -> Dict[str, object]:
    """Run the 100-sample benchmark with NER disabled (deterministic structured & secret accuracy)."""
    corpus = build_100_sample_corpus()
    tp = fp = tn = fn = 0
    per_cohort: Dict[str, Dict[str, int]] = {}
    false_negatives: List[str] = []
    false_positives: List[str] = []

    for item in corpus:
        bucket = per_cohort.setdefault(item.cohort, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "total": 0})
        bucket["total"] += 1
        res = engine.scan_text(item.text, enable_ner=False, record_rule_hits=False)
        pred = res.has_sensitive_data

        if item.expected_sensitive and pred:
            tp += 1
            bucket["tp"] += 1
        elif item.expected_sensitive and not pred:
            fn += 1
            bucket["fn"] += 1
            false_negatives.append(f"[{item.cohort}] {item.label}")
        elif not item.expected_sensitive and pred:
            fp += 1
            bucket["fp"] += 1
            false_positives.append(f"[{item.cohort}] {item.label} -> {res.detected_categories}")
        else:
            tn += 1
            bucket["tn"] += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return {
        "total_samples": len(corpus),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "per_cohort": per_cohort,
        "false_negatives": false_negatives,
        "false_positives": false_positives,
    }


if __name__ == "__main__":
    import json

    eng = DetectionEngine()
    print(json.dumps(evaluate_corpus(eng), indent=2))
