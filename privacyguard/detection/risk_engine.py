"""Transparent, explainable heuristic Risk Scoring Engine."""

from __future__ import annotations

from collections import Counter
from typing import Dict, List

from privacyguard.models import BoundingBox, DetectionMatch, RiskAssessment, RiskFactor, Severity

_BASE_CATEGORY_WEIGHTS: Dict[str, int] = {
    "PRIVATE_KEY": 55,
    "API_KEY": 45,
    "ACCESS_TOKEN": 45,
    "CREDENTIAL_URI": 50,
    "PASSWORD": 45,
    "AADHAAR": 40,
    "PAN": 35,
    "PAYMENT_CARD": 42,
    "PASSPORT": 35,
    "GSTIN": 25,
    "UPI_ID": 25,
    "EMAIL": 14,
    "PHONE_NUMBER": 16,
    "ADDRESS": 20,
    "PERSON": 10,
    "LOCATION": 6,
    "ORGANIZATION": 6,
    "FACE": 22,
}

_SEVERITY_WEIGHTS: Dict[Severity, int] = {
    Severity.CRITICAL: 45,
    Severity.HIGH: 30,
    Severity.MEDIUM: 16,
    Severity.LOW: 8,
    Severity.NONE: 0,
}

_WORKFLOW_BONUS: Dict[str, tuple[int, str]] = {
    "browser_agent": (12, "External AI/Browser-Agent transmission workflow increases exposure risk"),
    "browser_upload": (10, "Outbound browser file/form upload workflow increases exposure risk"),
    "browser_paste": (8, "Browser paste into external web input increases exposure risk"),
    "clipboard": (4, "Active system clipboard exposure"),
    "file_download": (6, "Newly downloaded file in monitored folder"),
}


class RiskScoringEngine:
    """Computes an explainable 0-100 risk score from local detections and workflow context."""

    def evaluate(
        self,
        matches: List[DetectionMatch],
        image_regions: List[BoundingBox],
        faces_detected: int = 0,
        workflow: str = "manual_scan",
    ) -> RiskAssessment:
        if not matches and not image_regions and faces_detected <= 0:
            return RiskAssessment(
                score=0,
                severity=Severity.NONE,
                factors=[],
                category_counts={},
                summary="No sensitive entities or protected visual regions detected.",
            )

        factors: List[RiskFactor] = []
        cat_counts: Counter[str] = Counter()

        for m in matches:
            cat_counts[m.category] += 1
        if faces_detected > 0:
            cat_counts["FACE"] += faces_detected

        total_score = 0

        # 1. Category base contributions + diminishing multi-instance increment
        for cat, count in sorted(cat_counts.items()):
            if cat.startswith("CUSTOM:"):
                # Derive weight from highest custom rule severity in that category
                custom_matches = [m for m in matches if m.category == cat]
                base = max(
                    (_SEVERITY_WEIGHTS.get(m.sensitivity_level, 30) for m in custom_matches),
                    default=30,
                )
            else:
                base = _BASE_CATEGORY_WEIGHTS.get(cat, 18)

            extra = min(18, (count - 1) * max(3, base // 5))
            pts = base + extra
            total_score += pts
            factors.append(
                RiskFactor(
                    factor=f"Detected {cat}",
                    points=pts,
                    detail=f"{count} occurrence(s) of {cat} (base {base} + volume {extra})",
                )
            )

        # 2. Checksum-verified high-confidence boost
        verified_count = sum(1 for m in matches if m.validator_passed is True)
        if verified_count > 0:
            pts = min(10, verified_count * 4)
            total_score += pts
            factors.append(
                RiskFactor(
                    factor="Mathematical Checksum / Rule Validation",
                    points=pts,
                    detail=f"{verified_count} identifier(s) passed structural/checksum verification",
                )
            )

        # 3. Identity linkage / credential correlation bonus
        distinct_cats = set(cat_counts.keys())
        has_gov_id = bool(distinct_cats & {"AADHAAR", "PAN", "PASSPORT", "GSTIN"})
        has_contact_or_name = bool(distinct_cats & {"PERSON", "EMAIL", "PHONE_NUMBER", "ADDRESS"})
        has_secret = bool(
            distinct_cats & {"PRIVATE_KEY", "API_KEY", "ACCESS_TOKEN", "PASSWORD", "CREDENTIAL_URI"}
        )

        if has_gov_id and has_contact_or_name:
            total_score += 12
            factors.append(
                RiskFactor(
                    factor="Linkable Identity Profile",
                    points=12,
                    detail="Government/Tax ID combined with personal name or contact details",
                )
            )
        if has_secret and len(distinct_cats) >= 2:
            total_score += 10
            factors.append(
                RiskFactor(
                    factor="Active Credential Exposure",
                    points=10,
                    detail="Authentication secret/key combined with contextual identifiers",
                )
            )

        # 4. Destination / workflow exposure modifier
        if workflow in _WORKFLOW_BONUS:
            wf_pts, wf_reason = _WORKFLOW_BONUS[workflow]
            total_score += wf_pts
            factors.append(
                RiskFactor(
                    factor="Workflow Exposure Context",
                    points=wf_pts,
                    detail=wf_reason,
                )
            )

        final_score = max(1, min(100, total_score))

        # Determine severity band
        has_critical_item = any(m.sensitivity_level == Severity.CRITICAL for m in matches)
        if final_score >= 75 or (has_critical_item and final_score >= 50):
            severity = Severity.CRITICAL
        elif final_score >= 45:
            severity = Severity.HIGH
        elif final_score >= 22:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        top_cats = ", ".join(f"{k} ({v})" for k, v in cat_counts.most_common(4))
        summary = (
            f"Risk Score {final_score}/100 ({severity.value}): "
            f"Detected {sum(cat_counts.values())} sensitive item(s) across [{top_cats}]."
        )
        return RiskAssessment(
            score=final_score,
            severity=severity,
            factors=factors,
            category_counts=dict(cat_counts),
            summary=summary,
        )
