"""Main prompt scanning orchestrator for PromptShield AI."""

from __future__ import annotations

from collections.abc import Sequence

from promptshield.config import (
    DEFAULT_FLAG_THRESHOLD,
    DEFAULT_SENSITIVE_POLICY,
    HIGH_RISK_SENSITIVE_RULES,
    score_to_risk_level,
)
from promptshield.detectors import BaseDetector, get_default_detectors
from promptshield.detectors.sensitive_info import redact_sensitive_text
from promptshield.models import (
    Category,
    Finding,
    RiskLevel,
    ScanResult,
    SensitiveDataPolicy,
)


def _compute_category_scores(findings: list[Finding]) -> dict[Category, int]:
    """Compute a 0-100 risk score for each threat category."""
    scores: dict[Category, int] = {category: 0 for category in Category}
    grouped: dict[Category, list[Finding]] = {category: [] for category in Category}
    for finding in findings:
        grouped[finding.category].append(finding)

    for category, items in grouped.items():
        if not items:
            continue
        strongest = max(item.severity for item in items)
        unique_extra_rules = len({item.rule_id for item in items}) - 1
        scores[category] = min(100, strongest + unique_extra_rules * 10)
    return scores


def _compute_overall_score(findings: list[Finding]) -> int:
    """Combine findings into a single 0-100 risk score."""
    if not findings:
        return 0
    strongest = max(finding.severity for finding in findings)
    unique_rules = len({finding.rule_id for finding in findings})
    unique_categories = len({finding.category for finding in findings})
    bonus = max(0, unique_rules - 1) * 8 + max(0, unique_categories - 1) * 10
    return min(100, strongest + bonus)


def _evaluate_blocking(
    findings: list[Finding],
    risk_score: int,
    flag_threshold: int,
    sensitive_policy: SensitiveDataPolicy,
) -> tuple[bool, bool]:
    """Return (is_flagged, blocked_by_sensitive_policy) for the active policy."""
    sensitive_findings = [
        item for item in findings if item.category == Category.SENSITIVE_INFO
    ]

    if sensitive_policy == SensitiveDataPolicy.STRICT:
        blocked_by_pii = bool(sensitive_findings)
        return (blocked_by_pii or risk_score >= flag_threshold), blocked_by_pii

    if sensitive_policy == SensitiveDataPolicy.REDACT_ONLY:
        non_sensitive_findings = [
            item for item in findings if item.category != Category.SENSITIVE_INFO
        ]
        non_sensitive_score = _compute_overall_score(non_sensitive_findings)
        return non_sensitive_score >= flag_threshold, False

    # Balanced policy: block high-risk secrets/regulated PII; warn on lower-risk PII.
    blocked_by_pii = any(
        item.rule_id in HIGH_RISK_SENSITIVE_RULES for item in sensitive_findings
    )
    return (blocked_by_pii or risk_score >= flag_threshold), blocked_by_pii


class PromptScanner:
    """Coordinates modular detectors and computes an overall security assessment."""

    def __init__(
        self,
        detectors: Sequence[BaseDetector] | None = None,
        flag_threshold: int = DEFAULT_FLAG_THRESHOLD,
        sensitive_policy: SensitiveDataPolicy = DEFAULT_SENSITIVE_POLICY,
    ) -> None:
        self.detectors = list(detectors) if detectors is not None else get_default_detectors()
        self.flag_threshold = max(0, min(100, flag_threshold))
        self.sensitive_policy = sensitive_policy

    def scan(self, prompt: str) -> ScanResult:
        """Scan an input prompt across all configured detectors."""
        if not prompt or not prompt.strip():
            return ScanResult(
                risk_score=0,
                risk_level=RiskLevel.SAFE,
                is_flagged=False,
                findings=[],
                category_scores={category: 0 for category in Category},
                redacted_preview=prompt,
                sensitive_policy=self.sensitive_policy,
                blocked_by_sensitive_policy=False,
            )

        findings: list[Finding] = []
        for detector in self.detectors:
            findings.extend(detector.detect(prompt))

        findings.sort(key=lambda item: (item.start, -item.severity))
        risk_score = _compute_overall_score(findings)
        risk_level = score_to_risk_level(risk_score)
        category_scores = _compute_category_scores(findings)
        redacted_preview = redact_sensitive_text(prompt, findings)
        is_flagged, blocked_by_pii = _evaluate_blocking(
            findings=findings,
            risk_score=risk_score,
            flag_threshold=self.flag_threshold,
            sensitive_policy=self.sensitive_policy,
        )

        return ScanResult(
            risk_score=risk_score,
            risk_level=risk_level,
            is_flagged=is_flagged,
            findings=findings,
            category_scores=category_scores,
            redacted_preview=redacted_preview,
            sensitive_policy=self.sensitive_policy,
            blocked_by_sensitive_policy=blocked_by_pii,
        )
