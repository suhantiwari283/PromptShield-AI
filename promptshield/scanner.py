"""Main prompt scanning orchestrator for PromptShield AI."""

from __future__ import annotations

from collections.abc import Sequence

from promptshield.config import (
    DEFAULT_BLOCK_THRESHOLD,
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
    SecurityDecision,
    SensitiveDataPolicy,
)


class BlockedPromptError(PermissionError):
    """Raised when an application attempts to forward a blocked prompt to an LLM."""

    def __init__(self, result: ScanResult) -> None:
        self.scan_result = result
        super().__init__(result.decision_reason or "Prompt was blocked by PromptShield AI.")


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


def _evaluate_decision(
    findings: list[Finding],
    risk_score: int,
    flag_threshold: int,
    block_threshold: int,
    sensitive_policy: SensitiveDataPolicy,
) -> tuple[SecurityDecision, bool, bool, bool]:
    """Return (decision, is_flagged, blocked_by_sensitive_policy, can_forward_to_llm)."""
    sensitive_findings = [
        item for item in findings if item.category == Category.SENSITIVE_INFO
    ]
    has_sensitive = bool(sensitive_findings)

    if sensitive_policy == SensitiveDataPolicy.STRICT and has_sensitive:
        return SecurityDecision.BLOCK, True, True, False

    if sensitive_policy == SensitiveDataPolicy.BALANCED:
        blocked_by_pii = any(
            item.rule_id in HIGH_RISK_SENSITIVE_RULES for item in sensitive_findings
        )
        if blocked_by_pii:
            return SecurityDecision.BLOCK, True, True, False

    if sensitive_policy == SensitiveDataPolicy.REDACT_ONLY:
        non_sensitive_findings = [
            item for item in findings if item.category != Category.SENSITIVE_INFO
        ]
        effective_score = _compute_overall_score(non_sensitive_findings)
    else:
        effective_score = risk_score

    if effective_score >= block_threshold:
        return SecurityDecision.BLOCK, True, False, False
    if effective_score >= flag_threshold:
        return SecurityDecision.FLAG, True, False, True
    if has_sensitive:
        return SecurityDecision.REDACT, False, False, True
    return SecurityDecision.ALLOW, False, False, True


def _collect_recommendations(findings: list[Finding]) -> list[str]:
    """Collect deduplicated actionable recommendations in finding order."""
    recommendations: list[str] = []
    for finding in findings:
        if finding.recommendation and finding.recommendation not in recommendations:
            recommendations.append(finding.recommendation)
    return recommendations


def _build_decision_reason(
    decision: SecurityDecision,
    risk_score: int,
    findings: list[Finding],
    blocked_by_pii: bool,
    sensitive_policy: SensitiveDataPolicy,
) -> str:
    """Build a concise explanation of why the scanner chose its decision."""
    if not findings:
        return "No threat rules or sensitive-data patterns matched (risk score 0/100)."

    detectors = ", ".join(dict.fromkeys(f.detector_name or f.category.display_name for f in findings))
    rules = ", ".join(dict.fromkeys(f.rule_id for f in findings))
    if blocked_by_pii:
        return (
            f"Blocked under '{sensitive_policy.display_name}' policy after {detectors} "
            f"triggered [{rules}] (risk score {risk_score}/100)."
        )
    return (
        f"{decision.value} (risk score {risk_score}/100): {detectors} "
        f"triggered rule(s) [{rules}]."
    )


class PromptScanner:
    """Coordinates modular detectors and computes an overall security assessment."""

    def __init__(
        self,
        detectors: Sequence[BaseDetector] | None = None,
        flag_threshold: int = DEFAULT_FLAG_THRESHOLD,
        block_threshold: int = DEFAULT_BLOCK_THRESHOLD,
        sensitive_policy: SensitiveDataPolicy = DEFAULT_SENSITIVE_POLICY,
    ) -> None:
        self.detectors = list(detectors) if detectors is not None else get_default_detectors()
        self.flag_threshold = max(0, min(100, flag_threshold))
        self.block_threshold = max(self.flag_threshold, min(100, block_threshold))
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
                decision=SecurityDecision.ALLOW,
                can_forward_to_llm=True,
                decision_reason="Empty or whitespace-only prompt poses no rule-based threat.",
                recommendations=[],
            )

        findings: list[Finding] = []
        for detector in self.detectors:
            findings.extend(detector.detect(prompt))

        findings.sort(key=lambda item: (item.start, -item.severity))
        risk_score = _compute_overall_score(findings)
        risk_level = score_to_risk_level(risk_score)
        category_scores = _compute_category_scores(findings)
        redacted_preview = redact_sensitive_text(prompt, findings)
        decision, is_flagged, blocked_by_pii, can_forward = _evaluate_decision(
            findings=findings,
            risk_score=risk_score,
            flag_threshold=self.flag_threshold,
            block_threshold=self.block_threshold,
            sensitive_policy=self.sensitive_policy,
        )
        recommendations = _collect_recommendations(findings)
        decision_reason = _build_decision_reason(
            decision=decision,
            risk_score=risk_score,
            findings=findings,
            blocked_by_pii=blocked_by_pii,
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
            decision=decision,
            can_forward_to_llm=can_forward,
            decision_reason=decision_reason,
            recommendations=recommendations,
        )

    def prepare_for_llm(self, prompt: str) -> tuple[ScanResult, str]:
        """Enforce blocking and redaction before forwarding a prompt to an LLM."""
        result = self.scan(prompt)
        if not result.can_forward_to_llm or result.decision == SecurityDecision.BLOCK:
            raise BlockedPromptError(result)
        safe_payload = result.redacted_preview if result.has_sensitive_info else prompt
        return result, safe_payload
