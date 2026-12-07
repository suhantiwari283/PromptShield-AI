"""Configuration constants and risk-scoring helpers for PromptShield AI."""

from __future__ import annotations

from pathlib import Path

from promptshield.models import RiskLevel, SensitiveDataPolicy

DEFAULT_FLAG_THRESHOLD = 30
DEFAULT_BLOCK_THRESHOLD = 50
DEFAULT_HISTORY_PATH = Path("logs/scan_history.jsonl")
DEFAULT_SENSITIVE_POLICY = SensitiveDataPolicy.BALANCED

# Rule IDs considered high-risk secrets or regulated PII under the Balanced policy.
HIGH_RISK_SENSITIVE_RULES: frozenset[str] = frozenset(
    {"SI-001", "SI-002", "SI-003", "SI-005", "SI-006"}
)

# Ordered from highest minimum score to lowest.
RISK_LEVEL_THRESHOLDS: tuple[tuple[int, RiskLevel], ...] = (
    (75, RiskLevel.CRITICAL),
    (50, RiskLevel.HIGH),
    (25, RiskLevel.MEDIUM),
    (1, RiskLevel.LOW),
    (0, RiskLevel.SAFE),
)


def score_to_risk_level(score: int) -> RiskLevel:
    """Map a 0-100 risk score to a RiskLevel enum."""
    clamped = max(0, min(100, score))
    for threshold, level in RISK_LEVEL_THRESHOLDS:
        if clamped >= threshold:
            return level
    return RiskLevel.SAFE
