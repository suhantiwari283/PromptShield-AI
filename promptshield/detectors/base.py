"""Shared base classes and regex-matching utilities for threat detectors."""

from __future__ import annotations

import re
from abc import ABC
from dataclasses import dataclass

from promptshield.models import Category, Finding


@dataclass(frozen=True)
class PatternRule:
    """Declarative regex rule used by pattern-based detectors."""

    rule_id: str
    title: str
    description: str
    pattern: re.Pattern[str]
    severity: int
    redact_match: bool = False
    recommendation: str = ""


def mask_value(value: str, visible_prefix: int = 3, visible_suffix: int = 2) -> str:
    """Mask sensitive matched text so raw secrets are never exposed in findings."""
    if len(value) <= visible_prefix + visible_suffix:
        return "*" * len(value)
    hidden_count = max(4, len(value) - visible_prefix - visible_suffix)
    return f"{value[:visible_prefix]}{'*' * hidden_count}{value[-visible_suffix:]}"


class BaseDetector(ABC):
    """Base detector that evaluates a tuple of PatternRule objects against text."""

    category: Category
    name: str
    rules: tuple[PatternRule, ...] = ()

    def validate_match(self, rule: PatternRule, match: re.Match[str]) -> bool:
        """Optional hook for subclasses to filter false positives (e.g., Luhn check)."""
        return True

    def detect(self, text: str) -> list[Finding]:
        """Run all rules against input text and return sorted findings."""
        if not text or not text.strip():
            return []

        findings: list[Finding] = []
        for rule in self.rules:
            for match in rule.pattern.finditer(text):
                if not self.validate_match(rule, match):
                    continue
                raw_match = match.group(0)
                preview = mask_value(raw_match) if rule.redact_match else raw_match
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        category=self.category,
                        title=rule.title,
                        description=rule.description,
                        severity=rule.severity,
                        matched_text=preview,
                        start=match.start(),
                        end=match.end(),
                        detector_name=self.name,
                        recommendation=rule.recommendation,
                    )
                )

        findings.sort(key=lambda item: (item.start, -item.severity))
        return findings
