"""Data models for PromptShield AI."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Category(str, Enum):
    """Supported threat detection categories."""

    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    SENSITIVE_INFO = "sensitive_info"

    @property
    def display_name(self) -> str:
        """Return a human-friendly label for UI and reports."""
        labels = {
            Category.PROMPT_INJECTION: "Prompt Injection",
            Category.JAILBREAK: "Jailbreak Attempt",
            Category.SENSITIVE_INFO: "Sensitive Info Leakage",
        }
        return labels[self]


class RiskLevel(str, Enum):
    """Overall risk classification derived from the 0-100 risk score."""

    SAFE = "Safe"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class SecurityDecision(str, Enum):
    """Actionable security decision returned by PromptShield AI."""

    ALLOW = "ALLOW"
    FLAG = "FLAG"
    BLOCK = "BLOCK"
    REDACT = "REDACT"

    @property
    def description(self) -> str:
        """Return a concise explanation of this enforcement decision."""
        descriptions = {
            SecurityDecision.ALLOW: "No actionable threats detected. Safe to forward.",
            SecurityDecision.FLAG: "Suspicious patterns detected. Human review recommended.",
            SecurityDecision.BLOCK: "High-risk threat or restricted PII detected. Forwarding blocked.",
            SecurityDecision.REDACT: "Sensitive data masked. Only the redacted prompt may be forwarded.",
        }
        return descriptions[self]


class SensitiveDataPolicy(str, Enum):
    """Configurable enforcement mode when PII or secrets are detected."""

    STRICT = "strict"
    BALANCED = "balanced"
    REDACT_ONLY = "redact_only"

    @property
    def display_name(self) -> str:
        """Return a concise UI label for this policy."""
        labels = {
            SensitiveDataPolicy.STRICT: "Strict — Block Any PII or Secret",
            SensitiveDataPolicy.BALANCED: "Balanced — Block Secrets & High-Risk PII",
            SensitiveDataPolicy.REDACT_ONLY: "Monitor — Warn & Redact Only",
        }
        return labels[self]

    @property
    def description(self) -> str:
        """Return a short explanation of how this policy handles sensitive matches."""
        descriptions = {
            SensitiveDataPolicy.STRICT: (
                "Blocks any detected secret, credential, or PII (including email addresses)."
            ),
            SensitiveDataPolicy.BALANCED: (
                "Blocks API keys, private keys, passwords, SSNs, and cards; warns & redacts emails."
            ),
            SensitiveDataPolicy.REDACT_ONLY: (
                "Displays a PII warning and redacted preview without blocking on PII alone."
            ),
        }
        return descriptions[self]


@dataclass(frozen=True)
class Finding:
    """Represents a single security rule match within a prompt."""

    rule_id: str
    category: Category
    title: str
    description: str
    severity: int
    matched_text: str
    start: int
    end: int
    detector_name: str = ""
    recommendation: str = ""


@dataclass
class ScanResult:
    """Aggregated outcome from scanning a prompt across active detectors."""

    risk_score: int
    risk_level: RiskLevel
    is_flagged: bool
    findings: list[Finding] = field(default_factory=list)
    category_scores: dict[Category, int] = field(default_factory=dict)
    redacted_preview: str = ""
    sensitive_policy: SensitiveDataPolicy = SensitiveDataPolicy.BALANCED
    blocked_by_sensitive_policy: bool = False
    decision: SecurityDecision = SecurityDecision.ALLOW
    can_forward_to_llm: bool = True
    decision_reason: str = ""
    recommendations: list[str] = field(default_factory=list)

    @property
    def triggered_categories(self) -> list[Category]:
        """Return unique categories that produced at least one finding."""
        seen: list[Category] = []
        for finding in self.findings:
            if finding.category not in seen:
                seen.append(finding.category)
        return seen

    @property
    def has_sensitive_info(self) -> bool:
        """Return True when any PII or secret leakage finding was detected."""
        return any(f.category == Category.SENSITIVE_INFO for f in self.findings)

    @property
    def detected_pii_types(self) -> list[str]:
        """Return unique human-readable titles for detected sensitive data findings."""
        seen: list[str] = []
        for finding in self.findings:
            if finding.category == Category.SENSITIVE_INFO and finding.title not in seen:
                seen.append(finding.title)
        return seen
