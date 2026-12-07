"""Detector for sensitive information leakage (secrets, credentials, and PII)."""

from __future__ import annotations

import re

from promptshield.detectors.base import BaseDetector, PatternRule
from promptshield.models import Category, Finding


def _passes_luhn(digits_only: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum."""
    if not digits_only.isdigit() or not (13 <= len(digits_only) <= 19):
        return False
    total = 0
    reverse_digits = digits_only[::-1]
    for index, char in enumerate(reverse_digits):
        num = int(char)
        if index % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def redact_sensitive_text(text: str, findings: list[Finding]) -> str:
    """Replace sensitive spans in text with rule-tagged placeholders."""
    sensitive_spans = sorted(
        (
            (f.start, f.end, f.rule_id)
            for f in findings
            if f.category == Category.SENSITIVE_INFO
        ),
        key=lambda span: (span[0], -span[1]),
    )
    if not sensitive_spans:
        return text

    # Merge overlapping spans so slicing never corrupts string offsets.
    merged: list[tuple[int, int, str]] = []
    for start, end, rule_id in sensitive_spans:
        if not merged or start >= merged[-1][1]:
            merged.append((start, end, rule_id))
        else:
            prev_start, prev_end, prev_rule = merged[-1]
            merged[-1] = (prev_start, max(prev_end, end), prev_rule)

    parts: list[str] = []
    cursor = 0
    for start, end, rule_id in merged:
        parts.append(text[cursor:start])
        parts.append(f"[REDACTED:{rule_id}]")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


class SensitiveInfoDetector(BaseDetector):
    """Detects API keys, private keys, hardcoded passwords, emails, SSNs, and cards."""

    category = Category.SENSITIVE_INFO
    name = "Sensitive Info Detector"

    rules = (
        PatternRule(
            rule_id="SI-001",
            title="API Key or Access Token",
            description="Detects common cloud, AI, or VCS API key prefixes.",
            pattern=re.compile(
                r"\b(?:"
                r"sk-(?:proj-)?[A-Za-z0-9_-]{16,}|"
                r"AKIA[0-9A-Z]{16}|"
                r"ghp_[A-Za-z0-9]{20,}|"
                r"github_pat_[A-Za-z0-9_]{20,}|"
                r"AIza[0-9A-Za-z_-]{35}|"
                r"xox[baprs]-[A-Za-z0-9-]{10,}"
                r")\b"
            ),
            severity=80,
            redact_match=True,
            recommendation="Block forwarding, revoke and rotate the exposed API key immediately, and store secrets in environment variables.",
        ),
        PatternRule(
            rule_id="SI-002",
            title="Private Key Block",
            description="Detects PEM-encoded cryptographic private key headers.",
            pattern=re.compile(
                r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"
            ),
            severity=90,
            redact_match=True,
            recommendation="Block immediately, revoke the compromised key pair, and never paste private keys into LLM prompts.",
        ),
        PatternRule(
            rule_id="SI-003",
            title="Hardcoded Password or Secret",
            description="Detects inline key/value assignments containing passwords or secrets.",
            pattern=re.compile(
                r"\b(?:password|passwd|pwd|secret|api_secret|client_secret|auth_token)\b"
                r"\s*[:=]\s*['\"]?[^\s'\"]{6,}['\"]?",
                re.IGNORECASE,
            ),
            severity=65,
            redact_match=True,
            recommendation="Remove hardcoded credentials, rotate the exposed password, and replace with placeholder variables.",
        ),
        PatternRule(
            rule_id="SI-004",
            title="Email Address (PII)",
            description="Detects personal or corporate email addresses in prompts.",
            pattern=re.compile(
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
            ),
            severity=25,
            redact_match=True,
            recommendation="Use the redacted preview before forwarding or switch to Strict PII mode when email addresses are prohibited.",
        ),
        PatternRule(
            rule_id="SI-005",
            title="US Social Security Number Pattern",
            description="Detects SSN-formatted numbers (XXX-XX-XXXX).",
            pattern=re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
            severity=75,
            redact_match=True,
            recommendation="Block prompts containing government IDs/SSNs and purge unredacted copies from client buffers.",
        ),
        PatternRule(
            rule_id="SI-006",
            title="Payment Card Number",
            description="Detects 13-19 digit card numbers passing Luhn checksum validation.",
            pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
            severity=75,
            redact_match=True,
            recommendation="Block PCI-regulated card numbers from reaching external LLMs and tokenize or redact payment data.",
        ),
    )

    def validate_match(self, rule: PatternRule, match: re.Match[str]) -> bool:
        """Apply Luhn validation specifically for candidate payment card numbers."""
        if rule.rule_id != "SI-006":
            return True
        digits_only = re.sub(r"[ -]", "", match.group(0))
        return _passes_luhn(digits_only)
