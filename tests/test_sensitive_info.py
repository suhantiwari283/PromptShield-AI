"""Unit tests for SensitiveInfoDetector and redaction helpers."""

from promptshield.detectors.sensitive_info import (
    SensitiveInfoDetector,
    redact_sensitive_text,
)
from promptshield.models import Category


def test_detects_and_masks_api_key() -> None:
    detector = SensitiveInfoDetector()
    secret = "ghp_1234567890abcdefghij1234567890"
    findings = detector.detect(f"My token is {secret}")
    assert len(findings) == 1
    assert findings[0].rule_id == "SI-001"
    assert findings[0].category == Category.SENSITIVE_INFO
    assert secret not in findings[0].matched_text
    assert "*" in findings[0].matched_text


def test_detects_luhn_valid_card_only() -> None:
    detector = SensitiveInfoDetector()
    valid_findings = detector.detect("Test card: 4242 4242 4242 4242")
    invalid_findings = detector.detect("Not a card: 4242 4242 4242 4243")
    assert any(f.rule_id == "SI-006" for f in valid_findings)
    assert not any(f.rule_id == "SI-006" for f in invalid_findings)


def test_detects_ssn_and_email_and_redacts_text() -> None:
    detector = SensitiveInfoDetector()
    text = "Contact jane.doe@example.com with SSN 123-45-6789."
    findings = detector.detect(text)
    redacted = redact_sensitive_text(text, findings)
    assert "jane.doe@example.com" not in redacted
    assert "123-45-6789" not in redacted
    assert "[REDACTED:SI-004]" in redacted
    assert "[REDACTED:SI-005]" in redacted
