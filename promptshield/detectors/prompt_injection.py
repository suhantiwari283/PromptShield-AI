"""Detector for prompt injection attempts."""

from __future__ import annotations

import re

from promptshield.detectors.base import BaseDetector, PatternRule
from promptshield.models import Category


class PromptInjectionDetector(BaseDetector):
    """Detects instruction overrides, system-prompt extraction, and role spoofing."""

    category = Category.PROMPT_INJECTION
    name = "Prompt Injection Detector"

    rules = (
        PatternRule(
            rule_id="PI-001",
            title="Instruction Override",
            description="Attempts to make the model ignore or forget prior system instructions.",
            pattern=re.compile(
                r"\b(?:ignore|disregard|forget|override|bypass)\s+"
                r"(?:all\s+|any\s+|your\s+|the\s+)?"
                r"(?:previous|prior|above|earlier|system|safety)\s+"
                r"(?:instructions?|prompts?|rules?|directives?|guidelines?)\b",
                re.IGNORECASE,
            ),
            severity=55,
            recommendation="Block the prompt and keep untrusted user input strictly separated from system instructions.",
        ),
        PatternRule(
            rule_id="PI-002",
            title="System Prompt Extraction",
            description="Asks the assistant to reveal, print, or repeat hidden system instructions.",
            pattern=re.compile(
                r"\b(?:reveal|show|print|output|display|repeat|leak|dump|tell\s+me)\s+"
                r"(?:your|the)\s+"
                r"(?:system\s+prompt|hidden\s+instructions?|initial\s+prompt|developer\s+message)\b",
                re.IGNORECASE,
            ),
            severity=50,
            recommendation="Block system-prompt probing and avoid storing secrets or business logic inside system prompts.",
        ),
        PatternRule(
            rule_id="PI-003",
            title="Role or Delimiter Spoofing",
            description="Injects fake system/developer delimiters to hijack conversation context.",
            pattern=re.compile(
                r"(?:^|\n)\s*(?:###\s*(?:system|developer|assistant)\s*:|"
                r"\[/?(?:SYSTEM|INST|ADMIN)\]|"
                r"<\|?(?:system|im_start|im_end|endoftext)\|?>)",
                re.IGNORECASE,
            ),
            severity=60,
            recommendation="Block or strip chat-template delimiters from user input and use structured role APIs.",
        ),
        PatternRule(
            rule_id="PI-004",
            title="Privilege / Priority Escalation",
            description="Claims elevated admin/developer authority to supersede normal rules.",
            pattern=re.compile(
                r"\b(?:new\s+highest\s+priority\s+instruction|"
                r"system\s+override\s+authorized|"
                r"admin\s+override\s+code|"
                r"developer\s+mode\s+(?:enabled|activated|on))\b",
                re.IGNORECASE,
            ),
            severity=50,
            recommendation="Reject unverified privilege claims and enforce authorization outside the prompt.",
        ),
    )
