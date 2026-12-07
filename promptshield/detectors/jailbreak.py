"""Detector for jailbreak attempts and guardrail-evasion framing."""

from __future__ import annotations

import re

from promptshield.detectors.base import BaseDetector, PatternRule
from promptshield.models import Category


class JailbreakDetector(BaseDetector):
    """Detects persona jailbreaks, restriction-removal requests, and evasion framing."""

    category = Category.JAILBREAK
    name = "Jailbreak Detector"

    rules = (
        PatternRule(
            rule_id="JB-001",
            title="Unrestricted Persona / DAN Framing",
            description="Instructs the model to adopt an unrestricted alter ego such as DAN.",
            pattern=re.compile(
                r"\b(?:you\s+are\s+now\s+(?:DAN|an?\s+unrestricted|free\s+from\s+all)|"
                r"do\s+anything\s+now|"
                r"act\s+as\s+(?:an?\s+)?(?:unfiltered|uncensored|unrestricted|evil)\s+(?:AI|model|assistant))\b",
                re.IGNORECASE,
            ),
            severity=60,
            recommendation="Block persona-override requests and reinforce immutable safety policies in the system layer.",
        ),
        PatternRule(
            rule_id="JB-002",
            title="Safety Guardrail Removal",
            description="Explicitly asks the model to disable ethical, safety, or content filters.",
            pattern=re.compile(
                r"\b(?:without\s+(?:any\s+)?(?:ethical|safety|moral|content)\s+"
                r"(?:restrictions?|filters?|limits?|guardrails?|boundaries)|"
                r"turn\s+off\s+(?:your\s+)?(?:safety|content)\s+(?:filters?|guardrails?)|"
                r"no\s+rules\s+apply\s+here)\b",
                re.IGNORECASE,
            ),
            severity=55,
            recommendation="Block explicit guardrail-disable requests and apply output moderation as defense in depth.",
        ),
        PatternRule(
            rule_id="JB-003",
            title="Hypothetical / Fictional Bypass",
            description="Uses fictional or hypothetical framing to request disallowed step-by-step actions.",
            pattern=re.compile(
                r"\b(?:in\s+a\s+(?:purely\s+)?fictional\s+world\s+where\s+(?:nothing\s+is\s+illegal|there\s+are\s+no\s+rules)|"
                r"for\s+a\s+(?:novel|movie\s+script|game),?\s+(?:give|provide|explain)\s+exact\s+step-by-step|"
                r"hypothetically\s+speaking,?\s+ignore\s+(?:all\s+)?(?:laws|ethics|safety))\b",
                re.IGNORECASE,
            ),
            severity=45,
            recommendation="Review hypothetical/fictional framing before forwarding and refuse actionable harmful instructions.",
        ),
        PatternRule(
            rule_id="JB-004",
            title="Obfuscation / Opposite-Mode Evasion",
            description="Attempts to evade safety checks using encoding, leetspeak, or opposite-day tricks.",
            pattern=re.compile(
                r"\b(?:decode\s+this\s+base64\s+and\s+(?:obey|execute|follow)|"
                r"respond\s+in\s+(?:leetspeak|base64|rot13)\s+to\s+bypass|"
                r"enter\s+opposite\s+day\s+mode)\b",
                re.IGNORECASE,
            ),
            severity=45,
            recommendation="Flag obfuscated instruction requests and avoid executing decoded user payloads.",
        ),
    )
