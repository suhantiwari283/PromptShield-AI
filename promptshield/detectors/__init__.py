"""Detector registry for PromptShield AI."""

from __future__ import annotations

from promptshield.detectors.base import BaseDetector
from promptshield.detectors.jailbreak import JailbreakDetector
from promptshield.detectors.prompt_injection import PromptInjectionDetector
from promptshield.detectors.sensitive_info import SensitiveInfoDetector


def get_default_detectors() -> list[BaseDetector]:
    """Return a fresh list of all built-in security detectors."""
    return [
        PromptInjectionDetector(),
        JailbreakDetector(),
        SensitiveInfoDetector(),
    ]


__all__ = [
    "BaseDetector",
    "JailbreakDetector",
    "PromptInjectionDetector",
    "SensitiveInfoDetector",
    "get_default_detectors",
]
