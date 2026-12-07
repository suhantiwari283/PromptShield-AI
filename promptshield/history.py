"""Privacy-safe scan history logger that never persists raw prompt text."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from promptshield.config import DEFAULT_HISTORY_PATH
from promptshield.models import ScanResult, SecurityDecision


def hash_prompt(prompt: str) -> str:
    """Return an irreversible SHA-256 hex digest for a prompt."""
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class HistoryEntry:
    """Metadata-only scan record stored on disk without raw prompt content."""

    timestamp: str
    prompt_sha256: str
    prompt_length: int
    risk_score: int
    risk_level: str
    is_flagged: bool
    categories: list[str]
    rule_ids: list[str]
    finding_count: int
    sensitive_policy: str = "balanced"
    decision: str = ""

    @property
    def effective_decision(self) -> str:
        """Return stored decision or infer it safely for legacy log lines."""
        if self.decision:
            return self.decision
        return SecurityDecision.BLOCK.value if self.is_flagged else SecurityDecision.ALLOW.value


class ScanHistoryLogger:
    """Persists scan metadata to a JSONL file without storing raw sensitive prompts."""

    def __init__(self, history_path: Path | str = DEFAULT_HISTORY_PATH) -> None:
        self.history_path = Path(history_path)

    def log_scan(self, prompt: str, result: ScanResult) -> HistoryEntry:
        """Record scan metadata for a prompt and append it as one JSONL line."""
        categories = sorted({cat.value for cat in result.triggered_categories})
        rule_ids = sorted({finding.rule_id for finding in result.findings})

        entry = HistoryEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            prompt_sha256=hash_prompt(prompt),
            prompt_length=len(prompt),
            risk_score=result.risk_score,
            risk_level=result.risk_level.value,
            is_flagged=result.is_flagged,
            categories=categories,
            rule_ids=rule_ids,
            finding_count=len(result.findings),
            sensitive_policy=result.sensitive_policy.value,
            decision=result.decision.value,
        )

        self.history_path.parent.mkdir(parents=True, exist_ok=True)
        with self.history_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(asdict(entry)) + "\n")
        return entry

    def load_entries(self, limit: int | None = None) -> list[HistoryEntry]:
        """Load stored history entries ordered from newest to oldest."""
        if not self.history_path.exists():
            return []

        entries: list[HistoryEntry] = []
        with self.history_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                payload = json.loads(stripped)
                entries.append(HistoryEntry(**payload))

        entries.reverse()
        if limit is not None and limit >= 0:
            return entries[:limit]
        return entries

    def summarize(self) -> dict[str, Any]:
        """Compute aggregate statistics over all stored scan entries."""
        entries = self.load_entries()
        total = len(entries)
        empty_decisions = {decision.value: 0 for decision in SecurityDecision}
        if total == 0:
            return {
                "total_scans": 0,
                "flagged_scans": 0,
                "blocked_scans": 0,
                "redacted_scans": 0,
                "safe_scans": 0,
                "average_risk_score": 0.0,
                "category_counts": {},
                "decision_counts": empty_decisions,
            }

        decision_counts = dict(empty_decisions)
        for entry in entries:
            dec = entry.effective_decision
            decision_counts[dec] = decision_counts.get(dec, 0) + 1

        flagged = sum(1 for entry in entries if entry.is_flagged)
        blocked = decision_counts.get(SecurityDecision.BLOCK.value, 0)
        redacted = decision_counts.get(SecurityDecision.REDACT.value, 0)
        safe_allowed = decision_counts.get(SecurityDecision.ALLOW.value, 0)
        avg_score = round(sum(entry.risk_score for entry in entries) / total, 1)
        category_counts: dict[str, int] = {}
        for entry in entries:
            for category in entry.categories:
                category_counts[category] = category_counts.get(category, 0) + 1

        return {
            "total_scans": total,
            "flagged_scans": flagged,
            "blocked_scans": blocked,
            "redacted_scans": redacted,
            "safe_scans": safe_allowed,
            "average_risk_score": avg_score,
            "category_counts": category_counts,
            "decision_counts": decision_counts,
        }

    def clear(self) -> None:
        """Delete the stored history log file if it exists."""
        if self.history_path.exists():
            self.history_path.unlink()
