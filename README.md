# 🛡️ PromptShield AI

A beginner-friendly, modular Python + Streamlit cybersecurity project that scans LLM prompts for three core risks:

1. **Prompt Injection** — instruction overrides, system prompt extraction, and fake delimiter/role spoofing.
2. **Jailbreak Attempts** — DAN/unrestricted persona framing, guardrail removal, and hypothetical/obfuscation bypasses.
3. **Sensitive Information Leakage** — API keys, private key headers, hardcoded passwords, emails, SSNs, and Luhn-validated card numbers.

It also includes a **Red-Team Benchmark** module to measure accuracy, precision, recall, and F1 score, plus a **Privacy-Safe Scan History** logger that stores metadata without ever saving raw sensitive prompts.

---

## Project Structure

```text
PromptShield-AI/
├── app.py                        # Streamlit web application
├── requirements.txt              # Project dependencies
├── .gitignore                    # Git ignore rules
├── README.md                     # Project documentation
├── promptshield/                 # Core Python package
│   ├── __init__.py               # Public exports
│   ├── models.py                 # Data models (Category, RiskLevel, Finding, ScanResult)
│   ├── config.py                 # Thresholds and risk-level mapping
│   ├── scanner.py                # Main PromptScanner orchestrator
│   ├── samples.py                # Demo safe & risky prompts for the UI
│   ├── history.py                # Privacy-safe JSONL scan history logger
│   ├── benchmark.py              # Red-team benchmark dataset & evaluator
│   └── detectors/                # Modular rule-based detectors
│       ├── __init__.py
│       ├── base.py               # BaseDetector & PatternRule helpers
│       ├── prompt_injection.py
│       ├── jailbreak.py
│       └── sensitive_info.py
└── tests/                        # Pytest unit tests
    ├── __init__.py
    ├── test_prompt_injection.py
    ├── test_jailbreak.py
    ├── test_sensitive_info.py
    ├── test_scanner.py
    ├── test_history.py
    └── test_benchmark.py
```

---

## Quick Start

1. **Create and activate a virtual environment** (recommended):

   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # macOS / Linux:
   source .venv/bin/activate
   ```

2. **Install dependencies**:

   ```bash
   pip install -r requirements.txt
   ```

3. **Run the Streamlit app**:

   ```bash
   streamlit run app.py
   ```

4. **Run unit tests**:

   ```bash
   pytest
   ```

---

## Privacy Design

- **In-memory redaction:** Sensitive matches (API keys, passwords, emails, SSNs, card numbers) are masked inside `Finding.matched_text` and replaced with `[REDACTED:<RULE_ID>]` in `ScanResult.redacted_preview`.
- **Metadata-only history:** `ScanHistoryLogger` writes only SHA-256 prompt hashes, character lengths, timestamps, risk scores, and triggered rule IDs to `logs/scan_history.jsonl`—never raw prompt text or raw secrets.

---

## Extending PromptShield AI

To add a new detection rule:
1. Open the relevant detector under `promptshield/detectors/`.
2. Add a new `PatternRule(...)` entry to its `rules` tuple.
3. Add matching unit tests in `tests/`.
