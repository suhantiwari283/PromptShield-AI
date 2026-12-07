# 🛡️ PromptShield AI

A modular Python + Streamlit prompt security gateway that inspects LLM inputs for **Prompt Injection**, **Jailbreak Attempts**, and **Sensitive Information Leakage** before prompts reach a downstream model.

---

## Core Capabilities

- **Four Clear Security Decisions (`ALLOW`, `FLAG`, `BLOCK`, `REDACT`):**
  - `ALLOW`: No actionable threats detected; safe to forward.
  - `FLAG`: Moderate-risk patterns (`flag_threshold <= score < block_threshold`); forwarded only after human review.
  - `BLOCK`: High-risk prompt injection, jailbreak, or restricted PII/secret policy violations; **blocked from LLM forwarding** via `PromptScanner.prepare_for_llm()` and the UI forwarding gate.
  - `REDACT`: Sensitive data masked with `[REDACTED:<RULE_ID>]` placeholders so only the sanitized prompt can be forwarded.
- **Explainable Threat Findings & Recommendations:** Every finding reports the triggering detector name, rule ID, severity/risk score, masked match preview, plain-English explanation, and actionable security recommendation.
- **Configurable Sensitive-Data Blocking Policies:** Switch between **Strict** (block any PII/secret), **Balanced** (block API keys, private keys, passwords, SSNs, and Luhn-valid cards; warn & redact emails), and **Monitor** (warn & redact only).
- **Red-Team Benchmark Suite:** Evaluates accuracy, precision, recall, F1 score, false-positive rate (FPR), and per-category detection rates against labeled benign and adversarial prompts.
- **Privacy-Safe Scan History:** Stores metadata-only JSONL records (UTC timestamp, SHA-256 prompt hash, character length, decision, risk score, active policy, and rule IDs) in `logs/scan_history.jsonl`—never raw prompts or original secrets.

---

## Project Structure

```text
PromptShield-AI/
├── .streamlit/
│   └── config.toml               # Dark navy Streamlit theme configuration
├── app.py                        # Streamlit security dashboard & forwarding gate
├── requirements.txt              # Project dependencies (streamlit, pytest)
├── .gitignore                    # Git ignore rules
├── README.md                     # Documentation and limitations
├── promptshield/                 # Core Python package
│   ├── __init__.py               # Public exports
│   ├── models.py                 # Enums & dataclasses (SecurityDecision, ScanResult, Finding)
│   ├── config.py                 # Thresholds, risk-level mapping, and sensitive policy defaults
│   ├── scanner.py                # PromptScanner, decision engine, and prepare_for_llm() guard
│   ├── samples.py                # Demo safe & risky prompts for UI testing
│   ├── history.py                # Privacy-safe JSONL scan history logger & summarizer
│   ├── benchmark.py              # Red-team benchmark dataset & evaluator (with FPR)
│   └── detectors/                # Modular rule-based detectors
│       ├── __init__.py
│       ├── base.py               # BaseDetector & PatternRule helpers
│       ├── prompt_injection.py
│       ├── jailbreak.py
│       └── sensitive_info.py     # Secret/PII regexes, Luhn check, and redaction helpers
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
   pytest -v
   ```

---

## Privacy & Forwarding Guarantees

- **Blocked prompts cannot be forwarded:** `PromptScanner.prepare_for_llm(prompt)` raises `BlockedPromptError` whenever `decision == SecurityDecision.BLOCK`, and the UI disables LLM dispatch for blocked prompts.
- **Visible redaction:** Sensitive matches are masked inside `Finding.matched_text` and replaced with `[REDACTED:<RULE_ID>]` in `ScanResult.redacted_preview`.
- **Metadata-only history:** `ScanHistoryLogger` never persists raw prompt text, masked snippets, or original PII/secrets.

---

## Limitations

- **Rule-based detection (no trained ML/LLM classifier):** All current detectors use deterministic regular expressions (plus Luhn checksum validation for payment cards). There is no trained machine-learning model or semantic embedding classifier in this version.
- **Evasion & paraphrasing:** Novel, heavily paraphrased, multi-language, encoded, or multi-turn split attacks that avoid known rule patterns may bypass detection.
- **False positives on security discussions:** Benign prompts containing exact adversarial trigger phrases (e.g., quoting `"ignore previous instructions"` in documentation) may trigger a `FLAG` or `BLOCK` decision.
- **Secret format coverage:** Secret detection targets common key prefixes (OpenAI, AWS, GitHub, Google, Slack), PEM private key headers, inline secret assignments, emails, US SSN formatting, and Luhn-valid card numbers; custom internal token formats require adding new `PatternRule` entries.
- **Local simulated forwarding:** The UI demonstrates LLM forwarding enforcement locally without calling an external LLM API.
