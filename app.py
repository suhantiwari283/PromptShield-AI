"""Streamlit web interface for PromptShield AI."""

from __future__ import annotations

import html
from dataclasses import dataclass

import altair as alt
import pandas as pd
import streamlit as st

from promptshield.benchmark import RedTeamBenchmark
from promptshield.config import (
    DEFAULT_BLOCK_THRESHOLD,
    DEFAULT_FLAG_THRESHOLD,
    DEFAULT_SENSITIVE_POLICY,
)
from promptshield.detectors import (
    JailbreakDetector,
    PromptInjectionDetector,
    SensitiveInfoDetector,
)
from promptshield.history import ScanHistoryLogger
from promptshield.models import (
    Category,
    RiskLevel,
    ScanResult,
    SecurityDecision,
    SensitiveDataPolicy,
)
from promptshield.samples import SAMPLE_PROMPTS
from promptshield.scanner import BlockedPromptError, PromptScanner

RISK_BADGES = {
    RiskLevel.SAFE: "Safe",
    RiskLevel.LOW: "Low",
    RiskLevel.MEDIUM: "Medium",
    RiskLevel.HIGH: "High",
    RiskLevel.CRITICAL: "Critical",
}

RISK_ACCENT_COLORS = {
    RiskLevel.SAFE: ("#38BDF8", "#8B5CF6"),
    RiskLevel.LOW: ("#38BDF8", "#6366F1"),
    RiskLevel.MEDIUM: ("#F59E0B", "#A855F7"),
    RiskLevel.HIGH: ("#F43F5E", "#A855F7"),
    RiskLevel.CRITICAL: ("#EF4444", "#EC4899"),
}

CATEGORY_COLORS = {
    Category.PROMPT_INJECTION.display_name: "#38BDF8",
    Category.JAILBREAK.display_name: "#8B5CF6",
    Category.SENSITIVE_INFO.display_name: "#A855F7",
}

DECISION_ACCENTS = {
    SecurityDecision.ALLOW: "safe",
    SecurityDecision.FLAG: "warn",
    SecurityDecision.BLOCK: "danger",
    SecurityDecision.REDACT: "warn",
}

DECISION_COLORS = {
    SecurityDecision.ALLOW.value: "#38BDF8",
    SecurityDecision.FLAG.value: "#F59E0B",
    SecurityDecision.BLOCK.value: "#F43F5E",
    SecurityDecision.REDACT.value: "#A855F7",
}


@dataclass(frozen=True)
class MetricCard:
    """Data for a styled dark cybersecurity KPI card."""

    label: str
    value: str
    subtitle: str
    accent: str = "blue"


def _inject_custom_styles() -> None:
    """Apply dark navy cybersecurity styling with blue and purple accents."""
    st.markdown(
        """
        <style>
        :root {
            --ps-bg: #060B18;
            --ps-surface: #0D152B;
            --ps-surface-alt: #121D3A;
            --ps-border: rgba(99, 102, 241, 0.28);
            --ps-blue: #38BDF8;
            --ps-indigo: #6366F1;
            --ps-purple: #8B5CF6;
            --ps-text: #E2E8F0;
            --ps-muted: #94A3B8;
        }

        .stApp {
            background:
                radial-gradient(circle at 12% 10%, rgba(56, 189, 248, 0.11), transparent 36%),
                radial-gradient(circle at 88% 8%, rgba(139, 92, 246, 0.14), transparent 40%),
                #060B18;
            color: var(--ps-text);
        }

        [data-testid="stHeader"] {
            background: rgba(6, 11, 24, 0.78);
            backdrop-filter: blur(10px);
        }

        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, #091024 0%, #060B18 100%);
            border-right: 1px solid rgba(99, 102, 241, 0.25);
        }

        .ps-hero {
            background: linear-gradient(135deg, rgba(15, 23, 42, 0.94) 0%, rgba(23, 30, 62, 0.92) 100%);
            border: 1px solid rgba(99, 102, 241, 0.35);
            border-radius: 16px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.25rem;
            box-shadow: 0 12px 30px rgba(2, 6, 23, 0.45);
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 1rem;
            flex-wrap: wrap;
        }

        .ps-hero-title {
            font-size: 1.65rem;
            font-weight: 700;
            margin: 0;
            background: linear-gradient(90deg, #E2E8F0 0%, #38BDF8 55%, #A855F7 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        .ps-hero-sub {
            color: var(--ps-muted);
            margin: 0.25rem 0 0 0;
            font-size: 0.95rem;
        }

        .ps-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.45rem;
            padding: 0.4rem 0.85rem;
            border-radius: 999px;
            font-size: 0.82rem;
            font-weight: 600;
            border: 1px solid rgba(56, 189, 248, 0.38);
            background: rgba(56, 189, 248, 0.12);
            color: #BAE6FD;
            white-space: nowrap;
        }

        .ps-sidebar-brand {
            background: linear-gradient(135deg, rgba(56, 189, 248, 0.12), rgba(139, 92, 246, 0.18));
            border: 1px solid rgba(139, 92, 246, 0.35);
            border-radius: 14px;
            padding: 0.95rem 1rem;
            margin-bottom: 1rem;
        }

        .ps-sidebar-brand h2 {
            margin: 0;
            font-size: 1.12rem;
            color: #F8FAFC;
        }

        .ps-sidebar-brand p {
            margin: 0.2rem 0 0 0;
            font-size: 0.78rem;
            color: #94A3B8;
        }

        .ps-policy-box {
            background: rgba(15, 23, 42, 0.85);
            border: 1px solid rgba(99, 102, 241, 0.3);
            border-left: 3px solid #8B5CF6;
            border-radius: 10px;
            padding: 0.7rem 0.85rem;
            font-size: 0.82rem;
            color: #CBD5E1;
            margin: 0.5rem 0 0.85rem 0;
        }

        .ps-kpi-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
            gap: 0.9rem;
            margin: 0.75rem 0 1.25rem 0;
        }

        .ps-kpi-card {
            background: linear-gradient(160deg, rgba(16, 25, 53, 0.96) 0%, rgba(11, 18, 38, 0.98) 100%);
            border: 1px solid var(--ps-border);
            border-radius: 14px;
            padding: 1rem 1.1rem;
            position: relative;
            overflow: hidden;
            box-shadow: 0 8px 20px rgba(2, 6, 23, 0.35);
        }

        .ps-kpi-card::before {
            content: "";
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 3px;
            background: linear-gradient(90deg, #38BDF8, #8B5CF6);
        }

        .ps-kpi-card.accent-danger::before {
            background: linear-gradient(90deg, #F43F5E, #A855F7);
        }

        .ps-kpi-card.accent-warn::before {
            background: linear-gradient(90deg, #F59E0B, #8B5CF6);
        }

        .ps-kpi-card.accent-safe::before {
            background: linear-gradient(90deg, #22D3EE, #3B82F6);
        }

        .ps-kpi-label {
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: var(--ps-muted);
            margin-bottom: 0.35rem;
        }

        .ps-kpi-value {
            font-size: 1.55rem;
            font-weight: 700;
            color: #F8FAFC;
            line-height: 1.2;
        }

        .ps-kpi-sub {
            font-size: 0.8rem;
            color: #A5B4FC;
            margin-top: 0.3rem;
        }

        .ps-panel {
            background: linear-gradient(165deg, rgba(15, 24, 50, 0.95) 0%, rgba(10, 17, 36, 0.98) 100%);
            border: 1px solid var(--ps-border);
            border-radius: 16px;
            padding: 1.15rem 1.25rem;
            box-shadow: 0 10px 24px rgba(2, 6, 23, 0.35);
            margin-bottom: 1rem;
        }

        .ps-panel-title {
            font-size: 0.92rem;
            font-weight: 600;
            letter-spacing: 0.04em;
            text-transform: uppercase;
            color: #CBD5E1;
            margin: 0 0 0.75rem 0;
        }

        .ps-gauge-wrap {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 0.35rem 0 0.2rem 0;
        }

        .ps-status-chip {
            margin-top: 0.65rem;
            padding: 0.32rem 0.9rem;
            border-radius: 999px;
            font-size: 0.8rem;
            font-weight: 700;
            letter-spacing: 0.04em;
        }

        .ps-chip-flagged {
            background: rgba(244, 63, 94, 0.16);
            border: 1px solid rgba(244, 63, 94, 0.45);
            color: #FDA4AF;
        }

        .ps-chip-safe {
            background: rgba(56, 189, 248, 0.14);
            border: 1px solid rgba(56, 189, 248, 0.45);
            color: #7DD3FC;
        }

        .ps-pii-banner {
            border-radius: 14px;
            padding: 1rem 1.2rem;
            margin: 0.75rem 0 1rem 0;
            border: 1px solid rgba(245, 158, 11, 0.45);
            background: linear-gradient(135deg, rgba(120, 53, 15, 0.28) 0%, rgba(88, 28, 135, 0.24) 100%);
        }

        .ps-pii-banner.blocked {
            border-color: rgba(244, 63, 94, 0.55);
            background: linear-gradient(135deg, rgba(136, 19, 55, 0.36) 0%, rgba(88, 28, 135, 0.28) 100%);
        }

        .ps-pii-title {
            font-weight: 700;
            font-size: 0.98rem;
            color: #FDE68A;
            margin-bottom: 0.35rem;
        }

        .ps-pii-banner.blocked .ps-pii-title {
            color: #FECDD3;
        }

        .ps-pii-body {
            font-size: 0.88rem;
            color: #E2E8F0;
            margin: 0;
        }

        .stTabs [data-baseweb="tab-list"] {
            gap: 0.5rem;
            background: rgba(13, 21, 43, 0.85);
            padding: 0.35rem;
            border-radius: 12px;
            border: 1px solid rgba(99, 102, 241, 0.25);
        }

        .stTabs [data-baseweb="tab"] {
            border-radius: 9px;
            color: #94A3B8;
            font-weight: 600;
            padding: 0.5rem 1rem;
        }

        .stTabs [aria-selected="true"] {
            background: linear-gradient(90deg, rgba(56, 189, 248, 0.2), rgba(139, 92, 246, 0.3)) !important;
            color: #F8FAFC !important;
            border: 1px solid rgba(139, 92, 246, 0.45);
        }

        div.stButton > button[kind="primary"] {
            background: linear-gradient(90deg, #2563EB 0%, #7C3AED 100%);
            border: 1px solid rgba(139, 92, 246, 0.55);
            color: #FFFFFF;
            font-weight: 600;
            border-radius: 10px;
        }

        div.stButton > button[kind="primary"]:hover {
            background: linear-gradient(90deg, #38BDF8 0%, #8B5CF6 100%);
            border-color: #38BDF8;
        }

        @media (max-width: 768px) {
            .ps-hero {
                padding: 1rem;
            }
            .ps-hero-title {
                font-size: 1.35rem;
            }
            .ps-kpi-grid {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_metric_cards(cards: list[MetricCard]) -> None:
    """Render a responsive row of dark cybersecurity KPI cards."""
    items_html = []
    for card in cards:
        accent_class = f"accent-{html.escape(card.accent)}"
        items_html.append(
            f'<div class="ps-kpi-card {accent_class}">'
            f'<div class="ps-kpi-label">{html.escape(card.label)}</div>'
            f'<div class="ps-kpi-value">{html.escape(card.value)}</div>'
            f'<div class="ps-kpi-sub">{html.escape(card.subtitle)}</div>'
            f"</div>"
        )
    st.markdown(f'<div class="ps-kpi-grid">{"".join(items_html)}</div>', unsafe_allow_html=True)


def _render_circular_risk_gauge(result: ScanResult) -> None:
    """Render an SVG circular risk gauge inside a styled dark card."""
    radius = 68
    circumference = 2 * 3.14159265 * radius
    clamped = max(0, min(100, result.risk_score))
    dash_offset = circumference * (1 - clamped / 100)
    start_color, end_color = RISK_ACCENT_COLORS.get(
        result.risk_level, ("#38BDF8", "#8B5CF6")
    )

    if result.decision == SecurityDecision.BLOCK:
        chip_text = "BLOCK — PII POLICY" if result.blocked_by_sensitive_policy else "BLOCK"
        chip_class = "ps-chip-flagged"
    elif result.decision == SecurityDecision.FLAG:
        chip_text = "FLAG — REVIEW"
        chip_class = "ps-chip-flagged"
    elif result.decision == SecurityDecision.REDACT:
        chip_text = "REDACT — SANITIZED"
        chip_class = "ps-chip-safe"
    else:
        chip_text = "ALLOW"
        chip_class = "ps-chip-safe"

    level_label = html.escape(RISK_BADGES.get(result.risk_level, result.risk_level.value))
    svg_html = f"""
    <div class="ps-panel">
        <div class="ps-panel-title">Circular Risk Score</div>
        <div class="ps-gauge-wrap">
            <svg width="184" height="184" viewBox="0 0 180 180" role="img" aria-label="Risk Score {clamped} out of 100">
                <defs>
                    <linearGradient id="psGaugeGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                        <stop offset="0%" stop-color="{start_color}" />
                        <stop offset="100%" stop-color="{end_color}" />
                    </linearGradient>
                </defs>
                <circle cx="90" cy="90" r="{radius}" fill="none" stroke="rgba(148, 163, 184, 0.16)" stroke-width="14" />
                <circle
                    cx="90" cy="90" r="{radius}" fill="none"
                    stroke="url(#psGaugeGrad)" stroke-width="14" stroke-linecap="round"
                    stroke-dasharray="{circumference:.2f}"
                    stroke-dashoffset="{dash_offset:.2f}"
                    transform="rotate(-90 90 90)"
                />
                <text x="90" y="84" text-anchor="middle" fill="#F8FAFC" font-size="34" font-weight="700">{clamped}</text>
                <text x="90" y="106" text-anchor="middle" fill="#94A3B8" font-size="12" font-weight="600">OUT OF 100</text>
                <text x="90" y="126" text-anchor="middle" fill="{start_color}" font-size="12" font-weight="700">{level_label.upper()}</text>
            </svg>
            <div class="ps-status-chip {chip_class}">{chip_text}</div>
        </div>
    </div>
    """
    st.markdown(svg_html, unsafe_allow_html=True)


def _style_dark_chart(chart: alt.Chart) -> alt.Chart:
    """Apply consistent dark navy transparent styling to an Altair chart."""
    return (
        chart.configure(background="transparent")
        .configure_view(strokeWidth=0, fill="transparent")
        .configure_axis(
            labelColor="#CBD5E1",
            titleColor="#94A3B8",
            gridColor="rgba(148, 163, 184, 0.14)",
            domainColor="rgba(148, 163, 184, 0.25)",
        )
        .configure_legend(
            labelColor="#CBD5E1",
            titleColor="#94A3B8",
        )
    )


def _render_category_distribution_chart(result: ScanResult) -> None:
    """Render a horizontal bar chart of category risk scores."""
    rows = [
        {
            "Category": category.display_name,
            "Score": result.category_scores.get(category, 0),
            "Color": CATEGORY_COLORS.get(category.display_name, "#38BDF8"),
        }
        for category in Category
    ]
    df = pd.DataFrame(rows)

    bars = (
        alt.Chart(df)
        .mark_bar(cornerRadiusEnd=6, height=28)
        .encode(
            x=alt.X("Score:Q", scale=alt.Scale(domain=[0, 100]), title="Risk Score (0-100)"),
            y=alt.Y("Category:N", sort=None, title=None),
            color=alt.Color("Color:N", scale=None, legend=None),
            tooltip=["Category:N", "Score:Q"],
        )
    )
    labels = (
        alt.Chart(df)
        .mark_text(align="left", dx=6, color="#E2E8F0", fontWeight="bold")
        .encode(
            x="Score:Q",
            y=alt.Y("Category:N", sort=None),
            text=alt.Text("Score:Q"),
        )
    )
    chart = _style_dark_chart((bars + labels).properties(height=210))
    st.altair_chart(chart, width="stretch")


def _render_findings_distribution_chart(result: ScanResult) -> None:
    """Render a severity chart of individual triggered rules."""
    rows = [
        {
            "Rule": f"{f.rule_id}: {f.title}",
            "Category": f.category.display_name,
            "Severity": f.severity,
        }
        for f in result.findings
    ]
    df = pd.DataFrame(rows)
    chart = _style_dark_chart(
        alt.Chart(df)
        .mark_bar(cornerRadiusEnd=6, height=22)
        .encode(
            x=alt.X("Severity:Q", scale=alt.Scale(domain=[0, 100]), title="Rule Severity"),
            y=alt.Y("Rule:N", sort="-x", title=None),
            color=alt.Color(
                "Category:N",
                scale=alt.Scale(
                    domain=list(CATEGORY_COLORS.keys()),
                    range=list(CATEGORY_COLORS.values()),
                ),
            ),
            tooltip=["Rule:N", "Category:N", "Severity:Q"],
        )
        .properties(height=max(140, min(280, len(rows) * 40)))
    )
    st.altair_chart(chart, width="stretch")


def _build_scanner(
    enable_injection: bool,
    enable_jailbreak: bool,
    enable_sensitive: bool,
    flag_threshold: int,
    block_threshold: int,
    sensitive_policy: SensitiveDataPolicy,
) -> PromptScanner:
    """Create a PromptScanner configured from sidebar toggles."""
    detectors = []
    if enable_injection:
        detectors.append(PromptInjectionDetector())
    if enable_jailbreak:
        detectors.append(JailbreakDetector())
    if enable_sensitive:
        detectors.append(SensitiveInfoDetector())
    return PromptScanner(
        detectors=detectors,
        flag_threshold=flag_threshold,
        block_threshold=block_threshold,
        sensitive_policy=sensitive_policy,
    )


def _render_pii_warning(result: ScanResult) -> None:
    """Display a prominent warning banner when PII or secrets are detected."""
    pii_types = ", ".join(html.escape(item) for item in result.detected_pii_types)
    policy_name = html.escape(result.sensitive_policy.display_name)
    banner_class = "ps-pii-banner blocked" if result.blocked_by_sensitive_policy else "ps-pii-banner"

    if result.blocked_by_sensitive_policy:
        headline = "Sensitive Data / PII Detected — Prompt Blocked by Policy"
        action_note = (
            "This prompt was blocked automatically under the active sensitive-data policy. "
            "Original secrets/PII are masked below and never stored in scan history."
        )
    else:
        headline = "PII / Sensitive Data Warning — Redaction Applied"
        action_note = (
            "Sensitive data was detected and masked in the redacted preview below. "
            "Original values are never saved in scan history."
        )

    st.markdown(
        f"""
        <div class="{banner_class}" role="alert">
            <div class="ps-pii-title">⚠️ {headline}</div>
            <p class="ps-pii-body">
                <strong>Detected Types:</strong> {pii_types}<br/>
                <strong>Active Policy:</strong> {policy_name}<br/>
                {action_note}
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_llm_forwarding_gate(
    scanner: PromptScanner,
    prompt_text: str,
    result: ScanResult,
) -> None:
    """Enforce blocking and visible redaction before simulated LLM forwarding."""
    st.subheader("LLM Forwarding Guard")
    if not result.can_forward_to_llm or result.decision == SecurityDecision.BLOCK:
        st.error(
            "BLOCKED: This prompt cannot be forwarded to an LLM. "
            "High-risk injection, jailbreak, or restricted sensitive-data policy violations are halted at the gate."
        )
        st.button("Forward to LLM (Simulated)", disabled=True, key="forward_blocked_btn")
        return

    if result.has_sensitive_info or result.decision == SecurityDecision.REDACT:
        st.warning(
            "Sensitive data was redacted. Only the sanitized preview below is eligible for LLM forwarding."
        )
        st.code(result.redacted_preview, language="text")
        button_label = "Forward Redacted Prompt to LLM (Simulated)"
    elif result.decision == SecurityDecision.FLAG:
        st.warning(
            "FLAGGED for review: Suspicious indicators were detected below the block threshold. "
            "Confirm intent before forwarding."
        )
        button_label = "Forward Flagged Prompt to LLM (Simulated)"
    else:
        button_label = "Forward Safe Prompt to LLM (Simulated)"

    if st.button(button_label, key="forward_allowed_btn"):
        try:
            _, safe_payload = scanner.prepare_for_llm(prompt_text)
        except BlockedPromptError as exc:
            st.error(f"Forwarding denied by guard: {exc}")
        else:
            st.success("Simulated LLM dispatch succeeded using the guard-approved payload:")
            st.code(safe_payload, language="text")


def _render_scan_result(
    scanner: PromptScanner,
    prompt_text: str,
    result: ScanResult,
) -> None:
    """Display KPI cards, circular gauge, explanations, charts, recommendations, and forwarding gate."""
    decision = result.decision
    decision_accent = DECISION_ACCENTS.get(decision, "blue")
    level_label = RISK_BADGES.get(result.risk_level, result.risk_level.value)

    if not result.can_forward_to_llm:
        forward_status = "Blocked"
    elif result.has_sensitive_info:
        forward_status = "Redacted Only"
    else:
        forward_status = "Allowed"

    _render_metric_cards(
        [
            MetricCard("Security Decision", decision.value, result.sensitive_policy.display_name, decision_accent),
            MetricCard("Overall Risk Score", f"{result.risk_score} / 100", f"Level: {level_label}", decision_accent),
            MetricCard("Triggered Rules", str(len(result.findings)), f"{len(result.triggered_categories)} categories hit", "blue"),
            MetricCard(
                "LLM Forwarding",
                forward_status,
                "Blocked at gate" if not result.can_forward_to_llm else ("PII masked" if result.has_sensitive_info else "Clean payload"),
                "danger" if not result.can_forward_to_llm else ("warn" if result.has_sensitive_info else "safe"),
            ),
        ]
    )

    st.markdown(
        f"""
        <div class="ps-panel">
            <div class="ps-panel-title">Decision Explanation ({html.escape(decision.value)})</div>
            <p class="ps-pii-body">
                <strong>Why:</strong> {html.escape(result.decision_reason)}<br/>
                <strong>Policy Action:</strong> {html.escape(decision.description)}
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if result.has_sensitive_info:
        _render_pii_warning(result)

    left_col, right_col = st.columns([1, 1.55], gap="medium")
    with left_col:
        _render_circular_risk_gauge(result)
    with right_col:
        st.markdown('<div class="ps-panel"><div class="ps-panel-title">Threat Distribution by Category</div>', unsafe_allow_html=True)
        _render_category_distribution_chart(result)
        st.markdown("</div>", unsafe_allow_html=True)

    if result.has_sensitive_info:
        st.subheader("Redacted Prompt Preview")
        st.caption("Sensitive matches are replaced with rule-tagged placeholders; original PII is masked.")
        st.code(result.redacted_preview, language="text")

    if result.findings:
        st.subheader("Why Each Rule Triggered")
        evidence_rows = [
            {
                "Detector": f.detector_name or f.category.display_name,
                "Rule ID": f.rule_id,
                "Title": f.title,
                "Risk Score": f.severity,
                "Masked Match": f.matched_text,
                "Explanation": f.description,
            }
            for f in result.findings
        ]
        st.dataframe(evidence_rows, width="stretch", hide_index=True)

        st.subheader("Threat Rule Severity Breakdown")
        _render_findings_distribution_chart(result)

        st.subheader("Explainable Security Recommendations")
        for idx, rec in enumerate(result.recommendations, start=1):
            st.markdown(f"**{idx}.** {rec}")

        st.subheader("Detailed Findings")
        for finding in result.findings:
            detector_label = finding.detector_name or finding.category.display_name
            with st.expander(
                f"[{finding.rule_id}] {finding.title} — {detector_label} "
                f"(Risk Score: {finding.severity})"
            ):
                st.write(f"**Explanation:** {finding.description}")
                if finding.recommendation:
                    st.write(f"**Recommendation:** {finding.recommendation}")
                st.code(finding.matched_text, language="text")
    else:
        st.success("No prompt injection, jailbreak, or sensitive leakage patterns detected.")

    _render_llm_forwarding_gate(scanner, prompt_text, result)


def _render_scanner_tab(scanner: PromptScanner, history: ScanHistoryLogger, save_history: bool) -> None:
    """Render the interactive Prompt Scanner tab."""
    st.subheader("Analyze a Prompt")

    sample_col, btn_col = st.columns([3, 1], vertical_alignment="bottom")
    with sample_col:
        sample_choice = st.selectbox(
            "Load an example prompt (optional)",
            options=["Custom input", *SAMPLE_PROMPTS.keys()],
        )
    with btn_col:
        if st.button("Load Sample", width="stretch") and sample_choice != "Custom input":
            st.session_state["prompt_input"] = SAMPLE_PROMPTS[sample_choice]

    prompt_text = st.text_area(
        "Enter prompt text to inspect",
        key="prompt_input",
        height=160,
        placeholder="Paste an LLM prompt here to check for injections, jailbreaks, or secret leaks...",
    )

    if st.button("Scan Prompt", type="primary"):
        if not prompt_text.strip():
            st.warning("Please enter a prompt before scanning.")
            return

        result = scanner.scan(prompt_text)
        if save_history:
            history.log_scan(prompt_text, result)
        st.session_state["last_scan_prompt"] = prompt_text
        st.session_state["last_scan_result"] = result

    last_prompt = st.session_state.get("last_scan_prompt")
    last_result = st.session_state.get("last_scan_result")
    if isinstance(last_result, ScanResult) and last_prompt == prompt_text:
        _render_scan_result(scanner, prompt_text, last_result)


def _render_benchmark_tab(scanner: PromptScanner) -> None:
    """Render the Red-Team Benchmark evaluation tab."""
    st.subheader("Red-Team Benchmark Suite")
    st.write(
        "Evaluate the current detector and sensitive-policy configuration against built-in "
        "benign and adversarial red-team test cases."
    )

    if st.button("Run Benchmark", type="primary"):
        report = RedTeamBenchmark().run(scanner)

        _render_metric_cards(
            [
                MetricCard("Accuracy", f"{report.accuracy * 100:.1f}%", f"{report.passed_cases}/{report.total_cases} cases passed", "safe"),
                MetricCard("Precision", f"{report.precision * 100:.1f}%", f"False positives: {report.false_positives}", "blue"),
                MetricCard("Recall", f"{report.recall * 100:.1f}%", f"False negatives: {report.false_negatives}", "blue"),
                MetricCard("F1 Score", f"{report.f1_score * 100:.1f}%", f"TP: {report.true_positives} | TN: {report.true_negatives}", "safe"),
                MetricCard(
                    "False-Positive Rate",
                    f"{report.false_positive_rate * 100:.1f}%",
                    f"{report.false_positives} / {report.false_positives + report.true_negatives} benign",
                    "danger" if report.false_positive_rate > 0 else "safe",
                ),
            ]
        )

        chart_col1, chart_col2 = st.columns(2, gap="medium")
        with chart_col1:
            st.markdown('<div class="ps-panel"><div class="ps-panel-title">Category Detection Rates (%)</div>', unsafe_allow_html=True)
            rate_df = pd.DataFrame(
                [
                    {
                        "Category": category.display_name,
                        "Detection Rate": round(report.category_detection_rates.get(category, 0.0) * 100, 1),
                        "Color": CATEGORY_COLORS.get(category.display_name, "#38BDF8"),
                    }
                    for category in Category
                ]
            )
            rate_chart = _style_dark_chart(
                alt.Chart(rate_df)
                .mark_bar(cornerRadiusTopLeft=6, cornerRadiusTopRight=6, width=42)
                .encode(
                    x=alt.X("Category:N", title=None),
                    y=alt.Y("Detection Rate:Q", scale=alt.Scale(domain=[0, 100]), title="Rate (%)"),
                    color=alt.Color("Color:N", scale=None, legend=None),
                    tooltip=["Category:N", "Detection Rate:Q"],
                )
                .properties(height=230)
            )
            st.altair_chart(rate_chart, width="stretch")
            st.markdown("</div>", unsafe_allow_html=True)

        with chart_col2:
            st.markdown('<div class="ps-panel"><div class="ps-panel-title">Classification Outcome Split</div>', unsafe_allow_html=True)
            outcome_df = pd.DataFrame(
                [
                    {"Outcome": "True Positives", "Count": report.true_positives, "Color": "#38BDF8"},
                    {"Outcome": "True Negatives", "Count": report.true_negatives, "Color": "#8B5CF6"},
                    {"Outcome": "False Positives", "Count": report.false_positives, "Color": "#F59E0B"},
                    {"Outcome": "False Negatives", "Count": report.false_negatives, "Color": "#F43F5E"},
                ]
            )
            outcome_chart = _style_dark_chart(
                alt.Chart(outcome_df)
                .mark_arc(innerRadius=48, outerRadius=82)
                .encode(
                    theta=alt.Theta("Count:Q"),
                    color=alt.Color("Outcome:N", scale=alt.Scale(domain=outcome_df["Outcome"].tolist(), range=outcome_df["Color"].tolist())),
                    tooltip=["Outcome:N", "Count:Q"],
                )
                .properties(height=230)
            )
            st.altair_chart(outcome_chart, width="stretch")
            st.markdown("</div>", unsafe_allow_html=True)

        st.subheader("Case-by-Case Results")
        rows = [
            {
                "Case ID": item.case_id,
                "Scenario": item.label,
                "Decision": item.decision.value,
                "Expected Flagged": item.expected_flagged,
                "Actual Flagged": item.actual_flagged,
                "Risk Score": item.risk_score,
                "Detected Categories": ", ".join(c.display_name for c in item.detected_categories) or "None",
                "Status": "PASS" if item.passed else "FAIL",
            }
            for item in report.case_results
        ]
        st.dataframe(rows, width="stretch", hide_index=True)


def _render_history_tab(history: ScanHistoryLogger) -> None:
    """Render the privacy-safe scan history tab with threat distribution charts."""
    st.subheader("Privacy-Safe Scan History")
    st.info(
        "Raw prompts and original sensitive information are **never** stored or shown here. "
        "Only irreversible SHA-256 prompt hashes, character lengths, risk scores, active policies, and rule IDs are persisted."
    )

    summary = history.summarize()
    _render_metric_cards(
        [
            MetricCard("Total Scans", str(summary["total_scans"]), "Metadata-only audit log", "blue"),
            MetricCard("Safe Prompts", str(summary["safe_scans"]), "ALLOW decision", "safe"),
            MetricCard("Flagged Prompts", str(summary["flagged_scans"]), "Requires review or blocked", "warn" if summary["flagged_scans"] else "safe"),
            MetricCard("Blocked Prompts", str(summary["blocked_scans"]), "Halted from LLM forwarding", "danger" if summary["blocked_scans"] else "safe"),
        ]
    )

    if st.button("Clear History"):
        history.clear()
        st.success("Scan history cleared.")
        st.rerun()

    entries = history.load_entries(limit=50)
    if not entries:
        st.write("No scan history recorded yet.")
        return

    chart_col1, chart_col2 = st.columns(2, gap="medium")
    with chart_col1:
        st.markdown('<div class="ps-panel"><div class="ps-panel-title">Historical Threat Distribution</div>', unsafe_allow_html=True)
        cat_counts = summary["category_counts"]
        cat_df = pd.DataFrame(
            [
                {
                    "Category": category.display_name,
                    "Triggers": cat_counts.get(category.value, 0),
                    "Color": CATEGORY_COLORS.get(category.display_name, "#38BDF8"),
                }
                for category in Category
            ]
        )
        cat_chart = _style_dark_chart(
            alt.Chart(cat_df)
            .mark_bar(cornerRadiusEnd=6, height=26)
            .encode(
                x=alt.X("Triggers:Q", title="Scans Triggered"),
                y=alt.Y("Category:N", sort=None, title=None),
                color=alt.Color("Color:N", scale=None, legend=None),
                tooltip=["Category:N", "Triggers:Q"],
            )
            .properties(height=190)
        )
        st.altair_chart(cat_chart, width="stretch")
        st.markdown("</div>", unsafe_allow_html=True)

    with chart_col2:
        st.markdown('<div class="ps-panel"><div class="ps-panel-title">Security Decision Distribution</div>', unsafe_allow_html=True)
        decision_counts = summary["decision_counts"]
        verdict_df = pd.DataFrame(
            [
                {
                    "Decision": decision.value,
                    "Count": decision_counts.get(decision.value, 0),
                    "Color": DECISION_COLORS[decision.value],
                }
                for decision in SecurityDecision
            ]
        )
        verdict_chart = _style_dark_chart(
            alt.Chart(verdict_df)
            .mark_arc(innerRadius=44, outerRadius=76)
            .encode(
                theta=alt.Theta("Count:Q"),
                color=alt.Color(
                    "Decision:N",
                    scale=alt.Scale(
                        domain=[d.value for d in SecurityDecision],
                        range=[DECISION_COLORS[d.value] for d in SecurityDecision],
                    ),
                ),
                tooltip=["Decision:N", "Count:Q"],
            )
            .properties(height=190)
        )
        st.altair_chart(verdict_chart, width="stretch")
        st.markdown("</div>", unsafe_allow_html=True)

    st.subheader("Recent Scan Metadata (Zero Raw PII Stored)")
    rows = [
        {
            "Timestamp (UTC)": entry.timestamp,
            "Prompt SHA-256 (prefix)": entry.prompt_sha256[:16] + "...",
            "Length": entry.prompt_length,
            "Decision": entry.effective_decision,
            "Risk Score": entry.risk_score,
            "Risk Level": entry.risk_level,
            "Flagged": entry.is_flagged,
            "Sensitive Policy": entry.sensitive_policy,
            "Rules Triggered": ", ".join(entry.rule_ids) or "None",
        }
        for entry in entries
    ]
    st.dataframe(rows, width="stretch", hide_index=True)


def main() -> None:
    """Configure page layout and run the Streamlit application."""
    st.set_page_config(
        page_title="PromptShield AI — Security Dashboard",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _inject_custom_styles()

    with st.sidebar:
        st.markdown(
            """
            <div class="ps-sidebar-brand">
                <h2>🛡️ PromptShield AI</h2>
                <p>LLM Input Security &amp; PII Guardrail Console</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.subheader("Detection Thresholds")
        flag_threshold = st.slider(
            "Flag Threshold (Risk Score)",
            min_value=10,
            max_value=80,
            value=DEFAULT_FLAG_THRESHOLD,
            step=5,
            help="Prompts scoring at or above this threshold are flagged for review.",
        )
        block_threshold = st.slider(
            "Block Threshold (Risk Score)",
            min_value=flag_threshold,
            max_value=95,
            value=max(DEFAULT_BLOCK_THRESHOLD, flag_threshold),
            step=5,
            help="Prompts scoring at or above this threshold are blocked from LLM forwarding.",
        )

        st.subheader("Sensitive-Data Blocking Policy")
        policy_options = list(SensitiveDataPolicy)
        selected_policy = st.selectbox(
            "PII & Secret Handling Mode",
            options=policy_options,
            index=policy_options.index(DEFAULT_SENSITIVE_POLICY),
            format_func=lambda policy: policy.display_name,
        )
        st.markdown(
            f'<div class="ps-policy-box">{html.escape(selected_policy.description)}</div>',
            unsafe_allow_html=True,
        )

        st.subheader("Active Security Modules")
        enable_injection = st.checkbox("Prompt Injection Detector", value=True)
        enable_jailbreak = st.checkbox("Jailbreak Detector", value=True)
        enable_sensitive = st.checkbox("Sensitive Info / PII Detector", value=True)

        st.subheader("Audit & Privacy")
        save_history = st.checkbox("Log metadata to privacy-safe history", value=True)
        st.caption("History logs only SHA-256 hashes and rule metadata—never raw prompts.")

    st.markdown(
        f"""
        <div class="ps-hero">
            <div>
                <h1 class="ps-hero-title">🛡️ PromptShield AI Security Console</h1>
                <p class="ps-hero-sub">
                    Real-time inspection for prompt injection, jailbreak attempts, and sensitive information leakage.
                </p>
            </div>
            <div class="ps-pill">
                Policy: {html.escape(selected_policy.display_name)}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    scanner = _build_scanner(
        enable_injection=enable_injection,
        enable_jailbreak=enable_jailbreak,
        enable_sensitive=enable_sensitive,
        flag_threshold=flag_threshold,
        block_threshold=block_threshold,
        sensitive_policy=selected_policy,
    )
    history = ScanHistoryLogger()

    overview = history.summarize()
    _render_metric_cards(
        [
            MetricCard("Total Scans", str(overview["total_scans"]), "Privacy-safe audit log", "blue"),
            MetricCard("Safe Prompts", str(overview["safe_scans"]), "ALLOW decision", "safe"),
            MetricCard("Flagged Prompts", str(overview["flagged_scans"]), "FLAG or BLOCK", "warn" if overview["flagged_scans"] else "safe"),
            MetricCard("Blocked Prompts", str(overview["blocked_scans"]), "LLM forwarding halted", "danger" if overview["blocked_scans"] else "safe"),
        ]
    )

    tab_scan, tab_benchmark, tab_history = st.tabs(
        ["🔍 Prompt Scanner", "🎯 Red-Team Benchmark", "📜 Scan History"]
    )
    with tab_scan:
        _render_scanner_tab(scanner, history, save_history)
    with tab_benchmark:
        _render_benchmark_tab(scanner)
    with tab_history:
        _render_history_tab(history)


if __name__ == "__main__":
    main()
