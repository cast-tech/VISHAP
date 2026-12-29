from __future__ import annotations

import streamlit as st

from schema.models import Finding, TriageStatus

def render_results_table(findings: list[Finding]) -> Finding | None:
    if not findings:
        st.info("No findings yet. Pick a project path and CWE checks, then click Run Analysis.")
        return None

    confirmed = sum(1 for f in findings if f.triage_status == TriageStatus.confirmed)
    needs_review = sum(1 for f in findings if f.triage_status == TriageStatus.needs_review)
    dropped = sum(1 for f in findings if f.triage_status == TriageStatus.dropped_false_positive)

    cols = st.columns(4)
    cols[0].metric("Total findings", len(findings))
    cols[1].metric("Confirmed", confirmed)
    cols[2].metric("Needs review", needs_review)
    cols[3].metric("Dropped (likely FP)", dropped)

    claude_seen = [f for f in findings if f.second_tier_status is not None]
    if claude_seen:
        ccols = st.columns(4)
        ccols[0].metric("Claude reviewed", len(claude_seen))
        for col, (label, st_) in zip(ccols[1:], [
            ("Claude: confirmed", TriageStatus.confirmed),
            ("Claude: needs review", TriageStatus.needs_review),
            ("Claude: likely FP", TriageStatus.dropped_false_positive),
        ]):
            col.metric(label, sum(1 for f in claude_seen if f.second_tier_status == st_))

    all_dropped = dropped == len(findings)
    show_dropped = st.checkbox("Show dropped (likely false positive) findings", value=all_dropped)
    hide_claude_fp = bool(claude_seen) and st.checkbox("Hide findings Claude marked as likely false positive", value=False)
    visible = [
        f for f in findings
        if (show_dropped or f.triage_status != TriageStatus.dropped_false_positive)
        and not (hide_claude_fp and f.second_tier_status == TriageStatus.dropped_false_positive)
    ]

    if not visible:
        st.info("All findings were triaged as likely false positives. Enable the checkbox above to see them.")
        return None

    st.caption(f"{len(visible)} finding(s) shown ({len(findings)} total)")

    labels = []
    for f in visible:
        labels.append(
            f"[{f.cwe_id}] {f.sink_file}:{f.sink_line}  "
            f"triage={f.triage_status.value}"
            + (f"  claude={f.second_tier_status.value}" if f.second_tier_status is not None else "")
            + f"  feasibility={f.feasibility_status.value}"
        )

    idx = st.radio("Findings", options=range(len(visible)), format_func=lambda i: labels[i], label_visibility="collapsed")
    return visible[idx] if idx is not None else None
