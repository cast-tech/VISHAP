from __future__ import annotations

from pathlib import Path

import streamlit as st

from schema.models import Finding

_QUERIES_DIR = Path("queries")

def render_detail(finding: Finding, project_path: str) -> None:
    st.subheader(f"{finding.cwe_id} - {finding.bug_class}")
    st.write(f"**Language:** {finding.language}  |  **Sink:** `{finding.sink_file}:{finding.sink_line}`")

    with st.expander(f"CPGQL query used: {finding.query_name}"):
        query_path = _QUERIES_DIR / finding.query_name
        if query_path.exists():
            st.code(query_path.read_text(encoding="utf-8"), language="scala")
        else:
            st.warning(f"Query file not found: {query_path}")

    st.markdown("**Triage**")
    st.write(f"Status: `{finding.triage_status.value}`")
    if finding.triage_explanation:
        st.write(finding.triage_explanation)

    st.markdown("**Claude second tier**")
    if finding.second_tier_status is not None:
        st.write(f"Status: `{finding.second_tier_status.value}`")
        if finding.second_tier_explanation:
            st.write(finding.second_tier_explanation)
        st.caption(f"model: {finding.second_tier_model}")
    else:
        st.write("Not reviewed by Claude. Use the sidebar's Claude second tier section.")

    st.markdown("**Taint flow**")
    for i, step in enumerate(finding.taint_flow, start=1):
        st.text(f"{i}. {step.file}:{step.line_start} in {step.method}()")
        st.code(step.code_snippet, language=finding.language if finding.language != "python" else "python")

    st.markdown("**Feasibility**")
    st.write(f"Status: `{finding.feasibility_status.value}`")

    ev = finding.feasibility_evidence
    if ev is not None:
        if ev.kind == "poc":
            st.write(f"Reproduced: **{ev.reproduced}**")
            with st.expander("PoC code"):
                st.code(ev.poc_code, language="python")
            with st.expander("PoC output"):
                st.text(ev.stdout or "(no stdout)")
                if ev.stderr:
                    st.text(ev.stderr)

    st.markdown("**Suggested fix**")
    if finding.suggested_fix is not None:
        st.code(finding.suggested_fix.diff, language="diff")
        st.write(finding.suggested_fix.explanation)
        st.caption(f"model: {finding.suggested_fix.model_name}")
    else:
        st.write("No fix generated for this finding.")
