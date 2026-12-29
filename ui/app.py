from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st

from config.loader import load_cwe_registry, load_settings
from engine.joern_client import JoernServerClient
from orchestrator.pipeline import run_pipeline
from orchestrator.second_tier import (
    DEFAULT_MODEL, EFFORTS, KEY_FILE, MODELS, SecondTierAuthError, SecondTierConfig,
    claude_review, load_saved_key, save_key,
)
from schema.models import TriageStatus
from schema.storage import load_findings, save_findings
from ui.views.detail_view import render_detail
from ui.views.path_picker import render_project_picker
from ui.views.results_view import render_results_table

st.set_page_config(page_title="VISHAP - vulnerability discovery", layout="wide")
st.title("VISHAP: local vulnerability discovery & fix suggestion")

settings = load_settings()
registry = load_cwe_registry()

with st.sidebar:
    st.header("Analysis")
    project_path = render_project_picker("testdata/c/cwe121_stack_overflow")

    cwe_labels = {
        cwe_id: f"{cwe_id} ({entry['language']}): {entry['label']}" for cwe_id, entry in registry.items()
    }
    selected_cwes = st.multiselect(
        "CWE checks to run",
        options=list(registry.keys()),
        format_func=lambda cid: cwe_labels[cid],
        default=list(registry.keys())[:1],
    )

    run_clicked = st.button("Run Analysis", type="primary", disabled=not project_path or not selected_cwes)
    st.caption(
        "Don't click Run Analysis for a project that's already being analyzed by a "
        "background script or another tab - a second concurrent run competes for "
        "the same joern-server/LLM and can trigger more crashes. Just leave this "
        "page open (with auto-refresh below) to watch it land in the table."
    )

    st.divider()
    st.header("Claude second tier")
    st.caption(
        "Optional. Sends each finding's triage prompt (including source snippets) to the "
        "Anthropic API for a second opinion. Requests are billed to the key's account."
    )
    st.session_state.setdefault("anthropic_key", load_saved_key())
    st.text_input(
        "Anthropic API key", key="anthropic_key", type="password",
        help=f"Read from ANTHROPIC_API_KEY or {KEY_FILE} when the UI starts. Kept only in this "
        "browser session unless you click Save key.",
    )
    api_key = st.session_state["anthropic_key"].strip()
    key_cols = st.columns(2)
    if key_cols[0].button("Save key", disabled=not api_key, help=f"Writes {KEY_FILE} (mode 600)."):
        st.toast(f"Key saved to {save_key(api_key)}")
    key_cols[1].button("Forget key", disabled=not api_key,
                       on_click=lambda: st.session_state.update(anthropic_key=""),
                       help="Clears the key from this session (a saved key file is left in place).")
    claude_model = st.selectbox(
        "Model", options=list(MODELS), index=list(MODELS).index(DEFAULT_MODEL),
        format_func=lambda m: f"{m}  (${MODELS[m][0]:.2f} / ${MODELS[m][1]:.2f} per M tokens)",
    )
    claude_effort = st.selectbox("Effort", options=EFFORTS, index=0)
    claude_in_run = st.checkbox(
        "Run Claude after local triage", value=False, disabled=not api_key,
        help="Reviews every finding the local triage did not drop. A finding Claude marks as a "
        "likely false positive skips the feasibility check and fix suggestion.",
    )
    claude_include_dropped = st.checkbox("Also review findings the local triage dropped", value=False)
    claude_redo = st.checkbox("Re-review findings Claude already reviewed", value=False)
    review_clicked = st.button("Review current findings with Claude", disabled=not api_key or not project_path)
    if not api_key:
        st.caption("Enter a key to enable Claude.")

    st.divider()
    auto_refresh = st.checkbox(
        "Auto-refresh results (10s)",
        value=False,
        help="Findings are saved to SQLite as soon as each one is triaged, so this "
        "picks up progress from any run targeting this project - including one "
        "started outside this UI - without you needing to reload the page.",
    )

    st.divider()
    client = JoernServerClient(
        host=settings["joern"]["server_host"],
        port=settings["joern"]["server_port"],
        query_timeout_sec=settings["joern"]["query_timeout_sec"],
    )
    if client.health_check():
        st.success("joern-server: reachable")
    else:
        st.error("joern-server: not reachable. Run scripts/start_joern_server.sh first.")

if run_clicked:
    if not Path(project_path).exists():
        st.error(f"Project path does not exist: {project_path}")
    else:
        with st.status(f"Running {', '.join(selected_cwes)} against {project_path}...", expanded=True) as status:
            try:
                tier2 = SecondTierConfig(api_key, claude_model, claude_effort) if (claude_in_run and api_key) else None
                run_pipeline(project_path, selected_cwes, progress_callback=status.write, second_tier=tier2)
                status.update(label="Analysis complete", state="complete")
            except SecondTierAuthError as e:
                status.update(label="Claude second tier failed", state="error")
                st.error(str(e))
            except Exception as e:
                status.update(label="Pipeline failed", state="error")
                st.error(f"Pipeline failed: {e}")
        st.rerun()

findings = load_findings(settings["storage"]["sqlite_path"], project_path=project_path) if project_path else []

if review_clicked:
    todo = [
        f for f in findings
        if (claude_include_dropped or f.triage_status != TriageStatus.dropped_false_positive)
        and (claude_redo or f.second_tier_status is None)
    ]
    if not todo:
        st.info("Nothing to send: every matching finding already has a Claude verdict.")
    else:
        with st.status(f"Claude ({claude_model}) is reviewing {len(todo)} finding(s)...", expanded=True) as status:
            try:
                db = settings["storage"]["sqlite_path"]
                res = claude_review(todo, api_key, claude_model, claude_effort, progress=status.write,
                                    on_done=lambda f: save_findings(db, [f]))
                for err in res.errors[:10]:
                    status.write(f"error: {err}")
                status.update(
                    label=f"Claude reviewed {res.reviewed} finding(s), {res.failed} failed, "
                    f"about ${res.cost_usd(claude_model):.4f}",
                    state="complete" if not res.failed else "error",
                )
            except SecondTierAuthError as e:
                status.update(label="Claude second tier failed", state="error")
                st.error(str(e))
        findings = load_findings(settings["storage"]["sqlite_path"], project_path=project_path)

selected = render_results_table(findings)
if selected is not None:
    st.divider()
    render_detail(selected, project_path)

if auto_refresh:
    time.sleep(10)
    st.rerun()
