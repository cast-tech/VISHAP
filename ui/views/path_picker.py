from __future__ import annotations

from pathlib import Path

import streamlit as st

def _select_path(path: str) -> None:
    st.session_state["project_path_input"] = path
    st.session_state["browse_dir"] = path if Path(path).is_dir() else str(Path(path).parent)

def _navigate(path: str) -> None:
    st.session_state["browse_dir"] = path

def render_project_picker(default_path: str) -> str:
    if "browse_dir" not in st.session_state:
        start = Path(default_path)
        st.session_state["browse_dir"] = str(start.resolve() if start.exists() else Path.cwd())
    st.session_state.setdefault("project_path_input", default_path)

    st.text_input("Project path", key="project_path_input")

    with st.expander("Browse for a directory or file"):
        current = Path(st.session_state["browse_dir"])
        st.caption(f"`{current}`")

        col1, col2 = st.columns([1, 2])
        col1.button("Up", on_click=_navigate, args=(str(current.parent),), disabled=current.parent == current)
        col2.button("Select this directory", type="primary", on_click=_select_path, args=(str(current),))

        try:
            entries = sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except PermissionError:
            entries = []
            st.warning("Permission denied for this directory.")

        for entry in entries:
            if entry.name.startswith("."):
                continue
            if entry.is_dir():
                st.button(f"\U0001f4c1 {entry.name}/", key=f"nav_{entry}", on_click=_navigate, args=(str(entry),))
            else:
                st.button(f"\U0001f4c4 {entry.name}", key=f"pick_{entry}", on_click=_select_path, args=(str(entry),))

    return st.session_state["project_path_input"]
