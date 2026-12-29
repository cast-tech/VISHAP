"""Exports every finding whose triage_status is "confirmed" for a given project
from the sqlite store to a standalone JSON file plus a human-readable Markdown
report. Re-run anytime to refresh both - safe to run while a pipeline sweep is
still writing new findings for the same project (reads a point-in-time snapshot)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.loader import load_settings
from schema.models import TriageStatus
from schema.storage import load_findings

DEFAULT_PROJECT = str(Path.home() / "src/openssl")
DEFAULT_OUT_PREFIX = "exports/openssl_confirmed"

def main() -> None:
    project_path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_PROJECT
    out_prefix = Path(sys.argv[2] if len(sys.argv) > 2 else DEFAULT_OUT_PREFIX)
    out_prefix.parent.mkdir(parents=True, exist_ok=True)

    settings = load_settings()
    all_findings = load_findings(settings["storage"]["sqlite_path"], project_path=project_path)
    confirmed = [f for f in all_findings if f.triage_status == TriageStatus.confirmed]
    confirmed.sort(key=lambda f: (f.cwe_id, f.sink_file, f.sink_line))

    json_path = out_prefix.with_suffix(".json")
    json_path.write_text(
        "[\n" + ",\n".join(f.model_dump_json(indent=2) for f in confirmed) + "\n]\n",
        encoding="utf-8",
    )

    md_path = out_prefix.with_suffix(".md")
    lines = [
        f"# Confirmed findings - {project_path}",
        "",
        f"{len(confirmed)} finding(s) with triage_status = confirmed, out of {len(all_findings)} total "
        f"findings recorded for this project so far.",
        "",
    ]
    by_cwe: dict[str, int] = {}
    for f in confirmed:
        by_cwe[f.cwe_id] = by_cwe.get(f.cwe_id, 0) + 1
    if by_cwe:
        lines.append("| CWE | Count |")
        lines.append("|---|---|")
        for cwe_id, count in sorted(by_cwe.items()):
            lines.append(f"| {cwe_id} | {count} |")
        lines.append("")

    for f in confirmed:
        lines.append(f"## {f.cwe_id} - {f.bug_class}")
        lines.append(f"**Location:** `{f.sink_file}:{f.sink_line}`  ")
        lines.append(f"**Engine confidence:** {f.engine_confidence}  ")
        lines.append(f"**Feasibility:** {f.feasibility_status.value}")
        lines.append("")
        if f.triage_explanation:
            lines.append(f"**Triage rationale:** {f.triage_explanation}")
            lines.append("")
        if f.taint_flow:
            lines.append("**Taint flow:**")
            for i, step in enumerate(f.taint_flow, start=1):
                lines.append(f"{i}. `{step.file}:{step.line_start}` in `{step.method}()`")
                lines.append(f"   ```{f.language}")
                snippet = step.code_snippet if len(step.code_snippet) <= 2000 else step.code_snippet[:2000] + "\n... [truncated]"
                lines.append(f"   {snippet}")
                lines.append("   ```")
            lines.append("")
        if f.suggested_fix is not None:
            lines.append(f"**Suggested fix** (model: {f.suggested_fix.model_name}):")
            lines.append(f"```diff\n{f.suggested_fix.diff}\n```")
            if f.suggested_fix.explanation:
                lines.append(f"{f.suggested_fix.explanation}")
            lines.append("")
        lines.append("---")
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")

    print(f"{len(confirmed)} confirmed finding(s) exported:")
    print(f"  {json_path}")
    print(f"  {md_path}")

if __name__ == "__main__":
    main()
