from __future__ import annotations

import uuid
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from schema.models import Finding, FlowStep, Language

_MAX_ENRICHED_LINES = 400

@lru_cache(maxsize=512)
def _read_file_lines(resolved_path: str) -> tuple[str, ...]:
    try:
        return tuple(Path(resolved_path).read_text(encoding="utf-8", errors="replace").splitlines())
    except OSError:
        return ()

def _resolve_source_path(project_path: str, file_name: str) -> Optional[Path]:
    project = Path(project_path)
    direct = project / file_name
    if direct.exists():
        return direct
    as_given = Path(file_name)
    if as_given.exists():
        return as_given
    return next(project.rglob(as_given.name), None)

def _read_source_span(project_path: str, file_name: str, line_start: int, line_end: int) -> Optional[str]:
    resolved = _resolve_source_path(project_path, file_name)
    if resolved is None:
        return None
    lines = _read_file_lines(str(resolved))
    if not lines:
        return None
    capped_end = min(line_end, line_start + _MAX_ENRICHED_LINES - 1)
    selected = list(lines[line_start - 1 : capped_end])
    if not selected:
        return None
    if capped_end < line_end:
        selected.append(f"... [truncated, {line_end - capped_end} more lines] ...")
    return "\n".join(selected)

def enrich_finding(finding: Finding, project_path: str) -> None:
    for step in finding.taint_flow:
        if step.line_end > step.line_start:
            enriched = _read_source_span(project_path, step.file, step.line_start, step.line_end)
            if enriched:
                step.code_snippet = enriched

def finding_from_raw(
    raw: dict[str, Any],
    *,
    run_id: uuid.UUID,
    project_path: str,
    cwe_id: str,
    bug_class: str,
    language: Language,
    query_name: str,
) -> Finding:
    flow = [FlowStep(**step) for step in raw["flow"]]
    metadata: dict[str, Any] = {}
    if "value_range_summary" in raw:
        metadata["value_range_summary"] = raw["value_range_summary"]
    if "resolved_facts" in raw:
        metadata["resolved_facts"] = raw["resolved_facts"]
    return Finding(
        run_id=run_id,
        cwe_id=cwe_id,
        bug_class=bug_class,
        language=language,
        project_path=project_path,
        source_file=raw["source_file"],
        source_line=raw["source_line"],
        sink_file=raw["sink_file"],
        sink_line=raw["sink_line"],
        taint_flow=flow,
        query_name=query_name,
        engine_confidence=raw.get("engine_confidence", "medium"),
        metadata=metadata,
    )

def parse_joern_output(
    raw_findings: list[dict[str, Any]],
    *,
    run_id: uuid.UUID,
    project_path: str,
    cwe_id: str,
    bug_class: str,
    language: Language,
    query_name: str,
) -> list[Finding]:
    return [
        finding_from_raw(
            raw,
            run_id=run_id,
            project_path=project_path,
            cwe_id=cwe_id,
            bug_class=bug_class,
            language=language,
            query_name=query_name,
        )
        for raw in raw_findings
    ]
