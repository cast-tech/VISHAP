from __future__ import annotations

import uuid

from schema.models import Finding

def dedupe_findings(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    groups: dict[tuple[str, str, int], list[Finding]] = {}
    for f in findings:
        key = (f.cwe_id, f.sink_file, f.sink_line)
        groups.setdefault(key, []).append(f)

    representatives: list[Finding] = []
    for members in groups.values():
        group_id = uuid.uuid4()
        for m in members:
            m.dedup_group_id = group_id
        representatives.append(max(members, key=lambda m: len(m.taint_flow)))

    return findings, representatives

def propagate_to_group(findings: list[Finding], representative: Finding) -> None:
    for f in findings:
        if f.id == representative.id or f.dedup_group_id != representative.dedup_group_id:
            continue
        f.triage_status = representative.triage_status
        f.triage_explanation = representative.triage_explanation
        f.second_tier_status = representative.second_tier_status
        f.second_tier_explanation = representative.second_tier_explanation
        f.second_tier_model = representative.second_tier_model
        f.feasibility_status = representative.feasibility_status
        f.feasibility_evidence = representative.feasibility_evidence
        f.suggested_fix = representative.suggested_fix
