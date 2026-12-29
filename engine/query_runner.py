from __future__ import annotations

import uuid
from pathlib import Path

from config.loader import load_cwe_registry, load_settings
from engine.cpg_builder import build_cpg
from engine.joern_client import JoernServerClient
from engine.result_parser import finding_from_raw
from engine.streaming_json import iter_json_array
from schema.models import Finding

def run_queries_for_cwes(project_path: str, cwe_ids: list[str], run_id: uuid.UUID | None = None) -> list[Finding]:
    run_id = run_id or uuid.uuid4()
    settings = load_settings()
    registry = load_cwe_registry()

    unknown = [c for c in cwe_ids if c not in registry]
    if unknown:
        raise ValueError(f"unknown CWE id(s): {unknown}")

    client = JoernServerClient(
        host=settings["joern"]["server_host"],
        port=settings["joern"]["server_port"],
        query_timeout_sec=settings["joern"]["query_timeout_sec"],
    )
    if not client.health_check():
        raise RuntimeError(
            "joern-server is not reachable. Start it with scripts/start_joern_server.sh and try again."
        )

    by_language: dict[str, list[str]] = {}
    for cwe_id in cwe_ids:
        by_language.setdefault(registry[cwe_id]["language"], []).append(cwe_id)

    all_findings: list[Finding] = []
    out_dir = Path(".cache/query_results")

    for language, cwes_for_language in by_language.items():
        cpg_path = build_cpg(project_path, language, cache_dir=settings["joern"]["cpg_cache_dir"])
        client.import_cpg(cpg_path, project_path=project_path)

        for cwe_id in cwes_for_language:
            entry = registry[cwe_id]
            query_path = Path(entry["query_file"])
            query_text = query_path.read_text(encoding="utf-8")
            out_file = out_dir / f"{cwe_id}-{uuid.uuid4().hex[:8]}.json"

            client.run_query_to_file(query_text, out_file)

            best: dict[tuple[str, int], Finding] = {}
            dup_count: dict[tuple[str, int], int] = {}
            raw_count = 0
            for raw in iter_json_array(out_file):
                raw_count += 1
                finding = finding_from_raw(
                    raw,
                    run_id=run_id,
                    project_path=project_path,
                    cwe_id=cwe_id,
                    bug_class=entry["label"],
                    language=language,
                    query_name=query_path.name,
                )
                key = (finding.sink_file, finding.sink_line)
                dup_count[key] = dup_count.get(key, 0) + 1
                current = best.get(key)
                if current is None or len(finding.taint_flow) > len(current.taint_flow):
                    best[key] = finding

            for key, finding in best.items():
                if dup_count[key] > 1:
                    finding.metadata["duplicate_count"] = dup_count[key]
                all_findings.append(finding)

    return all_findings
