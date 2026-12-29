#!/usr/bin/env python3
"""Recomputes static-only precision/recall/F1 for every CWE using the gt/result
JSON files already cached under .cache/ by scripts/run_juliet_benchmark.py, without
re-running the CPG build or any joern-server query. Fast offline re-scoring pass."""
from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.loader import load_cwe_registry
from engine.result_parser import parse_joern_output
from scripts.run_juliet_benchmark import (
    JULIET_DIRS,
    _compute_call_closure,
    compute_static_metrics,
    print_static_report,
)

def main() -> None:
    registry = load_cwe_registry()
    results = []
    missing = []
    for cwe_id in JULIET_DIRS:
        gt_path = Path(f".cache/juliet_gt_{cwe_id}.json")
        result_path = Path(f".cache/juliet_result_{cwe_id}.json")
        if not gt_path.exists() or not result_path.exists():
            missing.append(cwe_id)
            continue
        entry = registry[cwe_id]
        gt_raw = json.loads(gt_path.read_text(encoding="utf-8"))
        raw = json.loads(result_path.read_text(encoding="utf-8"))

        all_bad = {(f["file"], f["name"]) for f in gt_raw if f["label"] == "bad"}
        all_good = {(f["file"], f["name"]) for f in gt_raw if f["label"] == "good"}
        callees = {(f["file"], f["name"]): f.get("callees", []) for f in gt_raw}
        call_closure = _compute_call_closure(all_bad | all_good, callees)

        findings = parse_joern_output(
            raw,
            run_id=uuid.uuid4(),
            project_path=JULIET_DIRS[cwe_id],
            cwe_id=cwe_id,
            bug_class=entry["label"],
            language=entry["language"],
            query_name=entry["query_file"],
        )
        m = compute_static_metrics(cwe_id, findings, all_bad, all_good, call_closure)
        results.append(m)

    print_static_report(results)
    if missing:
        print(f"\nNo cached gt/result pair for: {', '.join(missing)}")

if __name__ == "__main__":
    main()
