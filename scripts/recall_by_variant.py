#!/usr/bin/env python3
"""Buckets every ground-truth bad() function by its Juliet flow-variant number
(parsed from the filename convention _NN_ or _NNx_) and reports per-bucket
recall, to find precisely which flow variants drag recall down instead of
guessing from a handful of printed examples."""
from __future__ import annotations

import json
import re
import sys
import uuid
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.loader import load_cwe_registry
from engine.result_parser import parse_joern_output
from scripts.run_juliet_benchmark import JULIET_DIRS, _compute_call_closure, classify

VARIANT_RE = re.compile(r"_(\d{2})[a-z]?(?:_bad|_good|\.|$)")

LABELS = {
    "01": "baseline",
    "81": "virtual method via reference",
    "82": "virtual method via pointer",
    "83": "ctor/dtor, object on stack",
    "84": "ctor/dtor, object on heap+delete",
    "44": "function pointer (same file)",
    "65": "function pointer (cross-file)",
}

def variant_of(name: str, file: str) -> str:
    m = VARIANT_RE.search(file) or VARIANT_RE.search(name)
    return m.group(1) if m else "??"

def main() -> None:
    registry = load_cwe_registry()
    cwe_ids = sys.argv[1:] or [c for c in JULIET_DIRS if registry[c]["language"] == "c"]

    grand = defaultdict(lambda: [0, 0])

    for cwe_id in cwe_ids:
        gt_path = Path(f".cache/juliet_gt_{cwe_id}.json")
        result_path = Path(f".cache/juliet_result_{cwe_id}.json")
        if not gt_path.exists() or not result_path.exists():
            continue
        entry = registry[cwe_id]
        gt_raw = json.loads(gt_path.read_text(encoding="utf-8"))
        raw = json.loads(result_path.read_text(encoding="utf-8"))

        all_bad = {(f["file"], f["name"]) for f in gt_raw if f["label"] == "bad"}
        callees = {(f["file"], f["name"]): f.get("callees", []) for f in gt_raw}
        closure = _compute_call_closure(all_bad, callees)

        findings = parse_joern_output(
            raw, run_id=uuid.uuid4(), project_path=JULIET_DIRS[cwe_id],
            cwe_id=cwe_id, bug_class=entry["label"], language=entry["language"],
            query_name=entry["query_file"],
        )
        flagged_sinks = defaultdict(set)
        for f in findings:
            if f.taint_flow:
                flagged_sinks[f.sink_file].add(f.taint_flow[-1].method)

        per_cwe = defaultdict(lambda: [0, 0])
        for file, name in all_bad:
            v = variant_of(name, file)
            matched = bool(closure.get((file, name), {name}) & flagged_sinks.get(file, set()))
            per_cwe[v][0] += matched
            per_cwe[v][1] += 1
            grand[v][0] += matched
            grand[v][1] += 1

        print(f"\n=== {cwe_id} ({len(all_bad)} bad functions) ===")
        for v, (m, t) in sorted(per_cwe.items(), key=lambda kv: -kv[1][1])[:15]:
            label = LABELS.get(v, "")
            print(f"  variant {v:>3s} {label:35s} recall={m}/{t} = {m/t:5.1%}")

    print("\n" + "=" * 70)
    print("GRAND TOTAL ACROSS ALL PROBED CWEs, BY VARIANT")
    print("=" * 70)
    for v, (m, t) in sorted(grand.items(), key=lambda kv: -kv[1][1]):
        if t < 30:
            continue
        label = LABELS.get(v, "")
        print(f"  variant {v:>3s} {label:35s} n={t:6d}  recall={m/t:5.1%}")

if __name__ == "__main__":
    main()
