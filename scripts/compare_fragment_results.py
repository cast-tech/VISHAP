#!/usr/bin/env python3
"""Compares a real-world fragment run against the published reference results.

  .venv/bin/python scripts/compare_fragment_results.py [RESULTS_JSON] [CWE ...]"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REF = ROOT / "results/real_fragments_results.json"

def raw_hit(v: dict) -> bool | None:
    if v.get("status") != "OK":
        return None
    o = v.get("oracle")
    return bool(o["raw_hit_known_bug_line"]) if o and "raw_hit_known_bug_line" in o else bool(v.get("hit_known_bug_line"))

def flow_path_only(v: dict) -> bool:
    bug = set(v.get("known_bug_lines") or [])
    fs = v.get("findings") or []
    return bool(bug) and bool(fs) and not any(f.get("sink_line") in bug for f in fs)

def main() -> int:
    args = sys.argv[1:]
    path = Path(args.pop(0)) if args and args[0].endswith(".json") else ROOT / ".cache/real_fragments_results.json"
    cwes = set(args)
    ref = json.loads(REF.read_text())
    got = json.loads(path.read_text())
    keys = sorted(k for k in got if k in ref and (not cwes or k.split("/")[0] in cwes))
    if not keys:
        print(f"no fragments of {path} found in the reference")
        return 2
    per = defaultdict(lambda: [0, 0, 0])
    diffs, errors, unstable = [], [], []
    for k in keys:
        c = k.split("/")[0]
        r, g = raw_hit(ref[k]), raw_hit(got[k])
        per[c][0] += 1
        per[c][1] += bool(r)
        per[c][2] += bool(g)
        if got[k].get("status") != "OK":
            errors.append(f"{k}: {got[k].get('error', got[k].get('status'))}")
        elif r != g:
            msg = f"{k}: reference {'HIT' if r else 'miss'}, this run {'HIT' if g else 'miss'}"
            hit_side = ref[k] if r else got[k]
            (unstable if flow_path_only(hit_side) else diffs).append(msg)
    print(f"{'CWE':<9}{'fragments':>10}{'reference':>11}{'this run':>10}")
    tot = [0, 0, 0]
    for c in sorted(per, key=lambda x: int(x.split("-")[1])):
        n, a, b = per[c]
        tot = [tot[0] + n, tot[1] + a, tot[2] + b]
        print(f"{c:<9}{n:>10}{a:>11}{b:>10}")
    print(f"{'Total':<9}{tot[0]:>10}{tot[1]:>11}{tot[2]:>10}")
    for line in errors:
        print("ERROR    ", line)
    for line in unstable:
        print("FLOW-PATH", line)
    for line in diffs:
        print("DIFFERS  ", line)
    ok = not diffs and not errors
    if ok and not unstable:
        print("\nMATCH: detections identical to the reference")
    elif ok:
        print(f"\nMATCH: identical except {len(unstable)} flow-path-dependent fragment(s) (known variance)")
    else:
        print(f"\nMISMATCH: {len(diffs)} differing, {len(errors)} errored")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
