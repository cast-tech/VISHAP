#!/usr/bin/env python3
"""Clusters real-world scan findings by normalized text to separate dominant-mechanism
FP clusters (likely one root cause, many instances) from rare/singleton candidates
(more likely real bugs)."""
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

OUT = Path(".cache/scan")

_NUM = re.compile(r"-?\d+(\.\d+)?")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
_IDENT = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_C_KEYWORDS = {
    "if", "else", "for", "while", "do", "return", "break", "continue", "switch",
    "case", "default", "struct", "union", "enum", "sizeof", "const", "static",
    "unsigned", "signed", "void", "int", "char", "long", "short", "float",
    "double", "goto", "typedef",
}

def normalize_summary(text: str) -> str:
    t = _QUOTED.sub("<ID>", text)
    t = _NUM.sub("<N>", t)
    return t.strip()

def normalize_code(text: str) -> str:
    t = _NUM.sub("<N>", text)

    def repl(m: re.Match) -> str:
        w = m.group(0)
        return w if w in _C_KEYWORDS else "<ID>"

    t = _IDENT.sub(repl, t)
    return re.sub(r"\s+", " ", t).strip()

def cluster_key(finding: dict) -> str:
    vrs = finding.get("value_range_summary")
    if vrs:
        return normalize_summary(vrs)
    flow = finding.get("flow") or []
    snippet = ""
    for hop in flow:
        if hop.get("code_snippet"):
            snippet = hop["code_snippet"]
            break
    if snippet:
        return normalize_code(snippet)
    return "<no-signal>"

def load_findings(cwe_filter: str | None, project_filter: str | None):
    for pdir in sorted(OUT.iterdir()):
        if not pdir.is_dir():
            continue
        if project_filter and pdir.name != project_filter:
            continue
        seen_cwes: set[str] = set()
        for jf in sorted(pdir.glob("CWE-*.json")):
            stem = jf.name
            if stem.endswith(".oracle_sites.json") or stem.endswith(".oracle_facts.json"):
                continue
            is_oracle = stem.endswith(".oracle.json")
            cwe = stem[: -len(".oracle.json")] if is_oracle else stem[: -len(".json")]
            if cwe_filter and cwe != cwe_filter:
                continue
            if not is_oracle and (pdir / f"{cwe}.oracle.json").exists():
                continue
            if cwe in seen_cwes:
                continue
            seen_cwes.add(cwe)
            try:
                data = json.loads(jf.read_text() or "[]")
            except json.JSONDecodeError:
                continue
            for f in data:
                f["_project"] = pdir.name
                f["_cwe"] = cwe
                f["_source"] = "oracle" if is_oracle else "raw"
                yield f

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwe", default=None)
    ap.add_argument("--project", default=None)
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--min-size", type=int, default=2)
    ap.add_argument("--examples", type=int, default=4)
    args = ap.parse_args()

    clusters: dict[tuple[str, str], list[dict]] = defaultdict(list)
    total = 0
    for f in load_findings(args.cwe, args.project):
        total += 1
        key = cluster_key(f)
        clusters[(f["_cwe"], key)].append(f)

    print(f"Loaded {total} findings into {len(clusters)} clusters "
          f"({'all CWEs' if not args.cwe else args.cwe}, "
          f"{'all projects' if not args.project else args.project})\n")

    ranked = sorted(clusters.items(), key=lambda kv: -len(kv[1]))
    shown = 0
    for (cwe, key), items in ranked:
        if len(items) < args.min_size:
            continue
        if shown >= args.top:
            break
        shown += 1
        projects = sorted({it["_project"] for it in items})
        sources = sorted({it["_source"] for it in items})
        print(f"[{shown}] {cwe}  size={len(items)}  projects={len(projects)} ({', '.join(projects[:6])}{',...' if len(projects) > 6 else ''})  source={'/'.join(sources)}")
        print(f"    key: {key[:200]}")
        seen_proj_in_examples: set[str] = set()
        shown_ex = 0
        for it in items:
            if shown_ex >= args.examples:
                break
            if it["_project"] in seen_proj_in_examples and len(projects) > 1:
                continue
            seen_proj_in_examples.add(it["_project"])
            shown_ex += 1
            print(f"      - {it['_project']}: {it.get('sink_file')}:{it.get('sink_line')} [{it.get('engine_confidence')}]")
        print()

    print(f"Shown {shown} clusters with size >= {args.min_size} (of {len(clusters)} total).")

if __name__ == "__main__":
    main()
