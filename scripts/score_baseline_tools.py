#!/usr/bin/env python3
"""Scores Clang SA, cppcheck and CodeQL (scripts/run_baseline_tools.py output) and
Vishap on the real-world bug fragments with one exact-location rule."""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

BL = Path(".cache/baselines")
RES = json.loads(Path(".cache/real_fragments_results_oracle.json").read_text())
ORA = Path(".cache/realfrag_oracle")

BOUNDS = {119, 120, 121, 122, 123, 124, 125, 126, 127, 129, 131, 135, 170, 193, 785, 786, 787, 788, 805, 806}
TEMPORAL = {415, 416, 825, 672}
FAMILY = {
    **{c: BOUNDS for c in (121, 122, 124, 126, 127, 129)},
    134: {134},
    191: {190, 191, 192, 194, 195, 196, 197, 681, 128, 680},
    369: {369},
    401: {401, 772, 404, 775, 459},
    415: TEMPORAL,
    416: TEMPORAL | {562},
    457: {457, 908, 909, 665, 824},
    476: {476, 690},
    590: {590, 761, 762, 763},
    762: {590, 761, 762, 763},
    78: {78, 77, 88},
}
_SE = set((BL / "codeql_security_extended_ids.txt").read_text().split()) if (BL / "codeql_security_extended_ids.txt").exists() else set()
SPECS = {"clang": ("clang", None), "clang-default": ("clang-default", None),
         "cppcheck": ("cppcheck", None), "cppcheck-default": ("cppcheck-default", None),
         "codeql": ("codeql", None), "codeql-default": ("codeql", lambda r: r["rule"] in _SE),
         "codeql+leak": (["codeql", "codeql-leak"], None)}
TOOLS = [t for t in SPECS if all((BL / x).exists() for x in ([SPECS[t][0]] if isinstance(SPECS[t][0], str) else SPECS[t][0]))]

def cwe_num(cwe: str) -> int:
    return int(cwe.split("-")[1])

def vishap_hits():
    haiku = defaultdict(set)
    hf = ORA / "haiku_facts.json"
    for f in (json.loads(hf.read_text()) if hf.exists() else []):
        if f["resolved_value"] == 1:
            haiku[f["frag"]].add((f["file"], f["line"], f["ident_name"]))

    def lines(f):
        s = {f.get("sink_line")}
        for st in f.get("flow") or []:
            for k in ("line_start", "line_end"):
                if isinstance(st.get(k), int):
                    s.add(st[k])
        return s

    def key(f):
        return (f.get("sink_file"), f.get("oracle_line"), f["oracle_ident_name"]) if "oracle_ident_name" in f else None

    out, counts = {}, defaultdict(int)
    for k, v in RES.items():
        cwe, stem = k.split("/")[0], Path(k.split("/")[1]).stem
        d = ORA / cwe / stem
        raw = json.loads((d / "findings.json").read_text()) if (d / "findings.json").exists() else []
        qf = d / "qwen_facts.json"
        qs = {(f["file"], f["line"], f["ident_name"]) for f in json.loads(qf.read_text()) if f["resolved_value"] == 1} if qf.exists() else set()
        hs = haiku[f"{cwe}/{stem}"]
        bug = set(v.get("known_bug_lines") or [])
        tiers = {"vishap": raw, "vishap+qwen": [f for f in raw if key(f) not in qs],
                 "vishap+haiku": [f for f in raw if key(f) not in hs],
                 "vishap+both": [f for f in raw if key(f) not in qs and key(f) not in hs]}
        out[k] = {t: any(lines(f) & bug for f in fs) for t, fs in tiers.items()}
        for t, fs in tiers.items():
            counts[t] += len(fs)
    return out, counts

def tool_hits(tool):
    out = {}
    for k, v in RES.items():
        cwe, name = k.split("/")
        dirs = [SPECS[tool][0]] if isinstance(SPECS[tool][0], str) else SPECS[tool][0]
        ps = [BL / x / cwe / (Path(name).stem + ".json") for x in dirs]
        if not ps[0].exists():
            continue
        d = json.loads(ps[0].read_text())
        for q in ps[1:]:
            if q.exists():
                d["results"] = d["results"] + json.loads(q.read_text())["results"]
        if SPECS[tool][1]:
            d["results"] = [r for r in d["results"] if SPECS[tool][1](r)]
        fam = FAMILY[cwe_num(cwe)]
        bug = set(v.get("known_bug_lines") or [])
        hc = ha = False
        ncwe = 0
        for r in d["results"]:
            ls = {r["line"]} | set(r.get("path_lines") or [])
            infam = bool(set(r["cwes"]) & fam)
            ncwe += infam
            if ls & bug:
                ha = True
                hc |= infam
        out[k] = (hc, ha, d["status"], len(d["results"]), ncwe)
    return out

def main():
    vh, vcounts = vishap_hits()
    th = {t: tool_hits(t) for t in TOOLS}
    scor = [k for k, v in RES.items() if v.get("known_bug_lines")]
    parse_ok = {k for k in RES if json.loads((BL / "lang.json").read_text()).get(
        str(Path("testdata/real_world_fragments/prepared") / k), "fail") != "fail"}
    cwes = sorted({k.split("/")[0] for k in scor}, key=cwe_num)

    rows = ["vishap", "vishap+qwen", "vishap+haiku", "vishap+both"] + [f"{t}" for t in TOOLS]
    print(f"{'CWE':<8}{'n':>4}{'parse':>6}" + "".join(f"{r:>13}" for r in rows) + "".join(f"{t + '(any)':>14}" for t in TOOLS))
    tot = defaultdict(int)
    for c in cwes:
        ks = [k for k in scor if k.split("/")[0] == c]
        cells = {r: sum(vh[k][r] for k in ks) for r in rows[:4]}
        for t in TOOLS:
            cells[t] = sum(th[t].get(k, (0,))[0] for k in ks)
            cells[t + "(any)"] = sum(th[t].get(k, (0, 0))[1] for k in ks)
        np = sum(k in parse_ok for k in ks)
        for x, y in cells.items():
            tot[x] += y
        tot["n"] += len(ks); tot["parse"] += np
        print(f"{c:<8}{len(ks):>4}{np:>6}" + "".join(f"{cells[r]:>13}" for r in rows) + "".join(f"{cells[t + '(any)']:>14}" for t in TOOLS))
    print(f"{'Total':<8}{tot['n']:>4}{tot['parse']:>6}" + "".join(f"{tot[r]:>13}" for r in rows) + "".join(f"{tot[t + '(any)']:>14}" for t in TOOLS))

    sub = [k for k in scor if k in parse_ok]
    print(f"\nparseable subset ({len(sub)} scorable):",
          {r: sum(vh[k][r] for k in sub) for r in rows[:4]} | {t: sum(th[t].get(k, (0,))[0] for k in sub) for t in TOOLS})
    nsub = [k for k in scor if k not in parse_ok]
    print(f"non-parseable subset ({len(nsub)} scorable):",
          {r: sum(vh[k][r] for k in nsub) for r in rows[:4]} | {t: sum(th[t].get(k, (0,))[0] for k in nsub) for t in TOOLS})

    import re as _re
    drv = {k for k in scor if _re.search(r"^\s*int\s+main\s*\(", (Path("testdata/real_world_fragments/prepared") / k).read_text(errors="replace"), _re.M)}
    for name, sset in (("with driver", [k for k in scor if k in drv]), ("no driver", [k for k in scor if k not in drv])):
        print(f"{name} ({len(sset)} scorable):",
              {r: sum(vh[k][r] for k in sset) for r in rows[:1]} | {t: sum(th[t].get(k, (0,))[0] for k in sset) for t in TOOLS})

    print("\nreports over all fragments (total / CWE-family):")
    for t in TOOLS:
        print(f"  {t}: {sum(x[3] for x in th[t].values())} / {sum(x[4] for x in th[t].values())}  "
              f"fragments run {len(th[t])}, status {dict((s, sum(1 for x in th[t].values() if x[2] == s)) for s in {x[2] for x in th[t].values()})}")
    print("  vishap findings per tier:", dict(vcounts))

    base_any = {k for k in scor if any(th[t].get(k, (0,))[0] for t in TOOLS)}
    vis = {k for k in scor if vh[k]["vishap"]}
    print(f"\nvishap {len(vis)}, any baseline {len(base_any)}, both {len(vis & base_any)}, "
          f"vishap only {len(vis - base_any)}, baselines only {len(base_any - vis)}, union {len(vis | base_any)}")
    for t in TOOLS:
        s = {k for k in scor if th[t].get(k, (0,))[0]}
        print(f"  {t}: {len(s)}  only-{t}-not-vishap {len(s - vis)}  vishap-not-{t} {len(vis - s)}")
    others = set()
    for t in TOOLS:
        s = {k for k in scor if th[t].get(k, (0,))[0]}
        print(f"  unique to {t} (no other tool incl. vishap): {len(s - vis - set().union(*[{k for k in scor if th[u].get(k, (0,))[0]} for u in TOOLS if u != t]))}")
    if "-v" in sys.argv:
        for k in sorted(base_any - vis):
            print("   baseline-only:", k, [t for t in TOOLS if th[t].get(k, (0,))[0]])

if __name__ == "__main__":
    main()
