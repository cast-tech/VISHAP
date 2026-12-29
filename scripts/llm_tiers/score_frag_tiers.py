"""Exact-location score of the real-world fragments under each triage tier.
Raw = every finding; Qwen = drop findings whose key the Qwen-14B oracle answered SAFE;
Haiku = same with the live Claude Haiku answers; Qwen+Haiku = drop if either said SAFE.
A fragment is a hit if any kept finding's sink line or flow line is in its marked region."""
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(".cache/realfrag_oracle")
res = json.loads(Path(".cache/real_fragments_results_oracle.json").read_text())
hf = ROOT / "haiku_facts.json"
haiku = defaultdict(set)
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

tiers = ["raw", "qwen", "haiku", "both"]
per_cwe = defaultdict(lambda: defaultdict(int))
lost = defaultdict(list)
supp = defaultdict(int)
for k, v in sorted(res.items()):
    if v.get("status") != "OK":
        continue
    cwe, stem = k.split("/")[0], Path(k.split("/")[1]).stem
    d = ROOT / cwe / stem
    raw = json.loads((d / "findings.json").read_text()) if (d / "findings.json").exists() else []
    qf = d / "qwen_facts.json"
    qsafe = {(f["file"], f["line"], f["ident_name"]) for f in json.loads(qf.read_text()) if f["resolved_value"] == 1} if qf.exists() else set()
    hsafe = haiku[f"{cwe}/{stem}"]
    kept = {"raw": raw,
            "qwen": [f for f in raw if key(f) not in qsafe],
            "haiku": [f for f in raw if key(f) not in hsafe],
            "both": [f for f in raw if key(f) not in qsafe and key(f) not in hsafe]}
    bug = set(v.get("known_bug_lines") or [])
    per_cwe[cwe]["frags"] += 1
    for t in tiers:
        supp[t] += len(raw) - len(kept[t])
        per_cwe[cwe][f"n_{t}"] += len(kept[t])
    if not bug:
        continue
    per_cwe[cwe]["scorable"] += 1
    for t in tiers:
        hit = any(lines(f) & bug for f in kept[t])
        per_cwe[cwe][t] += hit
        if t != "raw" and not hit and any(lines(f) & bug for f in raw):
            lost[t].append(k)

print(f"{'CWE':<8}{'frags':>6}{'score':>6}{'raw':>6}{'qwen':>6}{'haiku':>6}{'both':>6}   findings raw/qwen/haiku/both")
tot = defaultdict(int)
for cwe in sorted(per_cwe, key=lambda c: int(c.split("-")[1].split("-")[0]) if c.split("-")[1].isdigit() else 78):
    p = per_cwe[cwe]
    for x, y in p.items():
        tot[x] += y
    print(f"{cwe:<8}{p['frags']:>6}{p['scorable']:>6}{p['raw']:>6}{p['qwen']:>6}{p['haiku']:>6}{p['both']:>6}   "
          f"{p['n_raw']}/{p['n_qwen']}/{p['n_haiku']}/{p['n_both']}")
print(f"{'Total':<8}{tot['frags']:>6}{tot['scorable']:>6}{tot['raw']:>6}{tot['qwen']:>6}{tot['haiku']:>6}{tot['both']:>6}   "
      f"{tot['n_raw']}/{tot['n_qwen']}/{tot['n_haiku']}/{tot['n_both']}")
for t in ["qwen", "haiku", "both"]:
    print(f"lost by {t}: {len(lost[t])} {lost[t]}")
