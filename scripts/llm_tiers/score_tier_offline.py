"""Offline Juliet tier scoring: cached Pass-1 output + cached ground truth + a facts file.
Same filter (SAFE keys drop tagged findings) and same compute_static_metrics as
scripts/run_juliet_benchmark.py, with no Joern round trip.
Usage: score_tier_offline.py <facts-suffix|none> [CWE ...]   suffix '' = 14B, '32B_', '7B_', 'claude_'"""
import json, sys, uuid
from pathlib import Path
sys.path.insert(0, ".")
from scripts.run_juliet_benchmark import compute_static_metrics, _compute_call_closure
from engine.result_parser import parse_joern_output
from config.loader import load_cwe_registry

CWES = ["CWE-124", "CWE-476", "CWE-415", "CWE-416", "CWE-121", "CWE-122", "CWE-126", "CWE-127",
        "CWE-129", "CWE-191", "CWE-369", "CWE-401", "CWE-457", "CWE-134", "CWE-78-C"]
reg = load_cwe_registry()

def score(cwe, suffix):
    gt = json.load(open(f".cache/juliet_gt_{cwe}.json"))
    bad = {(f["file"], f["name"]) for f in gt if f["label"] == "bad"}
    good = {(f["file"], f["name"]) for f in gt if f["label"] == "good"}
    callees = {(f["file"], f["name"]): [(c["file"], c["name"]) for c in f.get("callees", [])] for f in gt}
    closure = _compute_call_closure(bad | good, callees)
    raw = json.load(open(f".cache/juliet_result_{cwe}.json"))
    n_tagged = sum("oracle_ident_name" in r for r in raw)
    dropped = 0
    if suffix != "none":
        facts = json.load(open(f".cache/juliet_oracle_facts_{suffix}{cwe}.json"))
        safe = {(f["file"], f["line"], f["ident_name"]) for f in facts if f["resolved_value"] == 1}
        keep = [r for r in raw if not ("oracle_ident_name" in r and (r.get("sink_file"), r.get("oracle_line"), r["oracle_ident_name"]) in safe)]
        dropped = len(raw) - len(keep); raw = keep
    e = reg[cwe]
    findings = parse_joern_output(raw, run_id=uuid.uuid4(), project_path="testdata/juliet", cwe_id=cwe,
                                  bug_class=e["label"], language=e["language"], query_name=e["query_file"])
    m = compute_static_metrics(cwe, findings, bad, good, closure)
    return m, n_tagged, dropped

if __name__ == "__main__":
    suffix = sys.argv[1]
    for cwe in (sys.argv[2:] or CWES):
        m, nt, dr = score(cwe, suffix)
        print(f"{cwe:<9} TP {m['tp']:>5} FP {m['fp']:>5} FN {m['fn']:>5} TN {m['tn']:>6}  P {m['precision']:.3f} R {m['recall']:.3f} F1 {m['f1']:.3f}  tagged {nt} dropped {dr}", flush=True)
