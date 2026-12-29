#!/usr/bin/env python3
"""Runs the Clang Static Analyzer, cppcheck and CodeQL on the prepared real-world bug
fragments (testdata/real_world_fragments/prepared/<CWE>/*) for the paper's tool
comparison. Every report is normalised to
    {"line", "rule", "cwes": [int], "path_lines": [int]}
and written to .cache/baselines/<tool>/<CWE>/<stem>.json together with the run status.
Resumable: a fragment whose output file exists is skipped."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path("testdata/real_world_fragments/prepared")
OUT = Path(".cache/baselines")
CODEQL = Path.home() / "tools/codeql/codeql"
CODEQL_SUITE = next((Path.home() / "tools/codeql/qlpacks/codeql/cpp-queries").glob("*/codeql-suites/cpp-security-and-quality.qls"))
CLANG_CHECKERS = "security,optin.taint,alpha.security,alpha.unix,alpha.core,alpha.cplusplus"

CLANG_CWE = [
    (r"NullDereference|NonNullParam|cstring\.NullArg|FixedAddress", [476]),
    (r"DivideZero|TaintedDiv|TestAfterDivZero", [369]),
    (r"uninitialized|UndefinedBinaryOperatorResult|UninitializedRead|CallAndMessage", [457, 908]),
    (r"ArrayBound|OutOfBounds|ReturnPtrRange|PointerArithm|BufferOverlap|NotNullTerminated|BadSizeArg|CastSize|IteratorRange|StringChecker", [119, 787, 125]),
    (r"MismatchedDeallocator|ArrayDelete", [762]),
    (r"BitwiseShift|Conversion", [190, 191, 681]),
    (r"GenericTaint", [20, 134, 78]),
    (r"TaintedAlloc|VLASize|NewArraySize", [789, 190]),
    (r"StackAddress", [562]),
    (r"PlacementNew", [787]),
    (r"insecureAPI", [676]),
]

def clang_cwes(rule: str, msg: str) -> list[int]:
    out: list[int] = []
    if re.search(r"unix\.Malloc|cplusplus\.NewDelete", rule):
        m = msg.lower()
        if "leak" in m:
            out += [401]
        if "freed" in m and ("use" in m or "after" in m):
            out += [416]
        if "attempt to free released" in m or "attempt to release" in m or "double" in m:
            out += [415]
        if "local variable" in m or "stack" in m or "non-heap" in m or "not allocated" in m or "not memory allocated" in m:
            out += [590]
        if "should be deallocated by" in m:
            out += [762]
        if not out:
            out = [401, 415, 416, 590]
    for pat, cw in CLANG_CWE:
        if re.search(pat, rule):
            out += cw
    return sorted(set(out))

LANG = {}
_lang_file = Path(__file__).resolve().parent.parent / ".cache/baselines/lang.json"

def fragments(cwes):
    for d in sorted(ROOT.iterdir()):
        if d.is_dir() and (not cwes or d.name in cwes):
            for f in sorted(d.iterdir()):
                if f.suffix in (".c", ".cpp"):
                    yield d.name, f

def parse_lang(f: Path) -> str:
    for lang, cc in (("c", "clang"), ("c++", "clang++")):
        if subprocess.run([cc, "-x", lang, "-fsyntax-only", "-w", str(f)], capture_output=True).returncode == 0:
            return lang
    return "fail"

def sarif_results(sarif: dict, fname: str, cwe_of) -> list[dict]:
    out = []
    for run in sarif.get("runs", []):
        rules = {}
        for r in (run.get("tool", {}).get("driver", {}).get("rules") or []):
            rules[r.get("id")] = r
        for res in run.get("results", []):
            locs = res.get("locations") or []
            if not locs:
                continue
            pl = locs[0].get("physicalLocation", {})
            if Path(pl.get("artifactLocation", {}).get("uri", "")).name != fname:
                continue
            line = pl.get("region", {}).get("startLine")
            path_lines = set()
            for cf in res.get("codeFlows") or []:
                for tf in cf.get("threadFlows") or []:
                    for st in tf.get("locations") or []:
                        p = st.get("location", {}).get("physicalLocation", {})
                        if Path(p.get("artifactLocation", {}).get("uri", "")).name == fname and p.get("region", {}).get("startLine"):
                            path_lines.add(p["region"]["startLine"])
            for rl in res.get("relatedLocations") or []:
                p = rl.get("physicalLocation", {})
                if Path(p.get("artifactLocation", {}).get("uri", "")).name == fname and p.get("region", {}).get("startLine"):
                    path_lines.add(p["region"]["startLine"])
            rule = res.get("ruleId") or ""
            msg = (res.get("message") or {}).get("text", "")
            out.append({"line": line, "rule": rule, "msg": msg[:200], "cwes": cwe_of(rule, msg, rules.get(rule)),
                        "path_lines": sorted(path_lines)})
    return out

def run_clang(cwe, f, work, extra=True):
    lang = LANG.get(str(f)) or parse_lang(f)
    use = lang if lang != "fail" else ("c++" if f.suffix == ".cpp" else "c")
    cc = "clang++" if use == "c++" else "clang"
    sarif = work / "out.sarif"
    p = subprocess.run([cc, "-x", use, "--analyze", "-w", "-Xclang", "-analyzer-output=sarif", "-o", str(sarif)]
                       + (["-Xclang", f"-analyzer-checker={CLANG_CHECKERS}"] if extra else []) + [str(f)],
                       capture_output=True, text=True, timeout=600)
    res = sarif_results(json.loads(sarif.read_text()), f.name, lambda r, m, _: clang_cwes(r, m)) if sarif.exists() and sarif.stat().st_size else []
    status = "OK" if lang != "fail" else "parse_error"
    return {"status": status, "lang": lang, "rc": p.returncode, "results": res}

def run_cppcheck(cwe, f, work, extra=True):
    lang = LANG.get(str(f)) or parse_lang(f)
    use = lang if lang != "fail" else ("c++" if f.suffix == ".cpp" else "c")
    flags = ["--enable=warning,style,performance,portability", "--inconclusive", "--check-level=exhaustive",
             "--library=posix"] if extra else []
    p = subprocess.run(["cppcheck", *flags, f"--language={use}", "--xml", "--xml-version=2",
                        "--quiet", str(f)], capture_output=True, text=True, timeout=600)
    res = []
    root = ET.fromstring(p.stderr) if p.stderr.strip().startswith("<?xml") else None
    for e in (root.iter("error") if root is not None else []):
        locs = [l for l in e.findall("location") if Path(l.get("file", "")).name == f.name]
        if not locs:
            continue
        cw = [int(e.get("cwe"))] if e.get("cwe") else []
        res.append({"line": int(locs[0].get("line")), "rule": e.get("id"), "severity": e.get("severity"),
                    "msg": (e.get("msg") or "")[:200], "cwes": cw,
                    "path_lines": sorted({int(l.get("line")) for l in locs})})
    return {"status": "OK", "lang": lang, "rc": p.returncode, "results": res}

def codeql_cwes(rule, msg, meta):
    tags = ((meta or {}).get("properties") or {}).get("tags") or []
    return sorted({int(t.rsplit("-", 1)[1]) for t in tags if re.fullmatch(r"external/cwe/cwe-\d+", t)})

def run_codeql(cwe, f, work, queries=None):
    src = work / "src"
    src.mkdir()
    shutil.copy(f, src / f.name)
    db = work / "db"
    p = subprocess.run([str(CODEQL), "database", "create", str(db), "--language=cpp", "--build-mode=none",
                        f"--source-root={src}", "--threads=2", "-q"], capture_output=True, text=True, timeout=900)
    if p.returncode != 0:
        return {"status": "db_error", "rc": p.returncode, "err": p.stderr[-500:], "results": []}
    sarif = work / "out.sarif"
    p = subprocess.run([str(CODEQL), "database", "analyze", str(db), *(queries or [str(CODEQL_SUITE)]), "--format=sarif-latest",
                        f"--output={sarif}", "--threads=2", "--ram=3000", "-q"], capture_output=True, text=True, timeout=1800)
    if p.returncode != 0:
        return {"status": "analyze_error", "rc": p.returncode, "err": p.stderr[-500:], "results": []}
    return {"status": "OK", "rc": 0, "results": sarif_results(json.loads(sarif.read_text()), f.name, codeql_cwes)}

RUNNERS = {"clang": (run_clang, 6), "cppcheck": (run_cppcheck, 6), "codeql": (run_codeql, 3),
           "clang-default": (lambda c, f, w: run_clang(c, f, w, extra=False), 6),
           "cppcheck-default": (lambda c, f, w: run_cppcheck(c, f, w, extra=False), 6),
           "codeql-leak": (lambda c, f, w: run_codeql(c, f, w, [str(q) for q in sorted(CODEQL_SUITE.parent.parent.glob(
               "Critical/Memory*BeFreed.ql")) + sorted(CODEQL_SUITE.parent.parent.glob("Critical/MemoryNeverFreed.ql"))]), 3)}

def one(tool, cwe, f):
    out = OUT / tool / cwe / (f.stem + ".json")
    if out.exists():
        return
    fn, _ = RUNNERS[tool]
    with tempfile.TemporaryDirectory(prefix=f"bl_{tool}_") as w:
        try:
            r = fn(cwe, f, Path(w))
        except Exception as e:
            r = {"status": "exception", "err": repr(e)[:500], "results": []}
    r["file"] = str(f)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(r, indent=1))
    print(tool, cwe, f.name, r["status"], len(r["results"]), flush=True)

def main():
    tool, cwes = sys.argv[1], set(sys.argv[2:])
    global LANG
    if _lang_file.exists():
        LANG = json.loads(_lang_file.read_text())
    else:
        _lang_file.parent.mkdir(parents=True, exist_ok=True)
        with ThreadPoolExecutor(8) as ex:
            fs = [f for _, f in fragments(set())]
            LANG = dict(zip(map(str, fs), ex.map(parse_lang, fs)))
        _lang_file.write_text(json.dumps(LANG, indent=1))
    _, par = RUNNERS[tool]
    with ThreadPoolExecutor(par) as ex:
        list(ex.map(lambda a: one(tool, *a), fragments(cwes)))

if __name__ == "__main__":
    main()
