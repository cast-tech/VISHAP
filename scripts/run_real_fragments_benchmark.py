#!/usr/bin/env python3
"""Record file-level and marked-location results for the prepared fragments.

The benchmark resumes from its cache and skips previously recorded files.
A resumed run may include results from an earlier checker version.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.loader import load_cwe_registry
from engine.cpg_builder import build_cpg
from engine import joern_server
from engine.joern_client import JoernServerClient

ROOT = Path("testdata/real_world_fragments/prepared")
WITH_ORACLE = os.environ.get("REALFRAG_ORACLE") == "1"
OUT = Path(os.environ.get("REALFRAG_OUT") or (".cache/real_fragments_results_oracle.json" if WITH_ORACLE else ".cache/real_fragments_results.json"))
# joern-server heap grows with every import; restart it periodically (0 disables).
RESTART_EVERY = int(os.environ.get("REALFRAG_RESTART_EVERY", "10"))
LINE_TOLERANCE = 2

_BLOCK_BEGIN_RE = re.compile(r"BEFORE\s*\(vulnerable")
_BLOCK_END_RE = re.compile(r"snippet ends")
_CALL_SITE_RE = re.compile(r"BEFORE\s*\(vulnerable\)\s*call site")
_INLINE_COMMENT_RE = re.compile(r"/\*\s*(BUG:|CWE-\d)")
_FIX_DIFF_RE = re.compile(r"Fix \(changed lines.*?\):\s*\n(.*)", re.S)
_DIFF_REMOVED_LINE_RE = re.compile(r"^\s*\*\s*-\s?(.*)$")
_ORIGINAL_FUNCTION_RE = re.compile(r"Original function:\s*([A-Za-z_][A-Za-z0-9_]*)")

def _normalize_ws(s: str) -> str:
    return re.sub(r"\s+", "", s)

def _strip_c_comments(lines: list[str]) -> list[str]:
    out: list[str] = []
    in_block = False
    for line in lines:
        res: list[str] = []
        i = 0
        while i < len(line):
            if in_block:
                j = line.find("*/", i)
                if j < 0:
                    break
                i = j + 2
                in_block = False
            elif line.startswith("/*", i):
                in_block = True
                i += 2
            elif line.startswith("//", i):
                break
            elif line[i] in ('"', "'"):
                quote = line[i]
                res.append(quote)
                i += 1
                while i < len(line) and line[i] != quote:
                    if line[i] == "\\":
                        i += 1
                    i += 1
                if i < len(line):
                    res.append(quote)
                    i += 1
            else:
                res.append(line[i])
                i += 1
        out.append("".join(res))
    return out

def _top_level_function_ranges(lines: list[str]) -> list[tuple[int, int]]:
    depth = 0
    start: int | None = None
    ranges: list[tuple[int, int]] = []
    for i, line in enumerate(_strip_c_comments(lines), start=1):
        for ch in line:
            if ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
                if depth == 0 and start is not None:
                    ranges.append((start, i))
                    start = None
    return ranges

def extract_known_bug_lines(fragment_text: str) -> tuple[str, set[int]]:
    lines = fragment_text.splitlines()
    func_ranges = _top_level_function_ranges(lines)

    def enclosing_range(line_no: int) -> set[int]:
        for start, end in func_ranges:
            if start <= line_no <= end:
                return set(range(start, end + 1))
        for start, end in func_ranges:
            if 0 < start - line_no <= 5:
                return set(range(start, end + 1))
        return {ln for ln in range(line_no - LINE_TOLERANCE, line_no + LINE_TOLERANCE + 1) if ln >= 1}

    callsite_lines: set[int] = set()
    inline_lines: set[int] = set()
    block_lines: set[int] = set()

    in_block = False
    block_start = 0
    for i, line in enumerate(lines, start=1):
        if not in_block and "snippet begins" in line and _BLOCK_BEGIN_RE.search(line):
            in_block = True
            block_start = i
        elif in_block and _BLOCK_END_RE.search(line):
            block_lines.update(range(block_start, i + 1))
            in_block = False

    for i, line in enumerate(lines, start=1):
        if _CALL_SITE_RE.search(line) and i + 1 <= len(lines):
            callsite_lines |= enclosing_range(i + 1)

    for i, line in enumerate(lines, start=1):
        if _INLINE_COMMENT_RE.search(line):
            inline_lines |= enclosing_range(i)

    if callsite_lines:
        return "callsite", callsite_lines
    if inline_lines:
        return "inline_comment", inline_lines
    if block_lines:
        return "block", block_lines

    header_end = fragment_text.find("*/")
    header = fragment_text[:header_end] if header_end > 0 else ""

    diff_match = _FIX_DIFF_RE.search(header)
    removed_texts: list[str] = []
    if diff_match:
        for raw in diff_match.group(1).splitlines():
            m = _DIFF_REMOVED_LINE_RE.match(raw)
            if m:
                code = m.group(1).rstrip()
                if len(_normalize_ws(code)) >= 6:
                    removed_texts.append(code)

    diff_lines: set[int] = set()
    if removed_texts:
        removed_norms = {_normalize_ws(t) for t in removed_texts}
        for i, line in enumerate(lines, start=1):
            if _normalize_ws(line) in removed_norms:
                diff_lines |= enclosing_range(i)
    if diff_lines:
        return "diff", diff_lines

    func_match = _ORIGINAL_FUNCTION_RE.search(header)
    if func_match:
        fname = func_match.group(1)
        func_def_re = re.compile(r"\b" + re.escape(fname) + r"\s*\(")
        header_line_count = fragment_text[:header_end].count("\n") + 1 if header_end > 0 else 0
        for i, line in enumerate(lines, start=1):
            if i <= header_line_count:
                continue
            if func_def_re.search(line):
                rng = enclosing_range(i)
                if rng:
                    return "function_name", rng

    return "none", set()

_CPP_SYNTAX_RE = re.compile(
    r"\bnew\s+[A-Za-z_][\w:<>]*\s*\(|\bnullptr\b|\bnamespace\s+\w|\btemplate\s*<|\bstd::"
    r"|\bclass\s+\w+\s*[:{]|\bthrow\s+\w|\bcatch\s*\("
)

def _parser_file_name(src: Path, fragment_text: str) -> str:
    if src.suffix == ".c" and _CPP_SYNTAX_RE.search(fragment_text):
        return src.stem + ".cpp"
    return src.name

def main() -> None:
    wanted = sys.argv[1:]
    registry = load_cwe_registry()
    results = json.loads(OUT.read_text()) if OUT.exists() else {}
    client = JoernServerClient(port=int(os.environ.get("JOERN_SERVER_PORT", "8080")), query_timeout_sec=600)
    assert client.health_check(), "joern-server not reachable"
    llm = None
    if WITH_ORACLE:
        from config.loader import load_settings
        from fixer.llm_client import OllamaClient
        from orchestrator.oracle import run_oracle_phase

        st = load_settings()
        llm = OllamaClient(st["ollama"]["host"], st["ollama"]["model"])

    since_restart = 0

    def maybe_restart(force: bool = False) -> None:
        nonlocal since_restart
        if RESTART_EVERY and (force or since_restart >= RESTART_EVERY):
            joern_server.restart()
            since_restart = 0

    for cwe_dir in sorted(ROOT.iterdir()):
        cwe_id = cwe_dir.name
        if wanted and cwe_id not in wanted:
            continue
        entry = registry.get(cwe_id)
        if entry is None:
            print(f"SKIP {cwe_id}: no registry entry")
            continue
        todo = [s for s in sorted(list(cwe_dir.glob("*.c")) + list(cwe_dir.glob("*.cpp")))
                if results.get(f"{cwe_id}/{s.name}", {}).get("status") != "OK"]
        if todo and since_restart:
            maybe_restart(force=True)
        query_text = Path(entry["query_file"]).read_text(encoding="utf-8")
        for src in sorted(list(cwe_dir.glob("*.c")) + list(cwe_dir.glob("*.cpp"))):
            key = f"{cwe_id}/{src.name}"
            if key in results and results[key].get("status") == "OK":
                continue
            maybe_restart()
            since_restart += 1
            fragment_text = src.read_text(encoding="utf-8", errors="replace")
            bug_method, bug_lines = extract_known_bug_lines(fragment_text)
            tmp = Path(tempfile.mkdtemp(prefix="realfrag_"))
            try:
                shutil.copy(src, tmp / _parser_file_name(src, fragment_text))
                t0 = time.time()
                cpg_path = build_cpg(str(tmp), "c", cache_dir=".cache/cpg_realfrag")
                client.import_cpg(cpg_path, project_path=str(tmp))
                out_file = Path(f".cache/_realfrag_{cwe_id}.json")
                if out_file.exists():
                    out_file.unlink()
                sites_path = Path(f".cache/_realfrag_{cwe_id}.sites.json") if WITH_ORACLE else None
                if sites_path is not None and sites_path.exists():
                    sites_path.unlink()
                client.run_query_to_file(query_text, out_file, oracle_sites_file=sites_path)
                findings = json.loads(out_file.read_text()) if out_file.stat().st_size else []
                oracle_info = None
                raw_findings = findings
                if WITH_ORACLE:
                    n_sites = len(json.loads(sites_path.read_text())) if sites_path.exists() and sites_path.stat().st_size > 2 else 0
                    safe_keys: set = set()
                    n_facts = 0
                    if n_sites:
                        facts_path = Path(f".cache/_realfrag_{cwe_id}.facts.json")
                        run_oracle_phase(str(tmp), sites_path, facts_path, llm)
                        facts = json.loads(facts_path.read_text())
                        n_facts = len(facts)
                        safe_keys = {(f["file"], f["line"], f["ident_name"]) for f in facts if f["resolved_value"] == 1}
                    findings = [f for f in raw_findings
                                if not ("oracle_ident_name" in f and (f.get("sink_file"), f.get("oracle_line"), f["oracle_ident_name"]) in safe_keys)]
                    keep = Path(".cache/realfrag_oracle") / cwe_id / src.stem
                    shutil.rmtree(keep, ignore_errors=True)
                    shutil.copytree(tmp, keep / "src")
                    (keep / "findings.json").write_text(json.dumps(raw_findings))
                    if n_sites:
                        shutil.copy(sites_path, keep / "sites.json")
                        shutil.copy(facts_path, keep / "qwen_facts.json")
                    oracle_info = {"sites": n_sites, "resolved": n_facts, "safe": len(safe_keys),
                                   "raw_finding_count": len(raw_findings),
                                   "suppressed": len(raw_findings) - len(findings)}
                def _flow_lines(f: dict) -> set[int]:
                    lines: set[int] = set()
                    for step in f.get("flow") or []:
                        for key_ in ("line_start", "line_end"):
                            v = step.get(key_)
                            if isinstance(v, int):
                                lines.add(v)
                    return lines

                def _hit(fs: list) -> bool | None:
                    return (any((f.get("sink_line") in bug_lines) or (_flow_lines(f) & bug_lines) for f in fs)
                            if bug_lines else None)

                hit_known_bug_line = _hit(findings)
                if oracle_info is not None:
                    oracle_info["raw_hit_known_bug_line"] = _hit(raw_findings)
                results[key] = {
                    "status": "OK",
                    "checker": entry["query_file"],
                    "finding_count": len(findings),
                    "known_bug_lines_method": bug_method,
                    "known_bug_lines": sorted(bug_lines) if bug_lines else [],
                    "hit_known_bug_line": hit_known_bug_line,
                    "findings": [
                        {
                            "sink_line": f.get("sink_line"),
                            "confidence": f.get("engine_confidence"),
                            "summary": f.get("value_range_summary"),
                            "method": (f.get("flow") or [{}])[-1].get("method"),
                            "flow_lines": sorted(_flow_lines(f)),
                        }
                        for f in findings[:10]
                    ],
                    "elapsed_sec": round(time.time() - t0, 1),
                }
                if oracle_info is not None:
                    results[key]["oracle"] = oracle_info
            except Exception as e:  # noqa: BLE001
                results[key] = {"status": "ERROR", "error": f"{type(e).__name__}: {str(e)[:400]}"}
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            OUT.write_text(json.dumps(results, indent=1))
            r = results[key]
            hit_str = {"True": "HIT", "False": "miss", "None": "unknown"}[str(r.get("hit_known_bug_line"))] if r.get("status") == "OK" else ""
            print(f"{key}: {r.get('status')} findings={r.get('finding_count')} exact={hit_str} {r.get('error', '')[:120]}", flush=True)

    ok = [v for v in results.values() if v.get("status") == "OK"]
    verifiable = [v for v in ok if v.get("hit_known_bug_line") is not None]
    print(f"\nDONE. {len(ok)} ok, {len(results) - len(ok)} errors; "
          f"{sum(1 for v in ok if v['finding_count'] > 0)} with >=1 finding\n"
          f"Exact-location verification: {len(verifiable)}/{len(ok)} fragments have a recognized bug-line "
          f"marker ({len(ok) - len(verifiable)} unknown - no marker, not counted either way).\n"
          f"Of the {len(verifiable)} verifiable: {sum(1 for v in verifiable if v['hit_known_bug_line'])} "
          f"HIT the real bug line, {sum(1 for v in verifiable if not v['hit_known_bug_line'])} did not "
          f"(including ones with finding_count>0 whose finding(s) landed elsewhere).")

if __name__ == "__main__":
    main()
