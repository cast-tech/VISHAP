#!/usr/bin/env python3
"""Scores every prepared real-world fragment against EVERY registered C checker (not only
the checker of the CWE directory it lives in), so a bug caught by a sibling checker (e.g. a
CWE-129 fragment flagged by CWE-126's container mechanism) is not counted as a miss."""
from __future__ import annotations

import json
import os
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
OUT = Path(".cache/real_fragments_matrix.json")

def report() -> None:
    m = json.loads(OUT.read_text())
    own = any_ = cross = total = 0
    rows = []
    for key, res in sorted(m.items()):
        if "_error" in res:
            continue
        total += 1
        cwe = key.split("/")[0]
        own_hit = res.get(cwe, 0) > 0
        others = sorted(c for c, n in res.items() if c != cwe and n > 0)
        own += own_hit
        any_ += own_hit or bool(others)
        if not own_hit and others:
            cross += 1
            rows.append((key, others))
    print(f"fragments scored: {total}\n  own-checker detected: {own}\n  any-checker detected: {any_}\n  cross-checker only: {cross}")
    for key, others in rows:
        print(f"  {key}  <- {', '.join(others)}")

def main() -> None:
    args = sys.argv[1:]
    if "--report" in args:
        report()
        return
    limit = None
    if "--limit" in args:
        i = args.index("--limit")
        limit = int(args[i + 1])
        del args[i:i + 2]
    misses_only = "--misses-only" in args
    if misses_only:
        args.remove("--misses-only")
    prev = json.loads(Path(".cache/real_fragments_results.json").read_text()) if misses_only else {}
    wanted = set(args)

    registry = load_cwe_registry()
    checkers = {cid: e for cid, e in registry.items() if e.get("language") == "c"}
    queries = {cid: Path(e["query_file"]).read_text(encoding="utf-8") for cid, e in checkers.items()}

    results = json.loads(OUT.read_text()) if OUT.exists() else {}
    client = JoernServerClient(port=int(os.environ.get("JOERN_SERVER_PORT", "8080")), query_timeout_sec=900)
    assert client.health_check(), "joern-server not reachable"

    done_now = 0
    for cwe_dir in sorted(ROOT.iterdir()):
        if wanted and cwe_dir.name not in wanted:
            continue
        for src in sorted(list(cwe_dir.glob("*.c")) + list(cwe_dir.glob("*.cpp"))):
            key = f"{cwe_dir.name}/{src.name}"
            if misses_only and prev.get(key, {}).get("finding_count", 0) > 0:
                continue
            if key in results and "_error" not in results[key] and set(checkers) <= set(results[key]):
                continue
            if limit is not None and done_now >= limit:
                print("limit reached")
                return
            every = int(os.environ.get("REALFRAG_RESTART_EVERY", "10"))
            if every and done_now and done_now % every == 0:
                joern_server.restart()
            tmp = Path(tempfile.mkdtemp(prefix="realfrag_all_"))
            t0 = time.time()
            row: dict = {}
            try:
                shutil.copy(src, tmp / src.name)
                cpg_path = build_cpg(str(tmp), "c", cache_dir=".cache/cpg_realfrag")
                client.import_cpg(cpg_path, project_path=str(tmp))
                for cid, q in queries.items():
                    out_file = Path(f".cache/_realfrag_all_{cid}.json")
                    if out_file.exists():
                        out_file.unlink()
                    try:
                        client.run_query_to_file(q, out_file)
                        row[cid] = len(json.loads(out_file.read_text())) if out_file.stat().st_size else 0
                    except Exception as e:  # noqa: BLE001
                        row[cid] = -1
                        row.setdefault("_query_errors", {})[cid] = f"{type(e).__name__}: {str(e)[:120]}"
            except Exception as e:  # noqa: BLE001
                row["_error"] = f"{type(e).__name__}: {str(e)[:300]}"
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            results[key] = row
            OUT.write_text(json.dumps(results, indent=1))
            done_now += 1
            hits = {c: n for c, n in row.items() if isinstance(n, int) and n > 0}
            print(f"{key}: {time.time() - t0:.0f}s hits={hits} {row.get('_error', '')}", flush=True)
    print("DONE")

if __name__ == "__main__":
    main()
