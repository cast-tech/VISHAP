#!/usr/bin/env python3
"""Smoke test: runs every registered checker on its own small vulnerable program in
testdata/c/<cwe>/ (testdata/python/ for the Python CWE-78 checker) and checks that it
reports at least one finding. This exercises the whole stack end to end: CPG build,
import into joern-server, injection of the shared Scala analysis modules, and each
checker's query.

  .venv/bin/python scripts/smoke_checkers.py [CWE-121 CWE-476 ...]"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))

from config.loader import load_cwe_registry  # noqa: E402
from engine.cpg_builder import build_cpg  # noqa: E402
from engine.joern_client import JoernServerClient  # noqa: E402

def toy_dir(cwe: str, language: str) -> Path | None:
    base = Path("testdata/python" if language == "python" else "testdata/c")
    tag = cwe.lower().replace("-", "")
    for d in sorted(base.iterdir()):
        if d.is_dir() and d.name.split("_")[0] == tag:
            return d
    return None

def main() -> int:
    wanted = set(sys.argv[1:])
    registry = load_cwe_registry()
    client = JoernServerClient(port=int(os.environ.get("JOERN_SERVER_PORT", "8080")), query_timeout_sec=600)
    if not client.health_check():
        print("ERROR: joern-server is not reachable. Start it with scripts/start_joern_server.sh")
        return 2
    Path(".cache").mkdir(exist_ok=True)
    failed = []
    for cwe, entry in registry.items():
        if wanted and cwe not in wanted:
            continue
        d = toy_dir(cwe, entry["language"])
        if d is None:
            print(f"{cwe:<9} SKIP  no test program")
            continue
        t0 = time.time()
        try:
            cpg = build_cpg(str(d), entry["language"], cache_dir=".cache/cpg_smoke")
            client.import_cpg(cpg, project_path=str(d))
            out = Path(f".cache/_smoke_{cwe}.json")
            out.unlink(missing_ok=True)
            client.run_query_to_file(Path(entry["query_file"]).read_text(encoding="utf-8"), out)
            n = len(json.loads(out.read_text())) if out.exists() and out.stat().st_size else 0
            status = "OK" if n > 0 else "FAIL"
            print(f"{cwe:<9} {status:<5} {n} finding(s) on {d}  ({time.time() - t0:.0f}s)", flush=True)
        except Exception as e:  # noqa: BLE001
            status = "FAIL"
            print(f"{cwe:<9} FAIL  {type(e).__name__}: {str(e)[:300]}", flush=True)
        if status != "OK":
            failed.append(cwe)
    print(f"\n{'all checkers passed' if not failed else 'FAILED: ' + ' '.join(failed)}")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
