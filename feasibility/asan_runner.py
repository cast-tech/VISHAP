from __future__ import annotations

import os
import subprocess
import uuid
from pathlib import Path

from config.loader import load_settings
from schema.models import Finding, FeasibilityStatus, POCEvidence

_SHIM_SOURCE = Path(__file__).parent / "_malloc_counter.c"
_SHIM_CACHE = Path(".cache/malloc_counter.so")

def _ensure_shim_built() -> Path:
    if _SHIM_CACHE.exists():
        return _SHIM_CACHE
    _SHIM_CACHE.parent.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        ["clang", "-shared", "-fPIC", "-O2", str(_SHIM_SOURCE), "-o", str(_SHIM_CACHE), "-ldl"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0 or not _SHIM_CACHE.exists():
        raise RuntimeError(f"failed to build malloc-counter shim: {result.stderr[-2000:]}")
    return _SHIM_CACHE

def check_feasibility_leak(finding: Finding, project_path: str) -> None:
    settings = load_settings()
    scratch = Path(settings["poc"]["scratch_dir"])
    scratch.mkdir(parents=True, exist_ok=True)
    work_dir = scratch / f"leak-{uuid.uuid4().hex[:8]}"
    work_dir.mkdir(parents=True)

    c_files = list(Path(project_path).glob("*.c"))
    if not c_files:
        finding.feasibility_status = FeasibilityStatus.static_only_not_verified
        return

    try:
        shim = _ensure_shim_built()
    except RuntimeError:
        finding.feasibility_status = FeasibilityStatus.poc_failed
        return

    binary = work_dir / "target"
    compile_cmd = ["clang", "-g", "-O0", *[str(f) for f in c_files], "-o", str(binary)]
    poc_code = f"{' '.join(compile_cmd)}\nLD_PRELOAD={shim} {binary} <input>"

    compile_result = subprocess.run(compile_cmd, capture_output=True, text=True, errors="replace", timeout=60)
    if compile_result.returncode != 0:
        finding.feasibility_status = FeasibilityStatus.poc_failed
        finding.feasibility_evidence = POCEvidence(
            poc_code=poc_code,
            stdout=compile_result.stdout,
            stderr=compile_result.stderr,
            exit_code=compile_result.returncode,
            reproduced=False,
        )
        return

    env = os.environ.copy()
    env["LD_PRELOAD"] = str(shim)
    try:
        run_result = subprocess.run(
            [str(binary), "AAAA"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=settings["poc"]["timeout_sec"],
            env=env,
        )
    except subprocess.TimeoutExpired as e:
        finding.feasibility_status = FeasibilityStatus.poc_failed
        finding.feasibility_evidence = POCEvidence(
            poc_code=poc_code, stdout=e.stdout or "", stderr="timed out", exit_code=None, reproduced=False
        )
        return

    outstanding = 0
    for line in run_result.stderr.splitlines():
        if line.startswith("VISHAP_MALLOC_COUNTER outstanding="):
            outstanding = int(line.rsplit("=", 1)[1])

    reproduced = outstanding > 0
    finding.feasibility_status = FeasibilityStatus.poc_reproduced if reproduced else FeasibilityStatus.poc_failed
    finding.feasibility_evidence = POCEvidence(
        poc_code=poc_code,
        stdout=run_result.stdout,
        stderr=run_result.stderr,
        exit_code=run_result.returncode,
        reproduced=reproduced,
    )
