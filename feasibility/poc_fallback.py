from __future__ import annotations

import subprocess
import uuid
from pathlib import Path

from config.loader import load_settings
from schema.models import Finding, FeasibilityStatus, POCEvidence

_SENTINEL_MARKER = "vishap_poc_marker"

def _build_poc_script(finding: Finding, project_path: str, marker_file: Path) -> str:
    if finding.cwe_id == "CWE-78":
        module_path = Path(project_path) / "app.py"
        return (
            f"import sys\n"
            f"sys.path.insert(0, {str(Path(project_path).resolve())!r})\n"
            f"import runpy, os\n"
            f"payload = 'localhost; touch {marker_file}'\n"
            f"sys.argv = ['app.py', payload]\n"
            f"runpy.run_path({str(module_path.resolve())!r}, run_name='__main__')\n"
        )
    raise ValueError(f"no PoC generator registered for {finding.cwe_id}")

def check_feasibility_poc(finding: Finding, project_path: str, python_exe: str = "python3") -> None:
    settings = load_settings()
    scratch = Path(settings["poc"]["scratch_dir"])
    scratch.mkdir(parents=True, exist_ok=True)
    marker_file = scratch / f"marker-{uuid.uuid4().hex[:8]}.txt"

    try:
        poc_code = _build_poc_script(finding, project_path, marker_file)
    except ValueError:
        finding.feasibility_status = FeasibilityStatus.static_only_not_verified
        return

    poc_path = scratch / f"poc-{uuid.uuid4().hex[:8]}.py"
    poc_path.write_text(poc_code, encoding="utf-8")

    try:
        result = subprocess.run(
            [python_exe, str(poc_path)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=settings["poc"]["timeout_sec"],
        )
    except subprocess.TimeoutExpired as e:
        finding.feasibility_status = FeasibilityStatus.poc_failed
        finding.feasibility_evidence = POCEvidence(
            poc_code=poc_code, stdout=e.stdout or "", stderr="timed out", exit_code=None, reproduced=False
        )
        return

    reproduced = marker_file.exists()
    finding.feasibility_evidence = POCEvidence(
        poc_code=poc_code,
        stdout=result.stdout,
        stderr=result.stderr,
        exit_code=result.returncode,
        reproduced=reproduced,
    )
    finding.feasibility_status = FeasibilityStatus.poc_reproduced if reproduced else FeasibilityStatus.poc_failed

    if marker_file.exists():
        marker_file.unlink()
