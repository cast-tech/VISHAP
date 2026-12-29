from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

_FRONTEND_BY_LANGUAGE = {
    "c": "c2cpg.sh",
    "python": "pysrc2cpg",
}

def _resolve_joern_home() -> Path:
    if os.environ.get("JOERN_HOME"):
        return Path(os.environ["JOERN_HOME"])
    local = Path(__file__).resolve().parent.parent / "tools" / "joern-cli"
    if (local / "joern").exists():
        return local
    return Path.home() / "bin" / "joern" / "joern-cli"

_JOERN_BIN_DIR = _resolve_joern_home()

class CPGBuildError(RuntimeError):
    pass

def _frontend_path(language: str) -> str:
    if language not in _FRONTEND_BY_LANGUAGE:
        raise CPGBuildError(f"no CPG frontend configured for language: {language}")
    exe = _JOERN_BIN_DIR / _FRONTEND_BY_LANGUAGE[language]
    if exe.exists():
        return str(exe)
    return _FRONTEND_BY_LANGUAGE[language]

def _project_fingerprint(
    project_path: Path, include_dirs: tuple[str, ...] = (), exclude_files: tuple[str, ...] = ()
) -> str:
    h = hashlib.sha256()
    h.update(str(project_path.resolve()).encode())
    for d in include_dirs:
        h.update(b"\0include:")
        h.update(str(Path(d).resolve()).encode())
    for f in exclude_files:
        h.update(b"\0exclude:")
        h.update(f.encode())
    for root, _dirs, files in os.walk(project_path):
        for name in sorted(files):
            fp = Path(root) / name
            try:
                h.update(str(fp).encode())
                h.update(str(fp.stat().st_mtime_ns).encode())
            except OSError:
                continue
    return h.hexdigest()[:16]

_LARGE_FILE_EXCLUDE_BYTES = 600_000

def _auto_exclude_large_files(project: Path) -> list[str]:
    found = []
    for ext in ("*.c", "*.cpp", "*.cc", "*.h", "*.hpp"):
        for fp in project.rglob(ext):
            try:
                if fp.stat().st_size > _LARGE_FILE_EXCLUDE_BYTES:
                    found.append(str(fp.relative_to(project)))
            except OSError:
                continue
    return found

def _auto_include_dirs(project: Path) -> list[str]:
    candidates = ["include", "inc", "Include", "headers"]
    found = []
    for name in candidates:
        d = project / name
        if d.is_dir():
            found.append(str(d))
    return found

def build_cpg(
    project_path: str,
    language: str,
    cache_dir: str = ".cache/cpg",
    include_dirs: list[str] | None = None,
) -> str:
    project = Path(project_path)
    if not project.exists():
        raise CPGBuildError(f"project path does not exist: {project_path}")

    all_include_dirs = list(include_dirs or []) + (
        _auto_include_dirs(project) if language == "c" else []
    )
    exclude_files = _auto_exclude_large_files(project) if language == "c" else []
    if exclude_files:
        print(
            f"build_cpg: excluding {len(exclude_files)} file(s) over "
            f"{_LARGE_FILE_EXCLUDE_BYTES} bytes (likely generated data tables, "
            f"not application logic) from {project_path}: {exclude_files}"
        )

    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    fingerprint = _project_fingerprint(project, tuple(all_include_dirs), tuple(exclude_files))
    out_path = cache / f"{language}-{fingerprint}.bin"

    if out_path.exists():
        return str(out_path)

    frontend = _frontend_path(language)
    cmd = [frontend, str(project), "-o", str(out_path)]
    if language == "c":
        for f in exclude_files:
            cmd += ["--exclude", f]
        for d in all_include_dirs:
            cmd += ["--include", d]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0 or not out_path.exists():
        raise CPGBuildError(
            f"CPG build failed for {project_path} ({language}):\n"
            f"stdout: {result.stdout[-2000:]}\nstderr: {result.stderr[-2000:]}"
        )
    return str(out_path)
