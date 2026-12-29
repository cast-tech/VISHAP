"""Start, stop and restart the local joern-server used by the benchmark and scan scripts."""
from __future__ import annotations

import os
import signal
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def port() -> int:
    return int(os.environ.get("JOERN_SERVER_PORT", "8080"))

def is_up(p: int | None = None, timeout: float = 3) -> bool:
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{p or port()}", timeout=timeout)
        return True
    except Exception as e:  # noqa: BLE001 - any HTTP answer (even an error status) means it is listening
        return hasattr(e, "code")

def _server_pids(p: int) -> list[int]:
    out = subprocess.run(["ps", "-eo", "pid=,args="], capture_output=True, text=True).stdout
    pids = []
    for line in out.splitlines():
        pid, _, args = line.strip().partition(" ")
        if "java" in args and "joern" in args and "--server" in args and f"--server-port {p}" in args:
            pids.append(int(pid))
    return pids

# Kills only a Joern server started with `--server-port <p>`, never other Java processes.
def stop(p: int | None = None) -> None:
    p = p or port()
    for pid in _server_pids(p):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    for _ in range(30):
        if not _server_pids(p) and not is_up(p, 1):
            return
        time.sleep(1)

def start(p: int | None = None, wait_sec: int = 300) -> None:
    p = p or port()
    log_path = ROOT / ".cache" / "joern_server.log"
    log_path.parent.mkdir(exist_ok=True)
    env = dict(os.environ, JOERN_SERVER_PORT=str(p))
    with open(log_path, "a") as log:
        subprocess.Popen(["bash", str(ROOT / "scripts" / "start_joern_server.sh")], stdout=log,
                         stderr=subprocess.STDOUT, env=env, start_new_session=True, cwd=ROOT)
    deadline = time.time() + wait_sec
    while time.time() < deadline:
        if is_up(p):
            return
        time.sleep(2)
    raise RuntimeError(f"joern-server did not start on port {p} within {wait_sec}s (see {log_path})")

def restart(p: int | None = None) -> None:
    stop(p)
    start(p)
