from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

_CONFIG_DIR = Path(__file__).parent

@lru_cache
def load_settings() -> dict:
    import os

    with open(_CONFIG_DIR / "settings.yaml", encoding="utf-8") as f:
        s = yaml.safe_load(f)
    if os.environ.get("OLLAMA_HOST"):
        h = os.environ["OLLAMA_HOST"]
        s["ollama"]["host"] = h if h.startswith("http") else f"http://{h}"
    if os.environ.get("VISHAP_OLLAMA_MODEL"):
        s["ollama"]["model"] = os.environ["VISHAP_OLLAMA_MODEL"]
    if os.environ.get("JOERN_SERVER_HOST"):
        s["joern"]["server_host"] = os.environ["JOERN_SERVER_HOST"]
    if os.environ.get("JOERN_SERVER_PORT"):
        s["joern"]["server_port"] = int(os.environ["JOERN_SERVER_PORT"])
    return s

@lru_cache
def load_cwe_registry() -> dict[str, dict]:
    with open(_CONFIG_DIR / "cwe_registry.yaml", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return {entry["id"]: entry for entry in data["cwes"]}
