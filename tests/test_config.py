"""Registry and settings load, and every checker's query file is present."""
from pathlib import Path

from config import loader

def test_registry_has_all_checkers():
    reg = loader.load_cwe_registry()
    c = sorted(k for k, v in reg.items() if v["language"] == "c")
    assert len(c) == 17, c
    assert reg["CWE-78"]["language"] == "python"
    for entry in reg.values():
        q = Path(entry["query_file"])
        assert q.is_file(), q
        assert q.read_text().strip()

def test_settings_env_override(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "example:1234")
    monkeypatch.setenv("JOERN_SERVER_PORT", "9999")
    loader.load_settings.cache_clear()
    try:
        s = loader.load_settings()
        assert s["ollama"]["host"] == "http://example:1234"
        assert s["joern"]["server_port"] == 9999
    finally:
        loader.load_settings.cache_clear()

def test_shared_scala_modules_load():
    from engine import joern_client as jc

    for name in dir(jc):
        if name.startswith("_load_") and name.endswith("_definitions"):
            text = getattr(jc, name)()
            assert "object" in text, name
