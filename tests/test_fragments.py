"""The real-world fragment dataset is complete and every fragment has a scorable bug location."""
import json
from collections import Counter
from pathlib import Path

from scripts.run_real_fragments_benchmark import extract_known_bug_lines

PREPARED = Path("testdata/real_world_fragments/prepared")
EXPECTED = {"CWE-78": 15, "CWE-121": 13, "CWE-122": 18, "CWE-124": 16, "CWE-126": 18, "CWE-127": 11,
            "CWE-129": 12, "CWE-134": 11, "CWE-191": 17, "CWE-369": 29, "CWE-401": 44, "CWE-415": 22,
            "CWE-416": 14, "CWE-457": 17, "CWE-476": 31, "CWE-590": 12, "CWE-762": 16}

def fragments():
    return sorted(p for p in PREPARED.glob("CWE-*/*") if p.suffix in (".c", ".cpp"))

def test_fragment_counts():
    got = Counter(p.parent.name for p in fragments())
    assert dict(got) == EXPECTED
    assert sum(got.values()) == 316

def test_every_fragment_has_marked_bug_location():
    methods = Counter()
    for p in fragments():
        method, lines = extract_known_bug_lines(p.read_text(encoding="utf-8", errors="replace"))
        assert lines, f"{p}: no bug-location marker"
        methods[method] += 1
    assert sum(methods.values()) == 316

def test_every_fragment_has_provenance_header():
    for p in fragments():
        head = p.read_text(encoding="utf-8", errors="replace")[:3000].lower()
        assert "commit" in head or "cve" in head or "fix" in head, p

def test_reference_results_cover_dataset():
    ref = json.loads(Path("results/real_fragments_results.json").read_text())
    keys = {f"{p.parent.name}/{p.name}" for p in fragments()}
    assert keys <= set(ref)
    hits = sum(bool((v.get("oracle") or {}).get("raw_hit_known_bug_line", v.get("hit_known_bug_line")))
               for k, v in ref.items() if k in keys)
    assert hits == 176
