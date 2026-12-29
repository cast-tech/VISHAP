"""Live Claude Haiku 5.5 second tier on the real-world corpus, through the Message Batches API.
Same prompts, extended context, model settings and parser as the Juliet live tier
(scripts/llm_tiers/claude_tier.py, CLAUDE_TIER_EXT=1). Does not need Joern.
Usage: realworld_tier2.py estimate|submit|collect [project ...]  (after scan_projects.py --with-oracle)"""
import json, os, sys, time
from dataclasses import replace
from pathlib import Path
sys.path.insert(0, ".")
from engine.streaming_json import iter_json_array
from orchestrator.oracle import (AmbiguousSite, load_ambiguous_sites, group_ambiguous_sites, _read_function_body,
                                 build_safety_prompt, parse_safety_response, extended_function_context,
                                 _enclosing_function_lines)

MODEL, EFFORT, MAX_TOKENS = "claude-haiku-5-5", "low", 8000
PRICE_IN, PRICE_OUT = 0.10, 0.50
OUT = Path(".cache/scan")
SRC = Path(".cache/scan_src")
SITE_DIRS = [OUT]
D = Path(".cache/realworld_tier2"); D.mkdir(exist_ok=True)
STATE = D / os.environ.get("TIER2_STATE", "batches.json")
CHUNK = 10000
KIND = {"CWE-121": "overflow_safety", "CWE-122": "overflow_safety", "CWE-124": "array_index_safety",
        "CWE-126": "overread_safety", "CWE-127": "overread_safety", "CWE-129": "array_index_safety",
        "CWE-134": "format_string_safety", "CWE-191": "underflow_safety", "CWE-369": "divzero_safety",
        "CWE-401": "memory_leak_safety", "CWE-415": "double_free_safety", "CWE-416": "use_after_free_safety",
        "CWE-457": "uninit_read_safety", "CWE-476": "null_deref_safety", "CWE-78-C": "command_injection_safety"}
RISK = {"overflow_safety": "a write past the end of its buffer", "array_index_safety": "an out-of-bounds array index",
        "overread_safety": "a read past the end of its buffer", "format_string_safety": "an attacker-controlled format string",
        "underflow_safety": "an integer underflow / wraparound", "divzero_safety": "a division by zero",
        "memory_leak_safety": "a memory leak", "double_free_safety": "a double free",
        "use_after_free_safety": "a use after free", "uninit_read_safety": "a read of an uninitialized value",
        "null_deref_safety": "a NULL pointer dereference", "command_injection_safety": "OS command injection"}

def client():
    import anthropic
    if not os.environ.get("ANTHROPIC_API_KEY"):
        for line in (Path.home() / ".config/vishap/anthropic.env").read_text().splitlines():
            if line.startswith("ANTHROPIC_API_KEY="):
                os.environ["ANTHROPIC_API_KEY"] = line.split("=", 1)[1].strip()
    return anthropic.Anthropic(max_retries=5)

def summary():
    if not (OUT / "summary.json").exists():
        sys.exit("no scan results: run scripts/scan_projects.py --with-oracle --only <project> first")
    return json.loads((OUT / "summary.json").read_text())

def done_projects(s):
    by = {}
    for k, v in s.items():
        if "/" in k and isinstance(v, dict) and "status" in v:
            by.setdefault(k.split("/", 1)[0], []).append(v)
    return sorted(p for p, vs in by.items() if not any(v.get("status") == "PENDING" for v in vs))

def tagged_keys(p, c):
    f = OUT / p / f"{c}.json"
    if not f.exists() or f.stat().st_size < 3:
        return set()
    return {(r.get("sink_file"), int(r["oracle_line"]), r["oracle_ident_name"]) for r in iter_json_array(f) if "oracle_ident_name" in r}

def exact_sites(p, c):
    out = {}
    for d in SITE_DIRS:
        f = d / p / f"{c}.oracle_sites.json"
        if f.exists() and f.stat().st_size > 2:
            try:
                for s in load_ambiguous_sites(f):
                    out.setdefault((s.file, s.line, s.ident_name), s)
            except Exception:  # noqa: BLE001
                pass
    return out

_lines_cache = {}

def reconstruct(p, c, key):
    file, line, ident = key
    path = SRC / p / file
    if path not in _lines_cache:
        try:
            _lines_cache[path] = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            _lines_cache[path] = None
    lines = _lines_cache[path]
    if not lines or not (1 <= line <= len(lines)):
        return None
    b = _enclosing_function_lines(lines, line - 1)
    if b is None:
        return None
    start, end = b
    name = lines[start].split("(")[0].split()[-1].lstrip("*") if lines[start].split("(")[0].split() else "?"
    kind = KIND[c]
    q = (f"The {c} checker flags `{ident}` at line {line} (`{lines[line - 1].strip()[:160]}`) as possible "
         f"{RISK[kind]}; its own guard search found nothing in this function that rules this out. Given "
         f"everything shown, is it provably safe - i.e. can `{ident}` at line {line} never cause {RISK[kind]}?")
    return AmbiguousSite(file=file, line=line, ident_name=ident, enclosing_method=name, method_line_start=start + 1,
                         method_line_end=end + 1, question_kind=kind, attempted_context=q)

def requests_for(p):
    s = summary()
    out, stats = [], {"keys": 0, "exact": 0, "reconstructed": 0, "unbuildable": 0}
    for c in KIND:
        v = s.get(f"{p}/{c}")
        if not isinstance(v, dict) or v.get("status") != "OK" or not v.get("findings"):
            continue
        keys = tagged_keys(p, c)
        if not keys:
            continue
        ex = exact_sites(p, c)
        hf = OUT / p / f"{c}.haiku_facts.json"
        answered = {(x["file"], x["line"], x["ident_name"]) for x in json.loads(hf.read_text())} if hf.exists() else set()
        stats["already_answered"] = stats.get("already_answered", 0) + len(keys & answered)
        keys = keys - answered
        sites = []
        for k in sorted(keys, key=lambda k: (k[0] or "", k[1], k[2])):
            st = ex.get(k)
            if st is not None:
                stats["exact"] += 1
            else:
                st = reconstruct(p, c, k)
                if st is None:
                    stats["unbuildable"] += 1; continue
                stats["reconstructed"] += 1
            sites.append(st)
        stats["keys"] += len(keys)
        for i, g in enumerate(group_ambiguous_sites(sites)):
            body = _read_function_body(str(SRC / p), g[0])
            body += extended_function_context(str(SRC / p), g[0], body)
            out.append((f"{c}_{i}", c, g, build_safety_prompt(g, body)))
    return out, stats

def cid(p, rid):
    return f"{p}__{rid}".replace(".", "_")[:64]

cmd = sys.argv[1]
state = json.loads(STATE.read_text()) if STATE.exists() else {}
if cmd in ("estimate", "submit"):
    projs = [p for p in done_projects(summary()) if (sys.argv[2:] == [] or p in sys.argv[2:])]
    if cmd == "submit":
        from anthropic.types.message_create_params import MessageCreateParamsNonStreaming
        from anthropic.types.messages.batch_create_params import Request
        c = client()
    tot = {"req": 0, "chars": 0}
    first = json.loads((D / "batches.json").read_text()) if (D / "batches.json").exists() and STATE.name != "batches.json" else {}
    for p in projs:
        if p in state or p in first:
            continue
        rq, stats = requests_for(p)
        chars = sum(len(x[3]) for x in rq)
        tot["req"] += len(rq); tot["chars"] += chars
        print(f"{p:<14} keys {stats['keys']:>6} exact {stats['exact']:>6} recon {stats['reconstructed']:>6} unbuildable {stats['unbuildable']:>4} requests {len(rq):>6} chars {chars:>11,}", flush=True)
        if cmd == "submit" and rq:
            ids = []
            for j in range(0, len(rq), CHUNK):
                b = c.messages.batches.create(requests=[Request(custom_id=cid(p, rid), params=MessageCreateParamsNonStreaming(
                    model=MODEL, max_tokens=MAX_TOKENS, output_config={"effort": EFFORT},
                    messages=[{"role": "user", "content": pr}])) for rid, _, _, pr in rq[j:j + CHUNK]])
                ids.append(b.id)
            state[p] = {"ids": ids, "n": len(rq), **stats}
            STATE.write_text(json.dumps(state, indent=1))
        elif cmd == "submit":
            state[p] = {"ids": [], "n": 0, "done": True, **stats}
            STATE.write_text(json.dumps(state, indent=1))
    est_in = tot["chars"] / 3.3 / 1e6
    print(f"NEW: requests {tot['req']:,}  ~{est_in:.1f} M input tokens  ~${est_in * PRICE_IN / 2 + tot['req'] * 250 / 1e6 * PRICE_OUT / 2:.2f} (batch)")

def write_facts(p, c):
    rq, _ = requests_for(p)
    groups = {cid(p, rid): (cwe, g) for rid, cwe, g, _ in rq}
    facts, ti, to, bad = {}, 0, 0, {}
    for bid in state[p]["ids"]:
        for res in c.messages.batches.results(bid):
            if res.result.type != "succeeded":
                bad[res.result.type] = bad.get(res.result.type, 0) + 1; continue
            m = res.result.message; ti += m.usage.input_tokens; to += m.usage.output_tokens
            if m.stop_reason == "refusal":
                bad["refusal"] = bad.get("refusal", 0) + 1; continue
            if res.custom_id not in groups:
                bad["unmatched"] = bad.get("unmatched", 0) + 1; continue
            cwe, g = groups[res.custom_id]
            text = "".join(x.text for x in m.content if x.type == "text")
            for s, a in zip(g, parse_safety_response(text, len(g))):
                if a is not None:
                    facts.setdefault(cwe, []).append({"file": s.file, "line": s.line, "ident_name": s.ident_name,
                                                      "resolved_value": a, "source": "llm_oracle_claude_haiku",
                                                      "reconstructed": s.attempted_context.startswith(f"The {cwe} checker flags")})
    for cwe, fs in facts.items():
        hf = OUT / p / f"{cwe}.haiku_facts.json"
        old = json.loads(hf.read_text()) if hf.exists() else []
        new_keys = {(x["file"], x["line"], x["ident_name"]) for x in fs}
        hf.write_text(json.dumps([x for x in old if (x["file"], x["line"], x["ident_name"]) not in new_keys] + fs, indent=1))
    state[p].update(done=True, in_tok=ti, out_tok=to, not_ok=bad, cost_usd=round((ti * PRICE_IN + to * PRICE_OUT) / 2e6, 3))
    STATE.write_text(json.dumps(state, indent=1))
    print(p, "collected", {k: state[p][k] for k in ("n", "in_tok", "out_tok", "not_ok", "cost_usd")}, flush=True)

def score():
    s = summary(); rows = {}
    done = set()
    for sf in D.glob("batches*.json"):
        done |= {p for p, st in json.loads(sf.read_text()).items() if st.get("done")}
    cost = sum(st.get("cost_usd", 0) for sf in D.glob("batches*.json") for st in json.loads(sf.read_text()).values())
    for p in sorted(done):
        for c in KIND:
            v = s.get(f"{p}/{c}")
            if not isinstance(v, dict) or v.get("status") != "OK":
                continue
            ff = OUT / p / f"{c}.haiku_facts.json"
            safe = {(f["file"], f["line"], f["ident_name"]) for f in json.loads(ff.read_text()) if f["resolved_value"] == 1} if ff.exists() else set()
            r = rows.setdefault(c, [0, 0, 0, 0])
            for name, idx in ((f"{c}.json", 0), (f"{c}.oracle.json", 2)):
                f = OUT / p / name
                if not f.exists() or f.stat().st_size < 3:
                    continue
                for x in iter_json_array(f):
                    r[idx] += 1
                    if not ("oracle_ident_name" in x and (x.get("sink_file"), int(x["oracle_line"]), x["oracle_ident_name"]) in safe):
                        r[idx + 1] += 1
    T = [sum(r[i] for r in rows.values()) for i in range(4)]
    lines = [f"{'CWE':<9}{'raw':>8}{'Haiku':>8}{'Qwen':>8}{'Q+H':>8}"] + \
            [f"{c:<9}{r[0]:>8}{r[1]:>8}{r[2]:>8}{r[3]:>8}" for c, r in sorted(rows.items())] + \
            [f"{'TOTAL':<9}{T[0]:>8}{T[1]:>8}{T[2]:>8}{T[3]:>8}",
             f"projects {len(done)}  cost ${cost:.2f}"]
    (D / "score.txt").write_text("\n".join(lines) + "\n"); print("\n".join(lines))

if cmd == "collect":
    c = client()
    while True:
        pending = [p for p, st in state.items() if not st.get("done")]
        for p in pending:
            if all(c.messages.batches.retrieve(b).processing_status == "ended" for b in state[p]["ids"]):
                write_facts(p, c)
        if all(st.get("done") for st in state.values()):
            score(); break
        time.sleep(120)
elif cmd == "score":
    score()
