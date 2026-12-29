"""Live Claude second tier on Juliet, through the Message Batches API (50% price).
Prompts are built by orchestrator.oracle's own grouping, function-body reader and
SAFETY_VERDICT_TEMPLATE, and answers parsed by its own parse_safety_response - the exact
questions the Qwen tiers received. Only sites whose key tags a current Pass-1 finding are asked
(other sites cannot change any score). Facts go to .cache/juliet_oracle_facts_claude_<CWE>.json,
scored by scripts/llm_tiers/score_tier_offline.py claude_."""
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, ".")
from orchestrator.oracle import load_ambiguous_sites, group_ambiguous_sites, _read_function_body, build_safety_prompt, parse_safety_response, extended_function_context
EXT = os.environ.get("CLAUDE_TIER_EXT") == "1"
TAG = "claudeX_" if EXT else "claude_"
from scripts.run_juliet_benchmark import JULIET_DIRS

MODEL, EFFORT, MAX_TOKENS = "claude-haiku-5-5", "low", 8000
PRICE_IN, PRICE_OUT = 0.10, 0.50
CWES = ["CWE-124", "CWE-476", "CWE-415", "CWE-416", "CWE-121", "CWE-122", "CWE-126", "CWE-127",
        "CWE-129", "CWE-191", "CWE-369", "CWE-401", "CWE-457", "CWE-134", "CWE-78-C"]
D = Path(".cache/claude_tier"); D.mkdir(exist_ok=True)
STATE = D / ("batches_ext.json" if EXT else "batches.json")

def client():
    import anthropic
    if not os.environ.get("ANTHROPIC_API_KEY"):
        env = Path.home() / ".config/vishap/anthropic.env"
        for line in env.read_text().splitlines():
            if line.startswith("ANTHROPIC_API_KEY="):
                os.environ["ANTHROPIC_API_KEY"] = line.split("=", 1)[1].strip()
    return anthropic.Anthropic(max_retries=5)

def groups_for(cwe):
    raw = json.load(open(f".cache/juliet_result_{cwe}.json"))
    keys = {(r["sink_file"], r["oracle_line"], r["oracle_ident_name"]) for r in raw if "oracle_ident_name" in r}
    sites = [s for s in load_ambiguous_sites(Path(f".cache/juliet_oracle_sites_{cwe}.json")) if (s.file, s.line, s.ident_name) in keys]
    out = []
    for g in group_ambiguous_sites(sites):
        body = _read_function_body(JULIET_DIRS[cwe], g[0])
        if EXT:
            body += extended_function_context(JULIET_DIRS[cwe], g[0], body)
        out.append((g, build_safety_prompt(g, body)))
    return out, len(keys), len(sites)

def params(prompt):
    return {"model": MODEL, "max_tokens": MAX_TOKENS, "output_config": {"effort": EFFORT},
            "messages": [{"role": "user", "content": prompt}]}

def facts_from(group, text):
    return [{"file": s.file, "line": s.line, "ident_name": s.ident_name, "resolved_value": a,
             "source": "llm_oracle_claude", "raw_answer": str(a)}
            for s, a in zip(group, parse_safety_response(text, len(group))) if a is not None]

cmd = sys.argv[1]
if cmd == "estimate":
    tot_g = tot_c = 0
    for cwe in CWES:
        gs, nk, ns = groups_for(cwe)
        c = sum(len(p) for _, p in gs); tot_g += len(gs); tot_c += c
        print(f"{cwe:<9} tagged keys {nk:>5}  sites found {ns:>5}  groups {len(gs):>5}  prompt chars {c:>10,}")
    print(f"TOTAL groups {tot_g:,}  prompt chars {tot_c:,}  (~{tot_c/3.3/1e6:.1f} M input tokens)")
elif cmd == "pilot":
    cwe, n = sys.argv[2], int(sys.argv[3])
    gs, _, _ = groups_for(cwe)
    c = client(); ti = to = 0; t0 = time.time()
    for g, p in gs[:n]:
        r = c.messages.create(**params(p))
        text = "".join(b.text for b in r.content if b.type == "text")
        ti += r.usage.input_tokens; to += r.usage.output_tokens
        print(r.stop_reason, [f["resolved_value"] for f in facts_from(g, text)], f"in {r.usage.input_tokens} out {r.usage.output_tokens}", flush=True)
    per = (ti * PRICE_IN + to * PRICE_OUT) / 1e6 / n
    print(f"pilot {n} groups in {time.time()-t0:.0f}s: in {ti} out {to} -> ${per:.4f}/group standard, ${per/2:.4f}/group batch")
elif cmd == "submit":
    from anthropic.types.message_create_params import MessageCreateParamsNonStreaming
    from anthropic.types.messages.batch_create_params import Request
    c = client()
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    for cwe in (sys.argv[2:] or CWES):
        if cwe in state:
            print(cwe, "already submitted", state[cwe]["id"]); continue
        gs, _, _ = groups_for(cwe)
        tag = cwe.replace("-", "_")
        reqs = [Request(custom_id=f"{tag}_{i}", params=MessageCreateParamsNonStreaming(**params(p))) for i, (_, p) in enumerate(gs)]
        b = c.messages.batches.create(requests=reqs)
        state[cwe] = {"id": b.id, "n": len(reqs)}
        STATE.write_text(json.dumps(state, indent=1))
        print(cwe, "submitted", b.id, len(reqs), flush=True)
elif cmd == "collect":
    c = client()
    state = json.loads(STATE.read_text())
    while True:
        pending = [cwe for cwe, s in state.items() if not s.get("done")]
        for cwe in pending:
            b = c.messages.batches.retrieve(state[cwe]["id"])
            if b.processing_status != "ended":
                print(cwe, b.processing_status, b.request_counts.processing, "processing", flush=True); continue
            gs, _, _ = groups_for(cwe)
            tag = cwe.replace("-", "_")
            facts, ti, to, bad = [], 0, 0, {}
            for res in c.messages.batches.results(state[cwe]["id"]):
                i = int(res.custom_id[len(tag) + 1:])
                if res.result.type != "succeeded":
                    bad[res.result.type] = bad.get(res.result.type, 0) + 1; continue
                m = res.result.message
                ti += m.usage.input_tokens; to += m.usage.output_tokens
                if m.stop_reason == "refusal":
                    bad["refusal"] = bad.get("refusal", 0) + 1; continue
                facts += facts_from(gs[i][0], "".join(b.text for b in m.content if b.type == "text"))
            Path(f".cache/juliet_oracle_facts_{TAG}{cwe}.json").write_text(json.dumps(facts, indent=1))
            state[cwe].update(done=True, facts=len(facts), in_tok=ti, out_tok=to, not_ok=bad,
                              cost_usd=round((ti * PRICE_IN + to * PRICE_OUT) / 2e6, 2))
            STATE.write_text(json.dumps(state, indent=1))
            print(cwe, "collected", state[cwe], flush=True)
        if all(s.get("done") for s in state.values()):
            print("ALL COLLECTED, total $", round(sum(s["cost_usd"] for s in state.values()), 2)); break
        time.sleep(120)
