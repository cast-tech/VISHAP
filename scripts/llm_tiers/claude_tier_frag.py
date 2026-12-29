"""Live Claude Haiku second tier on the real-world bug fragments.
Same model, effort, prompt builder, extended context and parser as the final Juliet run
(scripts/llm_tiers/claude_tier.py with CLAUDE_TIER_EXT=1) and the real-world corpus run. Input is what
scripts/run_real_fragments_benchmark.py keeps under .cache/realfrag_oracle/<CWE>/<frag>/ in
REALFRAG_ORACLE=1 mode: src/, sites.json, findings.json. Only sites whose key tags a raw
finding are asked. A finding is dropped only on an explicit SAFE for its own key."""
import dataclasses, json, os, sys, time
from pathlib import Path
sys.path.insert(0, ".")
from orchestrator.oracle import (load_ambiguous_sites, group_ambiguous_sites, _read_function_body,
                                 build_safety_prompt, parse_safety_response, extended_function_context)

MODEL, EFFORT, MAX_TOKENS = "claude-haiku-5-5", "low", 8000
PRICE_IN, PRICE_OUT = 0.10, 0.50
ROOT = Path(".cache/realfrag_oracle")
STATE = ROOT / "haiku_batch.json"
FACTS = ROOT / "haiku_facts.json"
RESULTS = Path(".cache/real_fragments_results_oracle.json")

def client():
    import anthropic
    if not os.environ.get("ANTHROPIC_API_KEY"):
        for line in (Path.home() / ".config/vishap/anthropic.env").read_text().splitlines():
            if line.startswith("ANTHROPIC_API_KEY="):
                os.environ["ANTHROPIC_API_KEY"] = line.split("=", 1)[1].strip()
    return anthropic.Anthropic(max_retries=5)

def frag_dirs():
    return sorted(d for d in ROOT.glob("*/*") if d.is_dir())

def groups():
    out = []
    for d in frag_dirs():
        sp = d / "sites.json"
        if not sp.exists():
            continue
        raw = json.loads((d / "findings.json").read_text())
        keys = {(r.get("sink_file"), r.get("oracle_line"), r["oracle_ident_name"]) for r in raw if "oracle_ident_name" in r}
        sites = [s for s in load_ambiguous_sites(sp) if (s.file, s.line, s.ident_name) in keys]
        src = str(d / "src")
        for gi, g in enumerate(group_ambiguous_sites(sites)):
            rg = [dataclasses.replace(s, file=Path(s.file).name) for s in g]
            body = _read_function_body(src, rg[0])
            body += extended_function_context(src, rg[0], body)
            cid = f"{d.parent.name}_{d.name}"[:58].replace("-", "_") + f"_{gi}"
            cid = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in cid)[-64:]
            out.append((cid, f"{d.parent.name}/{d.name}", g, build_safety_prompt(g, body)))
    return out

def params(prompt):
    return {"model": MODEL, "max_tokens": MAX_TOKENS, "output_config": {"effort": EFFORT},
            "messages": [{"role": "user", "content": prompt}]}

cmd = sys.argv[1]
if cmd == "estimate":
    gs = groups()
    print(f"groups {len(gs)}  fragments {len({g[1] for g in gs})}  prompt chars {sum(len(g[3]) for g in gs):,}")
    assert len({g[0] for g in gs}) == len(gs), "custom_id collision"
elif cmd == "submit":
    from anthropic.types.message_create_params import MessageCreateParamsNonStreaming
    from anthropic.types.messages.batch_create_params import Request
    assert not STATE.exists(), "already submitted"
    gs = groups()
    b = client().messages.batches.create(requests=[
        Request(custom_id=cid, params=MessageCreateParamsNonStreaming(**params(p))) for cid, _, _, p in gs])
    STATE.write_text(json.dumps({"id": b.id, "n": len(gs)}, indent=1))
    print("submitted", b.id, len(gs))
elif cmd == "collect":
    c = client(); st = json.loads(STATE.read_text())
    while (b := c.messages.batches.retrieve(st["id"])).processing_status != "ended":
        print(b.processing_status, b.request_counts.processing, "processing", flush=True); time.sleep(60)
    by_id = {cid: (fk, g) for cid, fk, g, _ in groups()}
    facts, ti, to, bad = [], 0, 0, {}
    for res in c.messages.batches.results(st["id"]):
        if res.result.type != "succeeded":
            bad[res.result.type] = bad.get(res.result.type, 0) + 1; continue
        m = res.result.message
        ti += m.usage.input_tokens; to += m.usage.output_tokens
        if m.stop_reason == "refusal":
            bad["refusal"] = bad.get("refusal", 0) + 1; continue
        fk, g = by_id[res.custom_id]
        text = "".join(x.text for x in m.content if x.type == "text")
        facts += [{"frag": fk, "file": s.file, "line": s.line, "ident_name": s.ident_name, "resolved_value": a}
                  for s, a in zip(g, parse_safety_response(text, len(g))) if a is not None]
    FACTS.write_text(json.dumps(facts, indent=1))
    st.update(done=True, facts=len(facts), in_tok=ti, out_tok=to, not_ok=bad,
              cost_usd=round((ti * PRICE_IN + to * PRICE_OUT) / 2e6, 4))
    STATE.write_text(json.dumps(st, indent=1)); print("collected", st)
