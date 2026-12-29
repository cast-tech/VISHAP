#!/usr/bin/env python3
"""Benchmarks our C-language CWE detection queries against the NIST Juliet Test Suite
ground truth (testdata/juliet/)."""
from __future__ import annotations

import json
import random
import sys
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.loader import load_cwe_registry, load_settings
from engine.cpg_builder import build_cpg
from engine.joern_client import JoernServerClient
from engine.result_parser import enrich_finding, parse_joern_output
from fixer.llm_client import OllamaClient
from orchestrator.dedup import dedupe_findings, propagate_to_group
from orchestrator.triage import _LEGACY_SKIP_LLM_CWES, _SKIP_LLM_CWES, TriageAgent, triage_many
from schema.models import Finding, TriageStatus

JULIET_DIRS = {
    "CWE-121": "testdata/juliet/CWE121_Stack_Based_Buffer_Overflow",
    "CWE-122": "testdata/juliet/CWE122_Heap_Based_Buffer_Overflow",
    "CWE-401": "testdata/juliet/CWE401_Memory_Leak",
    "CWE-129": "testdata/juliet/CWE129_Improper_Validation_of_Array_Index",
    "CWE-134": "testdata/juliet/CWE134_Uncontrolled_Format_String",
    "CWE-78-C": "testdata/juliet/CWE78_OS_Command_Injection",
    "CWE-369": "testdata/juliet/CWE369_Divide_by_Zero",
    "CWE-124": "testdata/juliet/CWE124_Buffer_Underwrite",
    "CWE-126": "testdata/juliet/CWE126_Buffer_Overread",
    "CWE-127": "testdata/juliet/CWE127_Buffer_Underread",
    "CWE-191": "testdata/juliet/CWE191_Integer_Underflow",
    "CWE-415": "testdata/juliet/CWE415_Double_Free",
    "CWE-416": "testdata/juliet/CWE416_Use_After_Free",
    "CWE-457": "testdata/juliet/CWE457_Use_of_Uninitialized_Variable",
    "CWE-476": "testdata/juliet/CWE476_NULL_Pointer_Dereference",
    "CWE-590": "testdata/juliet/CWE590_Free_Memory_Not_on_Heap",
    "CWE-762": "testdata/juliet/CWE762_Mismatched_Memory_Management_Routines",
}

JULIET_TRIAGE_NUM_CTX = 4096

TRIAGE_RESULTS_OUT = Path(".cache/juliet_triage_results.json")
_TRIAGE_RESULTS_LOCK = threading.Lock()

def _record_triage_results(cwe_id: str, to_triage: list[Finding], always_review: bool = True) -> None:
    records = []
    for f in to_triage:
        method = f.taint_flow[-1].method if f.taint_flow else None
        if f.cwe_id in _SKIP_LLM_CWES:
            llm_called = False
        elif always_review:
            llm_called = True
        else:
            llm_called = f.engine_confidence != "high" and f.cwe_id not in _LEGACY_SKIP_LLM_CWES
        records.append({
            "cwe_id": cwe_id,
            "sink_file": f.sink_file,
            "sink_line": f.sink_line,
            "method": method,
            "ground_truth_label": classify(method) if method else None,
            "engine_confidence": f.engine_confidence,
            "llm_called": llm_called,
            "value_range_summary": f.metadata.get("value_range_summary"),
            "triage_status": f.triage_status.value if f.triage_status else None,
            "triage_explanation": f.triage_explanation,
        })
    with _TRIAGE_RESULTS_LOCK:
        existing = json.loads(TRIAGE_RESULTS_OUT.read_text()) if TRIAGE_RESULTS_OUT.exists() else []
        existing = [r for r in existing if r["cwe_id"] != cwe_id]
        existing.extend(records)
        TRIAGE_RESULTS_OUT.write_text(json.dumps(existing, indent=1))

GROUND_TRUTH_QUERY = """
val funcs = cpg.method.filter(m =>
  !m.isExternal && m.name != "<global>" &&
  (m.name.toLowerCase.contains("bad") || m.name.toLowerCase.contains("good") ||
   m.fullName.toLowerCase.contains("bad") || m.fullName.toLowerCase.contains("good"))
).l
def pointerCallTarget(call: io.shiftleft.codepropertygraph.generated.nodes.Call): Option[io.shiftleft.codepropertygraph.generated.nodes.Method] =
  call.receiver.l.collectFirst { case i: io.shiftleft.codepropertygraph.generated.nodes.Identifier => i }.flatMap { ptrIdent =>
    val m = ptrIdent.method
    val callLine = call.lineNumber.getOrElse(Int.MaxValue)
    m.ast.isCall.name("<operator>.assignment").l
      .filter(_.argument.l.headOption.exists { case t: io.shiftleft.codepropertygraph.generated.nodes.Identifier => t.name == ptrIdent.name; case _ => false })
      .filter(_.lineNumber.getOrElse(Int.MaxValue) < callLine)
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      .lastOption
      .flatMap(_.argument.l.drop(1).headOption.collect { case mr: io.shiftleft.codepropertygraph.generated.nodes.MethodRef => mr.methodFullName })
      .flatMap(fullName => cpg.method.filter(_.fullName == fullName).filterNot(_.isExternal).headOption)
  }

def resolvedCalleesOf(call: io.shiftleft.codepropertygraph.generated.nodes.Call): List[(String, String)] =
  if (call.name == "<operator>.pointerCall")
    pointerCallTarget(call).map(m => (m.file.name.headOption.getOrElse("?"), m.name)).toList
  else if (call.name.startsWith("<operator>")) call.callee.l.map(c => (c.file.name.headOption.getOrElse("?"), c.name))
  else {
    val direct = call.callee.l.filterNot(_.isExternal)
    val resolved = if (direct.nonEmpty) direct else {
      val callFile = call.file.name.headOption
      cpg.method.name(call.name).filterNot(_.isExternal).filter(_.file.name.headOption == callFile).l
    }
    (if (resolved.nonEmpty) resolved else call.callee.l).map(c => (c.file.name.headOption.getOrElse("?"), c.name))
  }
val json = funcs.map { m =>
  val file = m.file.name.headOption.getOrElse("?")
  val label = if (m.name.toLowerCase.contains("bad") || m.fullName.toLowerCase.contains("bad")) "bad" else "good"
  val calleesForM = m.call.l.flatMap(resolvedCalleesOf).distinct
    .map { case (cf, cn) => s\"\"\"{"file":"${cf}","name":"${cn}"}\"\"\" }.mkString(",")
  s\"\"\"{"name":"${m.name}","file":"${file}","label":"$label","callees":[$calleesForM]}\"\"\"
}.mkString(",")
java.nio.file.Files.write(java.nio.file.Paths.get("__VISHAP_OUT_FILE__"), (s"[$json]").getBytes("UTF-8"))
"""

def classify(name: str) -> str | None:
    n = name.lower()
    if "bad" in n:
        return "bad"
    if "good" in n:
        return "good"
    return None

def _compute_call_closure(
    entries: set[tuple[str, str]], callees: dict[tuple[str, str], list[tuple[str, str]]]
) -> dict[tuple[str, str], set[tuple[str, str]]]:
    closures: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for entry in entries:
        seen = {entry}
        frontier = [entry]
        for _ in range(6):
            if not frontier:
                break
            next_frontier = []
            for node in frontier:
                for callee in callees.get(node, []):
                    if callee not in seen:
                        seen.add(callee)
                        next_frontier.append(callee)
            frontier = next_frontier
        closures[entry] = seen
    return closures

def run_static_analysis(
    cwe_id: str, registry: dict, client: JoernServerClient, with_oracle: bool = False
) -> tuple[list[Finding], set, set, dict[tuple[str, str], set[str]]]:
    entry = registry[cwe_id]
    project_path = JULIET_DIRS[cwe_id]

    print(f"[{cwe_id}] building CPG for {project_path} ...")
    juliet_include = "testdata/juliet/testcasesupport"
    juliet_stub_include = "testdata/juliet_stub_headers"
    include_dirs = [d for d in [juliet_include, juliet_stub_include] if Path(d).is_dir()] \
        if entry["language"] == "c" else None
    cpg_path = build_cpg(project_path, entry["language"], cache_dir=".cache/cpg", include_dirs=include_dirs)
    client.import_cpg(cpg_path, project_path=project_path)
    client.set_interprocedural_vra_closed_program(True)
    client.set_wide_open_taint_sources(True)

    print(f"[{cwe_id}] enumerating ground-truth bad/good functions ...")
    gt_raw = client.run_query_to_json(GROUND_TRUTH_QUERY, Path(f".cache/juliet_gt_{cwe_id}.json"))
    all_bad = {(f["file"], f["name"]) for f in gt_raw if f["label"] == "bad"}
    all_good = {(f["file"], f["name"]) for f in gt_raw if f["label"] == "good"}
    callees = {
        (f["file"], f["name"]): [(c["file"], c["name"]) for c in f.get("callees", [])]
        for f in gt_raw
    }
    call_closure = _compute_call_closure(all_bad | all_good, callees)

    print(f"[{cwe_id}] running detection query ({entry['query_file']}) ...")
    query_text = Path(entry["query_file"]).read_text(encoding="utf-8")
    oracle_sites_path = Path(f".cache/juliet_oracle_sites_{cwe_id}.json")
    oracle_facts_path = Path(f".cache/juliet_oracle_facts_{cwe_id}.json")
    raw = client.run_query_to_json(
        query_text,
        Path(f".cache/juliet_result_{cwe_id}.json"),
        oracle_sites_file=oracle_sites_path if with_oracle else None,
    )
    if with_oracle and oracle_sites_path.exists() and oracle_sites_path.stat().st_size > 2:
        from fixer.llm_client import OllamaClient
        from orchestrator.oracle import run_oracle_phase

        import json as _json
        n_sites = len(_json.loads(oracle_sites_path.read_text()))
        print(f"[{cwe_id}] oracle: {n_sites} ambiguous site(s) recorded, asking the LLM (Pass 1.5) ...")
        oracle_settings = load_settings()
        llm = OllamaClient(oracle_settings["ollama"]["host"], oracle_settings["ollama"]["model"])
        run_oracle_phase(project_path, oracle_sites_path, oracle_facts_path, llm)
        facts = _json.loads(oracle_facts_path.read_text())
        n_facts = len(facts)
        print(f"[{cwe_id}] oracle: {n_facts}/{n_sites} site(s) resolved, filtering Pass 1's own findings ...")
        safe_keys = {
            (f["file"], f["line"], f["ident_name"])
            for f in facts
            if f["resolved_value"] == 1
        }
        raw = [
            r
            for r in raw
            if not (
                "oracle_ident_name" in r
                and (r.get("sink_file"), r.get("oracle_line"), r["oracle_ident_name"]) in safe_keys
            )
        ]
    findings = parse_joern_output(
        raw,
        run_id=uuid.uuid4(),
        project_path=project_path,
        cwe_id=cwe_id,
        bug_class=entry["label"],
        language=entry["language"],
        query_name=entry["query_file"],
    )
    return findings, all_bad, all_good, call_closure

def _findings_by_label(findings: list[Finding], predicate) -> tuple[dict[str, set[str]], list]:
    flagged_sinks: dict[str, set[str]] = {}
    fp_examples: list[tuple[str, str, int]] = []
    seen_fp_keys: set[tuple[str, str]] = set()

    for f in findings:
        if not f.taint_flow or not predicate(f):
            continue
        sink_step = f.taint_flow[-1]
        flagged_sinks.setdefault(f.sink_file, set()).add(sink_step.method)
        if classify(sink_step.method) == "good":
            key = (f.sink_file, sink_step.method)
            if key not in seen_fp_keys:
                fp_examples.append((sink_step.method, f.sink_file, f.sink_line))
            seen_fp_keys.add(key)

    return flagged_sinks, fp_examples

def _matched(
    entries: set[tuple[str, str]], closures: dict[tuple[str, str], set[tuple[str, str]]], flagged_sinks: dict[str, set[str]]
) -> set:
    matched = set()
    for e in entries:
        for cfile, cname in closures.get(e, {e}):
            if cname in flagged_sinks.get(cfile, set()):
                matched.add(e)
                break
    return matched

def _metrics(matched_bad: set, matched_good: set, all_bad: set, all_good: set) -> dict:
    tp = len(matched_bad)
    fp = len(matched_good)
    fn_funcs = all_bad - matched_bad
    fn = len(fn_funcs)
    tn = len(all_good - matched_good)

    precision = tp / (tp + fp) if (tp + fp) else float("nan")
    recall = tp / (tp + fn) if (tp + fn) else float("nan")
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) and precision == precision else float("nan")

    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "fn_examples": sorted(fn_funcs)[:8],
    }

def compute_static_metrics(
    cwe_id: str, findings: list[Finding], all_bad: set, all_good: set, call_closure: dict
) -> dict:
    flagged_sinks, fp_examples = _findings_by_label(findings, lambda f: True)
    matched_bad = _matched(all_bad, call_closure, flagged_sinks)
    matched_good = {e for e in all_good if e[1] in flagged_sinks.get(e[0], set())}
    m = _metrics(matched_bad, matched_good, all_bad, all_good)
    m.update({
        "cwe_id": cwe_id,
        "total_bad_functions": len(all_bad),
        "total_good_functions": len(all_good),
        "raw_finding_count": len(findings),
        "fp_examples": fp_examples[:8],
    })
    return m

def run_combined_benchmark(
    cwe_id: str,
    findings: list[Finding],
    all_bad: set,
    all_good: set,
    call_closure: dict,
    sample_size: int | None,
    seed: int,
    always_review: bool = True,
) -> dict:
    settings = load_settings()
    all_findings, representatives = dedupe_findings(findings)

    if always_review:
        rng = random.Random(seed)
        to_triage = representatives if sample_size is None else rng.sample(
            representatives, min(sample_size, len(representatives))
        )
        high_conf: list[Finding] = []
        sampled_medium = to_triage
        medium_conf = representatives
        print(
            f"[{cwe_id}] combined mode (always_review): {len(representatives)} representatives, "
            f"{'triaging ALL' if sample_size is None else f'sampling {len(to_triage)}'} through the LLM "
            "(no engine_confidence/CWE bypass)"
        )
    else:
        high_conf = [r for r in representatives if r.engine_confidence == "high"]
        medium_conf = [r for r in representatives if r.engine_confidence != "high"]

        if sample_size is None:
            sampled_medium = medium_conf
        else:
            rng = random.Random(seed)
            sampled_medium = rng.sample(medium_conf, min(sample_size, len(medium_conf)))
        to_triage = high_conf + sampled_medium

        print(
            f"[{cwe_id}] combined mode (legacy-bypass): {len(representatives)} representatives "
            f"({len(high_conf)} high-confidence, skip LLM; "
            f"{'triaging ALL' if sample_size is None else f'sampling {len(sampled_medium)}'}/{len(medium_conf)} medium-confidence)"
        )

    llm = OllamaClient(settings["ollama"]["host"], settings["ollama"]["model"])
    agent = TriageAgent(
        llm,
        num_ctx=JULIET_TRIAGE_NUM_CTX,
        temperature=settings["ollama"]["triage_temperature"],
        always_review=always_review,
    )

    start = time.time()
    project_path = JULIET_DIRS[cwe_id]
    for rep in to_triage:
        enrich_finding(rep, project_path)
    triage_many(agent, to_triage)
    for rep in to_triage:
        propagate_to_group(all_findings, rep)
    elapsed = time.time() - start
    print(f"[{cwe_id}]   triaged {len(to_triage)}/{len(to_triage)} in {elapsed:.1f}s")
    _record_triage_results(cwe_id, to_triage, always_review=always_review)

    triaged_sink_keys = {(r.sink_file, r.taint_flow[-1].method) for r in to_triage if r.taint_flow}
    triaged_findings = [f for f in all_findings if f.taint_flow and (f.sink_file, f.taint_flow[-1].method) in triaged_sink_keys]

    surviving = lambda f: f.triage_status != TriageStatus.dropped_false_positive  # noqa: E731
    flagged_sinks, fp_examples = _findings_by_label(triaged_findings, surviving)

    triaged_sinks_by_file: dict[str, set[str]] = {}
    for (tf, tm) in triaged_sink_keys:
        triaged_sinks_by_file.setdefault(tf, set()).add(tm)
    bad_covered = _matched(all_bad, call_closure, triaged_sinks_by_file)
    good_covered = {e for e in all_good if e in triaged_sink_keys}
    matched_bad = _matched(bad_covered, call_closure, flagged_sinks)
    matched_good = {e for e in good_covered if e[1] in flagged_sinks.get(e[0], set())}

    m = _metrics(matched_bad, matched_good, bad_covered, good_covered)
    m.update({
        "cwe_id": cwe_id,
        "sample_size_requested": sample_size,
        "always_review": always_review,
        "high_confidence_count": len(high_conf),
        "medium_confidence_sampled": len(sampled_medium),
        "medium_confidence_total": len(medium_conf),
        "total_representatives": len(representatives),
        "elapsed_sec": elapsed,
        "fp_examples": fp_examples[:8],
    })

    flagged_sinks_pre, _ = _findings_by_label(triaged_findings, lambda f: True)
    matched_bad_pre = _matched(bad_covered, call_closure, flagged_sinks_pre)
    matched_good_pre = {e for e in good_covered if e[1] in flagged_sinks_pre.get(e[0], set())}
    m_pre = _metrics(matched_bad_pre, matched_good_pre, bad_covered, good_covered)
    m["pre_triage"] = m_pre

    fp_dropped = m_pre["fp"] - m["fp"]
    tp_lost = m_pre["tp"] - m["tp"]
    print(
        f"[{cwe_id}] LLM judge impact on this sample (same {len(bad_covered)} bad / {len(good_covered)} good "
        f"covered functions, pre- vs post-triage): "
        f"TP {m_pre['tp']}->{m['tp']} ({'-' if tp_lost >= 0 else '+'}{abs(tp_lost)}), "
        f"FP {m_pre['fp']}->{m['fp']} ({'-' if fp_dropped >= 0 else '+'}{abs(fp_dropped)}), "
        f"Precision {m_pre['precision']:.3f}->{m['precision']:.3f}, Recall {m_pre['recall']:.3f}->{m['recall']:.3f}, "
        f"F1 {m_pre['f1']:.3f}->{m['f1']:.3f}"
    )
    return m

def print_static_report(results: list[dict]) -> None:
    print("\n" + "=" * 100)
    print("STATIC QUERY ONLY (no triage/fix)")
    print(f"{'CWE':<10}{'TP':>6}{'FP':>6}{'FN':>6}{'TN':>6}{'Precision':>12}{'Recall':>10}{'F1':>8}")
    print("-" * 100)
    for r in results:
        print(
            f"{r['cwe_id']:<10}{r['tp']:>6}{r['fp']:>6}{r['fn']:>6}{r['tn']:>6}"
            f"{r['precision']:>12.3f}{r['recall']:>10.3f}{r['f1']:>8.3f}"
        )
    print("=" * 100)
    for r in results:
        print(f"\n--- {r['cwe_id']} details (static) ---")
        print(f"  ground truth: {r['total_bad_functions']} bad functions, {r['total_good_functions']} good functions")
        print(f"  raw findings from query: {r['raw_finding_count']}")
        if r["fp_examples"]:
            print("  example false positives (flagged inside a good() function):")
            for name, file, line in r["fp_examples"]:
                print(f"    {file}:{line} in {name}()")
        if r["fn_examples"]:
            print("  example false negatives (bad() function, no finding):")
            for file, name in r["fn_examples"]:
                print(f"    {file} :: {name}()")

def print_combined_report(results: list[dict]) -> None:
    print("\n" + "=" * 100)
    print("STATIC QUERY + LITERAL FILTER + LLM TRIAGE (sampled - see per-CWE sample size)")
    print(f"{'CWE':<10}{'TP':>6}{'FP':>6}{'FN':>6}{'TN':>6}{'Precision':>12}{'Recall':>10}{'F1':>8}{'LLM sec':>10}")
    print("-" * 100)
    for r in results:
        print(
            f"{r['cwe_id']:<10}{r['tp']:>6}{r['fp']:>6}{r['fn']:>6}{r['tn']:>6}"
            f"{r['precision']:>12.3f}{r['recall']:>10.3f}{r['f1']:>8.3f}{r['elapsed_sec']:>10.1f}"
        )
    print("=" * 100)
    for r in results:
        print(f"\n--- {r['cwe_id']} details (combined, always_review={r['always_review']}) ---")
        if r["always_review"]:
            print(
                f"  {r['total_representatives']} deduped representatives total: "
                f"{r['medium_confidence_sampled']}/{r['medium_confidence_total']} sampled and triaged through the LLM "
                "(no bypass)"
            )
        else:
            print(
                f"  {r['total_representatives']} deduped representatives total: "
                f"{r['high_confidence_count']} high-confidence (skipped LLM, always included), "
                f"{r['medium_confidence_sampled']}/{r['medium_confidence_total']} medium-confidence sampled and triaged"
            )
        print(f"  LLM triage wall-clock: {r['elapsed_sec']:.1f}s for {r['medium_confidence_sampled']} calls")
        if r["fp_examples"]:
            print("  example false positives that SURVIVED triage (flagged inside a good() function):")
            for name, file, line in r["fp_examples"]:
                print(f"    {file}:{line} in {name}()")
        if r["fn_examples"]:
            print("  example false negatives within the sampled/covered set (bad() function, no surviving finding):")
            for file, name in r["fn_examples"]:
                print(f"    {file} :: {name}()")

if __name__ == "__main__":
    args = sys.argv[1:]
    with_triage = "--with-triage" in args
    args = [a for a in args if a != "--with-triage"]
    always_review = "--legacy-bypass" not in args
    args = [a for a in args if a != "--legacy-bypass"]

    with_oracle = "--with-oracle" in args
    args = [a for a in args if a != "--with-oracle"]

    sample_size = 150
    if "--sample-size" in args:
        idx = args.index("--sample-size")
        raw = args[idx + 1]
        sample_size = None if raw == "all" else int(raw)
        args = args[:idx] + args[idx + 2 :]

    requested = args or list(JULIET_DIRS.keys())
    if "CWE-129" in requested and not Path(JULIET_DIRS["CWE-129"]).is_dir():
        reason = "Juliet v1.3 C/C++ does not ship a standalone CWE-129 directory"
        if args:
            sys.exit(f"Cannot evaluate CWE-129: {reason}")
        print(f"SKIP CWE-129: {reason}", file=sys.stderr)
        requested.remove("CWE-129")
    registry = load_cwe_registry()
    missing = [c for c in requested if c not in registry]
    for c in missing:
        print(f"SKIP {c}: no registry entry (listed in JULIET_DIRS but no checker is registered for it)")
    requested = [c for c in requested if c in registry]
    import os
    _port = int(os.environ.get("JOERN_SERVER_PORT", "8080"))
    client = JoernServerClient(port=_port, query_timeout_sec=1800)

    if not client.health_check():
        print("ERROR: joern-server is not reachable. Start it with scripts/start_joern_server.sh")
        sys.exit(1)

    if with_triage and TRIAGE_RESULTS_OUT.exists():
        TRIAGE_RESULTS_OUT.unlink()

    from concurrent.futures import ThreadPoolExecutor

    def _print_static_line(r: dict) -> None:
        print(
            f"[{r['cwe_id']}] static result: TP {r['tp']} FP {r['fp']} FN {r['fn']} TN {r['tn']} "
            f"Precision {r['precision']:.3f} Recall {r['recall']:.3f} F1 {r['f1']:.3f}"
        )

    static_results = []
    triage_futures: list = []
    triage_pool = ThreadPoolExecutor(max_workers=1) if with_triage else None
    try:
        for cwe_id in requested:
            findings, all_bad, all_good, call_closure = run_static_analysis(cwe_id, registry, client, with_oracle=with_oracle)
            static_metrics = compute_static_metrics(cwe_id, findings, all_bad, all_good, call_closure)
            static_results.append(static_metrics)
            _print_static_line(static_metrics)
            if with_triage:
                triage_futures.append(
                    triage_pool.submit(
                        run_combined_benchmark, cwe_id, findings, all_bad, all_good, call_closure, sample_size,
                        seed=42, always_review=always_review,
                    )
                )
        combined_results = [f.result() for f in triage_futures] if with_triage else []
    finally:
        if triage_pool is not None:
            triage_pool.shutdown(wait=True)

    print_static_report(static_results)
    if with_triage:
        print_combined_report(combined_results)
