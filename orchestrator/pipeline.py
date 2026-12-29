from __future__ import annotations

import uuid
from typing import Callable, Optional

from config.loader import load_cwe_registry, load_settings
from engine.query_runner import run_queries_for_cwes
from engine.result_parser import enrich_finding
from feasibility.asan_runner import check_feasibility_leak
from feasibility.poc_fallback import check_feasibility_poc
from fixer.fix_generator import FixGenerator
from fixer.llm_client import OllamaClient
from orchestrator.second_tier import SecondTierConfig, claude_review
from orchestrator.dedup import dedupe_findings, propagate_to_group
from orchestrator.triage import DEFAULT_TRIAGE_WORKERS, TriageAgent, triage_many
from schema.models import Finding, FeasibilityStatus, TriageStatus
from schema.storage import save_findings

ProgressCallback = Callable[[str], None]

def run_pipeline(
    project_path: str,
    cwe_ids: list[str],
    progress_callback: Optional[ProgressCallback] = None,
    second_tier: Optional[SecondTierConfig] = None,
) -> list[Finding]:

    def report(msg: str) -> None:
        if progress_callback is not None:
            progress_callback(msg)

    settings = load_settings()
    registry = load_cwe_registry()
    run_id = uuid.uuid4()

    report(f"Building CPG(s) and running {len(cwe_ids)} CWE quer{'y' if len(cwe_ids) == 1 else 'ies'}...")
    raw_findings = run_queries_for_cwes(project_path, cwe_ids, run_id=run_id)
    report(f"Static analysis found {len(raw_findings)} raw finding(s).")

    all_findings, representatives = dedupe_findings(raw_findings)
    report(f"Deduplicated to {len(representatives)} unique finding(s).")

    llm = OllamaClient(settings["ollama"]["host"], settings["ollama"]["model"])
    triage_agent = TriageAgent(
        llm,
        num_ctx=settings["ollama"]["triage_num_ctx"],
        temperature=settings["ollama"]["triage_temperature"],
        always_review=settings.get("triage", {}).get("always_review", True),
    )
    fix_gen = FixGenerator(
        llm,
        num_ctx=settings["ollama"]["fix_num_ctx"],
        temperature=settings["ollama"]["fix_temperature"],
    )

    sqlite_path = settings["storage"]["sqlite_path"]
    total = len(representatives)
    report_every = max(1, total // 200)

    for rep in representatives:
        enrich_finding(rep, project_path)

    report(f"Triaging {total} finding(s) with local LLM ({DEFAULT_TRIAGE_WORKERS}-way concurrent, batched where possible)...")
    triage_many(triage_agent, representatives)
    report("Triage complete.")

    if second_tier is not None:
        candidates = [r for r in representatives if r.triage_status != TriageStatus.dropped_false_positive]
        report(f"Claude second tier ({second_tier.model}): reviewing {len(candidates)} finding(s) the local triage kept...")
        res = claude_review(candidates, second_tier.api_key, second_tier.model, second_tier.effort,
                            progress=report)
        report(f"Claude second tier: {res.reviewed} reviewed, {res.failed} failed, "
               f"{res.input_tokens} in / {res.output_tokens} out tokens, about ${res.cost_usd(second_tier.model):.4f}.")

    for i, rep in enumerate(representatives, start=1):
        verbose = (i % report_every == 0) or (i == total)
        prefix = f"[{i}/{total}] {rep.cwe_id} at {rep.sink_file}:{rep.sink_line}"

        if verbose:
            report(f"{prefix}: triage result = {rep.triage_status.value}")

        dropped = rep.triage_status == TriageStatus.dropped_false_positive or (
            rep.second_tier_status == TriageStatus.dropped_false_positive)
        if not dropped:
            strategy = registry[rep.cwe_id]["feasibility_strategy"]
            if strategy == "static_only":
                rep.feasibility_status = FeasibilityStatus.static_only_not_verified
            else:
                if verbose:
                    report(f"{prefix}: running feasibility check ({strategy})...")
                if strategy == "leak":
                    check_feasibility_leak(rep, project_path)
                else:
                    check_feasibility_poc(rep, project_path)
                if verbose:
                    report(f"{prefix}: feasibility result = {rep.feasibility_status.value}")

            rep.suggested_fix = fix_gen.generate_fix(rep)
        elif verbose:
            report(f"{prefix}: dropped as likely false positive, skipping feasibility/fix.")

        propagate_to_group(all_findings, rep)

        save_findings(sqlite_path, [rep])

    report("Done.")
    return all_findings
