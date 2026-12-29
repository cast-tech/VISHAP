from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from fixer.llm_client import OllamaClient
from orchestrator.prompts import (
    ARRAY_BOUNDS_CWES,
    PATTERN_BASED_CWES,
    SIZE_SENSITIVE_CWES,
    build_array_bounds_batched_triage_prompt,
    build_batched_triage_prompt,
    build_triage_prompt,
)
from schema.models import Finding, TriageStatus

_BATCHABLE_CWES = PATTERN_BASED_CWES | SIZE_SENSITIVE_CWES | ARRAY_BOUNDS_CWES

_LEGACY_SKIP_LLM_CWES = {
    "CWE-401", "CWE-415", "CWE-416", "CWE-457", "CWE-476", "CWE-762",
    "CWE-126", "CWE-127", "CWE-121", "CWE-122",
}
_SKIP_LLM_CWES = {"CWE-762"}

_STATUS_RE = re.compile(r"STATUS:\s*(\w+)", re.IGNORECASE)
_EXPLANATION_RE = re.compile(r"EXPLANATION:\s*(.*)", re.IGNORECASE | re.DOTALL)

_BATCH_BLOCK_RE = re.compile(
    r"FINDING\s+(\d+)\s*:\s*STATUS:\s*(\w+)\s*EXPLANATION:\s*(.*?)(?=FINDING\s+\d+\s*:|\Z)",
    re.IGNORECASE | re.DOTALL,
)

MAX_BATCH_SIZE = 20
SINGLE_TRIAGE_NUM_PREDICT = 300

_STATUS_MAP = {
    "confirmed": TriageStatus.confirmed,
    "likely_false_positive": TriageStatus.dropped_false_positive,
    "needs_review": TriageStatus.needs_review,
}

_SELF_CONTRADICTION_RE = re.compile(
    r"always true|always false|will occur in every execution path|"
    r"unlikely to be mutually exclusive|unlikely that (?:these|this)|"
    r"regardless of whether|both (?:sides|allocation and deallocation) will",
    re.IGNORECASE,
)

_HEDGE_GUARD_CWES = {"CWE-78-C", "CWE-401"}

_UNVERIFIED_HEDGE_RE = re.compile(
    r"without (?:more|further|additional) context|cannot be confirmed|"
    r"difficult to confirm|it'?s unlikely|it'?s improbable|does not appear to|"
    r"no indication|no evidence|not enough (?:information|context)|"
    r"hard to (?:say|tell|confirm)",
    re.IGNORECASE,
)

_MUTEX_CONTRADICTION_RE = re.compile(
    r"cannot (?:be|occur) on mutually exclusive branches|"
    r"does not genuinely differ at runtime|does not separate|"
    r"will never be on mutually exclusive|"
    r"always evaluates? to true, meaning both|"
    r"dereferenc\w*.{0,20}will still occur|dereferencing.{0,20}still happens",
    re.IGNORECASE,
)
_MUTEX_CONTRADICTION_CWES = {"CWE-416", "CWE-476"}

_UNINIT_POSSIBLE_RE = re.compile(
    r"(?:it'?s possible|could potentially)[^.]*(?:used without initialization|uninitialized)|"
    r"leading to an uninitialized read|cannot be confirmed as a false positive",
    re.IGNORECASE,
)
_UNINIT_POSSIBLE_CWES = {"CWE-457"}

def _apply_self_consistency_guard(
    status: TriageStatus, explanation: str, cwe_id: str | None = None
) -> tuple[TriageStatus, str]:
    if status != TriageStatus.dropped_false_positive:
        return status, explanation
    if _SELF_CONTRADICTION_RE.search(explanation):
        return TriageStatus.needs_review, (
            explanation
            + " [triage.py note: downgraded from likely_false_positive to needs_review - "
            "this explanation's own reasoning contradicted that verdict.]"
        )
    if cwe_id in _MUTEX_CONTRADICTION_CWES and _MUTEX_CONTRADICTION_RE.search(explanation):
        return TriageStatus.needs_review, (
            explanation
            + " [triage.py note: downgraded from likely_false_positive to needs_review - "
            "this explanation's own reasoning established the two events are NOT mutually "
            "exclusive (or that the dereference/use still occurs), which contradicts a "
            "false-positive verdict for this CWE.]"
        )
    if cwe_id in _UNINIT_POSSIBLE_CWES and _UNINIT_POSSIBLE_RE.search(explanation):
        return TriageStatus.needs_review, (
            explanation
            + " [triage.py note: downgraded from likely_false_positive to needs_review - "
            "this explanation states the uninitialized read is possible, which contradicts "
            "a false-positive verdict.]"
        )
    if cwe_id in _HEDGE_GUARD_CWES and _UNVERIFIED_HEDGE_RE.search(explanation):
        return TriageStatus.needs_review, (
            explanation
            + " [triage.py note: downgraded from likely_false_positive to needs_review - "
            "this explanation only hedges ('without further context', 'no indication', etc.) "
            "rather than stating a verified reason, which is not grounds for a false-positive verdict.]"
        )
    return status, explanation

def _parse_triage_response(response: str, cwe_id: str | None = None) -> tuple[TriageStatus, str]:
    status_match = _STATUS_RE.search(response)
    explanation_match = _EXPLANATION_RE.search(response)
    explanation = explanation_match.group(1).strip() if explanation_match else response.strip()

    if status_match:
        status = _STATUS_MAP.get(status_match.group(1).strip().lower())
        if status is not None:
            return _apply_self_consistency_guard(status, explanation, cwe_id)

    return TriageStatus.needs_review, explanation

def _parse_batched_triage_response(response: str, n: int, cwe_id: str | None = None) -> list[tuple[TriageStatus, str]]:
    by_index: dict[int, tuple[TriageStatus, str]] = {}
    for match in _BATCH_BLOCK_RE.finditer(response):
        idx_str, status_str, explanation = match.groups()
        try:
            idx = int(idx_str)
        except ValueError:
            continue
        status = _STATUS_MAP.get(status_str.strip().lower())
        if status is not None and 1 <= idx <= n:
            by_index[idx] = _apply_self_consistency_guard(status, explanation.strip(), cwe_id)

    fallback = (
        TriageStatus.needs_review,
        "The batched triage response didn't include a well-formed verdict for this finding - "
        "defaulting to needs_review rather than guessing.",
    )
    return [by_index.get(i, fallback) for i in range(1, n + 1)]

class TriageAgent:
    def __init__(
        self,
        llm: OllamaClient,
        num_ctx: int = 4096,
        temperature: float = 0.0,
        always_review: bool = True,
    ):
        self.llm = llm
        self.num_ctx = num_ctx
        self.temperature = temperature
        self.always_review = always_review

    def triage(self, finding: Finding) -> None:
        if finding.cwe_id in _SKIP_LLM_CWES:
            finding.triage_status = TriageStatus.confirmed
            finding.triage_explanation = (
                f"LLM triage is skipped for {finding.cwe_id}: on the Juliet corpus it made recall "
                "worse than trusting the static result."
            )
            return

        if not self.always_review and finding.engine_confidence == "high":
            finding.triage_status = TriageStatus.confirmed
            finding.triage_explanation = (
                "Static analysis proved this directly: the destination's declared capacity and the "
                "write length both resolved to compile-time constants, and the write length exceeds "
                "the capacity. No LLM judgment was needed for this one."
            )
            return

        if not self.always_review and finding.cwe_id in _LEGACY_SKIP_LLM_CWES:
            finding.triage_status = TriageStatus.confirmed
            finding.triage_explanation = (
                f"LLM triage is skipped for {finding.cwe_id}: on the Juliet corpus it made recall "
                "worse than trusting the static result, with no net F1 improvement."
            )
            return

        prompt = build_triage_prompt(finding)
        response = self.llm.generate(
            prompt, num_ctx=self.num_ctx, temperature=self.temperature, num_predict=SINGLE_TRIAGE_NUM_PREDICT
        )
        status, explanation = _parse_triage_response(response, finding.cwe_id)
        finding.triage_status = status
        finding.triage_explanation = explanation

    def triage_batch(self, findings: list[Finding]) -> None:
        if self.always_review:
            skip_llm = [f for f in findings if f.cwe_id in _SKIP_LLM_CWES]
            needs_llm = [f for f in findings if f.cwe_id not in _SKIP_LLM_CWES]
        else:
            skip_llm = [
                f for f in findings
                if f.cwe_id in _SKIP_LLM_CWES or f.engine_confidence == "high" or f.cwe_id in _LEGACY_SKIP_LLM_CWES
            ]
            needs_llm = [
                f for f in findings
                if f.cwe_id not in _SKIP_LLM_CWES and f.engine_confidence != "high" and f.cwe_id not in _LEGACY_SKIP_LLM_CWES
            ]
        for f in skip_llm:
            self.triage(f)
        if len(needs_llm) <= 1:
            for f in needs_llm:
                self.triage(f)
            return

        if needs_llm[0].cwe_id in (SIZE_SENSITIVE_CWES | ARRAY_BOUNDS_CWES):
            prompt = build_array_bounds_batched_triage_prompt(needs_llm)
        else:
            prompt = build_batched_triage_prompt(needs_llm)
        response = self.llm.generate(
            prompt,
            num_ctx=self.num_ctx,
            temperature=self.temperature,
            num_predict=SINGLE_TRIAGE_NUM_PREDICT * len(needs_llm),
        )
        verdicts = _parse_batched_triage_response(response, len(needs_llm), needs_llm[0].cwe_id)
        for f, (status, explanation) in zip(needs_llm, verdicts):
            f.triage_status = status
            f.triage_explanation = explanation

def group_for_batching(representatives: list[Finding]) -> list[list[Finding]]:
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    order: list[tuple[str, str, str]] = []
    singletons: list[Finding] = []
    for rep in representatives:
        if rep.cwe_id not in _BATCHABLE_CWES or not rep.taint_flow:
            singletons.append(rep)
            continue
        key = (rep.cwe_id, rep.sink_file, rep.taint_flow[-1].method)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(rep)

    result: list[list[Finding]] = []
    for key in order:
        members = groups[key]
        for i in range(0, len(members), MAX_BATCH_SIZE):
            result.append(members[i : i + MAX_BATCH_SIZE])
    result.extend([s] for s in singletons)
    return result

DEFAULT_TRIAGE_WORKERS = 8

def triage_many(agent: "TriageAgent", representatives: list[Finding], max_workers: int = DEFAULT_TRIAGE_WORKERS) -> None:
    groups = group_for_batching(representatives)

    def _run_group(group: list[Finding]) -> None:
        if len(group) == 1:
            agent.triage(group[0])
        else:
            agent.triage_batch(group)

    if len(groups) <= 1:
        for group in groups:
            _run_group(group)
        return

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        list(pool.map(_run_group, groups))
