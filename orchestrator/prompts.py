from __future__ import annotations

from schema.models import Finding

def _render_flow(finding: Finding) -> str:
    lines = []
    for i, step in enumerate(finding.taint_flow, start=1):
        lines.append(f"  {i}. {step.file}:{step.line_start} in {step.method}()  ->  {step.code_snippet}")
    return "\n".join(lines)

def _render_resolved_facts(finding: Finding, label: str) -> str:
    facts = finding.metadata.get("resolved_facts")
    if facts:
        lines = [f"{label}:"]
        for key, value in facts.items():
            lines.append(f"  - {key.replace('_', ' ')}: {value}")
        return "\n".join(lines)
    return f"{label}: {finding.metadata.get('value_range_summary', 'not available')}"

def _render_resolved_facts_inline(finding: Finding) -> str:
    facts = finding.metadata.get("resolved_facts")
    if facts:
        return "; ".join(f"{key.replace('_', ' ')}: {value}" for key, value in facts.items())
    return finding.metadata.get("value_range_summary", "not available")

ABSENCE_FLOW_CWES = {"CWE-401"}

SOURCE_VERIFIED_CWES = {"CWE-134", "CWE-78-C"}

SIZE_SENSITIVE_CWES = {"CWE-121", "CWE-122"}

ARRAY_BOUNDS_CWES = {"CWE-129", "CWE-124", "CWE-126", "CWE-127"}

ARRAY_BOUNDS_TRIAGE_TEMPLATE = """You are a security code reviewer. Analyze this potential vulnerability finding.

CWE: {cwe_id} - {bug_class}
Language: {language}
Source: {source_file}:{source_line}
Sink: {sink_file}:{sink_line}

{resolved_facts_block}
It could not resolve both the array size and the index to exact compile-time
constants - if it could, this finding would have been auto-decided without reaching
you at all (see orchestrator/triage.py's TriageAgent.triage()). So at least one of
those two values is genuinely unresolved, not just hard to see.

Taint flow (source to sink), one step per line. The step at the sink now spans its
WHOLE enclosing function, so the array's own declaration should be visible below if
it's declared in this function:
{flow}

Use the resolved value(s) above together with the array's declaration (if visible in
the flow) to judge whether the index can plausibly go out of bounds. If genuinely
neither side gives you a real signal, say so plainly and mark needs_review rather
than guessing.

Decide whether this is a real, exploitable issue. Respond in EXACTLY this format, nothing else:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <2-4 sentences explaining the flow and your reasoning>
"""

PATTERN_BASED_CWES = {"CWE-415", "CWE-416", "CWE-457", "CWE-476", "CWE-762"}

PATTERN_BASED_TRIAGE_TEMPLATE = """You are a security code reviewer. Analyze this potential vulnerability finding.

CWE: {cwe_id} - {bug_class}
Language: {language}
Sink: {sink_file}:{sink_line}

Static analysis found: {value_range_summary}

This was found by a function-wide heuristic: it searched the WHOLE enclosing
function for a specific event (a reassignment, a NULL-check, an initializing
assignment - depending on the CWE) between two line numbers and found none. This is
NOT full control-flow-graph dominance analysis - it's possible the two events this
finding is about actually sit on mutually exclusive branches (e.g. one inside an
`if` and the other inside its `else`), in which case this would be a false positive
that the heuristic can't detect on its own. That is the main thing to check for.

Only mark likely_false_positive if you can NAME the specific branch condition that
separates the two events, and that condition is genuinely data-dependent. A literal
comparison of constants (e.g. `if(1)`, `if(5==5)`, `if(7!=8)`) or a variable whose
value in this file is a hardcoded constant (e.g. `globalTrue`/`globalFalse` always
set to 1/0) is NOT a mutually exclusive branch - both sides of it always run (or
neither ever does) every single time this function executes, so it separates
nothing. If the two events are not actually guarded by a condition you can point to
by name whose value can genuinely differ at runtime, mark needs_review instead of
guessing - an unverified hedge is not grounds for a false-positive verdict.

Function body (for context, spans the whole enclosing function):
{flow}

Decide whether this is a real, exploitable issue. Respond in EXACTLY this format, nothing else:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <2-4 sentences explaining your reasoning>
"""

SIZE_SENSITIVE_TRIAGE_TEMPLATE = """You are a security code reviewer. Analyze this potential vulnerability finding.

CWE: {cwe_id} - {bug_class}
Language: {language}
Source: {source_file}:{source_line}
Sink: {sink_file}:{sink_line}

{resolved_facts_block}
It could not resolve both sides to exact compile-time constants - if it could, this
finding would have been auto-decided without reaching you at all (see
orchestrator/triage.py's TriageAgent.triage()). So at least one side above is
genuinely unresolved, not just hard to see.

Taint flow (source to sink), one step per line. The step at the sink now spans its
WHOLE enclosing function (not just the sink call), so the destination buffer's own
declaration should be visible below if it's declared in this function:
{flow}

Use the resolved value(s) above together with the destination's declaration (if
visible in the flow) to judge magnitude: a resolved capacity next to an unresolved,
externally-influenced length is exactly the unbounded-write pattern this CWE
targets. If genuinely neither side gives you a real signal, say so plainly and mark
needs_review rather than guessing.

A function that null-terminates or truncates the destination AFTER the copy/
concatenation (e.g. `dest[n-1] = '\\0'`) is NOT evidence of safety by itself - if the
write itself was unbounded, the overflow already happened at the moment of the
write, before that null-terminator line ever executes. Only treat this as safe if
the COPY/CONCATENATION ITSELF is bounded before it runs - e.g. a length argument
(snprintf's size, strncpy's n, strncat's n) that is <= the resolved capacity, or an
explicit length check against that capacity before the write. "The buffer is
null-terminated afterward" or "the code truncates it" is not that.

Decide whether this is a real, exploitable issue. Respond in EXACTLY this format, nothing else:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <2-4 sentences explaining the flow and your reasoning>
"""

PATTERN_BASED_BATCH_TRIAGE_TEMPLATE = """You are a security code reviewer. Analyze these {n} potential vulnerability findings - they are all in the SAME function, but must be judged INDEPENDENTLY (they can have different verdicts).

CWE: {cwe_id} - {bug_class}
Language: {language}

Each finding below was found by a function-wide heuristic: it searched the WHOLE
enclosing function for a specific event (a reassignment, a NULL-check, an initializing
assignment - depending on the CWE) between two line numbers and found none. This is
NOT full control-flow-graph dominance analysis - it's possible the two events a given
finding is about actually sit on mutually exclusive branches (e.g. one inside an `if`
and the other inside its `else`), in which case THAT finding would be a false positive
the heuristic can't detect on its own. Check for this independently for each finding -
one being a false positive doesn't mean the others are.

Only mark a finding likely_false_positive if you can NAME the specific branch
condition that separates its two events, and that condition is genuinely
data-dependent. A literal comparison of constants (e.g. `if(1)`, `if(5==5)`,
`if(7!=8)`) or a variable whose value in this file is a hardcoded constant (e.g.
`globalTrue`/`globalFalse` always set to 1/0) is NOT a mutually exclusive branch -
both sides of it always run (or neither ever does) every single time this function
executes, so it separates nothing. If a finding's two events are not actually
guarded by a condition you can point to by name whose value can genuinely differ at
runtime, mark that finding needs_review instead of guessing.

Function body (shared context for all {n} findings below):
{function_body}

Findings to judge, each an independent line in the function above:
{findings_list}

Respond with EXACTLY {n} blocks, one per finding, in this format and nothing else - no
other text before, between, or after the blocks:
FINDING 1:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <1-3 sentences explaining your reasoning for this specific finding>
FINDING 2:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <1-3 sentences>
(continue through FINDING {n})
"""

ARRAY_BOUNDS_BATCH_TRIAGE_TEMPLATE = """You are a security code reviewer. Analyze these {n} potential vulnerability findings - they are all in the SAME function, but must be judged INDEPENDENTLY (they can have different verdicts).

CWE: {cwe_id} - {bug_class}
Language: {language}

Each finding below is a bounds-sensitive read/write where static analysis
(arithmetic, not a guess) could not resolve BOTH sides to exact compile-time
constants - if it could, that finding would have been auto-decided without
reaching you at all. So for each finding, at least one side is genuinely
unresolved, not just hard to see.

Function body (shared context for all {n} findings below - the buffer/array's own
declaration should be visible here if it's declared in this function):
{function_body}

Findings to judge, each an independent line in the function above - use the
resolved value(s) given for EACH finding together with the declaration visible
above to judge whether that specific access can plausibly go out of bounds. Check
independently for each finding - one being a false positive doesn't mean the
others are. For a write/copy finding specifically: a null-terminator or truncation
AFTER the copy/concatenation is NOT evidence of safety - if the write itself was
unbounded, the overflow already happened before that line runs. Only treat it as
safe if the copy/concatenation itself is bounded (a length argument <= the
resolved capacity, or an explicit check before the write):
{findings_list}

Respond with EXACTLY {n} blocks, one per finding, in this format and nothing else - no
other text before, between, or after the blocks:
FINDING 1:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <1-3 sentences explaining your reasoning for this specific finding>
FINDING 2:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <1-3 sentences>
(continue through FINDING {n})
"""

TRIAGE_TEMPLATE = """You are a security code reviewer. Analyze this potential vulnerability finding.

CWE: {cwe_id} - {bug_class}
Language: {language}
Source: {source_file}:{source_line}
Sink: {sink_file}:{sink_line}

Taint flow (source to sink), one step per line:
{flow}

Decide whether this is a real, exploitable issue. Respond in EXACTLY this format, nothing else:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <2-4 sentences explaining the flow and your reasoning>
"""

SOURCE_VERIFIED_TRIAGE_TEMPLATE = """You are a security code reviewer. Analyze this potential vulnerability finding.

CWE: {cwe_id} - {bug_class}
Language: {language}
Source: {source_file}:{source_line}
Sink: {sink_file}:{sink_line}

Taint flow (source to sink), one step per line:
{flow}
{source_verification}
Decide whether this is a real, exploitable issue. Respond in EXACTLY this format, nothing else:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <2-4 sentences explaining the flow and your reasoning>
"""

ABSENCE_FLOW_TRIAGE_TEMPLATE = """You are a security code reviewer. Analyze this potential vulnerability finding.

CWE: {cwe_id} - {bug_class}
Language: {language}
Allocation site: {sink_file}:{sink_line}

Static analysis exhaustively searched every path in the enclosing function's control
flow and found NO call that releases the variable allocated here:
{flow}

This means the analysis is confident about the enclosing function's own code: the
allocation is never released *within this function*. It could still be legitimate if
the pointer is returned to the caller, or stored into an out-parameter/global the
caller can reach - but only mark likely_false_positive if the snippet above ACTUALLY
shows a `return` of this pointer, or an assignment of it to an out-parameter/global,
that visibly escapes the function. Passing the pointer as an argument to another
function is NOT by itself evidence of an escape - you cannot see that other
function's body here, so you have no way to verify whether it frees, stores, or drops
the pointer. A function's name (e.g. one ending in "Sink") is not evidence either -
do not infer disposal, or lack of it, from naming alone. If you cannot point to a
concrete return or out-parameter/global write visible in the snippet above, mark
needs_review, not likely_false_positive - an unverifiable guess is not grounds for a
false-positive verdict.

Decide whether this is a real, exploitable issue. Respond in EXACTLY this format, nothing else:
STATUS: <confirmed|likely_false_positive|needs_review>
EXPLANATION: <2-4 sentences explaining your reasoning>
"""

FIX_TEMPLATE = """You are a security engineer. Suggest a minimal fix for this vulnerability.

CWE: {cwe_id} - {bug_class}
Language: {language}
Sink: {sink_file}:{sink_line}

Taint flow (source to sink), one step per line:
{flow}
{evidence}
Respond in EXACTLY this format, nothing else:
DIFF:
<a minimal unified diff that fixes the vulnerability>
EXPLANATION: <1-3 sentences explaining the fix>
"""

def build_triage_prompt(finding: Finding) -> str:
    if finding.cwe_id in ABSENCE_FLOW_CWES:
        template = ABSENCE_FLOW_TRIAGE_TEMPLATE
    elif finding.cwe_id in SIZE_SENSITIVE_CWES:
        template = SIZE_SENSITIVE_TRIAGE_TEMPLATE
    elif finding.cwe_id in ARRAY_BOUNDS_CWES:
        template = ARRAY_BOUNDS_TRIAGE_TEMPLATE
    elif finding.cwe_id in PATTERN_BASED_CWES:
        template = PATTERN_BASED_TRIAGE_TEMPLATE
    elif finding.cwe_id in SOURCE_VERIFIED_CWES:
        template = SOURCE_VERIFIED_TRIAGE_TEMPLATE
    else:
        template = TRIAGE_TEMPLATE
    source_verification = ""
    verified_summary = finding.metadata.get("value_range_summary")
    if finding.cwe_id in SOURCE_VERIFIED_CWES and verified_summary:
        source_verification = (
            f"\nStatic analysis (not a guess) found: {verified_summary}\nThis is strong, "
            f"engine-verified evidence for likely_false_positive - but still check the "
            f"flow above doesn't show a second, different way this value could be "
            f"reached; if it does, don't ignore that.\n"
        )
    return template.format(
        cwe_id=finding.cwe_id,
        bug_class=finding.bug_class,
        language=finding.language,
        source_file=finding.source_file,
        source_line=finding.source_line,
        sink_file=finding.sink_file,
        sink_line=finding.sink_line,
        flow=_render_flow(finding),
        source_verification=source_verification,
        value_range_summary=finding.metadata.get("value_range_summary", "not available"),
        resolved_facts_block=_render_resolved_facts(finding, "Static analysis (arithmetic, not a guess) resolved"),
    )

def _render_batch(template: str, findings: list[Finding]) -> str:
    first = findings[0]
    function_body = _render_flow(first)
    findings_list = "\n".join(
        f"{i}. Sink at {f.sink_file}:{f.sink_line} - static analysis found: "
        f"{_render_resolved_facts_inline(f)}"
        for i, f in enumerate(findings, start=1)
    )
    return template.format(
        n=len(findings),
        cwe_id=first.cwe_id,
        bug_class=first.bug_class,
        language=first.language,
        function_body=function_body,
        findings_list=findings_list,
    )

def build_batched_triage_prompt(findings: list[Finding]) -> str:
    return _render_batch(PATTERN_BASED_BATCH_TRIAGE_TEMPLATE, findings)

def build_array_bounds_batched_triage_prompt(findings: list[Finding]) -> str:
    return _render_batch(ARRAY_BOUNDS_BATCH_TRIAGE_TEMPLATE, findings)

def build_fix_prompt(finding: Finding) -> str:
    evidence = ""
    if finding.feasibility_evidence is not None:
        ev = finding.feasibility_evidence
        if ev.kind == "poc":
            evidence = f"\nA proof-of-concept reproduced this with output:\n{ev.stdout}\n{ev.stderr}\n"

    return FIX_TEMPLATE.format(
        cwe_id=finding.cwe_id,
        bug_class=finding.bug_class,
        language=finding.language,
        sink_file=finding.sink_file,
        sink_line=finding.sink_line,
        flow=_render_flow(finding),
        evidence=evidence,
    )
