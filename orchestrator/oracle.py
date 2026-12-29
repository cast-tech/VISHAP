from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from fixer.llm_client import OllamaClient
from orchestrator.triage import MAX_BATCH_SIZE

@dataclass(frozen=True)
class AmbiguousSite:
    file: str
    line: int
    ident_name: str
    enclosing_method: str
    method_line_start: int
    method_line_end: int
    question_kind: str
    attempted_context: str

def load_ambiguous_sites(path: Path) -> list[AmbiguousSite]:
    if not path.exists():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    seen: set[tuple[str, int, str]] = set()
    sites: list[AmbiguousSite] = []
    for r in raw:
        key = (r["file"], r["line"], r["ident_name"])
        if key in seen:
            continue
        seen.add(key)
        sites.append(
            AmbiguousSite(
                file=r["file"],
                line=r["line"],
                ident_name=r["ident_name"],
                enclosing_method=r["enclosing_method"],
                method_line_start=r["method_line_start"],
                method_line_end=r["method_line_end"],
                question_kind=r["question_kind"],
                attempted_context=r["attempted_context"],
            )
        )
    return sites

def group_ambiguous_sites(sites: list[AmbiguousSite]) -> list[list[AmbiguousSite]]:
    groups: dict[tuple[str, str, str], list[AmbiguousSite]] = {}
    order: list[tuple[str, str, str]] = []
    for s in sites:
        key = (s.file, s.enclosing_method, s.question_kind)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(s)

    result: list[list[AmbiguousSite]] = []
    for key in order:
        by_ident: dict[str, list[AmbiguousSite]] = {}
        ident_order: list[str] = []
        for s in groups[key]:
            if s.ident_name not in by_ident:
                by_ident[s.ident_name] = []
                ident_order.append(s.ident_name)
            by_ident[s.ident_name].append(s)

        while any(by_ident[n] for n in ident_order):
            batch: list[AmbiguousSite] = []
            for n in ident_order:
                if by_ident[n] and len(batch) < MAX_BATCH_SIZE:
                    batch.append(by_ident[n].pop(0))
            result.append(batch)
    return result

def _read_function_body(project_path: str, site: AmbiguousSite) -> str:
    from engine.result_parser import _read_source_span

    span = _read_source_span(project_path, site.file, site.method_line_start, site.method_line_end)
    return span if span is not None else f"(source for {site.file}:{site.method_line_start}-{site.method_line_end} unavailable)"

_DEFINE_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\b.*$", re.M)
_MAX_CALLER_LINES = 80

def _enclosing_function_lines(lines: list[str], call_idx: int) -> tuple[int, int] | None:
    start = None
    for i in range(call_idx, -1, -1):
        ln = lines[i]
        if ln[:1].isalpha() or ln[:1] == "_":
            if "(" in ln and not ln.rstrip().endswith(";"):
                start = i
                break
    if start is None:
        return None
    depth, opened = 0, False
    for j in range(start, min(len(lines), start + 400)):
        depth += lines[j].count("{") - lines[j].count("}")
        opened = opened or "{" in lines[j]
        if opened and depth <= 0:
            return (start, j) if start <= call_idx <= j else None
    return None

def extended_function_context(project_path: str, site: AmbiguousSite, body: str) -> str:
    path = Path(project_path) / site.file
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    tokens = set(re.findall(r"[A-Za-z_]\w*", body))
    defs = [m.group(0).strip() for m in _DEFINE_RE.finditer(text) if m.group(1) in tokens]
    parts = []
    if defs:
        parts.append("File-scope macro definitions used in the function above (a macro that expands to a variable IS that variable):\n" + "\n".join(dict.fromkeys(defs)))
    ident = re.escape(site.ident_name or "")
    params = body.split("{", 1)[0]
    returned = bool(ident) and re.search(rf"\breturn\s*\(?\s*{ident}\s*\)?\s*;", body) is not None
    out_param = bool(ident) and re.search(rf"(&\s*{ident}\b|\*\s*\*\s*{ident}\b)", params) is not None
    if returned or out_param:
        callers = []
        name = re.sub(r"<duplicate>\d+$", "", site.enclosing_method.split(":", 1)[0]).rsplit(".", 1)[-1]
        call_re = re.compile(rf"\b{re.escape(name)}\s*\(")
        own = text.splitlines()
        header = own[site.method_line_start - 1] if 0 < site.method_line_start <= len(own) else ""
        if re.match(r"\s*static\b", header) or (site.method_line_start >= 2 and re.match(r"\s*static\b", own[site.method_line_start - 2])):
            candidates = [path]
        else:
            def common(f):
                return len(__import__("os").path.commonprefix([f.name, path.name]))
            candidates = [path] + sorted((f for f in path.parent.iterdir() if f != path), key=lambda f: (-common(f), f.name))
        for f in candidates:
            if f.suffix not in (".c", ".cpp", ".cc") or len(callers) >= 2:
                continue
            lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
            for k, ln in enumerate(lines):
                if call_re.search(ln) and not (f == path and site.method_line_start - 1 <= k <= site.method_line_end - 1):
                    ext = _enclosing_function_lines(lines, k)
                    if ext and not lines[ext[0]].rstrip().endswith(";"):
                        callers.append(f"// {f.name}\n" + "\n".join(lines[ext[0]:min(ext[1] + 1, ext[0] + _MAX_CALLER_LINES)]))
                        break
        if callers:
            how = "returned to the caller" if returned else "passed back to the caller through an output parameter"
            parts.append(f"`{site.ident_name}` is {how}. Caller(s) of this function - judge the returned value over its whole lifetime, including what the caller does with it:\n" + "\n\n".join(callers))
    return ("\n\n" + "\n\n".join(parts)) if parts else ""

SAFETY_VERDICT_TEMPLATE = """You are analyzing C/C++ source code to answer {n} narrow, factual question(s) about {risk_description} - NOT a general vulnerability judgment, just whether THIS SPECIFIC operation is provably safe given everything visible in the function body below.

Function body (shared context for all {n} question(s) below):
{function_body}

For each question, answer SAFE only if you can point to concrete evidence in
the function body that rules out the risk described above (an earlier check,
assignment, or the variable's own declared range/content makes it provably
safe). Answer UNSAFE if you cannot find such evidence, or if you see any path
where the risk is possible. Do not guess - if you are not certain, answer
UNSAFE, never SAFE.

IMPORTANT: if the safety of this operation depends on the CONTENTS, LENGTH,
or VALUE of a buffer/pointer/variable that could have been filled, written,
or returned by a DIFFERENT function not shown in the text above (for example
a loop bounded by `strlen()`/`wcslen()` of a buffer passed into or returned
from this function, where you cannot see what actually filled that buffer),
you do NOT have enough information in this function's text alone to prove
safety - answer UNSAFE in that case, even if the rest of the code otherwise
looks like a normal, idiomatic, safe-looking pattern. Do not assume a buffer
is small or bounded just because the surrounding code looks ordinary.

IMPORTANT: if the risk involves a value that must satisfy a range with TWO
sides (for example, an index that must be BOTH >= 0 AND < some capacity, so
neither a negative index NOR a too-large index is possible), a guard that
only checks ONE side of that range (e.g. only `x >= 0`, or only `x < N`) does
NOT prove the operation safe, even though it looks like a normal bounds
check - the other, unchecked side can still be violated. Before answering
SAFE, verify that EVERY side of the range the question describes is
explicitly enforced by a real check on every path to the sink, not just the
side that happens to be checked. If only one side is checked and the other
side is reachable with an unconstrained value, answer UNSAFE.

Question(s):
{questions_list}

Respond with EXACTLY {n} block(s), one per question, in this format and nothing else:
FACT 1:
ANSWER: <SAFE-or-UNSAFE>
EVIDENCE: <the exact line or expression that proves this, or "none">
{more_blocks_hint}
"""

_SAFETY_RISK_DESCRIPTIONS: dict[str, str] = {
    "underflow_safety": "whether a specific subtraction/decrement can underflow",
    "overread_safety": "whether a specific array/buffer read can go out of bounds (an overread)",
    "format_string_safety": "whether a specific value used as a printf-family format string argument can be attacker-controlled (a format-string vulnerability)",
    "uninit_read_safety": "whether a specific variable read can occur before the variable is ever initialized (a use of an uninitialized value)",
    "divzero_safety": "whether a specific division or modulo operation's divisor can be zero (a divide-by-zero)",
    "overflow_safety": "whether a specific buffer write (a copy length or an array index) can exceed its destination's capacity (a buffer overflow)",
    "array_index_safety": "whether a specific array index can be out of bounds or negative (an invalid array access)",
    "command_injection_safety": "whether a specific value used in a command-execution-family call (exec/system/popen) can be attacker-controlled (a command injection vulnerability)",
    "null_deref_safety": "whether a specific pointer dereference can occur on a NULL pointer (a NULL pointer dereference)",
    "memory_leak_safety": "whether a specific heap allocation is never freed on some path (a memory leak)",
    "use_after_free_safety": "whether a specific pointer/field use after a free() (or delete/delete[]) can occur with no genuine reassignment or reallocation in between (a use-after-free)",
    "double_free_safety": "whether a specific pointer can genuinely be freed a second time (or passed to a function that frees it again) with no genuine reassignment or reallocation in between (a double-free)",
}

_FACT_BLOCK_RE = re.compile(
    r"FACT\s+(\d+)\s*:\s*ANSWER:\s*(-?\w+)\s*EVIDENCE:\s*(.*?)(?=FACT\s+\d+\s*:|\Z)",
    re.IGNORECASE | re.DOTALL,
)

def build_safety_prompt(sites: list[AmbiguousSite], function_body: str) -> str:
    n = len(sites)
    questions_list = "\n".join(
        f"{i}. {s.attempted_context}" for i, s in enumerate(sites, start=1)
    )
    more_blocks_hint = "(continue through FACT {n})".format(n=n) if n > 1 else ""
    risk_description = _SAFETY_RISK_DESCRIPTIONS.get(
        sites[0].question_kind, "whether this specific finding is a genuine issue"
    )
    return SAFETY_VERDICT_TEMPLATE.format(
        n=n, risk_description=risk_description, function_body=function_body,
        questions_list=questions_list, more_blocks_hint=more_blocks_hint
    )

def parse_safety_response(response: str, n: int) -> list[int | None]:
    by_index: dict[int, int | None] = {}
    for match in _FACT_BLOCK_RE.finditer(response):
        idx_str, answer_str, _evidence = match.groups()
        try:
            idx = int(idx_str)
        except ValueError:
            continue
        if not (1 <= idx <= n):
            continue
        verdict = answer_str.strip().upper()
        if verdict == "SAFE":
            by_index[idx] = 1
        elif verdict == "UNSAFE":
            by_index[idx] = 0
    return [by_index.get(i) for i in range(1, n + 1)]

def ask_oracle(
    llm: OllamaClient,
    grouped_sites: list[list[AmbiguousSite]],
    project_path: str,
    *,
    num_ctx: int = 4096,
    progress_out_path: Path | None = None,
) -> list[dict]:
    facts: list[dict] = []
    for group in grouped_sites:
        function_body = _read_function_body(project_path, group[0])
        prompt = build_safety_prompt(group, function_body)
        response = llm.generate(prompt, num_ctx=num_ctx, temperature=0.0, num_predict=60 * len(group))
        answers = parse_safety_response(response, len(group))
        for site, answer in zip(group, answers):
            if answer is not None:
                facts.append(
                    {
                        "file": site.file,
                        "line": site.line,
                        "ident_name": site.ident_name,
                        "resolved_value": answer,
                        "source": "llm_oracle",
                        "raw_answer": str(answer),
                    }
                )
        if progress_out_path is not None:
            write_oracle_facts(facts, progress_out_path)
    return facts

def write_oracle_facts(facts: list[dict], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(facts, indent=1), encoding="utf-8")

def run_oracle_phase(project_path: str, ambiguous_sites_path: Path, facts_out_path: Path, llm: OllamaClient) -> Path:
    sites = load_ambiguous_sites(ambiguous_sites_path)
    if not sites:
        write_oracle_facts([], facts_out_path)
        return facts_out_path
    grouped = group_ambiguous_sites(sites)
    facts = ask_oracle(llm, grouped, project_path, progress_out_path=facts_out_path)
    write_oracle_facts(facts, facts_out_path)
    return facts_out_path
