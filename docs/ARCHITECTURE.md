# Architecture

```
 source tree
     |
     v
[1] CPG construction         engine/cpg_builder.py: Joern c2cpg / pysrc2cpg, cached by
     |                       content fingerprint; oversized generated files are excluded
     v
[2] Import + injection       engine/joern_client.py: imports the CPG into a long-lived
     |                       joern-server and injects the shared Scala library (analysis/)
     v
[3] Checker queries          queries/*.sc: one query per CWE. Each one emits findings with
     |                       a confidence level and records ambiguous sites
     v
[4] LLM oracle (optional)    orchestrator/oracle.py: groups the ambiguous sites per function,
     |                       asks one yes/no safety question per group (local Ollama model),
     |                       and drops every finding whose key was answered SAFE
     v
[5] Dedup / triage / fixes   orchestrator/, fixer/, feasibility/, ui/ (optional interactive path)
```

## 1. CPG construction (`engine/cpg_builder.py`)

The builder calls Joern's language frontends: `c2cpg.sh` for C/C++ and `pysrc2cpg` for
Python. It caches the binary CPG under a fingerprint of the project's paths and
modification times, so an unchanged project is never rebuilt. C/C++ files larger than a
size cap are excluded automatically, because generated data tables otherwise exhaust
memory in Joern's reaching-definitions pass.

## 2. The shared analysis library (`analysis/*.scala`)

Joern's server runs an Ammonite/Scala REPL. When a CPG is imported, `JoernServerClient`
pastes each module below into the session, so every checker can use them:

| Module | Role |
|---|---|
| `CheckerCommon` | Shared helpers: call resolution (direct, declaration-only, function pointers), CFG reachability with reassignment checks, guard detection, free-wrapper argument resolution |
| `CheckerDSL` | Composable source, sink, guard and emit pipeline used by the checkers. Its `Emitter` deduplicates per sink and tags oracle keys |
| `ValueRangeAnalysis`, `InterproceduralVRA` | Worklist value-range analysis over the CFG. The interprocedural version is one round, seeding parameters from call sites |
| `NullabilityAnalysis` | Per-pointer null, non-null or unknown state over the CFG (CWE-476) |
| `PointsToAnalysis` | Intraprocedural, Steensgaard-style alias sets, plus taint relays through pointers |
| `CapacityResolution` | Buffer capacity from declarations, allocations, `sizeof` and macros, across one level of calls |
| `FunctionSummary` | Per-function summaries built in reverse topological order over the call graph (Tarjan SCCs): taint pass-through, frees, allocation kind, writes, parameter validation. Each summary carries a completeness flag |
| `InterproceduralTaintSummary` | One-hop taint summaries for relayed taint |
| `ReachabilityWithInvariant` | Checks that a fact holds on every backward CFG path (definite initialization, validation) |
| `FieldInvariantAnalysis` | Struct-field invariants (for example, a field that is always non-null after construction) |
| `LLMOracle` | `recordAmbiguous(...)`: writes ambiguous sites with their question kind and the context the checker already tried |

## 3. Checkers (`queries/`)

Each checker is a Scala script with placeholders, such as the output file and the
oracle-sites file, that the client substitutes. A checker:

1. finds candidate sinks, such as copies, index accesses, frees and dereferences;
2. tries to settle each candidate structurally (value ranges, guards, capacities,
   summaries);
3. emits a `high` finding when unsafety is proven;
4. suppresses the candidate when safety is proven;
5. otherwise emits a `medium` finding and records an ambiguous site.

[CHECKERS.md](CHECKERS.md) lists all checkers. Results are written as a JSON array of
findings. Each finding has `sink_file`, `sink_line`, `flow` (the steps with method and
lines), `engine_confidence` and `value_range_summary`.

Production scans (`scripts/scan_projects.py`) bound interprocedural expansion to keep
large projects within the per-query budget. The Juliet and fragment benchmarks do not
use these caps.

## 4. LLM oracle (`orchestrator/oracle.py`)

The oracle asks the model one narrow question per group of ambiguous sites:

- Sites are grouped by (file, enclosing function, question kind), and one prompt covers
  each group.
- The prompt holds the function body, the specific question, and the facts the checker
  could not resolve.
- The shared template tells the model to answer UNSAFE whenever safety depends on code
  it cannot see.
- Verdicts are written to a facts file as `{file, line, ident_name, resolved_value}`.
  A finding is dropped only when its key was answered SAFE, so the raw output is always
  kept next to the filtered output.
- The model is a local Ollama model by default: Qwen2.5-Coder 14B or 7B.
  `scripts/llm_tiers/` sends the same questions to Claude Haiku as an optional second
  tier.

## 5. Interactive path

`orchestrator/pipeline.py` wires the stages together for the Streamlit UI (`ui/app.py`):

- deduplication;
- per-finding LLM triage (confirmed / needs review / dropped);
- optional dynamic feasibility checks, such as ASan leak runs and generated
  proofs of concept;
- fix suggestions;
- storage in SQLite (`schema/storage.py`).

The benchmark and scan scripts do not need this path.
