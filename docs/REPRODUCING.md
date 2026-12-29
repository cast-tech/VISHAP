# Reproducing the results

The [archive notes](../results/README.md) distinguish recorded results from
manuscript comparisons. Run commands from the repository root after setup.
Joern-based jobs share a server and should run one at a time.

## CASTLE-C250

The paper evaluates version 1.3. The release does not include a CASTLE runner
or program-level scoring records, so the comparison cannot be reproduced from
these files alone.

## Real-world bug fragments (316 fragments)

| What | Command | Expected |
|---|---|---|
| VISHAP raw detections | `scripts/selftest.sh --full` (or `scripts/run_real_fragments_benchmark.py`, then `scripts/compare_fragment_results.py`) | 176 / 316, compare against `results/real_fragments_results.json` |
| With Qwen-14B triage | `REALFRAG_ORACLE=1 .venv/bin/python scripts/run_real_fragments_benchmark.py` (needs Ollama) | 166 / 316 |
| Every fragment against all checkers | `.venv/bin/python scripts/run_real_fragments_all_checkers.py`, then `--report` | per-fragment matrix in `.cache/real_fragments_matrix.json` |
| Clang SA / Cppcheck / CodeQL | `scripts/run_baseline_tools.py clang`, `clang-default`, `cppcheck`, `cppcheck-default`, `codeql`, `codeql-leak`, then `scripts/score_baseline_tools.py` | 76 / 13 / 8 |

Tool versions used for the baselines were clang 21, cppcheck 2.19 and CodeQL 2.27.5
(`cpp-security-and-quality`). The configurations are in the header of
`scripts/run_baseline_tools.py`.

Run-to-run variance comes from two sources:

- **Static detections.** When a finding has several equivalent taint paths, Joern's
  dataflow engine can report a different path on each run.
  - A fragment detected only through an intermediate flow line can therefore flip
    between hit and miss.
  - Two independent full runs differed on 1 of 316 fragments.
  - `scripts/compare_fragment_results.py` labels these flips `FLOW-PATH` and tolerates
    them.
- **LLM results.** These can also vary slightly between runs and model builds.

## Juliet Test Suite

The NIST Juliet 1.3 C/C++ ZIP supplies 16 of the 17 requested directories.
It has no standalone CWE-129 suite. A default run reports that omission and
continues. Reproducing the manuscript’s CWE-129 row requires the original
test selection. Cases embedded in other suites are not a substitute.

Start Joern in a separate terminal with `scripts/start_joern_server.sh`.
For the CWE-401 static baseline, run the following from the release root.

```bash
scripts/get_juliet.sh && .venv/bin/python scripts/run_juliet_benchmark.py CWE-401
```

Scoring works per function. A test case's `bad` functions, plus their call closure,
are the positives, and its `good` functions are the negatives. Manuscript static F1 per
checker is in [CHECKERS.md](CHECKERS.md). Large CWEs (121, 122, 134) take tens of
minutes each.

## Real-world corpus (131 projects)

The [summary](../results/README.md) covers recorded project-checker pairs.
Some entries lack triage counts. The original revision manifest is unavailable,
so the following procedure describes a new evaluation.

1. Clone the projects under `scan_targets/<name>/`. `PROJECTS` in
   `scripts/scan_projects.py` lists the scanned subdirectories of each project. A project
   that is not listed is scanned whole.
2. Run `.venv/bin/python scripts/scan_projects.py --only <name> ... [--with-oracle]`.

Upstream projects keep changing, so counts on newer commits will differ.

## Claude second tier

`scripts/llm_tiers/` contains three groups of scripts:

- `claude_tier.py` (Juliet) and `claude_tier_frag.py` (fragments) send the first tier's
  ambiguous-site questions to Claude Haiku through the Message Batches API.
- `realworld_tier2.py` does the same for the corpus scan.
- `score_tier_offline.py` and `score_frag_tiers.py` score a tier from cached outputs,
  without Joern.

These scripts need `ANTHROPIC_API_KEY` and the caches written by the runs above. They
cost real money; each script's `estimate` mode sizes the job first.
