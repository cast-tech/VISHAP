# VISHAP

**V**ulnerability **I**dentification **S**ystem with **H**ybrid **A**I **P**rocessing:
a locally hosted vulnerability-discovery pipeline for C/C++.

VISHAP finds memory-safety and related defects with 17 checkers that run as queries
over [Joern](https://joern.io)'s Code Property Graph (CPG), plus one checker for
command injection in Python. A shared library of Scala analysis passes supports the
queries. It covers value ranges, nullability, points-to, function summaries and buffer
capacity.

A checker sometimes reaches a finding it cannot settle structurally, such as an
unresolved bound or a guard it cannot prove. It can then ask an LLM a narrow yes/no
question about that one site. By default this is a small open-weight model served
locally by [Ollama](https://ollama.com), so no code leaves the machine. The LLM is
only a triage judge and never the primary detector.

The release contains:

- the analysis engine
- all checkers
- the benchmark and scoring scripts
- a dataset of **316 real-world bug fragments**, each with a marked bug location
- archived fragment verdicts and a project scan summary

## Archived results

| Evaluation | Recorded results |
|---|---|
| 316 scored fragments | 176 raw matches at the marked location and 166 after Qwen-14B triage |
| 131 projects | 2,141 successful runs, 70 timeouts and 3 errors across 2,214 recorded project-checker pairs |

The [results notes](results/README.md) explain differences from the paper and identify
which experiments have archived data. The paper evaluates C/C++. The Python checker,
review UI, fix suggestions and optional dynamic checks are additional features.

## Requirements

- Linux or macOS, x86-64 or arm64
- Java 21+ (JDK)
- Python 3.10+
- `curl` and `unzip`
- Memory: Joern needs about 4 GB for the test programs and fragments, and 8-22 GB
  for large projects. Set the heap with `JOERN_XMX` (default `8g`).
- Optional:
  - [Ollama](https://ollama.com) with `qwen2.5-coder:14b-instruct-q4_K_M` (or `7b`)
    for LLM triage.
  - Clang, Cppcheck and CodeQL, only for the baseline comparison.
  - An Anthropic API key, only for the Claude second-tier scripts.

## Installation

### Option A: local install (no root needed)

```bash
# Ubuntu/Debian prerequisites
sudo apt-get install -y openjdk-21-jdk-headless python3 python3-venv curl unzip

scripts/setup.sh            # Joern 4.0.612 -> tools/joern-cli, Python deps -> .venv
scripts/check_env.sh        # reports required and optional tools
```

`scripts/setup.sh --with-optional` also installs Streamlit (review UI) and the
Anthropic SDK. To use a Joern installed elsewhere, set `JOERN_HOME` to its `joern-cli`
directory.

### Option B: Docker

The image contains Java 21, Joern 4.0.612, the Python environment (with the review UI)
and the project. The steps below are for Linux. Run them from the repository root.

1. **Build the image.** This downloads Joern (about 1.7 GB) and takes 5–10 minutes.

   ```bash
   docker build -t vishap .
   ```

2. **Run the self-test.** This runs the quick self-test described in the next section
   (about 15 minutes). It must end with `SELFTEST PASSED`.

   ```bash
   docker run --rm --init -e JOERN_XMX=4g vishap
   docker run --rm --init -e JOERN_XMX=8g vishap scripts/selftest.sh --full   # all 316 fragments, 1-2 hours
   ```

3. **Start Ollama on the host.** The UI uses it for triage and fix suggestions. Skip this
   step if you only need the static findings.

   ```bash
   ollama pull qwen2.5-coder:14b-instruct-q4_K_M
   ollama serve        # if it is not already running as a service
   ```

4. **Start the review UI.** `--network host` lets the container reach Ollama on
   `127.0.0.1:11434` and serves the UI on the host's port 8501. The named volume keeps
   the findings database between runs, and the second mount makes your own source code
   visible inside the container.

   ```bash
   docker run --rm -it --init --network host \
       -v vishap-cache:/vishap/.cache \
       -v /path/to/your/project:/vishap/scan_targets/myproject:ro \
       vishap scripts/start_ui.sh
   ```

   To use the smaller model, add `-e VISHAP_OLLAMA_MODEL=qwen2.5-coder:7b-instruct-q4_K_M`.
   To use the optional Claude second tier in the UI, either paste the key into the sidebar
   or add `-e ANTHROPIC_API_KEY=...` (see "Claude in the review UI").

5. **Use the UI.** Open <http://127.0.0.1:8501>.
   1. Check that the sidebar shows "joern-server: reachable". The server takes about a
      minute to start.
   2. In **Project path**, enter a path inside the container. Use
      `testdata/c/cwe121_stack_overflow` for a first try, or `scan_targets/myproject` for
      your own code.
   3. Pick the CWE checks and click **Run Analysis**.
   4. Findings appear in the table, each with its triage verdict, taint flow and suggested
      fix.

6. **Stop the UI** with Ctrl+C. This also stops the Joern server inside the container.

On macOS or Windows, `--network host` does not reach the host:

- Use `-p 8501:8501` and `-e UI_ADDRESS=0.0.0.0` instead.
- Add `-e OLLAMA_HOST=http://host.docker.internal:11434`.
- Make Ollama listen on all interfaces by starting it with `OLLAMA_HOST=0.0.0.0 ollama serve`.

## Verify the installation

```bash
scripts/selftest.sh         # about 10-15 minutes
```

The self-test starts a Joern server, unless one is already listening on port 8080, and
stops it when finished. It runs four stages:

1. Checks the environment.
2. Runs the unit tests (`pytest`): registry, settings, dataset integrity and the scoring
   rule.
3. Runs every checker on its own small vulnerable program in `testdata/c/` and
   `testdata/python/`. Each checker must report at least one finding. This stage
   exercises CPG construction, the Scala analysis library and every query.
4. Runs 40 real-world fragments (CWE-134, CWE-191 and CWE-590) and compares the
   exact-location detections with the published reference
   (`results/real_fragments_results.json`). Every outcome must match, except one known
   source of variance.

   - **Known variance.** When a finding has several equivalent taint paths, Joern may
     report a different one on each run. A fragment that is detected only through an
     intermediate flow line can then flip between hit and miss.
   - **How the comparison handles it.** Such fragments are listed as `FLOW-PATH` and
     tolerated. Two independent full runs differ on 1 of 316 fragments this way. Any
     other difference fails the test.

Two other forms:

- `scripts/selftest.sh --full` runs all 316 fragments and takes 1-2 hours. It must
  reproduce **176/316**, give or take the flow-path variance above.
- `scripts/selftest.sh CWE-476 CWE-401` runs the fragments of selected CWEs.

## Usage

All commands run from the repository root, with a Joern server running:

```bash
scripts/start_joern_server.sh &          # long-lived; JOERN_XMX=16g for large projects
```

### Scan a project

Put (or clone) the source tree under `scan_targets/<name>/`, or set `VISHAP_SCAN_TARGETS`
to another directory, then run:

```bash
.venv/bin/python scripts/scan_projects.py --only <name>                # all C/C++ checkers
.venv/bin/python scripts/scan_projects.py --only <name> --with-oracle  # plus LLM triage (needs Ollama)
.venv/bin/python scripts/scan_projects.py --bundle --top 8             # ranked Markdown report with code context
```

What the scanner does:

- It copies only library code into `.cache/scan_src/<name>`, leaving out tests, fuzzers,
  examples, vendored third-party code, Windows-only backends and generated parsers.
- It builds one CPG per project and runs each checker under a 480-second budget.
- Findings go to `.cache/scan/<name>/<CWE>.json`, and per-checker status to
  `.cache/scan/summary.json`.
- With `--with-oracle`, `<CWE>.oracle.json` holds the findings left after triage. The
  raw file is kept next to it for comparison.
- Raw output is high-recall and low-precision. Treat findings as candidates for review,
  not confirmed bugs.

### Real-world fragment benchmark

Each CPG import adds state to the Joern server, so heap use and time grow over a long
run. The fragment scripts therefore restart the server on `JOERN_SERVER_PORT` every 10
fragments, and before each CWE. Set `REALFRAG_RESTART_EVERY=0` to turn this off.

```bash
.venv/bin/python scripts/run_real_fragments_benchmark.py [CWE-121 ...]
.venv/bin/python scripts/compare_fragment_results.py                 # against the reference
REALFRAG_ORACLE=1 .venv/bin/python scripts/run_real_fragments_benchmark.py   # with the Qwen first tier
.venv/bin/python scripts/run_real_fragments_all_checkers.py          # each fragment against all 17 checkers
```

See [`testdata/real_world_fragments/INDEX.md`](testdata/real_world_fragments/INDEX.md)
for how the dataset was built and how it is scored.

### Juliet benchmark

The NIST C/C++ archive provides 16 of the 17 directories used in the paper.
The [reproduction guide](docs/REPRODUCING.md) explains the missing CWE-129
selection. The [results notes](results/README.md) list the available measurements.

```bash
scripts/get_juliet.sh                                               # NIST Juliet v1.3, ~150 MB, public domain
.venv/bin/python scripts/run_juliet_benchmark.py CWE-476 CWE-415    # precision / recall / F1
.venv/bin/python scripts/run_juliet_benchmark.py --with-oracle CWE-191   # with the LLM first tier
```

### Baseline tools (Clang SA, Cppcheck, CodeQL)

```bash
.venv/bin/python scripts/run_baseline_tools.py clang|cppcheck|codeql   # on the 316 fragments
.venv/bin/python scripts/score_baseline_tools.py                       # same exact-location rule as VISHAP
```

The scorer also reads VISHAP's tiered results. Produce them first with
`REALFRAG_ORACLE=1 scripts/run_real_fragments_benchmark.py`. CodeQL is expected at
`~/tools/codeql`.

### LLM triage

Install Ollama and pull a model:

```bash
ollama pull qwen2.5-coder:14b-instruct-q4_K_M
```

The model and host are set in `config/settings.yaml`. Override them with the
`VISHAP_OLLAMA_MODEL` and `OLLAMA_HOST` environment variables.

### Claude second tier (optional)

The second tier asks Claude for a second opinion on what the local model decided. It can
run in two places:

- **In the review UI**, interactively, for the findings of the project you are looking at
  (see "Claude in the review UI" below).
- **As batch scripts** in `scripts/llm_tiers/`, offline, on the caches that a first-tier
  benchmark or scan run leaves in `.cache/`. They send the same yes/no safety questions the
  local model answered to Claude Haiku through the Message Batches API. Batch results take
  minutes to hours to arrive.

For the batch scripts:

- **Changes nothing by itself.** Its verdicts go to separate `haiku_facts` files, and the
  scoring scripts report each tier separately.
- **Costs money.** Every `submit` is billed to your Anthropic account, so run `estimate`
  first to see the size of the job.

The scripts need the Anthropic SDK and an API key. They read `ANTHROPIC_API_KEY`, or a
line `ANTHROPIC_API_KEY=...` in `~/.config/vishap/anthropic.env`:

```bash
scripts/setup.sh --with-optional
export ANTHROPIC_API_KEY=...
```

**Real-world fragments.** Run the first tier first, with Joern and Ollama running:

```bash
REALFRAG_ORACLE=1 .venv/bin/python scripts/run_real_fragments_benchmark.py   # first tier (Qwen)
.venv/bin/python scripts/llm_tiers/claude_tier_frag.py estimate     # size of the job
.venv/bin/python scripts/llm_tiers/claude_tier_frag.py submit       # creates the batch
.venv/bin/python scripts/llm_tiers/claude_tier_frag.py collect      # waits for it, writes the verdicts
.venv/bin/python scripts/llm_tiers/score_frag_tiers.py              # Raw / Qwen / Haiku / Qwen+Haiku
```

**Juliet.** The first tier is `run_juliet_benchmark.py --with-oracle`:

```bash
.venv/bin/python scripts/run_juliet_benchmark.py --with-oracle CWE-191
CLAUDE_TIER_EXT=1 .venv/bin/python scripts/llm_tiers/claude_tier.py submit CWE-191
CLAUDE_TIER_EXT=1 .venv/bin/python scripts/llm_tiers/claude_tier.py collect
.venv/bin/python scripts/llm_tiers/score_tier_offline.py claudeX_ CWE-191
```

**Your own projects.** The first tier is `scan_projects.py --with-oracle`:

```bash
.venv/bin/python scripts/scan_projects.py --with-oracle --only myproject
.venv/bin/python scripts/llm_tiers/realworld_tier2.py estimate myproject
.venv/bin/python scripts/llm_tiers/realworld_tier2.py submit myproject
.venv/bin/python scripts/llm_tiers/realworld_tier2.py collect
```

The verdicts go to `.cache/scan/<project>/<CWE>.haiku_facts.json`. A finding whose key
(`sink_file`, `oracle_line`, `oracle_ident_name`) is answered SAFE there is a candidate
for dropping.

`submit` refuses to run twice. Delete the state file to start over:
`.cache/realfrag_oracle/haiku_batch.json`, `.cache/claude_tier/batches*.json` or
`.cache/realworld_tier2/`.

### Review UI

```bash
scripts/setup.sh --with-optional
scripts/start_ui.sh            # starts a Joern server if none is running; UI on http://127.0.0.1:8501
```

Triage and fix suggestions need Ollama (see "LLM triage" above). For the steps inside
Docker, see "Option B: Docker".

#### Claude in the review UI

The sidebar has a **Claude second tier** section:

1. Paste an Anthropic API key into **Anthropic API key**. The field is prefilled from
   `ANTHROPIC_API_KEY` or `~/.config/vishap/anthropic.env` when the UI starts. The key stays
   in the browser session only; **Save key** writes it to `~/.config/vishap/anthropic.env`
   (mode 600) and **Forget key** clears it from the session.
2. Pick a **Model** (`claude-haiku-5-5` is the default and by far the cheapest) and an
   **Effort** (`low` is enough for triage).
3. Either tick **Run Claude after local triage** before clicking **Run Analysis**, or click
   **Review current findings with Claude** to review the findings already in the table.
   By default only findings the local triage kept, and that Claude has not reviewed yet,
   are sent; two checkboxes include dropped findings or re-review.

Claude gets the same triage prompt as the local model. Its verdict is stored next to the
local one: the table shows `claude=...`, the detail view has a "Claude second tier"
section, and a checkbox hides the findings Claude marked as likely false positives. During
**Run Analysis**, a finding Claude marks as a likely false positive also skips the
feasibility check and the fix suggestion.

Each finding is one API request, which includes the finding's source snippets, so code
leaves the machine and every request is billed to the key's account. The progress log shows
the running cost.

In Docker the container's home directory is not kept, so either paste the key each time,
pass it with `-e ANTHROPIC_API_KEY` on `docker run`, or mount a key file with
`-v ~/.config/vishap:/root/.config/vishap:ro`.

## Repository layout

| Path | Contents |
|---|---|
| `queries/` | One Joern/Scala query per checker (`c_cwe*.sc`, `py_cwe78_*.sc`) |
| `analysis/` | Shared Scala analysis library: value ranges (intra- and interprocedural), nullability, points-to, function summaries, capacity resolution, checker DSL, LLM-oracle hooks. It is injected into the Joern session at CPG import |
| `engine/` | CPG construction (`cpg_builder.py`), Joern server client, query runner, streaming JSON parsing |
| `orchestrator/` | LLM oracle (ambiguous-site batching, prompts, verdict parsing), deduplication, triage, pipeline |
| `fixer/`, `feasibility/`, `schema/`, `ui/` | Fix suggestions, optional dynamic checks (ASan / PoC), data model and storage, Streamlit review UI |
| `config/` | `cwe_registry.yaml` (the checkers) and `settings.yaml` (Joern and Ollama settings) |
| `scripts/` | Setup, self-test, scanning, benchmarks and baseline tools |
| `testdata/c`, `testdata/python` | One small vulnerable program per checker |
| `testdata/real_world_fragments/` | The 316-fragment dataset, provenance and excluded fragments |
| `results/` | Reference results: fragment detections and the 131-project scan summary |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [checkers](docs/CHECKERS.md), [reproducing the results](docs/REPRODUCING.md) |

## Configuration

The default SQLite database is `.cache/vishap.db`. Upgrading does not move
existing data. To keep using an earlier database, set `storage.sqlite_path`
in [config/settings.yaml](config/settings.yaml) to its existing path before
starting the application.

Scala packages now use the `io.joern.vishap` namespace. Update any external
imports that refer to the previous namespace.

| Variable | Default | Purpose |
|---|---|---|
| `JOERN_HOME` | `tools/joern-cli`, then `~/bin/joern/joern-cli` | Joern installation |
| `JOERN_XMX` | `8g` | Joern server heap |
| `JOERN_SERVER_PORT` | `8080` | Joern server port |
| `OLLAMA_HOST` | `http://127.0.0.1:11434` | Ollama server |
| `VISHAP_OLLAMA_MODEL` | `qwen2.5-coder:14b-instruct-q4_K_M` | Triage model |
| `VISHAP_SCAN_TARGETS` | `scan_targets` | Where `scan_projects.py` looks for projects |
| `UI_ADDRESS`, `UI_PORT` | `127.0.0.1`, `8501` | Review UI address (`scripts/start_ui.sh`) |
| `ANTHROPIC_API_KEY` | unset | Claude second-tier scripts only |

## Limitations

- **Precision on real projects.** Raw findings on real projects have low precision.
  The triage layer reduces their volume, but real projects have no ground truth, so
  suppression counts are not measured precision.
- **Scope of the analysis.** Analysis and triage look at one function at a time, so
  invariants established by a caller are not visible.
- **Timeouts.** Very large or densely connected codebases can exceed the per-query
  budget, in Joern's interprocedural dataflow engine. A timeout is always reported as a
  timeout, never as zero findings.
- **The fragment dataset is not a held-out test set.** It grew alongside the checkers.
