# Archived experimental results

## Real-world fragments

The [fragment file](real_fragments_results.json) contains 316 records, one per
[prepared fragment](../testdata/real_world_fragments/INDEX.md). The 57 excluded
files are preserved separately and have no rows in this JSON.

| Field counted when true | Matches at the marked location |
|---|---:|
| `oracle.raw_hit_known_bug_line` | 176 |
| `hit_known_bug_line` after Qwen-14B | 166 |

A separate 316-fragment regression recorded 177 raw matches. The comparator
classified the sole difference as a flow-path variation in CWE-134 fragment
06. The archived reference remains unchanged.

## Juliet static baseline

Two local Juliet 1.3 runs recorded the following function-level counts without
LLM triage. Metrics are calculated from the counts before rounding.

| CWE | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| CWE-401 | 1,608 | 142 | 1,103 | 7,917 | 0.919 | 0.593 | 0.721 |
| CWE-476 | 319 | 31 | 211 | 1,572 | 0.911 | 0.602 | 0.725 |

The other [Juliet scores](../docs/CHECKERS.md) are transcribed from the paper.
The [reproduction guide](../docs/REPRODUCING.md) describes dataset coverage.

## Project scans

[Project summary](real_world_scan_summary.json) records 131 projects. Exclude
`/_empty_ast_methods` diagnostics when counting runs. The 2,214 recorded pairs
comprise 2,141 successes, 70 timeouts and 3 errors. The archive does not explain
the 13 missing pairs relative to a full 131 × 17 matrix.

- Summing `findings` gives **150,773**. The manuscript reports **150,772**.
  The reason for the difference is unknown.
- Recorded `oracle_findings` sum to **142,427**. Two successful rows,
  `pcre2/CWE-401` and `strongswan/CWE-457`, omit that field. This subtotal
  cannot verify the paper’s **142,845**. Missing values are unknown.
- Exact project revisions are unavailable. A fresh checkout may produce different results.

## Evidence limits

The manuscript reports 169 Claude-only and 160 combined fragment matches.
Earlier dataset notes reported 168 and 159 respectively. No per-fragment
Claude verdicts are available to resolve the difference.

The archive lacks Claude-only and combined verdicts for both experiments.
It cannot independently establish the combined reduction reported in the paper.
The Juliet, CASTLE-C250, baseline-tool and runtime/cost comparisons also lack
complete underlying run records here. See the [reproduction guide](../docs/REPRODUCING.md)
for the experiments supported by this distribution.
