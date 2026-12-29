# Checkers

The registered checkers are listed in `config/cwe_registry.yaml`. Each checker is one
Joern/Scala query in `queries/`. All of them use the shared analysis library in
`analysis/`, which is injected into the Joern session when a CPG is imported.

| CWE | Lang | Name | What it reports | Query | Juliet F1, static | Juliet F1, + Qwen-14B |
|---|---|---|---|---|---:|---:|
| CWE-121 | C | Stack-based buffer overflow | Tainted input copied into a fixed-size stack buffer without bounds checking (e.g. strcpy). | `queries/c_cwe121_stack_overflow.sc` | 0.795 | 0.797 |
| CWE-122 | C | Heap-based buffer overflow | Tainted length/data copied into a heap buffer without validating it against the allocation size (e.g. memcpy). | `queries/c_cwe122_heap_overflow.sc` | 0.749 | 0.753 |
| CWE-78 | Python | OS command injection | Tainted input concatenated into a shell command (e.g. os.system). | `queries/py_cwe78_command_injection.sc` | - | - |
| CWE-401 | C | Memory leak (missing free) | A malloc'd allocation that never reaches a matching free() on any path in its function. | `queries/c_cwe401_memory_leak.sc` | 0.721 | 0.721 |
| CWE-129 | C | Improper validation of array index | An array-index write whose index is not validated against the array's declared bounds. | `queries/c_cwe129_array_index.sc` | 0.772 | 0.800 |
| CWE-134 | C | Uncontrolled format string | Tainted input reaches the format-string argument of the printf family. | `queries/c_cwe134_format_string.sc` | 0.753 | 0.755 |
| CWE-78-C | C | OS command injection (C/C++) | Tainted input reaches system()/popen() as the shell command string. | `queries/c_cwe78_command_injection.sc` | 0.685 | 0.688 |
| CWE-369 | C | Divide by zero | A divisor that resolves to zero, or a tainted divisor with no preceding zero-check. | `queries/c_cwe369_divide_by_zero.sc` | 0.659 | 0.726 |
| CWE-124 | C | Buffer underwrite | An array-index write whose index resolves to a negative (below-start) offset. | `queries/c_cwe124_buffer_underwrite.sc` | 0.767 | 0.771 |
| CWE-126 | C | Buffer overread | An array-index read whose index resolves at or beyond the array's declared size. | `queries/c_cwe126_buffer_overread.sc` | 0.630 | 0.651 |
| CWE-127 | C | Buffer underread | An array-index read whose index resolves to a negative (below-start) offset. | `queries/c_cwe127_buffer_underread.sc` | 0.824 | 0.824 |
| CWE-191 | C | Integer underflow | Tainted data reaches subtraction with no preceding lower-bound check. | `queries/c_cwe191_integer_underflow.sc` | 0.705 | 0.730 |
| CWE-415 | C | Double free | A pointer freed twice in the same function with no reassignment found in between. | `queries/c_cwe415_double_free.sc` | 0.737 | 0.737 |
| CWE-416 | C | Use after free | A pointer used after being freed, with no reassignment found in between. | `queries/c_cwe416_use_after_free.sc` | 0.901 | 0.901 |
| CWE-457 | C | Use of uninitialized variable | A local variable read before any assignment reaches it in the function. | `queries/c_cwe457_uninitialized_variable.sc` | 0.556 | 0.687 |
| CWE-476 | C | NULL pointer dereference | A malloc/calloc/realloc'd pointer dereferenced with no preceding NULL-check found. | `queries/c_cwe476_null_pointer_deref.sc` | 0.725 | 0.724 |
| CWE-590 | C | Free of memory not on the heap | free() called on the address of a stack-local variable. | `queries/c_cwe590_free_not_on_heap.sc` | 0.784 | -- |
| CWE-762 | C | Mismatched memory management routines | A pointer allocated with one family (malloc/calloc/realloc vs. new) released with the incompatible one (delete vs. free). | `queries/c_cwe762_mismatched_memory_management.sc` | 0.799 | -- |

The F1 columns transcribe the baseline and Qwen-14B columns of the manuscript’s
Juliet table (“Comparison of LLM triage results across CWEs”). The release does
not include the underlying Juliet run records. A dash indicates no reported
score. CWE-78-C corresponds to CWE-78 in the paper. The Python checker is
outside the C/C++ evaluation.

## Confidence levels

Each finding carries an `engine_confidence`:

| Level | Meaning |
|---|---|
| `high` | A structural proof, for example a constant index past a declared bound, or the address of a local passed to `free()`. The in-checker oracle is never asked about it. |
| `medium` | The flow is real, but safety depends on a fact the checker could not resolve. The checker records an ambiguous site (`LLMOracle.recordAmbiguous`) and tags the finding with an `oracle_ident_name`/`oracle_line` key. If triage answers SAFE for that key, the finding is dropped. |
| `low` | Weaker evidence. It is still reported. |

## Adding a checker

1. Write `queries/c_cweNNN_<name>.sc`. Follow an existing checker, and use
   `CheckerDSL`/`CheckerCommon` for sources, sinks, guards and emission.
2. Register it in `config/cwe_registry.yaml`.
3. Add a small vulnerable program under `testdata/c/cweNNN_<name>/`.
   `scripts/smoke_checkers.py` picks it up automatically.
4. Measure it on Juliet with `scripts/run_juliet_benchmark.py CWE-NNN` before using it on
   real code.
