# Real-World Bug Fragments: Index

This dataset holds **316 fragments**. Each one reproduces a documented
vulnerability from a real open-source project that upstream has since
fixed. It measures **recall at the real bug location**. Most fragments
have no fixed "good" twin, so it does not measure precision.

- The fragments come from **126 projects** and cover all 17 C/C++ checker
  CWEs. 266 are C files and 50 are C++.
- Each fragment is one separate file of 18 to 266 lines (median 84).
  It holds the pre-fix vulnerable function plus the struct definitions,
  callee stubs and, in some fragments, a small driver that the bug needs
  to be visible.
- Every fragment starts with a provenance header naming the upstream
  repository and the fixing commit. Where available, the header also
  gives the CVE, the original file and function, and the NVD text.
  169 fragments carry a CVE identifier.

## Layout

| Path | Contents |
|---|---|
| `prepared/CWE-<n>/*.c, *.cpp` | The 316 scored fragments, one directory per CWE |
| `excluded_no_location/` | 57 fragments removed on 2026-11-23 because they describe their bug only in prose, with no marked location. Kept for reference and not scored (see its README) |
| [Reference results](../../results/README.md) | Archived raw and first-tier verdicts |

## Sources and per-CWE counts

There are three sources:

- **Hand-prepared** from upstream fix commits and advisories (178 fragments).
  The first batch came from OpenSSL and FFmpeg. Later batches covered curl,
  Linux, libarchive, Wireshark, vim, OpenSC, redis, sqlite, libtiff,
  FreeRDP and others.
- **Mined from CMake's git history** (43 fragments, mostly C++).
- **Extracted from public datasets**: Big-Vul (62) and PrimeVul (33).
  - These fragments keep the pre-fix function verbatim.
  - We removed 165 of the 267 extracted candidates because they dereference
    a struct field without defining any of the structs they use. None of
    the removed candidates had been detected.

| CWE | Fragments | Hand | CMake | Extracted | C++ |
|---|---:|---:|---:|---:|---:|
| CWE-78 | 15 | 14 | 0 | 1 | 1 |
| CWE-121 | 13 | 8 | 5 | 0 | 2 |
| CWE-122 | 18 | 15 | 2 | 1 | 0 |
| CWE-124 | 16 | 15 | 1 | 0 | 1 |
| CWE-126 | 18 | 3 | 3 | 12 | 5 |
| CWE-127 | 11 | 10 | 1 | 0 | 1 |
| CWE-129 | 12 | 5 | 5 | 2 | 5 |
| CWE-134 | 11 | 8 | 0 | 3 | 0 |
| CWE-191 | 17 | 4 | 2 | 11 | 3 |
| CWE-369 | 29 | 6 | 3 | 20 | 7 |
| CWE-401 | 44 | 14 | 5 | 25 | 4 |
| CWE-415 | 22 | 17 | 0 | 5 | 1 |
| CWE-416 | 14 | 5 | 5 | 4 | 6 |
| CWE-457 | 17 | 12 | 5 | 0 | 5 |
| CWE-476 | 31 | 15 | 5 | 11 | 7 |
| CWE-590 | 12 | 12 | 0 | 0 | 1 |
| CWE-762 | 16 | 15 | 1 | 0 | 1 |
| **Total** | **316** | **178** | **43** | **95** | **50** |

The largest source projects are CMake (43), Linux (31), FFmpeg (14),
OpenSC (11), curl (9), TensorFlow (8) and OpenSSL (8). No other project
contributes more than seven.

## Scoring rule

A fragment is **detected** only if a finding's sink line or one of its
flow lines falls inside the fragment's marked bug region. The region is
read automatically from one of five markers:

| Marker | Fragments |
|---|---:|
| `BEFORE (vulnerable) call site` marker | 1 |
| `/* BUG: */` or `/* CWE-NNN: */` comment | 103 |
| Delimited `BEFORE (vulnerable) snippet` block | 117 |
| Removed lines of the fix diff in the header, matched verbatim in the body | 65 |
| `Original function` named in the header | 30 |

A marker that covers a single line is widened to its enclosing function.
Each fragment is run through its own CWE's checker, with no
fragment-specific settings and without the production call-depth caps.

## Archived results

Of 316 scored fragments, 176 have a raw match at the marked location and
166 retain a match after Qwen-14B triage. The [reference data](../../results/real_fragments_results.json)
contains both verdicts for each fragment. See the [results notes](../../results/README.md)
for the scope of the archive.

The table below gives VISHAP's raw detections per CWE.

| CWE | n | VISHAP |
|---|---:|---:|
| CWE-78 | 15 | 10 |
| CWE-121 | 13 | 6 |
| CWE-122 | 18 | 7 |
| CWE-124 | 16 | 8 |
| CWE-126 | 18 | 4 |
| CWE-127 | 11 | 7 |
| CWE-129 | 12 | 6 |
| CWE-134 | 11 | 8 |
| CWE-191 | 17 | 14 |
| CWE-369 | 29 | 27 |
| CWE-401 | 44 | 35 |
| CWE-415 | 22 | 10 |
| CWE-416 | 14 | 6 |
| CWE-457 | 17 | 7 |
| CWE-476 | 31 | 10 |
| CWE-590 | 12 | 3 |
| CWE-762 | 16 | 8 |

## Reproducing

See the [reproduction guide](../../docs/REPRODUCING.md).

## Caveats

- The dataset grew in rounds alongside the checkers, and several checker
  capabilities were first motivated by a missed fragment. It is **not a
  held-out test set**.
- Every checker change was still validated on Juliet before it was kept.
