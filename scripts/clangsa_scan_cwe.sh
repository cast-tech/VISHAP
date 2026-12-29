#!/bin/bash
# Run clang --analyze directly (no scan-build wrapper -- scan-build-21 only
# intercepts a single top-level exec, not nested gcc calls inside a script,
# confirmed by direct test) over every .c/.cpp file in a Juliet CWE
# directory, in parallel (each worker writes its own per-file output under
# a scratch dir, concatenated at the end -- avoids interleaved-output risk
# from concurrent appends to one shared file).
# Usage: clangsa_scan_cwe.sh <cwedir> <outfile> [parallelism]
set -e
CWEDIR="$1"
OUT="$2"
JOBS="${3:-8}"
SUPPORT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/testdata/juliet/testcasesupport"
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

: > "$OUT"
find "$CWEDIR" \( -name "*.c" -o -name "*.cpp" \) -print0 | \
  xargs -0 -P "$JOBS" -I{} bash -c '
    f="{}"
    out="'"$SCRATCH"'/$(echo -n "$f" | md5sum | cut -d" " -f1).txt"
    clang --analyze -Xanalyzer -analyzer-output=text \
      -Xanalyzer -analyzer-checker=core,apiModeling,unix,deadcode,security,nullability,alpha.core.PointerArithm,alpha.security.ReturnPtrRange,alpha.unix.cstring.OutOfBounds,alpha.unix.cstring.BufferOverlap \
      -I "'"$SUPPORT"'" -I "'"$CWEDIR"'" -I "$(dirname "$f")" \
      "$f" > "$out" 2>&1 || true
  '
cat "$SCRATCH"/*.txt > "$OUT" 2>/dev/null || true
