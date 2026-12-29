#!/bin/bash
# Compile every .c file in a Juliet CWE directory independently (no linking),
# for CodeQL's build-tracer to intercept. Usage: codeql_build_cwe.sh <cwedir>
set -e
CWEDIR="$1"
SUPPORT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/testdata/juliet/testcasesupport"
find "$CWEDIR" -name "*.c" | while read -r f; do
  gcc -c -I "$SUPPORT" -I "$CWEDIR" -I "$(dirname "$f")" "$f" -o /dev/null 2>/dev/null || true
done
