#!/usr/bin/env bash
# Reports which required and optional tools are available. Installs nothing
# (see scripts/setup.sh). Exits non-zero only if a REQUIRED tool is missing.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/_joern_env.sh"
cd "$VISHAP_ROOT"

fail=0
check() {  # level name command
    if eval "$3" >/dev/null 2>&1; then
        printf 'OK       %s\n' "$2"
    elif [ "$1" = required ]; then
        printf 'MISSING  %s  (required)\n' "$2"; fail=$((fail + 1))
    else
        printf 'absent   %s  (optional: %s)\n' "$2" "$4"
    fi
}

check required "java 21+"            "java -version 2>&1 | grep -qE 'version \"(2[1-9]|[3-9][0-9])'"
check required "joern ($JOERN_HOME)"  "command -v joern"
check required "c2cpg.sh"             "command -v c2cpg.sh"
check required "python venv (.venv)"  ".venv/bin/python -c 'import pydantic, cpgqls_client, yaml, requests'"
check optional "pysrc2cpg"            "command -v pysrc2cpg"                     "Python CWE-78 checker"
check optional "ollama"               "curl -sf -m 3 \${OLLAMA_HOST:-http://127.0.0.1:11434}/api/tags" "LLM triage tier (--with-oracle)"
check optional "streamlit"            ".venv/bin/python -c 'import streamlit'"   "review UI"
check optional "anthropic SDK"        ".venv/bin/python -c 'import anthropic'"   "Claude second tier scripts"
check optional "clang"                "command -v clang"                         "baseline comparison"
check optional "cppcheck"             "command -v cppcheck"                      "baseline comparison"
check optional "Juliet test suite"    "test -d testdata/juliet/testcasesupport"  "scripts/get_juliet.sh"

echo
[ "$fail" -eq 0 ] && echo "All required tools present." || echo "$fail required tool(s) missing - run scripts/setup.sh"
[ "$fail" -eq 0 ]
