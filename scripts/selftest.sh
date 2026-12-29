#!/usr/bin/env bash
# End-to-end self-test. Run after scripts/setup.sh.
#
#   scripts/selftest.sh            # quick: unit tests, all 17+1 checkers on their test
#                                  # programs, and 40 real-world fragments (CWE-134/191/590)
#   scripts/selftest.sh --full     # same, but all 316 real-world fragments (~1-2 h)
#   scripts/selftest.sh CWE-476 .. # fragments of the listed CWEs only
#
# Starts joern-server itself if none is listening on $JOERN_SERVER_PORT (default 8080)
# and stops it again at the end. The fragment benchmark restarts the server every 10
# fragments to keep its memory bounded. Exits non-zero on any failure.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/_joern_env.sh"
cd "$VISHAP_ROOT"
PORT="${JOERN_SERVER_PORT:-8080}"
PY=.venv/bin/python

if [ "${1:-}" = "--full" ]; then FRAG_CWES=(); MODE=full; shift
elif [ $# -gt 0 ]; then FRAG_CWES=("$@"); MODE=selected
else FRAG_CWES=(CWE-134 CWE-191 CWE-590); MODE=quick
fi

echo "== 1/4 environment"
scripts/check_env.sh

echo; echo "== 2/4 unit tests"
$PY -m pytest -q tests

echo; echo "== 3/4 joern-server"
started=""
if curl -s -m 3 "http://127.0.0.1:$PORT" >/dev/null 2>&1; then
    echo "using the joern-server already listening on port $PORT"
else
    echo "starting joern-server on port $PORT (log: .cache/joern_server.log) ..."
    started=1
    trap '$PY -c "from engine import joern_server as j; j.stop()" || true' EXIT
    JOERN_SERVER_PORT="$PORT" $PY -c "from engine import joern_server as j; j.start()"
    echo "joern-server is up"
fi

echo; echo "== 4/4 checkers"
$PY scripts/smoke_checkers.py

echo; echo "== real-world fragments ($MODE)"
[ -n "$started" ] && $PY -c "from engine import joern_server as j; j.restart()"
out=.cache/selftest_fragments.json
rm -f "$out"
REALFRAG_OUT="$out" $PY -u scripts/run_real_fragments_benchmark.py "${FRAG_CWES[@]}" | grep --line-buffered -E "^CWE-|^DONE|^Of the" || true
$PY scripts/compare_fragment_results.py "$out" "${FRAG_CWES[@]}"

echo; echo "SELFTEST PASSED"
