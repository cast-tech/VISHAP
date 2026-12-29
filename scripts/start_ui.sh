#!/usr/bin/env bash
# Starts the review UI (Streamlit) together with a joern-server.
#
#   scripts/start_ui.sh                      # http://127.0.0.1:8501
#   UI_ADDRESS=0.0.0.0 UI_PORT=8501 scripts/start_ui.sh
#
# Needs the optional dependencies (scripts/setup.sh --with-optional) and, for triage and
# fix suggestions, an Ollama server (OLLAMA_HOST, VISHAP_OLLAMA_MODEL).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY=.venv/bin/python
[ -x "$PY" ] || { echo "run scripts/setup.sh --with-optional first"; exit 1; }
"$PY" -c "import streamlit" 2>/dev/null || { echo "streamlit missing: run scripts/setup.sh --with-optional"; exit 1; }

if "$PY" -c "from engine import joern_server as j; raise SystemExit(0 if j.is_up() else 1)"; then
    echo "using the joern-server already listening on port ${JOERN_SERVER_PORT:-8080}"
else
    echo "starting joern-server (log: .cache/joern_server.log) ..."
    trap '"$PY" -c "from engine import joern_server as j; j.stop()" || true' EXIT
    "$PY" -c "from engine import joern_server as j; j.start()"
fi

echo "UI: http://${UI_ADDRESS:-127.0.0.1}:${UI_PORT:-8501}"
.venv/bin/streamlit run ui/app.py --server.headless true \
    --server.address "${UI_ADDRESS:-127.0.0.1}" --server.port "${UI_PORT:-8501}" \
    --browser.gatherUsageStats false
