#!/usr/bin/env bash
# Starts joern in REST server mode as a long-lived local process.
# Run this once in its own terminal/tmux pane and leave it running;
# the pipeline talks to it via cpgqls-client instead of spawning joern per-query.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/_joern_env.sh"
cd "$VISHAP_ROOT"
mkdir -p .cache

HOST="${JOERN_SERVER_HOST:-127.0.0.1}"
PORT="${JOERN_SERVER_PORT:-8080}"

export SL_LOGGING_LEVEL="${SL_LOGGING_LEVEL:-ERROR}"

exec joern -J-Xmx"${JOERN_XMX:-8g}" -J-Xlog:gc*:file=.cache/joern_gc.log:time,uptime:filecount=1 --server --server-host "$HOST" --server-port "$PORT"
