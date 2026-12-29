#!/usr/bin/env bash
# Installs everything VISHAP needs into this directory (no sudo):
#   - Joern 4.0.612 into ./tools/joern-cli   (skipped if JOERN_HOME or ./tools/joern-cli already has it)
#   - a Python virtualenv in ./.venv with requirements.txt
# Prerequisites: Java 21+ (JDK), Python 3.10+, curl, unzip.
#   Ubuntu/Debian: sudo apt-get install -y openjdk-21-jdk-headless python3 python3-venv curl unzip
# Options: --with-optional  also install requirements-optional.txt (Streamlit UI, Anthropic SDK)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
JOERN_VERSION="${JOERN_VERSION:-v4.0.612}"

need() { command -v "$1" >/dev/null 2>&1 || { echo "ERROR: '$1' not found. $2" >&2; exit 1; }; }
need java   "Install a JDK 21+ (e.g. openjdk-21-jdk-headless)."
need python3 "Install Python 3.10+."
need curl   "Install curl."
need unzip  "Install unzip."

jv=$(java -version 2>&1 | sed -nE 's/.*version "([0-9]+).*/\1/p' | head -1)
if [ -z "$jv" ] || [ "$jv" -lt 21 ]; then
    echo "ERROR: Java 21+ is required by Joern 4 (found: ${jv:-unknown})." >&2; exit 1
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || { echo "ERROR: Python 3.10+ required" >&2; exit 1; }

if [ -n "${JOERN_HOME:-}" ] && [ -x "$JOERN_HOME/joern" ]; then
    echo "Joern: using JOERN_HOME=$JOERN_HOME"
elif [ -x tools/joern-cli/joern ]; then
    echo "Joern: already installed in tools/joern-cli"
else
    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64)  asset=joern-cli-linux-x86_64.zip ;;
        Linux-aarch64) asset=joern-cli-linux-arm64.zip ;;
        Darwin-arm64)  asset=joern-cli-macos-arm64.zip ;;
        Darwin-x86_64) asset=joern-cli-macos-x86_64.zip ;;
        *) echo "ERROR: no Joern build for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
    esac
    url="https://github.com/joernio/joern/releases/download/$JOERN_VERSION/$asset"
    echo "Joern: downloading $JOERN_VERSION ($asset) ..."
    mkdir -p tools
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    curl -fsSL --retry 3 -o "$tmp/joern.zip" "$url"
    curl -fsL --retry 3 -o "$tmp/joern.zip.sha512" "$url.sha512" && \
        (cd "$tmp" && echo "$(cut -d' ' -f1 joern.zip.sha512)  joern.zip" | sha512sum -c -) || \
        echo "Joern: checksum file unavailable, skipping verification"
    unzip -q "$tmp/joern.zip" -d tools
    chmod +x tools/joern-cli/joern tools/joern-cli/*.sh tools/joern-cli/*2cpg* 2>/dev/null || true
    echo "Joern: installed in tools/joern-cli"
fi

if [ ! -x .venv/bin/python ]; then
    echo "Python: creating .venv"
    python3 -m venv .venv
fi
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt
if [ "${1:-}" = "--with-optional" ]; then
    .venv/bin/pip install -q -r requirements-optional.txt
fi
echo "Python: dependencies installed in .venv"
echo
echo "Setup complete. Next: scripts/check_env.sh, then scripts/selftest.sh"
