# Sourced by the shell scripts: resolves the Joern installation.
# Order: $JOERN_HOME, ./tools/joern-cli (installed by scripts/setup.sh), ~/bin/joern/joern-cli.
VISHAP_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "${JOERN_HOME:-}" ]; then
    if [ -x "$VISHAP_ROOT/tools/joern-cli/joern" ]; then
        JOERN_HOME="$VISHAP_ROOT/tools/joern-cli"
    else
        JOERN_HOME="$HOME/bin/joern/joern-cli"
    fi
fi
export JOERN_HOME
export PATH="$JOERN_HOME:$PATH"
