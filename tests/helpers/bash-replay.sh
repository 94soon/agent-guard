#!/bin/sh
# Usage: sh bash-replay.sh SCANNER JQ INPUTS OUT
# Replays the Bash commands of INPUTS (hook inputs, one JSON object a line)
# through the shell CLI alone and the native core (native/hook-core/
# bash_replay.py describes OUT and its classes). Run from a built core in
# plugins/agent-guard/libexec. The replay runs under a macOS sandbox profile
# that kills any process touching the real agent-guard state directory, so a
# run that ends is one that never opened it. SCANNER, JQ and INPUTS are absolute.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
SCANNER=${1:?gitleaks required}
JQ=${2:?jq required}
INPUTS=${3:?inputs file required}
OUT=${4:?new output directory required}
[ "$(uname -s)" = Darwin ] || { echo 'bash-replay: needs macOS (sandbox-exec and the macOS core)' >&2; exit 2; }
WORK=$(mktemp -d /tmp/agr.XXXX)
trap 'rm -rf "$WORK"' 0 HUP INT TERM
sh "$ROOT/tests/helpers/native-plugin-copy.sh" "$WORK/plugin"
printf '(version 1)\n(allow default)\n(deny file* (subpath "%s") (with send-signal SIGKILL))\n' \
  "${XDG_STATE_HOME:-$HOME/.local/state}/agent-guard" >"$WORK/profile.sb"
sandbox-exec -f "$WORK/profile.sb" python3 -I "$ROOT/native/hook-core/bash_replay.py" \
  "$WORK/plugin" "$SCANNER" "$JQ" "$INPUTS" "$OUT"
