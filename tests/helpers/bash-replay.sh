#!/bin/sh
# Usage: sh bash-replay.sh SCANNER JQ INPUTS OUT
# Replays the Bash commands of INPUTS (hook inputs, one JSON object a line)
# through the shell CLI alone and the native core (native/hook-core/
# bash_replay.py describes OUT and its classes). Run from a built core in
# plugins/agent-guard/libexec. The replay runs under a macOS sandbox profile
# that kills any process touching the real agent-guard state directory, and
# bash_replay.py fails the run when a process ends killed, so a replay that
# finishes is one whose processes did not touch it. Two controls run first
# with the same profile: a temp directory it guards kills a process that
# touches it, and a replay of one command whose own state directory it guards
# fails with the kill reported. SCANNER, JQ and INPUTS are absolute.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
SCANNER=${1:?gitleaks required}
JQ=${2:?jq required}
INPUTS=${3:?inputs file required}
OUT=${4:?new output directory required}
[ "$(uname -s)" = Darwin ] || { echo 'bash-replay: needs macOS (sandbox-exec and the macOS core)' >&2; exit 2; }
WORK=$(mktemp -d /tmp/agr.XXXX)
# A sandbox path filter matches the real path, and /tmp is a symlink.
WORK=$(CDPATH= cd -- "$WORK" && pwd -P)
trap 'rm -rf "$WORK"' 0 HUP INT TERM
sh "$ROOT/tests/helpers/native-plugin-copy.sh" "$WORK/plugin"
# $1 is the sandbox filter of what a process must not touch.
profile() {
  printf '(version 1)\n(allow default)\n(deny file* %s (with send-signal SIGKILL))\n' "$1"
}
profile "(subpath \"${XDG_STATE_HOME:-$HOME/.local/state}/agent-guard\")" >"$WORK/profile.sb"

# Control 1: the profile kills a process that touches the directory it guards.
mkdir "$WORK/guarded"
profile "(subpath \"$WORK/guarded\")" >"$WORK/control.sb"
if (sandbox-exec -f "$WORK/control.sb" sh -c ': >"$1/touched"' sh "$WORK/guarded") 2>/dev/null; then
  echo 'bash-replay: control failed: a process touched the directory the profile guards and lived' >&2
  exit 1
fi
[ ! -e "$WORK/guarded/touched" ] || { echo 'bash-replay: control failed: the guarded directory was written' >&2; exit 1; }

# Control 2: a replay whose own state directory is guarded must fail, naming the kill.
printf '{"tool_input":{"command":"ls"}}\n' >"$WORK/control-inputs"
profile '(regex #"^/private/tmp/agor[.][^/]+/s/agent-guard/")' >"$WORK/replay-control.sb"
if sandbox-exec -f "$WORK/replay-control.sb" python3 -I "$ROOT/native/hook-core/bash_replay.py" \
  "$WORK/plugin" "$SCANNER" "$JQ" "$WORK/control-inputs" "$WORK/control-out" >/dev/null 2>"$WORK/control.err"; then
  echo 'bash-replay: control failed: a replay with a process killed for touching guarded state passed' >&2
  exit 1
fi
grep -q 'a process was killed' "$WORK/control.err" \
  || { echo 'bash-replay: control failed: the replay stopped for another reason:' >&2; sed 's/^/  /' "$WORK/control.err" >&2; exit 1; }
echo 'bash-replay: controls ok (a process touching guarded state is killed, and a replay with one fails)' >&2

sandbox-exec -f "$WORK/profile.sb" python3 -I "$ROOT/native/hook-core/bash_replay.py" \
  "$WORK/plugin" "$SCANNER" "$JQ" "$INPUTS" "$OUT"
