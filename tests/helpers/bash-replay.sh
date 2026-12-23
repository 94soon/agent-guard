#!/bin/sh
# Usage: sh bash-replay.sh SCANNER JQ INPUTS OUT
# Replays the Bash commands of INPUTS (hook inputs, one JSON object a line)
# through the shell CLI alone and the native core (native/hook-core/
# bash_replay.py describes OUT and its classes). Run from a built core in
# plugins/agent-guard/libexec. The replay runs under a macOS sandbox profile
# that denies any access to the real agent-guard state directory and kills the
# process that tries. A kill inside a command substitution or a background job
# can leave no trace in a status or on standard error, so this follows the
# kernel's Sandbox log: the replay fails when that log shows a deny line naming
# the directory since the run started, or cannot be read. Controls run first: a touch of a guarded temp directory is killed, one inside a command
# substitution is found in the log though nothing else shows it, and a replay
# of one command whose own state directory is guarded fails and is found there
# too. SCANNER, JQ and INPUTS are absolute.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
SCANNER=${1:?gitleaks required}
JQ=${2:?jq required}
INPUTS=${3:?inputs file required}
OUT=${4:?new output directory required}
[ "$(uname -s)" = Darwin ] || { echo 'bash-replay: needs macOS (sandbox-exec and the macOS core)' >&2; exit 2; }
WORK=$(mktemp -d /tmp/agr.XXXX)
# A sandbox path filter and its log name the real path, and /tmp is a symlink.
WORK=$(CDPATH= cd -- "$WORK" && pwd -P)
stream=
trap '[ -z "$stream" ] || { kill "$stream"; wait "$stream"; } 2>/dev/null || :; rm -rf "$WORK"' 0 HUP INT TERM
sh "$ROOT/tests/helpers/native-plugin-copy.sh" "$WORK/plugin"
STATE=${XDG_STATE_HOME:-$HOME/.local/state}
[ ! -d "$STATE" ] || STATE=$(CDPATH= cd -- "$STATE" && pwd -P)
STATE=$STATE/agent-guard
[ ! -d "$STATE" ] || STATE=$(CDPATH= cd -- "$STATE" && pwd -P)
# $1 is the sandbox filter of what a process must not touch.
profile() {
  printf '(version 1)\n(allow default)\n(deny file* %s (with send-signal SIGKILL))\n' "$1"
}
profile "(subpath \"$STATE\")" >"$WORK/profile.sb"
# The log is streamed for the whole run: the stored one that `log show` reads
# can lose a denial for good, however long one waits.
LOG=$WORK/log
/usr/bin/log stream --style compact --predicate "sender == \"Sandbox\" AND (eventMessage CONTAINS \"$WORK/\" \
OR eventMessage CONTAINS \"/private/tmp/agor.\" OR eventMessage CONTAINS \"$STATE\")" >"$LOG" 2>&1 &
stream=$!
lines() { wc -l <"$LOG"; }
# The deny lines after line $1 of the log that name a path containing $2.
denied() { tail -n "+$(($1 + 1))" "$LOG" | grep -F 'deny(' | grep -F -- "$2"; }
# Makes kills of its own until the log shows one: a kill made before the stream
# listens is never shown, and one it shows proves that it still does.
heard() {
  mark=$(mktemp -d "$WORK/mark.XXXXXX")
  profile "(subpath \"$mark\")" >"$mark.sb"
  tries=0
  until denied 0 "$mark/" >/dev/null; do
    [ "$tries" -lt 30 ] || return 1
    tries=$((tries + 1))
    { (sandbox-exec -f "$mark.sb" sh -c ': >"$1"' sh "$mark/$tries") || :; } 2>/dev/null
    sleep 1
  done
}
# The target denial can reach the log after the marker denial.
target_denials() {
  for attempt in 1 2 3 4 5; do
    denied "$1" "$2" && return 0
    [ "$?" -eq 1 ] || return 2
    [ "$attempt" -eq 5 ] || sleep 1
  done
  # The stream says so when it could not keep up.
  ! tail -n "+$(($1 + 1))" "$LOG" | grep -q -e 'Messages dropped' -e 'lost .* messages' || return 2
  return 1
}
# Prints the deny lines after line $1 of the log for a path containing $2:
# status 0 with lines, 1 without, 2 when the log cannot be read.
denials() {
  heard || return 2
  target_denials "$1" "$2"
}
# A control: the log after line $1 must hold a deny line for a path containing $2.
logged() {
  denials "$1" "$2" >/dev/null || {
    echo "bash-replay: control failed: the Sandbox log shows no denial for $2, or cannot be read" >&2
    exit 1
  }
}

# Control: the marker can be visible before the target's deny line.
if ! late=$(
  LOG=$WORK/late.log
  : >"$LOG"
  sleep() { printf 'deny(1) file-write-data %s\n' "$WORK/late/" >>"$LOG"; }
  target_denials 0 "$WORK/late/"
) || [ "$late" != "deny(1) file-write-data $WORK/late/" ]; then
  echo 'bash-replay: control failed: a late denial was missed' >&2
  exit 1
fi

# Control: a log without the denial is status 1, but 2 where the stream dropped
# messages or shows no kill at all.
: >"$WORK/quiet.log"
echo '=== Messages dropped during live streaming (use `log show` to see what they were)' >"$WORK/dropped.log"
for row in '1 target_denials quiet' '2 target_denials dropped' '2 denials quiet'; do
  set -- $row
  got=0
  (LOG=$WORK/$3.log; sleep() { :; }; "$2" 0 "$WORK/none/") || got=$?
  [ "$got" -eq "$1" ] || { echo "bash-replay: control failed: $2 of a $3 log is $got, not $1" >&2; exit 1; }
done

heard || {
  echo 'bash-replay: failed: the Sandbox log stream does not show a denial:' >&2
  head -5 "$LOG" >&2
  exit 1
}

# Control 1: the profile kills a process that touches the directory it guards.
mkdir "$WORK/guarded"
profile "(subpath \"$WORK/guarded\")" >"$WORK/control.sb"
if { (sandbox-exec -f "$WORK/control.sb" sh -c ': >"$1/touched"' sh "$WORK/guarded"); } 2>/dev/null; then
  echo 'bash-replay: control failed: a process touched the directory the profile guards and lived' >&2
  exit 1
fi
[ ! -e "$WORK/guarded/touched" ] || { echo 'bash-replay: control failed: the guarded directory was written' >&2; exit 1; }

# Control 2: a kill that neither a status nor standard error shows is logged.
mkdir "$WORK/silent"
profile "(subpath \"$WORK/silent\")" >"$WORK/silent.sb"
since=$(lines)
sandbox-exec -f "$WORK/silent.sb" sh -c 'x=$(: >"$1/f"); :' sh "$WORK/silent" 2>"$WORK/silent.err" \
  || { echo 'bash-replay: control failed: the silent kill changed the status' >&2; exit 1; }
[ ! -s "$WORK/silent.err" ] || { echo 'bash-replay: control failed: the silent kill wrote to standard error' >&2; exit 1; }
logged "$since" "$WORK/silent/"

# Control 3: a replay whose own state directory is guarded must fail, naming the
# kill, and the log must show it.
printf '{"tool_input":{"command":"ls"}}\n' >"$WORK/control-inputs"
profile '(regex #"^/private/tmp/agor[.][^/]+/s/agent-guard/")' >"$WORK/replay-control.sb"
since=$(lines)
if sandbox-exec -f "$WORK/replay-control.sb" python3 -I "$ROOT/native/hook-core/bash_replay.py" \
  "$WORK/plugin" "$SCANNER" "$JQ" "$WORK/control-inputs" "$WORK/control-out" >/dev/null 2>"$WORK/control.err"; then
  echo 'bash-replay: control failed: a replay with a process killed for touching guarded state passed' >&2
  exit 1
fi
grep -q 'a process was killed' "$WORK/control.err" \
  || { echo 'bash-replay: control failed: the replay stopped for another reason:' >&2; sed 's/^/  /' "$WORK/control.err" >&2; exit 1; }
logged "$since" /private/tmp/agor.
echo 'bash-replay: controls ok' >&2

since=$(lines)
status=0
sandbox-exec -f "$WORK/profile.sb" python3 -I "$ROOT/native/hook-core/bash_replay.py" \
  "$WORK/plugin" "$SCANNER" "$JQ" "$INPUTS" "$OUT" || status=$?
found=0
denials "$since" "$STATE" >"$WORK/denied" || found=$?
case $found in
  0)
    echo "bash-replay: failed: the Sandbox log shows a denial of $STATE:" >&2
    head -20 "$WORK/denied" >&2
    exit 1
    ;;
  1) ;;
  *) echo 'bash-replay: failed: the Sandbox log cannot be read, so a silent kill would go unseen' >&2; exit 1 ;;
esac
exit "$status"
