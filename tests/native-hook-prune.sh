#!/bin/sh
# native-hook-prune.sh PLUGIN_ROOT: with a built native hook core in
# PLUGIN_ROOT/libexec, audit retention never holds the core back. In a state
# directory that holds as many events as retention keeps, as a long-lived one
# does, and in one with an event past the retention age, the core removes the
# batch the CLI would (its unit tests compare the two) and answers the call.
# Calls at once leave every one of their events. macOS arm64 only.
set -u
src=${1:?plugin root with a built libexec required}
[ -x "$src/libexec/agent-guard-hook-Darwin-arm64" ] || { echo "no native core in $src/libexec" >&2; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-prune.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT
# A path without links, as the core's state and run directory checks need.
work=$(CDPATH= cd -- "$work" && pwd -P) || exit 2
mkdir -p "$work/home" "$work/state" "$work/tmp" "$work/repo"
chmod 700 "$work/state" "$work/tmp"
printf 'plain\n' >"$work/repo/notes.txt"
payload=$(printf '{"session_id":"prune","hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"%s/repo/notes.txt"},"cwd":"%s/repo"}' "$work" "$work")
state="$work/state/agent-guard"
fail=0
seeded=0
events() {
  find "$state" -type f -name 'event-*' | wc -l | tr -d ' '
}
# seed COUNT TIME: COUNT more finished events that started at TIME, with the
# bytes and mode of one the CLI wrote, and no process per file.
seed() {
  (
    umask 077
    i=0
    while [ "$i" -lt "$1" ]; do
      suffix=$((1000000 + seeded + i))
      printf '%s' "$event_bytes" >"$state/event-$2-${suffix#1}"
      i=$((i + 1))
    done
  )
  seeded=$((seeded + $1))
}
# call NAME TRACE EVENTS: one clean Read through the launcher passes with no
# output, the core's trace line is TRACE, and EVENTS events exist afterwards.
call() {
  rm -f "$work/trace"
  printf '%s' "$payload" | (cd "$work/repo" && env -i PATH="$PATH" HOME="$work/home" XDG_STATE_HOME="$work/state" TMPDIR="$work/tmp" \
    AGENT_GUARD_NATIVE_HOOKS=on AGENT_GUARD_NATIVE_TRACE="$work/trace" \
    sh "$src/hooks/launch.sh" claude hook-pre-tool "$src") >"$work/out" 2>"$work/err"
  status=$?
  # The core ends its answer line with its build (core-<short commit>).
  trace=$(sed 's/ core-[0-9a-z-]*$//' "$work/trace" 2>/dev/null)
  count=$(events)
  if [ "$status" -eq 0 ] && [ ! -s "$work/out" ] && [ ! -s "$work/err" ] && [ "$trace" = "$2" ] && [ "$count" = "$3" ]; then
    echo "ok - $1 ($2, $3 events)"
  else
    echo "not ok - $1: status $status, trace '$trace' (expected '$2'), $count events (expected $3)" >&2
    fail=1
  fi
}
call 'a new state directory is left to the CLI, which creates it' 'defer state-missing' 1
call 'the core answers in the state the CLI left' allow 2
event=$(find "$state" -type f -name 'event-*' | head -1)
event_bytes=$(cat "$event"; printf x)
event_bytes=${event_bytes%x}
now=$(date +%s)
seed 997 "$now"
call 'a directory one event short of full is answered by the core' allow 1000
call 'in a full directory the core removes a batch' allow 900
call 'and nothing with the call after it' allow 901
seed 99 "$now"
call 'in a directory that filled up again it removes one more' allow 900
old="$state/event-$((now - 604810))-old123"
(umask 077; printf '%s' "$event_bytes" >"$old")
# A due run removes the whole batch, whichever limit made it due.
call 'an event past the retention age goes with a batch' allow 900
if [ -e "$old" ]; then
  echo 'not ok - the event past the retention age is gone' >&2
  fail=1
else
  echo 'ok - the event past the retention age is gone'
fi
# Six calls at once in a full directory, three of them the CLI's: each prunes,
# and each leaves its own event.
seed 100 "$now"
find "$state" -type f -name 'event-*' | sort >"$work/before"
for setting in on off on off on off; do
  printf '%s' "$payload" | (cd "$work/repo" && env -i PATH="$PATH" HOME="$work/home" XDG_STATE_HOME="$work/state" TMPDIR="$work/tmp" \
    AGENT_GUARD_NATIVE_HOOKS=$setting sh "$src/hooks/launch.sh" claude hook-pre-tool "$src") >/dev/null 2>&1 &
done
wait
new=$(find "$state" -type f -name 'event-*' | sort | comm -13 "$work/before" - | grep -c .)
if [ "$new" = 6 ] && [ "$(events)" -le 906 ]; then
  echo "ok - calls that prune at once lose no event ($(events) events)"
else
  echo "not ok - calls that prune at once lose no event: $new of 6 new ones, $(events) events" >&2
  fail=1
fi
exit "$fail"
