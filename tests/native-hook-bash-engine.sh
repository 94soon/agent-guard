#!/bin/sh
# Compare the ab core and the default launcher with the CLI on a live
# probe and on each deny-pattern refusal. macOS arm64 only.
set -u
src=${1:?plugin root with libexec/agent-guard-hook required}
[ -x "$src/libexec/agent-guard-hook" ] || { echo "no native core in $src/libexec" >&2; exit 2; }
# A short path: the helper socket the scanner client opens lives under it.
work=$(mktemp -d /tmp/agr.XXXX) || exit 2
trap 'rm -rf "$work"' EXIT
work=$(CDPATH= cd -- "$work" && pwd -P) || exit 2
cp -R "$src" "$work/engine"
mkdir -p "$work/home" "$work/tmp" "$work/repo"
chmod 700 "$work/tmp"
fail=0
probe=$(sed -n 's/^LIVE_PRE_TOOL_PROBE=//p' "$src/bin/agent-guard")
[ -n "$probe" ] || { echo "the CLI names no live probe" >&2; exit 2; }
payload=$(jq -nc --arg c "echo $probe" --arg d "$work/repo" \
  '{session_id:"engine",hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:$c},cwd:$d}')
# run PLUGIN SETTING STATE AI_AGENT [SETTINGS]: the status, standard output, standard error
# and trace of the call, in $work/{status,out,err,trace}.
run() {
  rm -f "$work/trace"
  printf '%s' "$payload" | (cd "$work/repo" && env -i PATH="$PATH" HOME="$work/home" XDG_STATE_HOME="$work/$3" TMPDIR="$work/tmp" \
    ${4:+AI_AGENT="$4"} ${5:-} AGENT_GUARD_NATIVE_HOOKS="$2" AGENT_GUARD_NATIVE_TRACE="$work/trace" \
    sh "$work/$1/hooks/launch.sh" claude hook-pre-tool "$work/$1") >"$work/out" 2>"$work/err"
  echo $? >"$work/status"
}
# keep NAME: the last call's answer, kept under NAME.
keep() {
  for part in status out err trace; do
    cp "$work/$part" "$work/$part.$1" 2>/dev/null || : >"$work/$part.$1"
  done
}
# event STATE: the audit events of a state directory, one name a line.
event_names() {
  find "$work/$1/agent-guard" -type f -name 'event-*' | sort
}
# The audit lines of an event less what differs from call to call.
event_json() {
  jq -c 'del(.run_id, .time, .duration_seconds)' "$1"
}
n=0
for ai_agent in claude-code_2-1-300_harness claude-code_2-1-213_harness ''; do
  n=$((n + 1))
  state="state.$n"
  mkdir -p "$work/$state"
  chmod 700 "$work/$state"
  # The CLI creates the state directory and its first event; the core leaves
  # the first call of a new directory to it.
  run engine off "$state" "$ai_agent"
  keep cli
  before=$(event_names "$state")
  run engine ab "$state" "$ai_agent"
  keep engine
  after=$(event_names "$state")
  new=$(printf '%s\n%s\n' "$before" "$after" | sort | uniq -u)
  case_fail=0
  [ "$(cat "$work/status.cli")" = 2 ] || { echo "the CLI did not block (status $(cat "$work/status.cli"))" >&2; case_fail=1; }
  grep -q 'blocked the live PreToolUse probe' "$work/err.cli" || { echo "the CLI named no live probe block" >&2; case_fail=1; }
  # Json for the host that takes it, none for the others: not both empty.
  if [ "$ai_agent" = claude-code_2-1-300_harness ]; then
    jq -e '.hookSpecificOutput.permissionDecision == "deny"' "$work/out.cli" >/dev/null || { echo "the CLI's deny object is missing" >&2; case_fail=1; }
  else
    [ ! -s "$work/out.cli" ] || { echo "the CLI printed a deny object for $ai_agent" >&2; case_fail=1; }
  fi
  for part in status out err; do
    cmp -s "$work/$part.cli" "$work/$part.engine" || { echo "$part differs between the CLI and the engine" >&2; case_fail=1; }
  done
  # The core's answer ends with its build.
  grep -Eq '^block core-[0-9a-z]+$' "$work/trace.engine" || { echo "trace: $(cat "$work/trace.engine")" >&2; case_fail=1; }
  if [ "$(printf '%s\n' "$new" | grep -c .)" -ne 1 ]; then
    echo "the engine left $(printf '%s\n' "$new" | grep -c .) new events, not one" >&2
    case_fail=1
  else
    event_json "$before" >"$work/event.cli"
    event_json "$new" >"$work/event.engine"
    cmp -s "$work/event.cli" "$work/event.engine" || { echo "the audit events differ:" >&2; cat "$work/event.cli" "$work/event.engine" >&2; case_fail=1; }
    grep -q '"outcome":"blocked","exit_code":2' "$work/event.engine" || { echo "no blocked event: $(cat "$work/event.engine")" >&2; case_fail=1; }
  fi
  # With the default setting Bash stays with the CLI.
  run engine on "$state" "$ai_agent"
  keep release
  [ ! -s "$work/trace.release" ] || { echo "on trace: $(cat "$work/trace.release")" >&2; case_fail=1; }
  for part in status out err; do
    cmp -s "$work/$part.cli" "$work/$part.release" || { echo "$part differs between the CLI and the default launcher" >&2; case_fail=1; }
  done
  if [ "$case_fail" -eq 0 ]; then
    echo "ok - live probe block, AI_AGENT=${ai_agent:-unset}: the engine ends as the CLI does, on stays with the CLI"
    # What both ended with, for the log.
    echo "# status $(cat "$work/status.engine"), trace: $(cat "$work/trace.engine")"
    echo "# stdout: $(cat "$work/out.engine")"
    echo "# stderr: $(cat "$work/err.engine")"
    echo "# event: $(cat "$work/event.engine")"
  else
    echo "not ok - live probe block, AI_AGENT=${ai_agent:-unset}: the engine ends as the CLI does, on stays with the CLI" >&2
    fail=1
  fi
done

# A missing deny-path regex cache: the engine writes the files the CLI writes,
# under the same names, and answers; on stays with the CLI. The backslash
# makes the CLI build the shell-expanded file too.
mkdir -p "$work/state.cache"
chmod 700 "$work/state.cache"
for command in 'ls -la' 'ls a\ b'; do
  payload=$(jq -nc --arg c "$command" --arg d "$work/repo" \
    '{session_id:"engine",hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:$c},cwd:$d}')
  rm -rf "$work/cache.engine.cli" "$work/cache.engine"
  mkdir "$work/cache.engine.cli" "$work/cache.engine"
  rm -f "$work/state.cache/agent-guard"/deny-path-regex-*
  run engine off state.cache ''
  cp "$work/state.cache/agent-guard"/deny-path-regex-* "$work/cache.engine.cli/"
  rm -f "$work/state.cache/agent-guard"/deny-path-regex-*
  run engine ab state.cache ''
  cp "$work/state.cache/agent-guard"/deny-path-regex-* "$work/cache.engine/"
  if [ -n "$(ls "$work/cache.engine.cli")" ] && diff -r "$work/cache.engine.cli" "$work/cache.engine" >&2 \
    && grep -Eq '^allow core-[0-9a-z]+$' "$work/trace"; then
    echo "ok - $command: the engine builds the CLI's $(ls "$work/cache.engine" | wc -l | tr -d ' ') deny-path cache file(s)"
  else
    echo "not ok - $command: the engine builds the CLI's deny-path cache files" >&2
    ls "$work/cache.engine.cli" "$work/cache.engine" >&2
    cat "$work/trace" >&2
    fail=1
  fi
done

# The refusals: the engine ends as the CLI does, and both keep in the audit
# record the reason they print, or null when they print none. SETTINGS are
# environment assignments. The container list of $work/unread is a directory.
state=state.step
mkdir -p "$work/$state" "$work/unread/.config/agent-guard/protected-containers.txt" "$work/home/.config/agent-guard"
chmod 700 "$work/$state"
echo ledgerdb >"$work/home/.config/agent-guard/protected-containers.txt"
while IFS='|' read -r name settings command; do
  payload=$(jq -nc --arg c "$command" --arg d "$work/repo" \
    '{session_id:"engine",hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:$c},cwd:$d}')
  run engine off "$state" claude-code_2-1-300_harness "$settings"
  keep cli
  before=$(event_names "$state")
  run engine ab "$state" claude-code_2-1-300_harness "$settings"
  keep engine
  new=$(printf '%s\n%s\n' "$before" "$(event_names "$state")" | sort | uniq -u)
  case_fail=0
  [ "$(cat "$work/status.cli")" = 2 ] || { echo "the CLI did not block (status $(cat "$work/status.cli"))" >&2; case_fail=1; }
  for part in status out err; do
    cmp -s "$work/$part.cli" "$work/$part.engine" || { echo "$part differs between the CLI and the engine" >&2; case_fail=1; }
  done
  grep -Eq '^block core-[0-9a-z]+$' "$work/trace.engine" || { echo "trace: $(cat "$work/trace.engine")" >&2; case_fail=1; }
  if [ "$(printf '%s\n' "$new" | grep -c .)" -ne 1 ] \
    || [ "$(event_json "$before")" != "$(event_json "$new")" ]; then
    echo "the audit events differ: $(cat "$new" 2>/dev/null)" >&2
    case_fail=1
  fi
  printed=$(sed -n 's/.*reason=\([a-z_]*\);.*/\1/p' "$work/err.cli")
  recorded=$(jq -r 'select(.phase == "finished") | .reason' "$before")
  [ "$recorded" = "${printed:-null}" ] || { echo "printed ${printed:-no reason}, recorded $recorded" >&2; case_fail=1; }
  if [ "$case_fail" -eq 0 ]; then
    echo "ok - $name: the engine ends as the CLI does"
  else
    echo "not ok - $name: the engine ends as the CLI does" >&2
    fail=1
  fi
  rm -rf "$work/$state/agent-guard"
done <<ROWS
deny pattern||ls && printenv
quoted program||bash -c 'printenv'
personal settings write||rm -rf ~/.config/agent-guard
unknown session role|AGENT_GUARD_SESSION_ROLE=reviewer|docker ps
unreadable container list|HOME=$work/unread AGENT_GUARD_SESSION_ROLE=review|docker ps
listed container stack|AGENT_GUARD_SESSION_ROLE=review|docker logs ledgerdb
container database client|AGENT_GUARD_SESSION_ROLE=review|docker exec web psql -c 'select 1'
run-time container|AGENT_GUARD_SESSION_ROLE=review|docker exec "\$TARGET" ls
ROWS
# Only the test harness can call the Codex PreToolUse path.
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P) || exit 2
fixture=$(cargo +1.85.1 test --locked --manifest-path "$root/native/hook-core/Cargo.toml" --no-run --message-format=json \
  | jq -r 'select(.executable != null) | .executable')
[ -x "$fixture" ] || { echo "cargo named no runnable test binary: '$fixture'" >&2; exit 2; }
if python3 -I "$root/tests/helpers/bash-hosts.py" "$work/engine" "$fixture" --control 2>"$work/control" \
    || ! grep -q 'wrong core status' "$work/control"; then
  echo "not ok - the host comparison missed a substituted command" >&2
  fail=1
fi
python3 -I "$root/tests/helpers/bash-hosts.py" "$work/engine" "$fixture" || exit 1
exit "$fail"
