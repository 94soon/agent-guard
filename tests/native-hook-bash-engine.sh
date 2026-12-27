#!/bin/sh
# Compare the core with the CLI on a live probe and on each deny-pattern
# refusal. macOS arm64 only.
set -u
src=${1:?plugin root with a built libexec required}
[ -x "$src/libexec/agent-guard-hook-Darwin-arm64" ] || { echo "no native core in $src/libexec" >&2; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-engine.XXXXXX") || exit 2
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
# and trace of the call, in $work/{status,out,err,trace}. $hook is the hook,
# hook-pre-tool unless set.
run() {
  rm -f "$work/trace"
  printf '%s' "$payload" | (cd "$work/repo" && env -i PATH="$PATH" HOME="$work/home" XDG_STATE_HOME="$work/$3" TMPDIR="$work/tmp" \
    ${4:+AI_AGENT="$4"} ${5:-} AGENT_GUARD_NATIVE_HOOKS="$2" AGENT_GUARD_NATIVE_TRACE="$work/trace" \
    sh "$work/$1/hooks/launch.sh" claude "${hook:-hook-pre-tool}" "$work/$1") >"$work/out" 2>"$work/err"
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
  run engine on "$state" "$ai_agent"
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
  if [ "$case_fail" -eq 0 ]; then
    echo "ok - live probe block, AI_AGENT=${ai_agent:-unset}: the engine ends as the CLI does"
    # What both ended with, for the log.
    echo "# status $(cat "$work/status.engine"), trace: $(cat "$work/trace.engine")"
    echo "# stdout: $(cat "$work/out.engine")"
    echo "# stderr: $(cat "$work/err.engine")"
    echo "# event: $(cat "$work/event.engine")"
  else
    echo "not ok - live probe block, AI_AGENT=${ai_agent:-unset}: the engine ends as the CLI does" >&2
    fail=1
  fi
done

# A name that is only text passes in the engine and leaves one passed event; a
# file is blocked for the reason the CLI gives.
mkdir -p "$work/state.tree"
chmod 700 "$work/state.tree"
# The first call of a state directory is the CLI's.
payload=$(jq -nc --arg d "$work/repo" \
  '{session_id:"engine",hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:"ls"},cwd:$d}')
run engine off state.tree ''
while IFS='|' read -r want cli command; do
  payload=$(jq -nc --arg c "$command" --arg d "$work/repo" \
    '{session_id:"engine",hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:$c},cwd:$d}')
  run engine off state.tree ''
  off=$(cat "$work/status")
  before=$(event_names state.tree)
  run engine on state.tree ''
  new=$(printf '%s\n%s\n' "$before" "$(event_names state.tree)" | sort | uniq -u)
  if [ "$off" = "$cli" ] && grep -Eq "^$want core-[0-9a-z]+\$" "$work/trace" \
    && case $want:$(cat "$work/status"):$(jq -r 'select(.phase == "finished") | .reason' "$new") in
      allow:0:null|block:2:bash_protected_path_text_match|block:2:bash_personal_config_write) true ;;
      *) false ;;
    esac; then
    echo "ok - $command: the engine ends with $want, the CLI with $off"
  else
    echo "not ok - $command: the engine ends with $want, the CLI with $cli (CLI $off, engine $(cat "$work/status"), trace $(cat "$work/trace"))" >&2
    fail=1
  fi
done <<'ROWS'
allow|2|make; grep -n '\.env' notes.md
allow|2|ls -l .env
allow|2|cp -n .env.example .env
allow|2|echo 'see ~/.config/agent-guard/settings' >> notes.md
block|2|make; cat .env
block|2|cp .env.example .env
block|2|echo x >> ~/.config/agent-guard/settings
ROWS

# A command near the input limit answers within the core's CPU limit: its time
# grows with the text, not with a process or a reading of the rest for each
# command in it. {n} is another number each time. The second column is how many
# folders a cd goes to first.
for n in $(seq 0 61); do mkdir -p "$work/repo/e$n/src"; done
while IFS='|' read -r count folders command; do
  payload=$(jq -nc --arg c "$command" --argjson n "$count" --argjson f "$folders" --arg d "$work/repo" \
    '{session_id:"engine",hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:([range($f) | "cd \($d)/e\(.)"] + [range($n) as $i | $c | split("{n}") | join("\($i)")] | join("\n"))},cwd:$d}')
  run engine on state.tree ''
  if [ "$(cat "$work/status")" = 0 ] && grep -q '^allow core-' "$work/trace"; then
    echo "ok - $folders folders, $count times $command: the engine answers"
  else
    echo "not ok - $folders folders, $count times $command: status $(cat "$work/status"), trace $(cat "$work/trace")" >&2
    fail=1
  fi
done <<'ROWS'
12000|0|jq -n 'env.HOME'
3000|0|cat a | sort | uniq -c
9000|0|cd sub && ls
8000|0|cd pkgs/d{n}; make; cd ../..
4000|0|echo x > out.txt
8000|62|grep -r --include=*.{n} a .
ROWS

# A state directory the core cannot write: the CLI answers, but not a search the
# core would have left protected files out of.
printf 'A=1\n' >"$work/repo/.env"
printf 'plain\n' >"$work/repo/plain.txt"
bash_call() { # STATE COMMAND
  payload=$(jq -nc --arg c "$2" --arg d "$work/repo" \
    '{session_id:"engine",hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:$c},cwd:$d}')
  run engine on "$1" ''
}
answer() { # LABEL STATUS TRACE
  if [ "$(cat "$work/status"):$(sed 's/ core-.*//' "$work/trace")" = "$2:$3" ]; then
    echo "ok - $1: $3"
  else
    echo "not ok - $1: status $(cat "$work/status"), trace $(cat "$work/trace"), not $2 and $3" >&2
    fail=1
  fi
}
unwritable() { # LABEL REASON STATE
  bash_call "$3" 'grep -rn plain .'
  answer "$1, a search" 2 block
  grep -q 'can write its state directory' "$work/err" || { echo "not ok - $1: the block names no state directory" >&2; fail=1; }
  bash_call "$3" 'cat plain.txt'
  answer "$1, another command" 0 "defer $2"
}
bash_call state.tree 'grep -rn plain .'
answer 'a folder search leaves protected files out' 0 rewrite
mkdir -p "$work/state.mode" "$work/state.parent" "$work/state.real"
chmod 700 "$work/state.mode"
run engine off state.mode ''
chmod 500 "$work/state.mode/agent-guard" "$work/state.parent"
ln -s "$work/state.real" "$work/state.link"
unwritable 'a state directory of another mode' state-private state.mode
unwritable 'a state directory that cannot be made' state-missing state.parent
unwritable 'a link in the path' state-path state.link
chmod 700 "$work/state.mode/agent-guard" "$work/state.parent"
rm "$work/repo/.env" "$work/repo/plain.txt"

# The refusals: the engine ends as the CLI does, and both keep in the audit
# record the reason they print, or null when they print none. SETTINGS are
# environment assignments. The container list of $work/unread is a directory.
# The home has a settings file that only turns the masking record on, which
# changes nothing before a tool runs.
state=state.step
mkdir -p "$work/$state" "$work/unread/.config/agent-guard/protected-containers.txt" "$work/home/.config/agent-guard"
chmod 700 "$work/$state" "$work/home/.config" "$work/home/.config/agent-guard"
(umask 077; echo AGENT_GUARD_MASK_MEASURE=on >"$work/home/.config/agent-guard/settings")
echo ledgerdb >"$work/home/.config/agent-guard/protected-containers.txt"
while IFS='|' read -r name settings command; do
  payload=$(jq -nc --arg c "$command" --arg d "$work/repo" \
    '{session_id:"engine",hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:$c},cwd:$d}')
  run engine off "$state" claude-code_2-1-300_harness "$settings"
  keep cli
  before=$(event_names "$state")
  run engine on "$state" claude-code_2-1-300_harness "$settings"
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
# Beside the same settings file the core leaves a tool's output to the CLI,
# which writes the masking record, but still withholds the output of a search
# that ran without the exclusions the core gave it.
: >"$work/repo/.env"
for event in PreToolUse PostToolUse; do
  payload=$(jq -nc --arg e "$event" --arg d "$work/repo" \
    '{session_id:"engine",tool_use_id:"toolu_1",hook_event_name:$e,tool_name:"Bash",tool_input:{command:"grep -r needle ."},cwd:$d}
      + if $e == "PostToolUse" then {tool_response:{stdout:"a:needle",stderr:"",interrupted:false}} else {} end')
  case $event in PreToolUse) hook=hook-pre-tool want=rewrite ;; *) hook=hook-post-tool want=withhold ;; esac
  # The first call in the state directory is the CLI's.
  [ "$event" = PostToolUse ] || run engine off "$state" claude-code_2-1-340_harness
  run engine on "$state" claude-code_2-1-340_harness
  if grep -q "^$want core-" "$work/trace"; then
    echo "ok - a search beside a settings file, $event: $want"
  else
    echo "not ok - a search beside a settings file, $event: not $want: $(cat "$work/trace" "$work/err")" >&2
    fail=1
  fi
done
payload=$(printf '%s' "$payload" | jq -c '.tool_use_id = "toolu_2" | .tool_input.command = "make" | .tool_response.stdout = "done"')
run engine on "$state" claude-code_2-1-340_harness
record="$work/$state/agent-guard/masking.jsonl"
# A process the hook does not wait for writes it.
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$record" ] || sleep 1; done
if grep -q '^defer personal-settings core-' "$work/trace" && [ "$(jq -r .record "$record")" = output ]; then
  echo "ok - an output beside a settings file: the CLI writes the masking record"
else
  echo "not ok - an output beside a settings file: the CLI writes the masking record: $(cat "$work/trace" "$work/err")" >&2
  fail=1
fi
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
