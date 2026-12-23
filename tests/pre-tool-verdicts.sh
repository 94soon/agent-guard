#!/usr/bin/env sh
# Synthetic hook inputs only: none of the commands below is executed.
# The PreToolUse exit status of one event per row: written content and patches,
# protected paths in Read and Bash, git flags, credential and environment
# dumps, and env file names. The rows are groups of [status, name, event] in
# tests/fixtures/pre-tool-verdicts.json; its row_count must equal the number
# of rows, so a lost row fails. native/hook-core/bash_parity.py takes each
# "command" there as a seed of the golden tables; an event that is a string is
# a Bash command outside the seeds.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
FIXTURE="$ROOT/tests/fixtures/pre-tool-verdicts.json"
CASE_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-verdicts.XXXXXX") || exit 1
trap 'rm -rf "$CASE_ROOT"' EXIT HUP INT TERM
export HOME="$CASE_ROOT/home" AG_TEST_HOME_ROOT="$CASE_ROOT"
export AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
unset AI_AGENT AGENT_GUARD_HOOK_HOST AGENT_GUARD_HOOK_TIMING
mkdir -p "$HOME"
AG_CLI="$ROOT/tests/helpers/agent-guard-personal"
checked=0
failed=0

check() { # $1 expected status, $2 name, $3 event, $4 text the block must print
  checked=$((checked + 1))
  printf '%s' "$3" | "$AG_CLI" hook-pre-tool >"$CASE_ROOT/out" 2>"$CASE_ROOT/err"
  status=$?
  if [ "$status" -eq "$1" ] && { [ -z "${4:-}" ] || grep -Fq "$4" "$CASE_ROOT/err"; }; then
    printf 'ok - %s\n' "$2"
  else
    failed=$((failed + 1))
    printf 'not ok - %s (expected %s, got %s)\n' "$2" "$1" "$status"
    sed 's/^/  stderr: /' "$CASE_ROOT/err"
  fi
}

jq -r '.groups[].rows[] | .[0], .[1],
  (.[2] | if type == "string" then {tool_name: "Bash", tool_input: {command: .}} else . end | tojson)' \
  "$FIXTURE" >"$CASE_ROOT/rows" || exit 1
while IFS= read -r expected && IFS= read -r name && IFS= read -r event; do
  check "$expected" "$name" "$event"
done <"$CASE_ROOT/rows"
expected=$(jq -r .row_count "$FIXTURE")
[ "$checked" = "$expected" ] || {
  printf 'not ok - %s rows ran, but row_count in %s is %s\n' "$checked" "${FIXTURE##*/}" "$expected"
  exit 1
}

# CR, VT and FF inside a quoted word split nothing; re-parsing such a word for
# hidden cwd changes must terminate instead of recursing on the same token.
for blankless in '\r' '\u000b' '\f'; do
  check 0 "Bash quoted word with $blankless terminates the cwd re-parse" \
    "{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"echo \\\"a${blankless}b\\\" && cat pkg/app/settings/env.py\"}}"
done

# The flag inside code another shell or env -S runs is still the flag.
for command in "bash -c 'git commit --no-verify -m x'" "env -S 'git push --no-verify'"; do
  event=$(jq -nc --arg c "$command" '{tool_name:"Bash",tool_input:{command:$c}}')
  for AGENT_GUARD_HOOK_HOST in claude codex; do
    export AGENT_GUARD_HOOK_HOST
    check 2 "[$AGENT_GUARD_HOOK_HOST] $command is blocked" "$event" 'disables hooks/signing'
  done
done

printf '%s rows checked, %s failed\n' "$checked" "$failed"
[ "$failed" -eq 0 ]
