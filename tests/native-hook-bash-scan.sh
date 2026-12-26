#!/bin/sh
# native-hook-bash-scan.sh PLUGIN_ROOT: the ab native hook core scans a Bash command's text as the CLI does (step 6 of
# check_bash_command) and shares its clean-verdict cache. A secret ends the
# call with the CLI's status, standard output, standard error and audit event
# (but for the run id, time and duration); a clean scan leaves the entry the
# CLI would leave, and each engine hits what the other stored; every
# state in which the CLI would report a scanner that could not run is left to
# the CLI, whose answer is then the CLI's own. PLUGIN_ROOT holds the release
# core in libexec, which answers Bash only under ab. macOS arm64 only.
#
# The scanner is the native stand-in of bench/process-count: the core takes a
# gitleaks only when it is a native executable (a script has no probe-cache
# identity), so tests/fixtures/mock-gitleaks, a script, is deferred every time.
set -u
src=${1:?plugin root with libexec/agent-guard-hook required}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P) || exit 2
[ -x "$src/libexec/agent-guard-hook" ] || { echo "no native core in $src/libexec" >&2; exit 2; }
# A short path: the helper socket the scanner client opens lives under it.
work=$(mktemp -d /tmp/agr.XXXX) || exit 2
trap 'rm -rf "$work"' EXIT
work=$(CDPATH= cd -- "$work" && pwd -P) || exit 2
cp -R "$src" "$work/release"
cp -R "$src" "$work/engine"
mkdir -p "$work/home/.agent-guard/bin" "$work/tmp" "$work/repo" "$work/bin"
chmod 700 "$work/tmp" "$work/home/.agent-guard/bin"
cc -O2 -o "$work/home/.agent-guard/bin/gitleaks" "$ROOT/bench/process-count/fake-gitleaks.c" || exit 2
# The tools the CLI and the core look up, and no gitleaks of the machine's.
ln -s "$(command -v jq)" "$work/bin/jq"
tools="/usr/bin:/bin:/usr/sbin:/sbin:$work/bin"
fail=0
n=0
ok() { echo "ok - $1"; }
bad() {
  echo "not ok - $1" >&2
  echo "# last trace: $(tr '\n' '|' <"$work/trace" 2>/dev/null)" >&2
  fail=1
}
# check LABEL CONDITION...: the condition's words run as a command.
check() { check_label=$1; shift; if "$@"; then ok "$check_label"; else bad "$check_label"; fi; }

# run PLUGIN SETTING STATE AI_AGENT COMMAND [NAME=VALUE...]: the status, standard
# output, standard error and trace of the call, in $work/{status,out,err,trace}.
# The state directory is the one XDG_STATE_HOME names; its scanner calls are
# counted in $work/calls.STATE (stdin scans), and a command is a Bash call.
run() {
  plugin=$1 setting=$2 state=$3 agent=$4 command=$5
  shift 5
  rm -f "$work/trace"
  jq -nc --arg c "$command" --arg d "$work/repo" \
    '{session_id:"scan",hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:$c},cwd:$d}' \
    | (cd "$work/repo" && env -i PATH="$tools" HOME="$work/home" XDG_STATE_HOME="$work/$state" TMPDIR="$work/tmp" \
      FAKE_GITLEAKS_CALLS="$work/calls.$state" ${agent:+AI_AGENT="$agent"} \
      AGENT_GUARD_NATIVE_HOOKS="$setting" AGENT_GUARD_NATIVE_TRACE="$work/trace" "$@" \
      sh "$work/$plugin/hooks/launch.sh" claude hook-pre-tool "$work/$plugin") >"$work/out" 2>"$work/err"
  echo $? >"$work/status"
}
keep() {
  for part in status out err trace; do
    cp "$work/$part" "$work/$part.$1" 2>/dev/null || : >"$work/$part.$1"
  done
}
new_state() {
  state=$1
  mkdir -p "$work/$state"
  chmod 700 "$work/$state"
  : >"$work/calls.$state"
}
scans() { grep -cx stdin "$work/calls.$1" 2>/dev/null || :; }
store() { echo "$work/$1/agent-guard/gitleaks-clean"; }
# The audit lines of the newest event of a state, less what differs per call.
event_of() {
  newest=$(ls -t "$work/$1/agent-guard"/event-* | sed -n 1p)
  jq -c 'del(.run_id, .time, .duration_seconds)' "$newest" | sed -n '$p'
}
core_line() { printf '%s\n' "$1" | grep -Eq "^$2 core-[0-9a-z]+\$"; }
# warm STATE: a clean call of the CLI leaves the state directory, probe cache,
# protected-path caches (the glob is what builds the shell-expanded one) and
# the marker of the run-directory reaping, which the core needs before it answers.
warm() {
  new_state "$1"
  run "${2:-engine}" off "$1" '' 'ls *.md'
  [ "$(cat "$work/status")" = 0 ] || { echo "warm-up failed: $(cat "$work/err")" >&2; exit 2; }
}
agent_new=claude-code_2-1-300_harness
agent_old=claude-code_2-1-213_harness

# --- the clean verdict is shared both ways, and left the same
warm s1
before=$(scans s1)
run engine ab s1 '' 'echo from-core'
keep core
check 'a clean miss: the core answers' core_line "$(cat "$work/trace.core")" allow
check 'a clean miss: the core scanned once, without the helper' test "$(($(scans s1) - before))" = 1
check 'a clean miss: the call passes in silence' test "$(cat "$work/status.core")$(cat "$work/out.core")$(cat "$work/err.core")" = 0
before=$(scans s1)
run engine off s1 '' 'echo from-core'
check 'the CLI hits the entry the core stored: no scan' test "$(($(scans s1) - before))" = 0
run engine off s1 '' 'echo from-cli'
before=$(scans s1)
run engine ab s1 '' 'echo from-cli'
keep hit
check 'the core hits the entry the CLI stored: it answers' core_line "$(cat "$work/trace.hit")" allow
check 'the core hits the entry the CLI stored: no scan' test "$(($(scans s1) - before))" = 0
check 'the core hit leaves one trace line' test "$(grep -c '' "$work/trace.hit")" = 1
# What each engine left: three lines (format, config sum, time), 0600, in a 0700 directory.
entries=$(ls "$(store s1)" | grep -E '^[0-9a-f]{64}$')
check 'three entries: warm-up, the core and the CLI' test "$(printf '%s\n' "$entries" | grep -c .)" = 3
heads=$(for e in $entries; do sed -n '1,2p' "$(store s1)/$e"; done | sort -u | grep -c .)
check 'the entries share one format line and one config sum' test "$heads" = 2
shapes=$(for e in $entries; do
  printf '%s:%s:%s\n' "$(sed -n '$=' "$(store s1)/$e")" "$(stat -f %Lp "$(store s1)/$e")" "$(sed -n 3p "$(store s1)/$e" | grep -Ec '^[0-9]{10}$')"
done | sort -u)
check 'every entry: 3 lines, mode 600, a ten digit time' test "$shapes" = '3:600:1'
check 'the cache directory is 0700' test "$(stat -f %Lp "$(store s1)")" = 700
# A stale entry misses, and the new one replaces it through a temporary name
# and one rename.
run engine ab s1 '' 'echo goes-stale'
stale=$(ls "$(store s1)" | grep -E '^[0-9a-f]{64}$' | grep -vxF "$entries")
printf '1\n%s\n1000000000\n' "$(sed -n 2p "$(store s1)/$stale")" >"$(store s1)/$stale"
before=$(scans s1)
run engine ab s1 '' 'echo goes-stale'
check 'a stale entry: the core scanned again' test "$(($(scans s1) - before))" = 1
check 'a stale entry is replaced' test "$(sed -n 3p "$(store s1)/$stale" | grep -Ec '^[0-9]{10}$')" = 1
check 'the replacement is 0600 and no temporary file is left' \
  test "$(stat -f %Lp "$(store s1)/$stale"):$(ls "$(store s1)" | grep -c '^tmp\.')" = 600:0

# --- a secret: the CLI's block, byte for byte
warm s2
for agent in "$agent_new" "$agent_old" ''; do
  run engine off s2 "$agent" 'echo PRIVATE KEY'
  keep cli
  cli_event=$(event_of s2)
  before=$(scans s2)
  run engine ab s2 "$agent" 'echo PRIVATE KEY'
  keep engine
  engine_event=$(event_of s2)
  label="a secret, AI_AGENT=${agent:-unset}"
  check "$label: status 2" test "$(cat "$work/status.engine")" = 2
  check "$label: the core blocked" core_line "$(cat "$work/trace.engine")" block
  check "$label: the core scanned once" test "$(($(scans s2) - before))" = 1
  for part in status out err; do
    check "$label: $part equals the CLI's" cmp -s "$work/$part.cli" "$work/$part.engine"
  done
  check "$label: the audit event equals the CLI's" test "$cli_event" = "$engine_event"
  check "$label: the audit event is a block without a reason" \
    test "$engine_event" = '{"schema":1,"version":"'"$(sed -n 's/^VERSION=//p' "$ROOT/plugins/agent-guard/bin/agent-guard" | sed -n 1p)"'","command":"hook-pre-tool","host":"claude","phase":"finished","outcome":"blocked","exit_code":2,"reason":null}'
  if [ "$agent" = "$agent_new" ]; then
    check "$label: the deny object carries the stderr" \
      test "$(jq -r '.hookSpecificOutput.permissionDecision' "$work/out.engine")" = deny
  else
    check "$label: no deny object" test ! -s "$work/out.engine"
  fi
  echo "# stderr: $(tr '\n' '|' <"$work/err.engine")"
done
# sed leaves a last line without a newline as it is: the next line follows on it.
run engine off s2 "$agent_new" 'echo PRIVATE KEY' FAKE_GITLEAKS_STDIN_NO_NEWLINE=1
keep cli
run engine ab s2 "$agent_new" 'echo PRIVATE KEY' FAKE_GITLEAKS_STDIN_NO_NEWLINE=1
keep engine
check 'no newline: the core blocked' core_line "$(cat "$work/trace.engine")" block
for part in status out err; do
  check "no newline: $part equals the CLI's" cmp -s "$work/$part.cli" "$work/$part.engine"
done
check 'no newline: the last line follows the finding' \
  grep -qx '  Finding: REDACTEDagent-guard: shell command contains secret-like values' "$work/err.engine"
check 'a secret is never stored' test "$(ls "$(store s2)" | grep -Ec '^[0-9a-f]{64}$')" = 1
echo "# audit: $engine_event"

# --- the CLI's marker for a config it checked: the core needs none and leaves none
new_state s3
# A secret leaves no marker.
run engine off s3 '' 'ls *.md PRIVATE KEY'
before=$(scans s3)
run engine ab s3 '' 'echo first'
check 'no marker: the core answers' core_line "$(cat "$work/trace")" allow
run engine off s3 '' 'echo first'
check 'no marker: one scan, and the CLI hits what the core stored' test "$(($(scans s3) - before))" = 1
check 'no marker: the core left none' test "$(ls "$(store s3)" | grep -c '^config-')" = 0
# The core knows the bundled config alone: under another it answers and stores nothing.
printf '\n# edited\n' >>"$work/engine/config/gitleaks.toml"
before=$(scans s3)
run engine ab s3 '' 'echo edited'
check 'an edited config: the core answers' core_line "$(cat "$work/trace")" allow
run engine ab s3 '' 'echo edited'
check 'an edited config: every call is scanned' test "$(($(scans s3) - before))" = 2
cp "$src/config/gitleaks.toml" "$work/engine/config/gitleaks.toml"
# Another plugin version beside this one, with its own marker, changes nothing.
run engine off s3 '' 'echo second'
marker=$(ls "$(store s3)" | grep '^config-')
mv "$(store s3)/$marker" "$(store s3)/${marker%-*-*}-0.0.1-1"
printf '3.22.7:1\n' >"$(store s3)/${marker%-*-*}"
run engine ab s3 '' 'echo third'
check 'the marker of another version: the core answers' core_line "$(cat "$work/trace")" allow

# --- a state directory the core cannot write: the CLI answers, but not a
# search the core would have left protected files out of
printf 'A=1\n' >"$work/repo/.env"
printf 'plain\n' >"$work/repo/plain.txt"
warm s4
run engine ab s4 '' 'grep -rn plain .'
check 'a folder search: the core leaves protected files out' core_line "$(cat "$work/trace")" rewrite
# unwritable LABEL REASON STATE: the same search, and one that opens nothing.
unwritable() {
  run engine ab "$3" '' 'grep -rn plain .'
  check "$1: the search blocks" test "$(cat "$work/status"):$(sed 's/ core-.*//' "$work/trace"):$(grep -c 'can write its state directory' "$work/err")" = 2:block:1
  run engine ab "$3" '' 'cat .env'
  check "$1: a protected file blocks" test "$(cat "$work/status")" = 2
  run engine ab "$3" '' 'cat plain.txt'
  check "$1: another command is the CLI's" test "$(cat "$work/status"):$(sed 's/ core-.*//' "$work/trace")" = "0:defer $2"
}
warm s4b
chmod 500 "$work/s4b/agent-guard"
unwritable 'a state directory of another mode' state-private s4b
chmod 700 "$work/s4b/agent-guard"
new_state s4c
chmod 500 "$work/s4c"
unwritable 'a state directory that cannot be made' state-missing s4c
chmod 700 "$work/s4c"
mkdir -p "$work/real-state"
ln -s "$work/real-state" "$work/s4d"
: >"$work/calls.s4d"
unwritable 'a link in the path' state-path s4d
# One that is only new is the CLI's to make, and the search is its.
new_state s4e
run engine ab s4e '' 'grep -rn plain .'
check 'a new state directory: the CLI answers' test "$(cat "$work/status"):$(sed 's/ core-.*//' "$work/trace")" = '0:defer state-missing'
rm "$work/repo/.env" "$work/repo/plain.txt"

# --- a change while the scanner runs: the call passes, and neither engine stores it
entries_of() { ls "$(store "$1")" | grep -Ec '^[0-9a-f]{64}$'; }
cp "$work/engine/config/gitleaks.toml" "$work/config.toml"
# unstored LABEL FILE: the scanner appends a line to FILE. A relative FILE is in
# the scan's working directory.
unstored() {
  label=$1 file=$2
  for arm in off ab; do
    warm "$label-$arm"
    entries=$(entries_of "$label-$arm")
    before=$(scans "$label-$arm")
    run engine "$arm" "$label-$arm" '' 'echo changed' FAKE_GITLEAKS_STDIN_APPEND="$file"
    cp "$work/config.toml" "$work/engine/config/gitleaks.toml"
    check "$label, $arm: the call passes" test "$(cat "$work/status")$(cat "$work/out")$(cat "$work/err")" = 0
    [ "$arm" = off ] || check "$label: the core answered" core_line "$(cat "$work/trace")" allow
    check "$label, $arm: one scan, nothing stored" \
      test "$(($(scans "$label-$arm") - before)):$(entries_of "$label-$arm")" = "1:$entries"
  done
}
unstored ignore-file .gitleaksignore
unstored config-edit "$work/engine/config/gitleaks.toml"

# --- a scanner that could not run: the core defers, and the CLI's answer is the whole answer
scanner=$work/home/.agent-guard/bin/gitleaks
hidden=
# defers LABEL REASON [NAME=VALUE...]: one command through the CLI alone in one
# state and through the core in another, each warmed the same way (a clean scan
# stores, so the second call in one state would hit). With $hidden set, the
# scanner is out of reach for both.
defers() {
  label=$1 reason=$2
  shift 2
  warm "$label-cli"
  warm "$label-core"
  [ -z "$hidden" ] || mv "$scanner" "$work/gitleaks.away"
  run engine off "$label-cli" '' "echo $label" AGENT_GUARD_INFRA_FAILURE_MODE=closed "$@"
  keep cli
  run engine ab "$label-core" '' "echo $label" AGENT_GUARD_INFRA_FAILURE_MODE=closed "$@"
  keep engine
  [ -z "$hidden" ] || mv "$work/gitleaks.away" "$scanner"
  check "$label: the core defers ($reason)" test "$(sed -n '$p' "$work/trace.engine" | cut -d' ' -f1-2)" = "defer $reason"
  for part in status out err; do
    check "$label: $part equals the CLI's" cmp -s "$work/$part.cli" "$work/$part.engine"
  done
}
defers scanner-error scan-status FAKE_GITLEAKS_STDIN_EXIT=2
check 'a scanner error blocks under the closed policy' test "$(cat "$work/status.engine")" = 2
defers scanner-signal scan-status FAKE_GITLEAKS_STDIN_EXIT=segv
defers scanner-noise scan-output FAKE_GITLEAKS_STDIN_NOISE=1
hidden=1
defers no-scanner path-missing
hidden=
check 'no scanner blocks under the closed policy' test "$(cat "$work/status.engine")" = 2

# --- time: a slow scan is waited for; a scan past the wait ends the call with
# a block, no second scan by the CLI, no process and no file
warm slow
run engine ab slow '' 'echo slow-scan' FAKE_GITLEAKS_STDIN_SLEEP=4
check 'a slow clean scan: the core answers' core_line "$(cat "$work/trace")" allow
check 'a slow clean scan passes' test "$(cat "$work/status")" = 0
sed -i '' 's/^core_wait=.*/core_wait=2/' "$work/engine/hooks/launch.sh"
before=$(scans slow)
files=$(ls -A "$work/tmp")
run engine ab slow '' 'echo endless-scan' FAKE_GITLEAKS_STDIN_SLEEP=47
check 'a scan past the wait: the core stops without an answer' core_line "$(cat "$work/trace")" 'stopped 143'
check 'a scan past the wait blocks' test "$(cat "$work/status")" = 2
check 'a scan past the wait: the message names the check' grep -q 'did not finish within 2 seconds.*retry the call' "$work/err"
check 'a scan past the wait: the CLI does not scan again' test "$(($(scans slow) - before))" = 1
check 'a scan past the wait leaves no file' test "$(ls -A "$work/tmp")" = "$files"
check 'a scan past the wait leaves no scanner' sh -c '! ps -Ao command= | grep -F "$1" | grep -v grep' sh "$scanner stdin"
cp "$src/hooks/launch.sh" "$work/engine/hooks/launch.sh"

# --- the default launcher leaves Bash to the CLI, including a cache hit
warm s5 release
run release off s5 '' 'echo release-hit'
run release on s5 '' 'echo release-hit'
check 'on: a hit stays with the CLI' test ! -e "$work/trace"
before=$(scans s5)
run release on s5 '' 'echo release-miss'
check 'on: a miss stays with the CLI' test ! -e "$work/trace"
check 'release core: the CLI scanned the miss' test "$(($(scans s5) - before))" = 1
exit "$fail"
