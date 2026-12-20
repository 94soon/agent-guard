#!/bin/sh
# The Bash protected-path scan compiles one regex per deny-list entry. The
# combined regex file that skips that work may only ever rule a command out; it
# must never change a verdict. Every status below is compared with a run that
# has no cache at all and with the status the table gives (tests/fixtures/
# deny-path-cache-rows.tsv, which tests/unit-deny-path-cache.sh reads too). A
# cache the scan cannot trust (a line matching everything, a directory in its
# place) costs time, not protection. How the cache file is built, named, trusted
# and pruned is checked on the functions in tests/unit-deny-path-cache.sh; this
# file keeps what only a hook shows: the verdicts, that a warm scan compiles
# nothing, and the files the hook leaves behind.
#
# The no-cache reference is a copy of the plugin built here whose
# deny_path_cache_rules_out always declines, so every pass runs the per-entry
# loop. The shipped CLI has no switch for that: with logging on the combined
# file lives in the state directory, and with logging off (#477) in the run
# directory of one invocation. The Bash commands of the deny-path fixtures run
# through the shipped CLI, with logging off, in tests/run.sh.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
GUARD=${AGENT_GUARD_TEST_BINARY:-$ROOT/plugins/agent-guard/bin/agent-guard}
ROWS=$ROOT/tests/fixtures/deny-path-cache-rows.tsv
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-deny-cache.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' 0 HUP INT TERM
mkdir -p "$CASE/home" "$CASE/w"
export HOME="$CASE/home" XDG_STATE_HOME="$CASE/state"
export AGENT_GUARD_RELEASE_CHECK=off AGENT_GUARD_PII_HOOK_MODE=off
export AGENT_GUARD_WARNING_DIR="$CASE/warnings"
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks"
unset AI_AGENT AGENT_GUARD_DENY_READ_PATHS
# A looser setting reaches agent-facing commands only from the personal
# settings file; the shim writes each call's settings under this HOME.
export AG_TEST_CLI="$GUARD" AG_TEST_HOME_ROOT="$CASE"
GUARD="$ROOT/tests/helpers/agent-guard-personal"
STATE="$XDG_STATE_HOME/agent-guard"
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$*"; }
check() { label=$1; shift; if "$@"; then ok "$label"; else bad "$label"; fi; }

# The reference plugin: identical except that the combined file is never used.
# The scan is in the code module beside the CLI, which the copy keeps.
cp -R "$ROOT/plugins/agent-guard" "$CASE/ref" || exit 1
awk '
  $0 == "deny_path_cache_rules_out() {" { print; print "  return 1"; skipping = 1; patched++; next }
  skipping && $0 == "}" { skipping = 0 }
  skipping { next }
  { print }
  END { if (patched != 1 || skipping) exit 1 }
' "$(dirname -- "$AG_TEST_CLI")/lib/bash-paths.sh" >"$CASE/ref/bin/lib/bash-paths.sh" || { echo 'not ok - cannot build the reference CLI'; exit 1; }
REF="$CASE/ref/bin/agent-guard"

# $1 command; LOG (log mode), BIN (CLI) and HOST are the only differences
# between two runs.
LOG=on BIN=$AG_TEST_CLI HOST=claude
status_of() {
  jq -nc --arg c "$1" --arg d "$CASE/w" --arg s "deny-cache-$$" \
    '{tool_name:"Bash",tool_input:{command:$c},cwd:$d,session_id:$s}' \
    | AGENT_GUARD_LOG_MODE=$LOG AGENT_GUARD_HOOK_HOST=$HOST "$GUARD" --run "$BIN" hook-pre-tool \
      >/dev/null 2>"$CASE/err"
  echo $?
}
cache_files() { ls "$STATE" 2>/dev/null | grep -c '^deny-path-regex-'; }

# The table: one command per row, its status first.
table() { grep -v '^#' "$ROWS"; }
expected=$(table | cut -f1)
commands() { table | cut -f4; }
statuses() { commands | while IFS= read -r c; do status_of "$c"; done; }

LOG=off BIN=$REF
check 'a run without a cache gives the status of every row' test "$(statuses)" = "$expected"
LOG=on BIN=$AG_TEST_CLI
rm -rf "$STATE"
check 'a cold cache gives the status of every row' test "$(statuses)" = "$expected"
check 'both modes are cached' test "$(cache_files)" -eq 2
check 'a warm cache gives the status of every row' test "$(statuses)" = "$expected"
LOG=off
rm -rf "$STATE"
check 'a run-directory cache gives the status of every row' test "$(statuses)" = "$expected"
# Codex: one passing row and one blocked row of the table.
HOST=codex
check 'Codex gets the status of a passing row' test "$(status_of 'ls -la')" = 0
check 'Codex gets the status of a blocked row' test "$(status_of 'cat .env')" = 2
HOST=claude LOG=on

# The point of the cache: a warm scan compiles no regex. Counted from a shell
# trace of one hook process.
compiles() {
  jq -nc --arg c "$1" --arg d "$CASE/w" --arg s "deny-cache-$$" \
    '{tool_name:"Bash",tool_input:{command:$c},cwd:$d,session_id:$s}' \
    | AGENT_GUARD_LOG_MODE=on AGENT_GUARD_HOOK_HOST=claude "$GUARD" --run sh -x "$AG_TEST_CLI" hook-pre-tool 2>&1 >/dev/null \
    | grep -c '^+* deny_path_regex_fragment '
}
rm -rf "$STATE"
status_of 'ls -la' >/dev/null
check 'a warm scan of a plain command compiles no entry regex' test "$(compiles 'ls -la')" -eq 0
check 'a warm scan of a protected file still compiles the entry for its verdict' \
  test "$(compiles 'cat ./.env')" -gt 0

LOG=off
rm -rf "$STATE"
status_of 'ls -la' >/dev/null
check 'logging off writes no cache' test "$(cache_files)" -eq 0
LOG=on

# The regexes depend on the locale, so each locale gets its own file. A glob
# keeps the shell-expanded pass in shell-expanded mode.
rm -rf "$STATE"
LC_ALL=C status_of 'ls *.txt' >/dev/null
check 'the C locale caches both modes' test "$(cache_files)" -eq 2
LC_ALL=en_US.UTF-8 status_of 'ls *.txt' >/dev/null
check 'another locale does not reuse the C locale files' test "$(cache_files)" -eq 4

# A tampered line that matches every command only sends the scan down the
# per-entry loop, which gives its own verdict.
rm -rf "$STATE"
status_of 'ls -la' >/dev/null
f=$(ls "$STATE" | grep '^deny-path-regex-literal-' | head -n 1)
check 'the state directory holds the literal cache file' test -n "$f"
printf '.\n' >"$STATE/$f"
check 'a match-all cache line falls back to the per-entry verdict' test "$(status_of 'ls -la')" = 0
check 'a match-all cache line still blocks a protected file' test "$(status_of 'cat ./.env')" = 2

# A directory where the cache file belongs is never followed or replaced.
rm -f "$STATE/$f"
mkdir "$STATE/$f"
check 'a directory in place of the cache still passes a plain command' test "$(status_of 'ls -la')" = 0
check 'a directory in place of the cache still blocks a protected file' test "$(status_of 'cat ./.env')" = 2
rm -rf "$STATE/$f"

# An edited deny list is a new cache name, so the old file never hides an entry.
printf 'secretfile.txt\n' >"$CASE/deny1.txt"
export AGENT_GUARD_DENY_READ_PATHS="$CASE/deny1.txt"
rm -rf "$STATE"
check 'a custom list blocks its entry' test "$(status_of 'cat secretfile.txt')" = 2
check 'a custom list leaves other names alone' test "$(status_of 'cat other.key')" = 0
printf 'secretfile.txt\nother.key\n' >"$CASE/deny1.txt"
check 'an edited list blocks its new entry' test "$(status_of 'cat other.key')" = 2

# An entry that is not a valid regex fails closed, cold and warm.
printf 'a\\\n' >"$CASE/deny2.txt"
export AGENT_GUARD_DENY_READ_PATHS="$CASE/deny2.txt"
rm -rf "$STATE"
LOG=off BIN=$REF
bare=$(status_of 'ls -la')
LOG=on BIN=$AG_TEST_CLI
check 'the broken entry is refused without a cache' test "$bare" = 2
check 'a broken entry gives the same verdict cold as without a cache' test "$(status_of 'ls -la')" = "$bare"
check 'a broken entry gives the same verdict warm as without a cache' test "$(status_of 'ls -la')" = "$bare"
LOG=off
check 'a broken entry gives the same verdict with a run-directory cache' test "$(status_of 'ls -la')" = "$bare"
LOG=on

# --- The cache files one hook builds ------------------------------------------
# How many cache files one hook run builds for command BUILD_CMD, counted from a
# shell trace of deny_path_cache_store.
printf 'secretfile.txt\n' >"$CASE/deny3.txt"
export AGENT_GUARD_DENY_READ_PATHS="$CASE/deny3.txt"
BUILD_CMD='ls -la'
builds() {
  jq -nc --arg d "$CASE/w" --arg s "deny-cache-$$" \
    --arg c "$BUILD_CMD" '{tool_name:"Bash",tool_input:{command:$c},cwd:$d,session_id:$s}' \
    | AGENT_GUARD_LOG_MODE=on AGENT_GUARD_HOOK_HOST=claude "$GUARD" --run sh -x "$AG_TEST_CLI" hook-pre-tool \
      >/dev/null 2>"$CASE/trace"
  grep -c '^+* deny_path_cache_store ' "$CASE/trace"
}
rm -rf "$STATE"
check 'a cold run builds the cache' test "$(builds)" -gt 0
check 'a second run builds nothing' test "$(builds)" -eq 0

# A command with a glob character that names no entry runs both modes. Every
# locale variable set to a long value still builds both files.
BUILD_CMD='cat note*.txt'
mode_files() { ls "$STATE" 2>/dev/null | grep -c "^deny-path-regex-$1-"; }
rm -rf "$STATE"
(export LC_ALL=en_US.UTF-8 LC_CTYPE=en_US.UTF-8 LANG=en_US.UTF-8; builds >/dev/null)
check 'with long locale names the literal file is built' test "$(mode_files literal)" -eq 1
check 'with long locale names the shell-expanded file is built' test "$(mode_files shell-expanded)" -eq 1
# Leaving LC_COLLATE out of the cache name holds only while the regexes do not
# depend on collation. The bundled list is built under one LC_CTYPE, once with
# LANG=C and once with LANG and LC_COLLATE at en_US.UTF-8, in two state
# directories, and the files must be the same. No regex may hold a range but
# 0-9, whose members are the ten digits in every locale.
collation_fix='the regexes now depend on collation: put LC_COLLATE into the cache name in deny_path_cache_file'
(unset LC_ALL AGENT_GUARD_DENY_READ_PATHS; export LC_CTYPE=en_US.UTF-8 LANG=C XDG_STATE_HOME="$CASE/coll-a"; builds >/dev/null)
(unset LC_ALL AGENT_GUARD_DENY_READ_PATHS; export LC_CTYPE=en_US.UTF-8 LANG=en_US.UTF-8 LC_COLLATE=en_US.UTF-8 XDG_STATE_HOME="$CASE/coll-b"; builds >/dev/null)
built=0 same=yes
for f in "$CASE/coll-a/agent-guard/deny-path-regex-"*; do
  [ -f "$f" ] || continue
  built=$((built + 1))
  cmp -s "$f" "$CASE/coll-b/agent-guard/$(basename "$f")" || same=no
done
check "the bundled list builds both regex files (got $built)" test "$built" -eq 2
check "LANG and LC_COLLATE leave the regexes unchanged; otherwise $collation_fix" test "$same" = yes
ranges=$(cat "$CASE/coll-a/agent-guard/deny-path-regex-"* 2>/dev/null | LC_ALL=C awk '
  {
    s = $0; n = length(s); i = 1
    while (i <= n) {
      c = substr(s, i, 1)
      if (c == "\\") { i += 2; continue }
      if (c != "[") { i++; continue }
      j = i + 1
      if (substr(s, j, 1) == "^") j++
      first = j
      if (substr(s, j, 1) == "]") j++
      while (j <= n && substr(s, j, 1) != "]") {
        if (substr(s, j, 2) == "[:" || substr(s, j, 2) == "[." || substr(s, j, 2) == "[=") {
          e = index(substr(s, j + 2), substr(s, j + 1, 1) "]"); j = (e ? j + e + 3 : n + 1); continue
        }
        if (substr(s, j, 1) == "-" && j > first && substr(s, j + 1, 1) != "]" && substr(s, j - 1, 3) != "0-9") seen[substr(s, j - 1, 3)] = 1
        j++
      }
      i = j + 1
    }
  }
  END { for (r in seen) printf "%s ", r }')
check "the regexes hold no range but 0-9 (found: $ranges); otherwise $collation_fix" test -z "$ranges"
unset AGENT_GUARD_DENY_READ_PATHS

# --- #477: logging off, the combined file in the run directory ---------------
# The point: a quoted command with a glob reads both modes twice, but each mode is built
# once and no pass compiles entries one by one. (The build's own trace goes to
# /dev/null with its stderr, so it is counted by its calls; the grep count is
# pinned in hook-spawn-reduction.sh.) $1 CLI, $2 command ->
# "<per-entry compiles> <builds>".
trace_off() {
  jq -nc --arg c "$2" --arg d "$CASE/w" --arg s "deny-cache-$$" \
    '{tool_name:"Bash",tool_input:{command:$c},cwd:$d,session_id:$s}' \
    | AGENT_GUARD_LOG_MODE=off AGENT_GUARD_HOOK_HOST=claude "$GUARD" --run sh -x "$1" hook-pre-tool \
      >/dev/null 2>"$CASE/trace"
  printf '%s %s\n' "$(grep -c '^+* deny_path_regex_fragment ' "$CASE/trace")" \
    "$(grep -c '^+* deny_path_cache_store ' "$CASE/trace")"
}
entries=$(grep -Evc '^(#|$)' "$ROOT/plugins/agent-guard/config/deny-read-paths.txt")
got=$(trace_off "$REF" "printf 'build passed' *.log")
check "without a cache a quoted command compiles every entry in four passes (got $got)" \
  test "$got" = "$((4 * entries)) 0"
got=$(trace_off "$AG_TEST_CLI" "printf 'build passed' *.log")
check "with logging off a quoted command builds each mode once and compiles nothing per pass (got $got)" \
  test "$got" = "0 2"

# The file goes away with the run directory, verdict or not.
mkdir "$CASE/tmp"
for c in 'ls -la' 'cat ./.env'; do
  jq -nc --arg c "$c" '{tool_name:"Bash",tool_input:{command:$c}}' \
    | TMPDIR="$CASE/tmp" AGENT_GUARD_LOG_MODE=off AGENT_GUARD_HOOK_HOST=claude "$GUARD" hook-pre-tool \
      >/dev/null 2>&1
done
check 'the hook leaves nothing in its temp directory' test -z "$(ls -A "$CASE/tmp")"

printf '1..%s\n' "$((pass + fail))"
printf '# pass %s fail %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
