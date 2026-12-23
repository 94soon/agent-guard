#!/bin/sh
# tests/case-ledger.sh over a throwaway repository: a moved loop that drops one
# form is reported; the same forms, or an accepted loss, pass; an old suite that
# stops early, or a suite that records nothing, fails.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-case-ledger.XXXXXX") || exit 1
trap 'rm -rf "$CASE"' 0
trap 'exit 130' INT TERM
fail() { printf 'not ok - case-ledger: %s\n' "$1"; cat "$CASE/out"; exit 1; }

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
suite() { # $1 file, $2 forms
  printf 'for form in %s; do\n  printf '\''{"tool_input":{"command":"run %%s","file":"%%s"}}'\'' "$form" "$(mktemp "$TMPDIR/f.XXXXXX")" |\n    "$AGENT_GUARD_TEST_BINARY" hook-pre-tool\ndone\n' "$2" >"$1"
}
mkdir -p "$CASE/repo/tests" && cd "$CASE/repo" && git init -q || exit 1
suite tests/old.sh 'a b c d'
# Stops at its first failure after c, so d is never recorded.
{ echo 'set -e'; sed 's/^done$/  [ "$form" != c ] || false\ndone/' tests/old.sh; } >tests/stop.sh
git add tests && git -c user.name=t -c user.email=t@example.invalid commit -qm base || exit 1
git rm -q tests/old.sh tests/stop.sh && mkdir -p tests
suite tests/three.sh 'a b c'
suite tests/four.sh 'a b c d'
echo ':' >tests/silent.sh
# The way suites call the CLI through tests/helpers/agent-guard-personal.
sed 's/AGENT_GUARD_TEST_BINARY/AG_TEST_CLI/' tests/four.sh >tests/personal.sh

ledger() { sh "$ROOT/tests/case-ledger.sh" HEAD "$@" >"$CASE/out" 2>&1; }

ledger tests/old.sh -- tests/three.sh && fail 'a dropped form passes'
[ "$(grep -c '^lost: ' "$CASE/out")" -eq 1 ] && grep -q '^lost: .*"run d"' "$CASE/out" \
  || fail 'the dropped form is not the one report'
grep '^lost: ' "$CASE/out" >"$CASE/accept"
ledger tests/old.sh -- tests/three.sh --accept "$CASE/accept" || fail '--accept does not pass'
ledger tests/old.sh -- tests/four.sh || fail 'the same forms do not pass'
ledger tests/old.sh -- tests/personal.sh || fail 'a suite that calls AG_TEST_CLI is not recorded'
ledger tests/stop.sh -- tests/three.sh && fail 'an old suite that stopped early passes'
grep -qx 'partial: tests/stop.sh exit 1, 3 recorded' "$CASE/out" || fail 'the partial record is not named'
grep '^partial: ' "$CASE/out" >"$CASE/accept"
ledger tests/stop.sh -- tests/three.sh --accept "$CASE/accept" || fail '--accept does not pass a partial record'
ledger tests/old.sh -- tests/silent.sh && fail 'a suite without a record passes'
grep -q 'tests/silent.sh: no record' "$CASE/out" || fail 'no record is not named'
[ "$(git worktree list | wc -l)" -eq 1 ] || fail 'the BASE work tree stays'
echo 'ok - case-ledger reports a lost case, passes equal and accepted ones, fails partial and silent suites'
