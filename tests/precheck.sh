#!/bin/sh
# scripts/precheck.sh in a throwaway repository whose steps are stubs.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-precheck.XXXXXX")
trap 'rm -rf "$CASE"' 0
trap 'exit 130' INT TERM
fail() { printf 'not ok - precheck: %s\n' "$1"; cat "$CASE/out"; exit 1; }

REPO=$CASE/repo
g() { git -C "$REPO" -c user.name=t -c user.email=t@example.invalid -c core.hooksPath=/dev/null "$@"; }
mkdir -p "$REPO/scripts" "$REPO/tests" "$REPO/.github/scripts"
cp "$ROOT/scripts/precheck.sh" "$REPO/scripts/"
for stub in tests/repo-rules.sh tests/mutation-check.sh tests/partition-membership.sh \
  tests/path-scope-closure.sh .github/scripts/mutation-select.sh scripts/pr-dispatch.sh; do
  echo ':' >"$REPO/$stub"
done
printf 'test-unit:\n\t@true\n' >"$REPO/Makefile"
printf '# covers src.txt\necho ran >>"%s"\n' "$CASE/fast" >"$REPO/tests/fast.sh"
printf '# covers src.txt\necho ran >>"%s"\n' "$CASE/slow" >"$REPO/tests/slow.sh"
printf 'suite\tlevel\tbudget_seconds\nfast.sh\tintegration\t10\nslow.sh\tintegration\t121\n' >"$REPO/tests/levels.tsv"
g init -q -b main
g add -A
g commit -qm base
git init -q --bare "$CASE/origin.git"
g remote add origin "$CASE/origin.git"
g push -q origin main
g checkout -qb topic
echo change >"$REPO/src.txt"
g add -A
g commit -qm change

precheck() {
  status=0
  sh "$REPO/scripts/precheck.sh" >"$CASE/out" 2>&1 || status=$?
}

precheck
[ "$status" -eq 0 ] || fail "an up-to-date branch exits $status"
grep -q '^precheck: PASS at .*; suites run: 1; left to CI: slow.sh; mutation: none selected$' "$CASE/out" \
  || fail 'the summary names the suite over its budget'
[ -f "$CASE/fast" ] && [ ! -e "$CASE/slow" ] || fail 'only the suite within its budget runs'

echo 'exit 1' >>"$REPO/tests/partition-membership.sh"
precheck
[ "$status" -eq 1 ] && grep -q '^precheck: FAIL (partition-membership) ' "$CASE/out" \
  || fail "a failing step does not fail precheck (exit $status)"

g checkout -qf main
g commit -qm ahead --allow-empty
g push -q origin main
g checkout -q topic
precheck
[ "$status" -eq 1 ] && grep -qx 'precheck: FAIL: HEAD lacks origin/main; run: git merge origin/main' "$CASE/out" \
  || fail "a branch behind origin/main is not refused (exit $status)"

echo 'ok - precheck: stale branch refused, budgets applied, a failing step fails'
