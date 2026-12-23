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

# summary STATUS TEXT NAME: precheck exits with STATUS and its last line has TEXT.
summary() {
  precheck
  [ "$status" -eq "$1" ] && tail -n 1 "$CASE/out" | grep -qF -- "$2" || fail "$3 (exit $status)"
}

# The suites that run have 300 seconds of budgets in all: 10 + 110 + 110 fit.
for suite in a b c; do
  echo '# covers src.txt' >"$REPO/tests/$suite.sh"
  printf '%s.sh\tintegration\t110\n' "$suite" >>"$REPO/tests/levels.tsv"
done
summary 0 'suites run: 3; left to CI: c.sh slow.sh;' 'the budgets of the suites that run pass 300 seconds'
rm "$REPO/tests/a.sh" "$REPO/tests/b.sh" "$REPO/tests/c.sh"

# A budget of 10 seconds starts only within the first 290 seconds of the run.
mkdir "$CASE/bin"
printf '#!/bin/sh\ncat "%s"\n' "$CASE/clock" >"$CASE/bin/date"
chmod +x "$CASE/bin/date"
PATH="$CASE/bin:$PATH"
for elapsed in 290 291; do
  echo 0 >"$CASE/clock"
  echo "echo $elapsed >'$CASE/clock'" >"$REPO/tests/partition-membership.sh"
  if [ "$elapsed" = 290 ]; then want='suites run: 1; left to CI: slow.sh;'; else want='suites run: 0; left to CI: fast.sh slow.sh;'; fi
  summary 0 "in ${elapsed}s; $want" "a 10 second suite after $elapsed seconds"
done
PATH=${PATH#*:}
echo ':' >"$REPO/tests/partition-membership.sh"

# select_mutants ID...: mutation-select.sh prints these ids.
select_mutants() { printf 'echo %s\n' "$@" >"$REPO/.github/scripts/mutation-select.sh"; }
echo "[ \"\$1\" = --lint ] || echo \"\$*\" >'$CASE/mutants'" >"$REPO/tests/mutation-check.sh"
jq -n '[range(1; 7) | {id: "m\(.)", tests: ["tests/fast.sh"]}] + [{id: "s1", tests: ["tests/slow.sh"]}, {id: "s2", tests: ["tests/slow.sh"]}]' \
  >"$REPO/tests/mutations.json"
select_mutants m1 m2
summary 0 'mutation: 2 run here' 'two cheap mutants run'
[ "$(cat "$CASE/mutants")" = 'm1 m2' ] || fail 'the selected mutants are the ones that run'
rm "$CASE/mutants"
select_mutants m1 m2 m3 m4 m5 m6
summary 0 'mutation: 6 selected, not run here' 'more than five mutants are left to CI'
select_mutants s1 s2
summary 0 'mutation: 2 selected, not run here' 'mutants over 180 seconds are left to CI'
select_mutants all
summary 0 'mutation: all selected, deferred to the main push' 'every mutant is left to the main push'
[ ! -e "$CASE/mutants" ] || fail 'mutants left to CI ran'
select_mutants m1
echo 'exit 1' >"$REPO/tests/mutation-check.sh"
summary 1 'precheck: FAIL (mutation-lint mutation) ' 'a surviving mutant does not fail precheck'
echo ':' >"$REPO/tests/mutation-check.sh"
echo 'exit 2' >"$REPO/.github/scripts/mutation-select.sh"
summary 1 'precheck: FAIL (mutation-select) ' 'a failing mutation-select does not fail precheck'
echo ':' >"$REPO/.github/scripts/mutation-select.sh"
echo 'exit 2' >"$REPO/scripts/pr-dispatch.sh"
summary 1 'precheck: FAIL (pr-dispatch) ' 'a failing pr-dispatch plan does not fail precheck'
echo ':' >"$REPO/scripts/pr-dispatch.sh"

echo 'exit 1' >"$REPO/tests/partition-membership.sh"
summary 1 'precheck: FAIL (partition-membership) ' 'a failing step does not fail precheck'

g checkout -qf main
g commit -qm ahead --allow-empty
g push -q origin main
g checkout -q topic
precheck
[ "$status" -eq 1 ] && grep -qx 'precheck: FAIL: HEAD lacks origin/main; run: git merge origin/main' "$CASE/out" \
  || fail "a branch behind origin/main is not refused (exit $status)"

echo 'ok - precheck: stale branch refused, budgets and mutant limits applied, each failing step fails'
