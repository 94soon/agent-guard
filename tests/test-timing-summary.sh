#!/bin/sh
# The suite timing summary warns when a suite passes its tests/levels.tsv
# budget or has no line there, and when one level's suites in a job together
# pass the level's job budget; it stays quiet within budget.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d)
trap 'rm -rf "$CASE"' 0
pass=0
fail() { printf 'not ok - %s\n' "$1"; exit 1; }
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
printf 'suite\tlevel\tbudget_seconds\nfast-unit.sh\tunit\t30\nother-unit.sh\tunit\t30\nhook-flow.sh\tintegration\t120\nbig-e2e.sh\te2e\t300\n' > "$CASE/levels.tsv"
levels="$CASE/levels.tsv"
export TEST_JOB_TIMEOUT_MINUTES=30
# summary NAME ROWS: runs the summary over ROWS as partition 1's suites.
summary() {
  rm -rf "$CASE/runner"
  mkdir "$CASE/runner"
  printf '%b' "$2" > "$CASE/runner/test-partition-1.suites.tsv"
  AGENT_GUARD_TEST_LEVELS=$levels RUNNER_TEMP="$CASE/runner" GITHUB_STEP_SUMMARY="$CASE/$1.md" TEST_JOB_STARTED=$(date +%s) \
    sh "$ROOT/.github/scripts/test-timing-summary.sh" > "$CASE/$1.out"
}

summary within '12\t0\tfast-unit.sh\n100\t0\thook-flow.sh\n200\t0\tbig-e2e.sh\n'
if grep -q 'Warning\|::warning::' "$CASE/within.md" "$CASE/within.out"; then fail 'suites within budget raise no warning'; fi
ok 'suites within budget raise no warning'

summary suite '31\t0\tfast-unit.sh\n100\t0\thook-flow.sh\n'
grep -Fxq '| fast-unit.sh | unit | 31 | 30 |' "$CASE/suite.md" \
  && grep -Fxq '::warning::fast-unit.sh (unit) took 31 seconds; budget 30' "$CASE/suite.out" \
  && ! grep -Fq '| hook-flow.sh |' "$CASE/suite.md" || fail 'a suite over its own budget is named'
ok 'a suite over its own budget is named'

summary at-level '25\t0\tfast-unit.sh\n25\t0\tother-unit.sh\n130\t0\tfast-unit.sh\n'
grep -Fq '| all unit suites' "$CASE/at-level.md" && fail 'a level at its budget is not over it'
summary level '25\t0\tfast-unit.sh\n26\t0\tother-unit.sh\n29\t0\tfast-unit.sh\n29\t0\tother-unit.sh\n29\t0\tfast-unit.sh\n29\t0\tother-unit.sh\n14\t0\tfast-unit.sh\n'
grep -Fxq '| all unit suites of this job | unit | 181 | 180 |' "$CASE/level.md" \
  && grep -Fxq '::warning::all unit suites of this job (unit) took 181 seconds; budget 180' "$CASE/level.out" \
  && ! grep -q '| fast-unit.sh |' "$CASE/level.md" || fail 'a level over its job budget is named'
ok 'a level over its job budget is named'

summary unlisted '3\t0\tnew-suite.sh\n'
grep -Fxq '| new-suite.sh | - | 3 | no line in tests/levels.tsv |' "$CASE/unlisted.md" || fail 'a suite without a levels line is named'
ok 'a suite without a levels line is named'

levels="$CASE/missing.tsv"
if summary missing '3\t0\tfast-unit.sh\n' 2> "$CASE/missing.err"; then
  fail 'an unreadable levels file fails the summary'
fi
grep -Fq '::error::cannot read' "$CASE/missing.err" || fail 'an unreadable levels file fails the summary'
ok 'an unreadable levels file fails the summary'

# The real levels file names every suite the harness times.
levels=
summary real '1\t0\trepo-rules.sh\n'
if grep -q 'Warning' "$CASE/real.md"; then fail 'the default levels file is the repository one'; fi
ok 'the default levels file is the repository one'
printf 'test-timing-summary: %s passed\n' "$pass"
