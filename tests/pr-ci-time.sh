#!/bin/sh
# PR CI time reads the jobs of the runs one push started, from responses
# recorded for the head commit of 94soon/agent-guard#953 (2026-12-21): a later
# PR ticket run (body edit) and the release run of the merge are left out.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
FIX="$ROOT/tests/fixtures/github-api/pr-ci-time"
CASE=$(mktemp -d)
trap 'rm -rf "$CASE"' 0
pass=0
fail() { printf 'not ok - %s\n' "$1"; exit 1; }
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
WORKFLOW="$ROOT/.github/workflows/pr-ci-time.yml"
# The tool is the workflow's run block: run it as a script whose last line
# calls pr_ci_time with this suite's arguments instead of the workflow's.
SCRIPT="$CASE/pr-ci-time.sh"
awk '/^        run: \|$/ { on = 1; next } on && /^          / { print substr($0, 11); next } on { exit }' "$WORKFLOW" > "$CASE/block"
# shellcheck disable=SC2016 # the workflow's own words
[ "$(tail -n 1 "$CASE/block")" = 'pr_ci_time measure "$REPO" "$SHA" "$RUNNER_TEMP/pr-jobs.jsonl" 600 "$DONE_RUN"' ] \
  || fail 'the run block ends by measuring the head commit with the run that started it'
sed '$d' "$CASE/block" > "$SCRIPT"
# shellcheck disable=SC2016
printf 'pr_ci_time "$@"\n' >> "$SCRIPT"
SHA=8e9b9e49fb4914b412ac7f31c7f560ac5459f656
JOBS_RULE='match api --paginate repos/94soon/agent-guard/actions/runs/%s/attempts/1/jobs?per_page=100\nbody %s\n'

# tests/helpers/fake-gh answers each recorded URL; every run's jobs have a
# rule, so only the selection keeps the later runs out.
mkdir "$CASE/bin" "$CASE/rules"
cp "$ROOT/tests/helpers/fake-gh" "$CASE/bin/gh"
cp "$FIX"/*.json "$CASE/rules/"
runs_rule() {
  printf 'match api repos/94soon/agent-guard/actions/runs?head_sha=%s&event=pull_request&per_page=100\nbody %s\n' "$SHA" "$1" > "$CASE/rules/runs.rule"
}
runs_rule runs.json
for file in "$FIX"/jobs-*.json; do
  id=${file##*/jobs-}
  id=${id%.json}
  # shellcheck disable=SC2059 # the format is the rule template
  printf "$JOBS_RULE" "$id" "jobs-$id.json" > "$CASE/rules/jobs-$id.rule"
done
export FAKE_RESPONSES="$CASE/rules" FAKE_CALL_LOG="$CASE/calls"
PATH="$CASE/bin:$PATH" sh "$SCRIPT" fetch 94soon/agent-guard "$SHA" "$CASE/jobs.jsonl" || fail 'fetch reads the recorded runs'
grep -c 'attempts/1/jobs' "$CASE/calls" | grep -qx 10 || fail 'fetch reads the ten runs the push started'
for late in 50881646822 50891453331; do
  if grep -q "runs/$late/" "$CASE/calls"; then fail "fetch leaves out the later run $late"; fi
done
ok 'fetch reads the ten runs the push started, not the later edit and merge runs'

# A failed jobs call fails the fetch instead of timing fewer jobs.
printf 'match api --paginate repos/94soon/agent-guard/actions/runs/50857796459/*\nstatus 1\n' > "$CASE/rules/jobs-50857796459.rule"
if PATH="$CASE/bin:$PATH" sh "$SCRIPT" fetch 94soon/agent-guard "$SHA" "$CASE/failed.jsonl" 2> /dev/null; then
  fail 'a failed jobs call fails the fetch'
fi
for left in failed.jsonl failed.jsonl.runs failed.jsonl.page failed.jsonl.tmp; do
  [ ! -e "$CASE/$left" ] || fail "a failed fetch leaves no $left"
done
# shellcheck disable=SC2059
printf "$JOBS_RULE" 50857796459 jobs-50857796459.json > "$CASE/rules/jobs-50857796459.rule"
ok 'a failed jobs call fails the fetch and leaves no jobs file'

GITHUB_STEP_SUMMARY="$CASE/summary.md" sh "$SCRIPT" report "$CASE/jobs.jsonl" 600 > "$CASE/out" || fail 'report runs over complete jobs'
# Recorded: the PR ticket job started first; the last golden table job, which
# waited for a macOS runner, ended last.
grep -Fxq '10599 seconds from the first job start to the last job end (42 jobs ran; target 600).' "$CASE/out" \
  && grep -Fxq -- '- First start: 2026-12-21T17:26:57Z PR ticket' "$CASE/out" \
  && grep -Fxq -- '- Last end: 2026-12-21T20:23:36Z Golden tables (aarch64-apple-darwin, other)' "$CASE/out" \
  && grep -Fxq '| 874 | Native scanner partition (part 2) |' "$CASE/out" \
  || fail 'report gives the wall time, its ends and the slowest jobs'
grep -Fxq '::warning::PR CI took 10599 seconds, over the 600-second target' "$CASE/out" || fail 'report warns past the target'
grep -Fq '### PR CI time' "$CASE/summary.md" || fail 'report writes the step summary'
ok 'report gives the wall time, its ends and the slowest jobs, and warns past 600'

# Recorded: Developer tools (macos-latest) was cancelled after 54 minutes
# waiting for a runner, with no step run; its queue is not CI time.
grep -Fxq 'Every job of the runs the push started counts, not only the required checks. Runner queue for never-started jobs excluded: 1 cancelled or abandoned before their first step.' "$CASE/out" \
  || fail 'report says which jobs it counts and how many never started'
if grep -Fq 'Developer tools (macos-latest)' "$CASE/out"; then fail 'a job that never started is not timed'; fi
ok 'a job cancelled before its first step stays out of the window, and the summary says so'

# A run whose jobs response lacks a job, and a job with no start time, leave
# the other jobs timed.
printf '{"jobs":[]}\n' > "$CASE/rules/jobs-empty.json"
# shellcheck disable=SC2059
printf "$JOBS_RULE" 50857796459 jobs-empty.json > "$CASE/rules/jobs-50857796459.rule"
PATH="$CASE/bin:$PATH" sh "$SCRIPT" fetch 94soon/agent-guard "$SHA" "$CASE/missing.jsonl" || fail 'a run with no jobs still fetches'
# shellcheck disable=SC2059
printf "$JOBS_RULE" 50857796459 jobs-50857796459.json > "$CASE/rules/jobs-50857796459.rule"
[ "$(wc -l < "$CASE/missing.jsonl")" -lt "$(wc -l < "$CASE/jobs.jsonl")" ] || fail 'the empty response drops that run'
jq -c 'if .name == "PR ticket" then .started_at = null else . end' "$CASE/missing.jsonl" > "$CASE/nostart.jsonl"
sh "$SCRIPT" report "$CASE/nostart.jsonl" 600 > "$CASE/nostart.out" || fail 'report runs without one job'
if grep -Fq 'PR ticket' "$CASE/nostart.out"; then fail 'a job with no start time is not timed'; fi
grep -q '^[0-9]* seconds from the first job start' "$CASE/nostart.out" || fail 'the other jobs are timed'
ok 'a run missing from the jobs response and a job with no start time leave the rest timed'

# A fork's pull request names its jobs: a newline in a name must not start a
# workflow command line on the base repository's run.
jq -c 'if .name == "Native scanner partition (part 2)" then .name = "x\n::error::injected\r\u0007y"
  elif .name == "PR ticket" then .name = "p\n::add-mask::z" else . end' "$CASE/jobs.jsonl" > "$CASE/inject.jsonl"
GITHUB_STEP_SUMMARY="$CASE/inject.md" sh "$SCRIPT" report "$CASE/inject.jsonl" 600 > "$CASE/inject.out" || fail 'report runs over hostile names'
if grep -v '^::warning::PR CI took ' "$CASE/inject.out" "$CASE/inject.md" | grep -q '^[^:]*:::'; then
  fail 'a job name starts no workflow command line'
fi
grep -Fxq '| 874 | x ::error::injected  y |' "$CASE/inject.out" \
  && grep -Fxq -- '- First start: 2026-12-21T17:26:57Z p ::add-mask::z' "$CASE/inject.out" \
  || fail 'control characters in a job name become spaces'
ok 'control characters in a job name become spaces, so no name starts a workflow command'

sh "$SCRIPT" report "$CASE/jobs.jsonl" 999999 > "$CASE/quiet" || fail 'report within the target'
if grep -q '::warning::' "$CASE/quiet"; then fail 'no warning within the target'; fi
ok 'no warning within the target'

# A job still running, or a run not completed whose jobs have, is pending.
jq -c 'if .name == "Lint" then .status = "in_progress" | .completed_at = null else . end' "$CASE/jobs.jsonl" > "$CASE/pending.jsonl"
status=0
sh "$SCRIPT" report "$CASE/pending.jsonl" 600 > "$CASE/pending.out" || status=$?
[ "$status" = 3 ] && grep -Fxq 'pending 1' "$CASE/pending.out" || fail 'a running job leaves the time pending'
jq '.workflow_runs |= map(if .name == "CI" then .status = "queued" else . end)' "$FIX/runs.json" > "$CASE/rules/runs-queued.json"
runs_rule runs-queued.json
PATH="$CASE/bin:$PATH" sh "$SCRIPT" fetch 94soon/agent-guard "$SHA" "$CASE/queued.jsonl" || fail 'fetch reads a queued run'
status=0
sh "$SCRIPT" report "$CASE/queued.jsonl" 600 > "$CASE/queued.out" || status=$?
[ "$status" = 3 ] && grep -Fxq 'pending 1' "$CASE/queued.out" || fail 'a run not completed leaves the time pending'
runs_rule runs.json
ok 'a running job or a run not completed leaves the time pending'

status=0
sh "$SCRIPT" report "$CASE/jobs.jsonl" 10m > /dev/null 2>&1 || status=$?
[ "$status" = 2 ] || fail 'a target that is not seconds is refused'
jq -c '.conclusion = "skipped"' "$CASE/jobs.jsonl" > "$CASE/skipped.jsonl"
status=0
sh "$SCRIPT" report "$CASE/skipped.jsonl" 600 > /dev/null 2>&1 || status=$?
[ "$status" = 2 ] || fail 'a commit with no job that ran is refused'
ok 'a bad target and a commit with no job that ran are refused'

# measure runs once and only warns: it reports when all has ended, ends
# quietly while something runs, and turns a failed fetch, a hung gh and a
# report that cannot run into a warning. Every case exits 0.
measure() { # $1 name, then measure's TARGET
  status=0
  PATH="$CASE/bin:$PATH" sh "$SCRIPT" measure 94soon/agent-guard "$SHA" "$CASE/$1.jsonl" "$2" > "$CASE/$1.out" 2>&1 || status=$?
  [ "$status" = 0 ] || fail "measure exits 0 ($1)"
}
measure m-done 600
grep -Fxq '::warning::PR CI took 10599 seconds, over the 600-second target' "$CASE/m-done.out" || fail 'measure reports once every run has ended'
runs_rule runs-queued.json
measure m-running 600
grep -Fxq 'pr-ci-time: the last workflow of this commit to finish reports' "$CASE/m-running.out" || fail 'measure says the last workflow reports'
if grep -q '::warning::\|seconds from the first' "$CASE/m-running.out"; then fail 'measure is quiet while a run is not completed'; fi
ci_run=$(jq -r '.workflow_runs[] | select(.name == "CI") | .id' "$FIX/runs.json")
status=0
PATH="$CASE/bin:$PATH" sh "$SCRIPT" measure 94soon/agent-guard "$SHA" "$CASE/m-lag.jsonl" 600 "$ci_run" > "$CASE/m-lag.out" 2>&1 || status=$?
[ "$status" = 0 ] && grep -Fxq '::warning::PR CI took 10599 seconds, over the 600-second target' "$CASE/m-lag.out" \
  || fail 'the run that started measure counts as completed though the API lags'
runs_rule runs.json
measure m-target 10m
grep -Fxq '::warning::could not time the jobs of this commit; PR CI time not measured' "$CASE/m-target.out" || fail 'a report that cannot run warns'
printf 'match api repos/94soon/agent-guard/actions/runs?*\nstatus 1\n' > "$CASE/rules/runs.rule"
measure m-fetch 600
grep -Fxq '::warning::could not read the jobs of this commit; PR CI time not measured' "$CASE/m-fetch.out" \
  && [ ! -e "$CASE/m-fetch.jsonl" ] || fail 'a failed fetch warns and reports nothing'
runs_rule runs.json
# fetch and report run under errexit inside measure too: one failed jobs call
# or a jq error stops them instead of timing what is left.
printf 'match api --paginate repos/94soon/agent-guard/actions/runs/50857796459/*\nstatus 1\n' > "$CASE/rules/jobs-50857796459.rule"
measure m-jobs 600
grep -Fxq '::warning::could not read the jobs of this commit; PR CI time not measured' "$CASE/m-jobs.out" \
  && ! grep -q 'seconds' "$CASE/m-jobs.out" || fail 'a failed jobs call in measure warns and reports no time'
jq -c '.jobs[0].started_at = "not a time"' "$FIX/jobs-50857796459.json" > "$CASE/rules/jobs-baddate.json"
# shellcheck disable=SC2059
printf "$JOBS_RULE" 50857796459 jobs-baddate.json > "$CASE/rules/jobs-50857796459.rule"
measure m-jq 600
grep -Fxq '::warning::could not time the jobs of this commit; PR CI time not measured' "$CASE/m-jq.out" \
  && ! grep -q 'seconds from the first' "$CASE/m-jq.out" || fail 'a jq error in report warns and reports no time'
# shellcheck disable=SC2059
printf "$JOBS_RULE" 50857796459 jobs-50857796459.json > "$CASE/rules/jobs-50857796459.rule"
# The real gh ignores SIGALRM, as this one does.
printf '#!/bin/sh\ntrap "" ALRM\nsleep 30\n' > "$CASE/bin/gh"
start=$(date +%s)
PR_CI_TIME_GH_SECONDS=1 measure m-hung 600
[ $(($(date +%s) - start)) -lt 10 ] || fail 'a hung gh call is cut off'
grep -Fxq '::warning::could not read the jobs of this commit; PR CI time not measured' "$CASE/m-hung.out" || fail 'a hung gh call warns'
cp "$ROOT/tests/helpers/fake-gh" "$CASE/bin/gh"
ok 'measure reports when all has ended, waits quietly, and turns failures and a hung gh into a warning'

# The workflow_run trigger lists every workflow a pull request push starts.
listed=$(awk '/^    workflows:/ { on = 1; next } on && /^      - / { sub(/^      - /, ""); print; next } on { exit }' \
  "$ROOT/.github/workflows/pr-ci-time.yml" | sort)
started=$(for file in "$ROOT"/.github/workflows/*.yml "$ROOT"/.github/workflows/*.yaml; do
  [ -f "$file" ] || continue
  if awk '/^on:.*[[ ,]pull_request[], ]/ { found = 1; exit } /^on:/ { on = 1; next }
      on && /^  pull_request:/ { found = 1; exit } /^jobs:/ { exit } END { exit !found }' "$file"; then
    sed -n 's/^name: //p' "$file" | head -n 1
  fi
done | sort)
[ -n "$listed" ] && [ "$listed" = "$started" ] \
  || fail "the PR CI time trigger lists every pull_request workflow: listed [$listed] started [$started]"
grep -Fxq "    if: github.event.workflow_run.event == 'pull_request'" "$ROOT/.github/workflows/pr-ci-time.yml" \
  || fail 'PR CI time measures only pull_request runs'
# The job has the run block and nothing else: no checkout or download puts
# repository or pull request files on the runner, and the token only reads
# Actions.
if grep -q 'uses:\|checkout\|git clone\|git fetch\|contents/\|head_branch\|pull_requests\[' "$WORKFLOW"; then
  fail 'PR CI time checks out nothing'
fi
[ "$(grep -c '^      - name:' "$WORKFLOW")" = 1 ] || fail 'PR CI time has one step, its run block'
awk '/^permissions:/ { on = 1; next } on && /^  / { print; next } on { exit }' "$WORKFLOW" | grep -qx '  actions: read' \
  && [ "$(awk '/^permissions:/ { on = 1; next } on && /^  / { n++; next } on { exit } END { print n + 0 }' "$WORKFLOW")" = 1 ] \
  || fail 'PR CI time only reads Actions'
ok 'the trigger lists every pull_request workflow, and the job checks out nothing and only reads Actions'

# A newer run for the same event and head commit replaces the earlier one.
one_run_per_commit() {
  block=$(awk '/^concurrency:/ { on = 1; next } on && /^[^ ]/ { exit } on' "$1")
  printf '%s\n' "$block" | grep -q '^  group: .*github\.event\.workflow_run\.event }}' \
    && printf '%s\n' "$block" | grep -q '^  group: .*github\.event\.workflow_run\.head_sha }}' \
    && printf '%s\n' "$block" | grep -Fxq '  cancel-in-progress: true'
}
one_run_per_commit "$WORKFLOW" || fail 'PR CI time keeps one run per event and head commit'
# Must fail: each part broken on a copy.
for broken in 's/run\.event }}/run.x }}/' 's/run\.head_sha }}/run.x }}/' 's/cancel-in-progress: true/cancel-in-progress: false/'; do
  sed "$broken" "$WORKFLOW" > "$CASE/broken.yml"
  if one_run_per_commit "$CASE/broken.yml"; then fail "control: $broken is not seen"; fi
done
ok 'a newer run for the same event and head commit cancels the earlier one'
printf 'pr-ci-time: %s passed\n' "$pass"
