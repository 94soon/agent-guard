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
SCRIPT="$ROOT/.github/scripts/pr-ci-time.sh"
SHA=8e9b9e49fb4914b412ac7f31c7f560ac5459f656

# tests/helpers/fake-gh answers each recorded URL; every run's jobs have a
# rule, so only the selection keeps the later runs out.
mkdir "$CASE/bin" "$CASE/rules"
cp "$ROOT/tests/helpers/fake-gh" "$CASE/bin/gh"
cp "$FIX"/*.json "$CASE/rules/"
printf 'match api repos/94soon/agent-guard/actions/runs?head_sha=%s&event=pull_request&per_page=100\nbody runs.json\n' "$SHA" > "$CASE/rules/runs.rule"
for file in "$FIX"/jobs-*.json; do
  id=${file##*/jobs-}
  id=${id%.json}
  printf 'match api --paginate repos/94soon/agent-guard/actions/runs/%s/attempts/1/jobs?per_page=100\nbody jobs-%s.json\n' "$id" "$id" > "$CASE/rules/jobs-$id.rule"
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
ok 'a failed jobs call fails the fetch and leaves no jobs file'

GITHUB_STEP_SUMMARY="$CASE/summary.md" sh "$SCRIPT" report "$CASE/jobs.jsonl" 'PR CI time' 600 > "$CASE/out" || fail 'report runs over complete jobs'
# Recorded: the PR ticket job started first; the last golden table job, which
# waited for a macOS runner, ended last.
grep -Fxq '10599 seconds from the first job start to the last job end (43 jobs ran; target 600).' "$CASE/out" \
  && grep -Fxq -- '- First start: 2026-12-21T17:26:57Z PR ticket' "$CASE/out" \
  && grep -Fxq -- '- Last end: 2026-12-21T20:23:36Z Golden tables (aarch64-apple-darwin, other)' "$CASE/out" \
  && grep -Fxq '| 3237 | Developer tools (macos-latest) |' "$CASE/out" \
  || fail 'report gives the wall time, its ends and the slowest jobs'
grep -Fxq '::warning::PR CI took 10599 seconds, over the 600-second target' "$CASE/out" || fail 'report warns past the target'
grep -Fq '### PR CI time' "$CASE/summary.md" || fail 'report writes the step summary'
ok 'report gives the wall time, its ends and the slowest jobs, and warns past 600'

sh "$SCRIPT" report "$CASE/jobs.jsonl" 'PR CI time' 999999 > "$CASE/quiet" || fail 'report within the target'
if grep -q '::warning::' "$CASE/quiet"; then fail 'no warning within the target'; fi
ok 'no warning within the target'

# One job still running: pending, exit 3. Its own job is left out.
jq -c 'if .name == "Lint" then .status = "in_progress" | .completed_at = null else . end' "$CASE/jobs.jsonl" > "$CASE/pending.jsonl"
status=0
sh "$SCRIPT" report "$CASE/pending.jsonl" 'PR CI time' 600 > "$CASE/pending.out" || status=$?
[ "$status" = 3 ] && grep -Fxq 'pending 1' "$CASE/pending.out" || fail 'a running job leaves the time pending'
status=0
sh "$SCRIPT" report "$CASE/pending.jsonl" Lint 600 > /dev/null || status=$?
[ "$status" = 0 ] || fail 'the report leaves out its own job'
ok 'a running job leaves the time pending, except the report job itself'

status=0
sh "$SCRIPT" report "$CASE/jobs.jsonl" 'PR CI time' 10m > /dev/null 2>&1 || status=$?
[ "$status" = 2 ] || fail 'a target that is not seconds is refused'
jq -c '.conclusion = "skipped"' "$CASE/jobs.jsonl" > "$CASE/skipped.jsonl"
status=0
sh "$SCRIPT" report "$CASE/skipped.jsonl" 'PR CI time' 600 > /dev/null 2>&1 || status=$?
[ "$status" = 2 ] || fail 'a commit with no job that ran is refused'
ok 'a bad target and a commit with no job that ran are refused'
printf 'pr-ci-time: %s passed\n' "$pass"
