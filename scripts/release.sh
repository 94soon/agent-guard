#!/bin/sh
# release.sh patch|minor [--preflight]: run an Agent Guard release from start
# to finish, and stop with a non-zero exit at the first thing it does not
# expect. See docs/release.md for the steps and every stop condition.
#
# The script only dispatches release.yml, reruns failed jobs, approves workflow
# runs and merges the two pull requests. The workflow makes the tag and the
# release. The script never pushes a branch, never creates or moves a tag and
# never reads a secret. It needs gh, jq and shasum, and a checkout of main.
#
#   --preflight   run the checks before the dispatch and stop there
#
# Environment:
#   RELEASE_POLL_SECONDS     seconds between status checks (default 60)
#   RELEASE_TIMEOUT_SECONDS  longest single wait (default 21600)
set -eu

REPO=94soon/agent-guard
TAP=JeongJaeSoon/homebrew-tap
POLL=${RELEASE_POLL_SECONDS:-60}
TIMEOUT=${RELEASE_TIMEOUT_SECONDS:-21600}

halt() {
  printf 'release: HALT: %s\n' "$*" >&2
  exit 1
}

say() { printf 'release: %s\n' "$*"; }

bump=${1:-}
case $bump in
  patch | minor) ;;
  *) halt "usage: release.sh patch|minor [--preflight] (got: ${bump:-nothing})" ;;
esac
preflight_only=false
case ${2:-} in
  '') ;;
  --preflight) preflight_only=true ;;
  *) halt "unknown argument: $2" ;;
esac

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"

# wait_for_run ID: wait for a workflow run to finish and set $conclusion.
# It must not run in a subshell, or halt would not stop the script.
wait_for_run() {
  deadline=$(( $(date +%s) + TIMEOUT ))
  while :; do
    state=$(gh run view "$1" -R "$REPO" --json status,conclusion --jq '.status + " " + .conclusion')
    case $state in
      "completed "*) conclusion=${state#completed }; return 0 ;;
      "queued " | "in_progress " | "waiting " | "pending " | "requested ") ;;
      *) halt "run $1 is in an unknown state: $state" ;;
    esac
    [ "$(date +%s)" -lt "$deadline" ] || halt "timed out waiting for run $1"
    sleep "$POLL"
  done
}

# wait_for_checks REPO NUMBER [gh pr checks options]: wait until every listed
# check of a pull request passes. Checks appear a few seconds after a pull
# request or an approval, so an empty list counts as pending for 10 polls.
wait_for_checks() {
  checks_repo=$1 checks_pr=$2
  shift 2
  deadline=$(( $(date +%s) + TIMEOUT ))
  empty=0
  while :; do
    buckets=$(gh pr checks "$checks_pr" -R "$checks_repo" "$@" --json bucket --jq '[.[].bucket] | unique | join(" ")' || true)
    case $buckets in
      pass) return 0 ;;
      pass\ pending | pending) ;;
      '')
        empty=$((empty + 1))
        [ "$empty" -le 10 ] || halt "no checks were reported for $checks_repo#$checks_pr" ;;
      *) halt "checks of $checks_repo#$checks_pr are not passing (buckets: $buckets)" ;;
    esac
    [ "$(date +%s)" -lt "$deadline" ] || halt "timed out waiting for the checks of $checks_repo#$checks_pr"
    sleep "$POLL"
  done
}

# newest_run [gh run list options]: print the ID of the newest release.yml run,
# or nothing when there is none.
newest_run() {
  gh run list -R "$REPO" --workflow release.yml --limit 1 "$@" \
    --json databaseId --jq '.[0].databaseId // empty'
}

# rerun_failed ID: rerun the failed jobs of a run and wait until the run starts
# a new attempt, so the next wait does not read the old result.
rerun_failed() {
  attempt=$(gh run view "$1" -R "$REPO" --json attempt --jq .attempt)
  gh run rerun "$1" -R "$REPO" --failed
  n=0
  while [ "$(gh run view "$1" -R "$REPO" --json attempt --jq .attempt)" = "$attempt" ]; do
    n=$((n + 1))
    [ "$n" -le 10 ] || halt "run $1 did not start a new attempt"
    sleep "$POLL"
  done
}

# ---- 1. Preflight ----

for status in queued in_progress waiting requested pending; do
  [ "$(gh run list -R "$REPO" --workflow release.yml --status "$status" --limit 1 --json databaseId --jq length)" = 0 ] \
    || halt "a release.yml run is still in progress (release or publish)"
done

main_sha=$(gh api "repos/$REPO/commits/main" --jq .sha)
[ "$(git rev-parse HEAD)" = "$main_sha" ] || halt "this checkout is not at the current main ($main_sha)"

ci=$(gh run list -R "$REPO" --workflow ci.yml --branch main --event push --limit 1 \
  --json headSha,status,conclusion --jq '.[0] | "\(.headSha) \(.status) \(.conclusion)"')
[ "$ci" = "$main_sha completed success" ] || halt "main CI is not green at $main_sha (got: $ci)"

shasum -a 256 -c --strict native/hook-core/reviewed-cli.sha256 >/dev/null 2>&1 \
  || halt "native/hook-core/reviewed-cli.sha256 does not match plugins/agent-guard/bin"

open_releases=$(gh pr list -R "$REPO" --state open --label release --json number --jq length)
[ "$open_releases" = 0 ] || halt "a release PR is already open"

# A release that stopped after its release PR merged passes every check above,
# so also require that the previous release finished and is not from today.
published=$(gh release list -R "$REPO" --exclude-drafts --exclude-pre-releases --limit 1 \
  --json publishedAt --jq '.[0].publishedAt // empty')
[ "${published%%T*}" != "$(date -u +%Y-%m-%d)" ] || halt "a stable release was already published today ($published)"
current=$(jq -r .version plugins/agent-guard/.claude-plugin/plugin.json)
gh release view "v$current" -R "$REPO" >/dev/null 2>&1 \
  || halt "previous release not finished: v$current has no GitHub release"
[ "$(gh pr list -R "$TAP" --state open --head "release/agent-guard-v$current" --json number --jq length)" = 0 ] \
  || halt "previous release not finished: the tap PR for v$current is still open"

say "preflight passed at $main_sha"
[ "$preflight_only" = false ] || exit 0

# ---- 2. Dispatch ----

before=$(newest_run --event workflow_dispatch)
gh workflow run release.yml -R "$REPO" --ref main -f "bump=$bump"
run=$before
n=0
while [ "$run" = "$before" ]; do
  n=$((n + 1))
  [ "$n" -le 10 ] || halt "the dispatched release.yml run did not appear"
  sleep "$POLL"
  run=$(newest_run --event workflow_dispatch)
done
say "release run: https://github.com/$REPO/actions/runs/$run"

# ---- 3. Wait, and rerun candidate jobs the runners cancelled ----

round=0
while wait_for_run "$run"; [ "$conclusion" != success ]; do
  round=$((round + 1))
  [ "$round" -le 2 ] || halt "release run $run still fails after two reruns"
  pr=$(gh pr list -R "$REPO" --state open --label release --json number,headRefName,headRefOid)
  [ "$(printf '%s' "$pr" | jq length)" = 1 ] || halt "release run $run failed before it opened one release PR"
  branch=$(printf '%s' "$pr" | jq -r '.[0].headRefName')
  sha=$(printf '%s' "$pr" | jq -r '.[0].headRefOid')
  # The release run stops at the first failed candidate, so the other candidate
  # runs may still be going. Judge only after every one has finished.
  runs=$(gh run list -R "$REPO" --branch "$branch" --event workflow_dispatch --limit 100 \
    --json databaseId,headSha \
    | jq -r --arg sha "$sha" '.[] | select(.headSha == $sha) | .databaseId')
  failed=
  for id in $runs; do
    wait_for_run "$id"
    [ "$conclusion" = success ] || failed="$failed $id"
  done
  [ -n "$failed" ] || halt "release run $run failed but every candidate run passed"
  # Runner shortage leaves a leaf job cancelled with no steps. The aggregate
  # test job then ends failure or cancelled, with only its "Require every test
  # shard to pass" step failing. Anything else is a real failure. Classify
  # every run before any rerun.
  for id in $failed; do
    verdict=$(gh api "repos/$REPO/actions/runs/$id/jobs?per_page=100" --jq '
      def starved: .conclusion == "cancelled" and (.steps | length) == 0;
      def aggregate: (.conclusion == "failure" or .conclusion == "cancelled")
        and ([.steps[] | select(.conclusion == "failure") | .name] == ["Require every test shard to pass"]);
      [.jobs[] | select(.conclusion != "success" and .conclusion != "skipped")] as $bad
      | "\([$bad[] | select(starved)] | length) \([$bad[] | select(starved or aggregate | not) | .name] | join(", "))"')
    starved=${verdict%% *} real=${verdict#* }
    [ "$starved" != 0 ] && [ -z "$real" ] \
      || halt "candidate run $id did not fail from a runner shortage (${real:-no job was cancelled without a runner})"
  done
  for id in $failed; do
    say "rerunning candidate run $id (jobs cancelled without a runner)"
    rerun_failed "$id"
  done
  for id in $failed; do
    wait_for_run "$id"
    [ "$conclusion" = success ] || halt "candidate run $id failed again"
  done
  say "rerunning release run $run"
  rerun_failed "$run"
done

# ---- 4. Release PR ----

pr=$(gh pr list -R "$REPO" --state open --label release --json number,headRefName,headRefOid,author)
[ "$(printf '%s' "$pr" | jq length)" = 1 ] || halt "expected exactly one open release PR"
number=$(printf '%s' "$pr" | jq -r '.[0].number')
branch=$(printf '%s' "$pr" | jq -r '.[0].headRefName')
head=$(printf '%s' "$pr" | jq -r '.[0].headRefOid')
[ "$(printf '%s' "$pr" | jq -r '.[0].author.login')" = app/github-actions ] \
  || halt "release PR #$number was not opened by the workflow bot"
case $branch in
  release/v[0-9]*.[0-9]*.[0-9]*) version=${branch#release/v} ;;
  *) halt "release PR #$number has an unexpected branch: $branch" ;;
esac
say "release PR #$number: v$version at $head"

# Runs of a bot's pull request wait for approval before they start.
for id in $(gh api "repos/$REPO/actions/runs?head_sha=$head&status=action_required&per_page=100" --jq '.workflow_runs[].id'); do
  gh api -X POST "repos/$REPO/actions/runs/$id/approve" >/dev/null
  say "approved run $id"
done

wait_for_checks "$REPO" "$number" --required

[ "$(gh pr view "$number" -R "$REPO" --json headRefOid --jq .headRefOid)" = "$head" ] \
  || halt "the head of PR #$number changed from $head"
gh pr merge "$number" -R "$REPO" --squash --match-head-commit "$head" \
  || halt "could not merge PR #$number"

# ---- 5. Publish and the Homebrew tap ----

# Merging the release PR starts a second release.yml run on its closing event.
publish=
n=0
while [ -z "$publish" ]; do
  n=$((n + 1))
  [ "$n" -le 10 ] || halt "the publish run did not start"
  sleep "$POLL"
  publish=$(newest_run --event pull_request --branch "$branch")
done
say "publish run: https://github.com/$REPO/actions/runs/$publish"
wait_for_run "$publish"
[ "$conclusion" = success ] || halt "publish run $publish ended with: $conclusion"

tap=$(gh pr list -R "$TAP" --state open --head "release/agent-guard-v$version" --json number,headRefOid)
[ "$(printf '%s' "$tap" | jq length)" = 1 ] || halt "expected exactly one open tap PR for v$version"
tap_number=$(printf '%s' "$tap" | jq -r '.[0].number')
tap_head=$(printf '%s' "$tap" | jq -r '.[0].headRefOid')
wait_for_checks "$TAP" "$tap_number"
gh pr merge "$tap_number" -R "$TAP" --squash --match-head-commit "$tap_head" \
  || halt "could not merge tap PR #$tap_number"

# ---- 6. Result ----

say "tag: v$version"
say "release: $(gh release view "v$version" -R "$REPO" --json url --jq .url)"
say "publish run conclusion: $conclusion"
