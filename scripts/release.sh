#!/bin/sh
# release.sh patch|minor [--preflight]: run an Agent Guard release from start
# to finish, or continue one that stopped halfway. It stops with a HALT line
# and a non-zero exit at the first thing it does not expect. See
# docs/release.md for the steps, every stop condition and how to continue.
#
# The script only dispatches release.yml, reruns jobs that never got a runner,
# approves workflow runs and merges the two pull requests. The workflow makes
# the tag and the release. The script never pushes a branch, never creates or
# moves a tag and never reads a secret. It keeps no state of its own: GitHub
# says where a release stands. It needs gh, jq and shasum, and a checkout of
# main.
#
#   --preflight   run the checks before the dispatch, or name the release that
#                 a full run would continue, and stop there
#
# Environment:
#   RELEASE_POLL_SECONDS     seconds between status checks (default 120)
#   RELEASE_TIMEOUT_SECONDS  longest single wait (default 21600)
set -eu

REPO=94soon/agent-guard
TAP=JeongJaeSoon/homebrew-tap
POLL=${RELEASE_POLL_SECONDS:-120}
TIMEOUT=${RELEASE_TIMEOUT_SECONDS:-21600}
# The workflows that hold the required checks of main. The other runs of a
# release pull request stay unapproved: they would take macOS runners.
REQUIRED_WORKFLOWS='["CI", "HOL Plugin Scanner", "Plugin Validation", "PR ticket", "Performance evidence"]'

halt() {
  printf 'release: HALT: %s\n' "$*" >&2
  exit 1
}

say() { printf 'release: %s\n' "$*"; }

# unread WHAT: stop because GitHub did not answer. Every lookup goes to a
# variable first and ends here when it fails: inside a test or a loop list, a
# failed lookup would look like an answer.
unread() { halt "could not read $1 from GitHub; run the same command again to continue"; }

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
errors=$(mktemp "${TMPDIR:-/tmp}/agent-guard-release.XXXXXX")
trap 'rm -f "$errors"' EXIT
trap 'exit 130' HUP INT TERM

ask() { patiently gh "$@"; }
# patiently COMMAND...: run a command that asks GitHub. The hourly API limit is
# shared with everything else that uses the account, so a refusal for it means
# "ask again later", not a failure.
patiently() {
  while :; do
    status=0
    answer=$("$@" 2>"$errors") || status=$?
    [ "$status" -ne 0 ] && grep -qi 'rate limit' "$errors" || break
    echo 'release: the GitHub API limit is used up; asking again later' >&2
    sleep $((POLL * 5))
  done
  cat "$errors" >&2
  [ -z "$answer" ] || printf '%s\n' "$answer"
  return "$status"
}

start_wait() { deadline=$(($(date +%s) + TIMEOUT)); }
# pause WHAT: sleep until the next poll of a wait begun with start_wait.
pause() {
  [ "$(date +%s)" -lt "$deadline" ] || halt "timed out waiting for $1; run the same command to continue"
  sleep "$POLL"
}

# wait_for_run ID: wait for a workflow run to finish and set $conclusion.
# It must not run in a subshell, or halt would not stop the script.
wait_for_run() {
  start_wait
  while :; do
    state=$(ask run view "$1" -R "$REPO" --json status,conclusion --jq '.status + " " + .conclusion') \
      || unread "the state of run $1"
    case $state in
      "completed "*) conclusion=${state#completed }; return 0 ;;
      "queued " | "in_progress " | "waiting " | "pending " | "requested ") ;;
      *) halt "run $1 is in an unknown state: $state" ;;
    esac
    pause "run $1"
  done
}

# wait_for_checks REPO NUMBER NAMES [gh pr checks options]: wait until every
# listed check of a pull request passes and each of NAMES, one per line, is
# among them. Checks appear a while after a pull request or an approval, so an
# absent one counts as pending for 10 polls.
wait_for_checks() {
  checks_repo=$1 checks_pr=$2 names=$3
  shift 3
  start_wait
  absent=0
  while :; do
    checks=$(ask pr checks "$checks_pr" -R "$checks_repo" "$@" --json name,bucket) || {
      # gh fails with "no checks reported" or "no required checks reported".
      grep -qE '^no (required )?checks reported' "$errors" || unread "the checks of $checks_repo#$checks_pr"
      checks='[]'
    }
    missing=$(printf '%s' "$checks" | jq -r --arg names "$names" '($names | split("\n")) - map(.name) | join(", ")')
    buckets=$(printf '%s' "$checks" | jq -r '[.[].bucket] | unique | join(" ")')
    case $buckets in
      pass\ pending | pending) ;;
      pass | '')
        [ -z "$buckets" ] || [ -n "$missing" ] || return 0
        absent=$((absent + 1))
        [ "$absent" -le 10 ] || halt "$checks_repo#$checks_pr never reported: ${missing:-any check}" ;;
      *) halt "checks of $checks_repo#$checks_pr are not passing (buckets: $buckets)" ;;
    esac
    pause "the checks of $checks_repo#$checks_pr"
  done
}

# newest_run FIELD [gh run list options]: print FIELD of the newest release.yml
# run, or nothing when there is none. A pull request closed without a merge
# leaves a skipped run on its branch.
newest_run() {
  field=$1
  shift
  ask run list -R "$REPO" --workflow release.yml --limit 10 "$@" \
    --json databaseId,status,conclusion --jq "map(select(.conclusion != \"skipped\")) | .[0].$field // empty"
}

# rerun_failed ID ATTEMPTS: rerun the failed jobs of a run unless it already had
# ATTEMPTS attempts. GitHub counts them, so the limit survives a restart of
# this script. Wait for the new attempt, so the next look does not read the old
# result.
rerun_failed() {
  attempt=$(ask run view "$1" -R "$REPO" --json attempt --jq .attempt) || unread "the attempts of run $1"
  [ "$attempt" -lt "$2" ] || halt "run $1 still fails after $attempt attempts"
  say "rerunning the failed jobs of run $1 (attempt $attempt)"
  ask run rerun "$1" -R "$REPO" --failed
  start_wait
  while
    latest=$(ask run view "$1" -R "$REPO" --json attempt --jq .attempt) || unread "the attempts of run $1"
    [ "$latest" = "$attempt" ]
  do
    pause "a new attempt of run $1"
  done
}

# failed_jobs ID JQ: print the result of JQ over the jobs that did not pass.
failed_jobs() {
  ask api "repos/$REPO/actions/runs/$1/jobs?per_page=100" --jq "
    def failed_steps: [.steps[] | select(.conclusion == \"failure\" or .conclusion == \"cancelled\") | .name];
    [.jobs[] | select(.conclusion != \"success\" and .conclusion != \"skipped\")] | $2"
}

# find_release_pr: set $number, $branch, $head and $version from the one open
# release pull request.
find_release_pr() {
  pr=$(ask pr list -R "$REPO" --state open --label release --json number,headRefName,headRefOid,author) \
    || unread 'the open release PR'
  [ "$(printf '%s' "$pr" | jq length)" = 1 ] || halt "expected exactly one open release PR (release run $run)"
  number=$(printf '%s' "$pr" | jq -r '.[0].number')
  branch=$(printf '%s' "$pr" | jq -r '.[0].headRefName')
  head=$(printf '%s' "$pr" | jq -r '.[0].headRefOid')
  [ "$(printf '%s' "$pr" | jq -r '.[0].author.login')" = app/github-actions ] \
    || halt "release PR #$number was not opened by the workflow bot"
  case $branch in
    release/v[0-9]*.[0-9]*.[0-9]*) version=${branch#release/v} ;;
    *) halt "release PR #$number has an unexpected branch: $branch" ;;
  esac
  check_bump
}

# A continued release keeps its version, so the argument must agree with it.
check_bump() {
  case $bump:$version in
    minor:*.0 | patch:*.*.[1-9]*) ;;
    *) halt "the unfinished release is v$version, which is not a $bump release" ;;
  esac
}

# pass_candidates: wait until every run that release.yml dispatched on the
# release branch passes, and rerun those that failed from a runner shortage. A
# complete measurement over the performance threshold is a warning, as it is in
# release.yml.
pass_candidates() {
  over_threshold=0
  # The candidate runs the workflows of this checkout; one made from another
  # main is never merged.
  collecting=$(awk -f scripts/collecting-steps.awk .github/workflows/*.yml | jq -Rsc 'split("\n")')
  start_wait
  while :; do
    # One query answers for every run. A newer run of a workflow replaces an
    # older one.
    unfinished=$(ask run list -R "$REPO" --branch "$branch" --event workflow_dispatch --limit 100 \
      --json databaseId,headSha,workflowName,status,conclusion --jq "
        map(select(.headSha == \"$head\")) | group_by(.workflowName) | map(max_by(.databaseId)) | .[]
        | select(.conclusion != \"success\" and .databaseId != $over_threshold)
        | \"\(.databaseId) \(.status) \(.workflowName)\"") \
      || unread "the candidate runs of $branch"
    [ -n "$unfinished" ] || return 0
    while read -r id status workflow; do
      [ "$status" = completed ] || continue
      if [ "$workflow" = 'Performance evidence' ] \
        && evidence=$(patiently env GITHUB_REPOSITORY="$REPO" sh .github/scripts/release-performance.sh "$head" 0); then
        say "warning: ${evidence##*::}"
        over_threshold=$id
        continue
      fi
      # A job that never got a runner ends cancelled with no steps, and the
      # jobs that count it fail in the one step that reads its result. Anything
      # else is a real failure.
      real=$(failed_jobs "$id" "
        def starved: .conclusion == \"cancelled\" and (.steps | length) == 0;
        def gate: failed_steps | length == 1 and . - $collecting == [];
        if any(.[]; starved) then map(select(starved or gate | not) | .name) | join(\", \")
        else \"no job was cancelled without a runner\" end") || unread "the jobs of run $id"
      [ -z "$real" ] || halt "candidate run $id did not fail from a runner shortage ($real)"
      rerun_failed "$id" 10
      start_wait
    done <<EOF
$unfinished
EOF
    pause "the candidate runs of $branch"
  done
}

# ---- 1. Where the release stands ----

main_sha=$(ask api "repos/$REPO/commits/main" --jq .sha) || unread 'the current main'
[ "$(git rev-parse HEAD)" = "$main_sha" ] || halt "this checkout is not at the current main ($main_sha); update it first"
current=$(jq -r .version plugins/agent-guard/.claude-plugin/plugin.json)

run=$(newest_run databaseId --event workflow_dispatch) || unread 'the newest release run'
run_status=$(newest_run status --event workflow_dispatch) || unread 'the state of the newest release run'
release_prs=$(ask pr list -R "$REPO" --state open --label release --json number --jq length) \
  || unread 'the open release PRs'
released=true
ask release view "v$current" -R "$REPO" >/dev/null || {
  grep -qx 'release not found' "$errors" || unread "the release v$current"
  released=false
}
tap_prs=$(ask pr list -R "$TAP" --state open --head "release/agent-guard-v$current" --json number --jq length) \
  || unread "the tap PR for v$current"
publish_status=$(newest_run status --event pull_request --branch "release/v$current") \
  || unread "the publish run of v$current"

stage=new
if [ "$release_prs" != 0 ]; then
  stage=candidate unfinished="a release PR is open"
elif [ "$run_status" != completed ] && [ -n "$run" ]; then
  stage=candidate unfinished="release run $run is still in progress"
elif [ "$released" = false ]; then
  stage=publish unfinished="v$current has no GitHub release"
elif [ "$tap_prs" != 0 ]; then
  stage=publish unfinished="the tap PR for v$current is still open"
elif [ "${publish_status:-completed}" != completed ]; then
  stage=publish unfinished="the publish run of v$current is still in progress"
fi

if [ "$stage" = new ]; then
  ci=$(ask run list -R "$REPO" --workflow ci.yml --branch main --event push --limit 1 \
    --json headSha,status,conclusion --jq '.[0] | "\(.headSha) \(.status) \(.conclusion)"') \
    || unread 'the main CI run'
  [ "$ci" = "$main_sha completed success" ] || halt "main CI is not green at $main_sha (got: $ci)"

  shasum -a 256 -c --strict native/hook-core/reviewed-cli.sha256 >/dev/null 2>&1 \
    || halt "native/hook-core/reviewed-cli.sha256 does not match plugins/agent-guard/bin"

  published=$(ask release list -R "$REPO" --exclude-drafts --exclude-pre-releases --limit 1 \
    --json publishedAt --jq '.[0].publishedAt // empty') || unread 'the newest stable release'
  [ "${published%%T*}" != "$(date -u +%Y-%m-%d)" ] || halt "a stable release was already published today ($published)"
  say "preflight passed at $main_sha"
else
  say "continuing the unfinished release: $unfinished"
fi
[ "$preflight_only" = false ] || exit 0

# ---- 2. Dispatch ----

if [ "$stage" = new ]; then
  before=$run
  ask workflow run release.yml -R "$REPO" --ref main -f "bump=$bump"
  n=0
  while [ "$run" = "$before" ]; do
    n=$((n + 1))
    [ "$n" -le 10 ] || halt "the dispatched release.yml run did not appear"
    sleep "$POLL"
    run=$(newest_run databaseId --event workflow_dispatch) || unread 'the dispatched release run'
  done
fi

if [ "$stage" != publish ]; then
  # ---- 3. Wait for the candidate ----

  say "release run: https://github.com/$REPO/actions/runs/$run"
  while wait_for_run "$run"; [ "$conclusion" != success ]; do
    # The verify job fails as soon as one candidate job is cancelled.
    failed=$(failed_jobs "$run" 'map("\(.name): \(failed_steps | join(", "))") | join("; ")') \
      || unread "the jobs of run $run"
    [ "$failed" = 'verify: Wait for candidate checks and measurement' ] \
      || halt "release run $run failed ($failed)"
    find_release_pr
    pass_candidates
    rerun_failed "$run" 3
  done

  # ---- 4. Release PR ----

  find_release_pr
  say "release PR #$number: v$version at $head"

  # Runs of a bot's pull request wait for approval before they start.
  held=$(ask api "repos/$REPO/actions/runs?head_sha=$head&status=action_required&per_page=100" \
    --jq ".workflow_runs[] | select(.name | IN(${REQUIRED_WORKFLOWS}[])) | .id") \
    || unread "the runs of PR #$number that wait for approval"
  for id in $held; do
    ask api -X POST "repos/$REPO/actions/runs/$id/approve" >/dev/null
    say "approved run $id"
  done

  required=$(ask api "repos/$REPO/branches/main" --jq '.protection.required_status_checks.contexts[]') \
    || unread 'the required checks of main'
  [ -n "$required" ] || halt "main has no required checks, so nothing proves PR #$number; restore them in the branch protection"
  wait_for_checks "$REPO" "$number" "$required" --required

  now=$(ask pr view "$number" -R "$REPO" --json headRefOid --jq .headRefOid) || unread "the head of PR #$number"
  [ "$now" = "$head" ] || halt "the head of PR #$number changed from $head"
  parent=$(ask api "repos/$REPO/commits/$head" --jq '.parents[0].sha') || unread "the parent of $head"
  main_sha=$(ask api "repos/$REPO/commits/main" --jq .sha) || unread 'the current main'
  [ "$parent" = "$main_sha" ] \
    || halt "main moved from $parent to $main_sha after PR #$number was made; close the PR, delete the branch $branch, update this checkout and run the same command for a new candidate"
  ask pr merge "$number" -R "$REPO" --squash --match-head-commit "$head" \
    || halt "could not merge PR #$number"
else
  version=$current branch=release/v$current
  check_bump
fi

# ---- 5. Publish and the Homebrew tap ----

# Merging the release PR starts a second release.yml run on its closing event.
n=0
while
  publish=$(newest_run databaseId --event pull_request --branch "$branch") || unread "the publish run of v$version"
  [ -z "$publish" ]
do
  n=$((n + 1))
  [ "$n" -le 10 ] || halt "the publish run of v$version did not start"
  sleep "$POLL"
done
say "publish run: https://github.com/$REPO/actions/runs/$publish"
wait_for_run "$publish"
[ "$conclusion" = success ] || halt "publish run $publish ended with: $conclusion"

tap=$(ask pr list -R "$TAP" --state open --head "release/agent-guard-v$version" --json number,headRefOid) \
  || unread "the tap PR for v$version"
[ "$(printf '%s' "$tap" | jq length)" = 1 ] || halt "expected exactly one open tap PR for v$version"
tap_number=$(printf '%s' "$tap" | jq -r '.[0].number')
tap_head=$(printf '%s' "$tap" | jq -r '.[0].headRefOid')
wait_for_checks "$TAP" "$tap_number" ''
ask pr merge "$tap_number" -R "$TAP" --squash --match-head-commit "$tap_head" \
  || halt "could not merge tap PR #$tap_number"

# ---- 6. Result ----

say "tag: v$version"
url=$(ask release view "v$version" -R "$REPO" --json url --jq .url) \
  || halt "v$version is published and the tap PR is merged, but the release URL could not be read"
say "release: $url"
say "publish run conclusion: $conclusion"
