#!/bin/sh
# Re-record tests/fixtures/github-api/ from the public GitHub API. A person
# runs this by hand (it needs network access and an authenticated gh); no
# workflow calls it. Only public data of $REPO is stored, trimmed to the
# fields the tests read, and the date and commands go to README.txt.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
REPO=94soon/agent-guard
OUT="$ROOT/tests/fixtures/github-api"
mkdir -p "$OUT"

# The tests read these fields of a workflow run; everything else is dropped.
gh api "repos/$REPO/actions/workflows/ci.yml/runs?branch=main&event=push&status=success&per_page=3" --jq '{
  total_count,
  workflow_runs: [.workflow_runs[] | {id, name, head_sha, head_branch, event, status,
    conclusion, run_attempt, html_url, head_repository: {full_name: .head_repository.full_name}}]
}' | jq . >"$OUT/actions-runs.json"

# A dispatched run that failed, for tests/pr-dispatch.sh.
gh run list -R "$REPO" --workflow native-platforms.yml --event workflow_dispatch --status failure \
  --limit 1 --json databaseId,conclusion,url >"$OUT/dispatch-runs.json"
gh run view -R "$REPO" "$(jq '.[0].databaseId' "$OUT/dispatch-runs.json")" --json conclusion,url,jobs \
  | jq '.jobs |= map({name, conclusion, url})' >"$OUT/dispatch-run-view.json"

# The pull_request runs and first-attempt jobs of one merged PR's head, for
# tests/pr-ci-time.sh, which runs the run block of pr-ci-time.yml against them
# (its assertions name this commit's times).
PR_CI_SHA=8e9b9e49fb4914b412ac7f31c7f560ac5459f656
mkdir -p "$OUT/pr-ci-time"
gh api "repos/$REPO/actions/runs?head_sha=$PR_CI_SHA&event=pull_request&per_page=100" \
  --jq '{workflow_runs: [.workflow_runs[] | {id, name, event, created_at, status}]}' >"$OUT/pr-ci-time/runs.json"
for id in $(jq -r '.workflow_runs[].id' "$OUT/pr-ci-time/runs.json"); do
  gh api --paginate "repos/$REPO/actions/runs/$id/attempts/1/jobs?per_page=100" \
    --jq '.jobs[] | {name, status, conclusion, started_at, completed_at, steps: (.steps | length)}' | jq -sc '{jobs: .}' >"$OUT/pr-ci-time/jobs-$id.json"
done

# A release whose macOS jobs got no runner, for tests/release-script.sh.
RELEASE_BRANCH=release/v3.22.5 RELEASE_PR=977 RELEASE_RUN=51226824882
mkdir -p "$OUT/release"
gh run list -R "$REPO" --branch "$RELEASE_BRANCH" --event workflow_dispatch --limit 100 \
  --json databaseId,headSha,workflowName,status,conclusion | jq . >"$OUT/release/candidate-runs.json"
gh pr checks "$RELEASE_PR" -R "$REPO" --required --json name,workflow,bucket | jq . >"$OUT/release/required-checks.json"
gh api "repos/$REPO/branches/main" --jq '{protection: {required_status_checks: {contexts: .protection.required_status_checks.contexts}}}' \
  | jq . >"$OUT/release/main-branch.json"
gh api "repos/$REPO/actions/runs?head_sha=$(jq -r '.[0].headSha' "$OUT/release/candidate-runs.json")&event=pull_request&per_page=100" \
  --jq '{workflow_runs: [.workflow_runs[] | {id, name, status, conclusion}]}' | jq . >"$OUT/release/pr-runs.json"
# One failed attempt per gate step, a failure with no missing runner, and the
# release run.
while read -r name id; do
  gh api "repos/$REPO/actions/runs/$id/attempts/1/jobs?per_page=100" \
    --jq '{jobs: [.jobs[] | {name, conclusion, steps: [.steps[] | {name, conclusion}]}]}' >"$OUT/release/jobs-$name.json"
done <<RUNS
shards 51227529072
native-platforms 51121418068
scope-gate 51121351952
native-hook-core 51409473185
real-failure 50994461457
release $RELEASE_RUN
RUNS

cat >"$OUT/README.txt" <<README
Recorded GitHub API responses

Recorded on $(date -u +%Y-%m-%d) by scripts/record-github-fixtures.sh from the
public repository $REPO. Re-record by hand; CI never calls the API.

actions-runs.json
  Command: gh api 'repos/$REPO/actions/workflows/ci.yml/runs?branch=main&event=push&status=success&per_page=3' --jq <filter>
  Every row is a successful push run on main; suites patch the row they need.
  Kept per run: id name head_sha head_branch event status conclusion
  run_attempt html_url head_repository.full_name; and total_count.
  Removed: every other field (actor, repository, pull_requests, API URLs,
  timestamps, check suite ids).

dispatch-runs.json, dispatch-run-view.json
  Commands: gh run list --workflow native-platforms.yml --event workflow_dispatch
  --status failure --limit 1 --json databaseId,conclusion,url; gh run view <id>
  --json conclusion,url,jobs (jobs cut to name, conclusion, url).

pr-ci-time/runs.json, pr-ci-time/jobs-<run id>.json
  Commands: gh api 'repos/$REPO/actions/runs?head_sha=$PR_CI_SHA&event=pull_request&per_page=100'
  --jq <filter>; gh api --paginate 'repos/$REPO/actions/runs/<id>/attempts/1/jobs?per_page=100'
  --jq <filter> for each run. Kept: run id, name, event, created_at, status; job name,
  status, conclusion, started_at, completed_at, and the number of steps.

release/
  candidate-runs.json  gh run list --branch $RELEASE_BRANCH --event workflow_dispatch
                       --json databaseId,headSha,workflowName,status,conclusion
  required-checks.json gh pr checks $RELEASE_PR --required --json name,workflow,bucket
  main-branch.json     gh api 'repos/$REPO/branches/main' (the required check names)
  pr-runs.json         gh api 'repos/$REPO/actions/runs?head_sha=<head>&event=pull_request'
                       (id, name, status, conclusion)
  jobs-<case>.json     gh api 'repos/$REPO/actions/runs/<id>/attempts/1/jobs?per_page=100'
                       (job name, conclusion and steps cut to name, conclusion)

Suites that need other values (a failed or foreign run, a chosen commit) patch
these rows with jq. A response the real API cannot produce sits beside its
rules and carries -synthetic in its name.

Nothing here is secret: plugins/agent-guard/bin/agent-guard scan-path
tests/fixtures/github-api must stay clean.
README
