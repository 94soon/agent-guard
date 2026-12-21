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

Suites that need other values (a failed or foreign run, a chosen commit) patch
these rows with jq. A response the real API cannot produce sits beside its
rules and carries -synthetic in its name.

Nothing here is secret: plugins/agent-guard/bin/agent-guard scan-path
tests/fixtures/github-api must stay clean.
README
