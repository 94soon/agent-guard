Recorded GitHub API responses

Recorded on 2026-12-23 by scripts/record-github-fixtures.sh from the
public repository 94soon/agent-guard. Re-record by hand; CI never calls the API.

actions-runs.json
  Command: gh api 'repos/94soon/agent-guard/actions/workflows/ci.yml/runs?branch=main&event=push&status=success&per_page=3' --jq <filter>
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
  Commands: gh api 'repos/94soon/agent-guard/actions/runs?head_sha=8e9b9e49fb4914b412ac7f31c7f560ac5459f656&event=pull_request&per_page=100'
  --jq <filter>; gh api --paginate 'repos/94soon/agent-guard/actions/runs/<id>/attempts/1/jobs?per_page=100'
  --jq <filter> for each run. Kept: run id, name, event, created_at, status; job name,
  status, conclusion, started_at, completed_at, and the number of steps.

failure-reports/runs.json, jobs-<run id>.json, annotations-<job id>.json
  Commands: gh api 'repos/94soon/agent-guard/actions/runs/<id>/attempts/1', '.../jobs?per_page=100' and
  'repos/94soon/agent-guard/check-runs/<job id>/annotations' --jq <filter> for runs that ended in each way
  tests/failure-reports.sh tells apart. A user's name in an annotation is replaced.

release/
  candidate-runs.json  gh run list --branch release/v3.22.5 --event workflow_dispatch
                       --json databaseId,headSha,workflowName,status,conclusion
  required-checks.json gh pr checks 977 --required --json name,workflow,bucket
  main-branch.json     gh api 'repos/94soon/agent-guard/branches/main' (the required check names)
  pr-runs.json         gh api 'repos/94soon/agent-guard/actions/runs?head_sha=<head>&event=pull_request'
                       (id, name, status, conclusion)
  jobs-<case>.json     gh api 'repos/94soon/agent-guard/actions/runs/<id>/attempts/1/jobs?per_page=100'
                       (job name, conclusion and steps cut to name, conclusion)
  performance/         run 51530069908, attempt 1, whose measurement was complete and over the
                       threshold: gh api 'repos/94soon/agent-guard/actions/runs/<id>/attempts/1' and '.../jobs',
                       and the files release-performance.sh reads of its artifacts (each
                       confirmation cut to its confirmed rows)

Suites that need other values (a failed or foreign run, a chosen commit) patch
these rows with jq. A response the real API cannot produce sits beside its
rules and carries -synthetic in its name.

Nothing here is secret: plugins/agent-guard/bin/agent-guard scan-path
tests/fixtures/github-api must stay clean.
