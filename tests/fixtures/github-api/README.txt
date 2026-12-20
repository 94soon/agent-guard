Recorded GitHub API responses

Recorded on 2026-12-20 by scripts/record-github-fixtures.sh from the
public repository 94soon/agent-guard. Re-record by hand; CI never calls the API.

actions-runs.json
  Command: gh api 'repos/94soon/agent-guard/actions/workflows/ci.yml/runs?per_page=3' --jq <filter>
  Kept per run: id name head_sha head_branch event status conclusion
  run_attempt html_url head_repository.full_name; and total_count.
  Removed: every other field (actor, repository, pull_requests, API URLs,
  timestamps, check suite ids).

Suites that need other values (a failed or foreign run, a chosen commit) patch
these rows with jq. A response the real API cannot produce sits beside its
rules and carries -synthetic in its name.

Nothing here is secret: plugins/agent-guard/bin/agent-guard scan-path
tests/fixtures/github-api must stay clean.
