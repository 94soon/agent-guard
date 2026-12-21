#!/bin/sh
# Usage: pr-ci-time.sh fetch REPO SHA OUT
#        pr-ci-time.sh report JOBS SELF TARGET_SECONDS
# fetch writes, as JSON lines, the first-attempt jobs of the pull_request runs
# that the push of SHA started: the runs created within two minutes of the
# first one, so a later PR body edit, a closing event or a dispatch on the
# same commit (scripts/pr-dispatch.sh) is not counted.
# report leaves out the job named SELF and exits 3 with "pending N" while
# another job has not completed. Otherwise it prints the wall time from the
# first job start to the last job end, appends a table to GITHUB_STEP_SUMMARY
# when set, and warns past TARGET_SECONDS.
set -eu
case ${1-} in
  fetch)
    [ "$#" = 4 ] || { echo 'usage: pr-ci-time.sh fetch REPO SHA OUT' >&2; exit 2; }
    repo=$2 sha=$3 out=$4
    trap 'rm -f "$out.runs" "$out.page" "$out.tmp"' 0
    gh api "repos/$repo/actions/runs?head_sha=$sha&event=pull_request&per_page=100" > "$out.runs"
    ids=$(jq -r '
      .workflow_runs
      | (map(.created_at | fromdateiso8601) | min) as $first
      | .[] | select((.created_at | fromdateiso8601) - $first <= 120) | .id' "$out.runs")
    [ -n "$ids" ] || { echo "pr-ci-time: no pull_request run for $sha" >&2; exit 2; }
    : > "$out.tmp"
    for id in $ids; do
      # A file, not a pipe: a failed gh call must fail the fetch.
      gh api --paginate "repos/$repo/actions/runs/$id/attempts/1/jobs?per_page=100" > "$out.page"
      jq -c '.jobs[] | {name, status, conclusion, started_at, completed_at}' "$out.page" >> "$out.tmp"
    done
    mv "$out.tmp" "$out"
    exit 0 ;;
  report) [ "$#" = 4 ] || { echo 'usage: pr-ci-time.sh report JOBS SELF TARGET_SECONDS' >&2; exit 2; } ;;
  *) echo 'usage: pr-ci-time.sh fetch|report ...' >&2; exit 2 ;;
esac
jobs=$2 self=$3 target=$4
case $target in '' | *[!0-9]*) echo "pr-ci-time: target is not a number of seconds: $target" >&2; exit 2 ;; esac
# A skipped job never ran: its times say nothing about the wait.
report=$(jq -sr --arg self "$self" '
  map(select(.name != $self)) as $all
  | ($all | map(select(.status != "completed")) | length) as $pending
  | if $pending > 0 then "pending \($pending)"
    else ($all | map(select(.conclusion != "skipped" and .started_at != null and .completed_at != null))) as $ran
    | if ($ran | length) == 0 then "none"
      else ($ran | min_by(.started_at)) as $first
      | ($ran | max_by(.completed_at)) as $last
      | (($last.completed_at | fromdateiso8601) - ($first.started_at | fromdateiso8601)) as $wall
      | "wall \($wall) \($ran | length)",
        "first \($first.started_at) \($first.name)",
        "last \($last.completed_at) \($last.name)",
        ($ran | map(.seconds = ((.completed_at | fromdateiso8601) - (.started_at | fromdateiso8601)))
          | sort_by(-.seconds, .name) | .[:10][] | "job \(.seconds)\t\(.name)")
      end
    end' "$jobs")
case $report in
  pending\ *) printf '%s\n' "$report"; exit 3 ;;
  none) echo 'pr-ci-time: no job of this commit ran' >&2; exit 2 ;;
esac
wall=$(printf '%s\n' "$report" | awk '$1 == "wall" { print $2 }')
count=$(printf '%s\n' "$report" | awk '$1 == "wall" { print $3 }')
first=$(printf '%s\n' "$report" | sed -n 's/^first //p')
last=$(printf '%s\n' "$report" | sed -n 's/^last //p')
{
  printf '### PR CI time\n\n%s seconds from the first job start to the last job end (%s jobs ran; target %s).\n\n' "$wall" "$count" "$target"
  printf -- '- First start: %s\n- Last end: %s\n\n' "$first" "$last"
  printf '| Seconds | Job (slowest ten) |\n| ---: | --- |\n'
  printf '%s\n' "$report" | sed -n 's/^job //p' | awk -F '\t' '{ printf "| %s | %s |\n", $1, $2 }'
  printf '\n'
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
if [ "$wall" -gt "$target" ]; then
  printf '::warning::PR CI took %s seconds, over the %s-second target\n' "$wall" "$target"
fi
