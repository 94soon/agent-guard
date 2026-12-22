#!/bin/sh
# Usage: pr-ci-time.sh fetch REPO SHA OUT
#        pr-ci-time.sh report JOBS SELF TARGET_SECONDS
#        pr-ci-time.sh measure REPO SHA OUT SELF TARGET_SECONDS TRIES PAUSE
# fetch writes, as JSON lines, the first-attempt jobs of the pull_request runs
# that the push of SHA started: the runs created within two minutes of the
# first one, so a later PR body edit, a closing event or a dispatch on the
# same commit (scripts/pr-dispatch.sh) is not counted.
# report leaves out the job named SELF and exits 3 with "pending N" while
# another job has not completed. Otherwise it prints the wall time from the
# first job start to the last job end, appends a table to GITHUB_STEP_SUMMARY
# when set, and warns past TARGET_SECONDS. A job that ended without running a
# step (cancelled or abandoned while it waited for a runner) keeps its
# creation time as its start, so it is left out of the window.
# measure repeats fetch and report up to TRIES times, PAUSE seconds apart,
# until no job is pending. It measures and never gates: every failure becomes
# a warning and it exits 0.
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
      jq -c '.jobs[] | {name, status, conclusion, started_at, completed_at, steps: (.steps | if type == "array" then length else . end)}' "$out.page" >> "$out.tmp"
    done
    mv "$out.tmp" "$out"
    exit 0 ;;
  measure)
    [ "$#" = 8 ] || { echo 'usage: pr-ci-time.sh measure REPO SHA OUT SELF TARGET_SECONDS TRIES PAUSE' >&2; exit 2; }
    try=0
    while [ "$try" -lt "$7" ]; do
      try=$((try + 1))
      if ! sh "$0" fetch "$2" "$3" "$4"; then
        echo '::warning::could not read the jobs of this commit; PR CI time not measured'
        exit 0
      fi
      status=0
      sh "$0" report "$4" "$5" "$6" || status=$?
      case $status in
        0) exit 0 ;;
        3) sleep "$8" ;;
        *) echo '::warning::could not time the jobs of this commit; PR CI time not measured'; exit 0 ;;
      esac
    done
    echo '::warning::jobs of this commit were still running at the last try; PR CI time not measured'
    exit 0 ;;
  report) [ "$#" = 4 ] || { echo 'usage: pr-ci-time.sh report JOBS SELF TARGET_SECONDS' >&2; exit 2; } ;;
  *) echo 'usage: pr-ci-time.sh fetch|report|measure ...' >&2; exit 2 ;;
esac
jobs=$2 self=$3 target=$4
case $target in '' | *[!0-9]*) echo "pr-ci-time: target is not a number of seconds: $target" >&2; exit 2 ;; esac
[ -r "$jobs" ] || { echo "pr-ci-time: cannot read $jobs" >&2; exit 2; }
# A skipped job never ran: its times say nothing about the wait. Nor does a
# job that ran no step.
report=$(jq -sr --arg self "$self" '
  map(select(.name != $self)) as $all
  | ($all | map(select(.status != "completed")) | length) as $pending
  | if $pending > 0 then "pending \($pending)"
    else ($all | map(select(.conclusion != "skipped" and .steps != 0
                            and .started_at != null and .completed_at != null))) as $ran
    | ($all | map(select(.conclusion != "skipped" and .steps == 0)) | length) as $unstarted
    | if ($ran | length) == 0 then "none"
      else ($ran | min_by(.started_at)) as $first
      | ($ran | max_by(.completed_at)) as $last
      | (($last.completed_at | fromdateiso8601) - ($first.started_at | fromdateiso8601)) as $wall
      | "wall \($wall) \($ran | length) \($unstarted)",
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
unstarted=$(printf '%s\n' "$report" | awk '$1 == "wall" { print $4 }')
first=$(printf '%s\n' "$report" | sed -n 's/^first //p')
last=$(printf '%s\n' "$report" | sed -n 's/^last //p')
{
  printf '### PR CI time\n\n%s seconds from the first job start to the last job end (%s jobs ran; target %s).\n\n' "$wall" "$count" "$target"
  printf 'Every job of the runs the push started counts, not only the required checks. Runner queue for never-started jobs excluded: %s cancelled or abandoned before their first step.\n\n' "$unstarted"
  printf -- '- First start: %s\n- Last end: %s\n\n' "$first" "$last"
  printf '| Seconds | Job (slowest ten) |\n| ---: | --- |\n'
  printf '%s\n' "$report" | sed -n 's/^job //p' | awk -F '\t' '{ printf "| %s | %s |\n", $1, $2 }'
  printf '\n'
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
if [ "$wall" -gt "$target" ]; then
  printf '::warning::PR CI took %s seconds, over the %s-second target\n' "$wall" "$target"
fi
