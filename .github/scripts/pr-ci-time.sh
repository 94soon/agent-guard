#!/bin/sh
# Usage: pr-ci-time.sh fetch REPO SHA OUT [DONE_RUN_ID]
#        pr-ci-time.sh report JOBS TARGET_SECONDS
#        pr-ci-time.sh measure REPO SHA OUT TARGET_SECONDS [DONE_RUN_ID]
# DONE_RUN_ID is the run whose completion started this one: it counts as
# completed even while the API still lists it as running.
# fetch writes, as JSON lines, the first-attempt jobs of the pull_request runs
# that the push of SHA started: the runs created within two minutes of the
# first one, so a later PR body edit, a closing event or a dispatch on the
# same commit (scripts/pr-dispatch.sh) is not counted. A run that has not
# completed adds a line of its own, so a run with no jobs listed yet still
# counts as running. Each gh call ends after PR_CI_TIME_GH_SECONDS (60).
# report exits 3 with "pending N" while a run or job has not completed.
# Otherwise it prints the wall time from the first job start to the last job
# end, appends a table to GITHUB_STEP_SUMMARY when set, and warns past
# TARGET_SECONDS. A job that ended without running a step (cancelled or
# abandoned while it waited for a runner) keeps its creation time as its
# start, so it is left out of the window.
# measure runs fetch and report once. It measures and never gates: while
# something is running it ends quietly (the last workflow to finish reports),
# and any failure becomes a warning; it exits 0.
set -eu
gh_limited() {
  # gh ignores SIGALRM (the Go runtime), so a forked child gets SIGTERM when
  # the alarm fires: a gh call that hangs is ended and fails the fetch.
  perl -e '$t = shift; defined($p = fork) or exit 126;
    if (!$p) { exec @ARGV or exit 127 }
    $SIG{ALRM} = sub { kill TERM => $p }; alarm $t; waitpid $p, 0;
    exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' "${PR_CI_TIME_GH_SECONDS:-60}" gh "$@"
}
case ${1-} in
  fetch)
    [ "$#" = 4 ] || [ "$#" = 5 ] || { echo 'usage: pr-ci-time.sh fetch REPO SHA OUT [DONE_RUN_ID]' >&2; exit 2; }
    repo=$2 sha=$3 out=$4 done_run=${5-}
    trap 'rm -f "$out.runs" "$out.page" "$out.tmp"' 0
    gh_limited api "repos/$repo/actions/runs?head_sha=$sha&event=pull_request&per_page=100" > "$out.runs"
    jq -c '
      .workflow_runs
      | (map(.created_at | fromdateiso8601) | min) as $first
      | .[] | select((.created_at | fromdateiso8601) - $first <= 120)' "$out.runs" > "$out.page"
    [ -s "$out.page" ] || { echo "pr-ci-time: no pull_request run for $sha" >&2; exit 2; }
    # The run whose completion started this one has ended, whatever the API
    # still says.
    jq -c --arg done "$done_run" 'select(.status != "completed" and (.id | tostring) != $done) | {name: ("workflow run " + .name), status, conclusion: null, started_at: null, completed_at: null, steps: null}' "$out.page" > "$out.tmp"
    ids=$(jq -r '.id' "$out.page")
    for id in $ids; do
      # A file, not a pipe: a failed gh call must fail the fetch.
      gh_limited api --paginate "repos/$repo/actions/runs/$id/attempts/1/jobs?per_page=100" > "$out.page"
      jq -c '.jobs[] | {name, status, conclusion, started_at, completed_at, steps: (.steps | if type == "array" then length else . end)}' "$out.page" >> "$out.tmp"
    done
    mv "$out.tmp" "$out"
    exit 0 ;;
  measure)
    [ "$#" = 5 ] || [ "$#" = 6 ] || { echo 'usage: pr-ci-time.sh measure REPO SHA OUT TARGET_SECONDS [DONE_RUN_ID]' >&2; exit 2; }
    if ! sh "$0" fetch "$2" "$3" "$4" "${6-}"; then
      echo '::warning::could not read the jobs of this commit; PR CI time not measured'
      exit 0
    fi
    status=0
    sh "$0" report "$4" "$5" || status=$?
    case $status in
      0) ;;
      3) echo 'pr-ci-time: the last workflow of this commit to finish reports' ;;
      *) echo '::warning::could not time the jobs of this commit; PR CI time not measured' ;;
    esac
    exit 0 ;;
  report) [ "$#" = 3 ] || { echo 'usage: pr-ci-time.sh report JOBS TARGET_SECONDS' >&2; exit 2; } ;;
  *) echo 'usage: pr-ci-time.sh fetch|report|measure ...' >&2; exit 2 ;;
esac
jobs=$2 target=$3
case $target in '' | *[!0-9]*) echo "pr-ci-time: target is not a number of seconds: $target" >&2; exit 2 ;; esac
[ -r "$jobs" ] || { echo "pr-ci-time: cannot read $jobs" >&2; exit 2; }
# A skipped job never ran: its times say nothing about the wait. Nor does a
# job that ran no step.
# A fork's pull request names its jobs and workflows: a control character,
# a newline above all, could start a workflow command line, so each becomes a
# space.
report=$(jq -sr '
  map(.name |= (tostring | gsub("[[:cntrl:]]"; " ")))
  | (map(select(.status != "completed")) | length) as $pending
  | if $pending > 0 then "pending \($pending)"
    else map(select(.conclusion != "skipped" and .steps != 0
                    and .started_at != null and .completed_at != null)) as $ran
    | (map(select(.conclusion != "skipped" and .steps == 0)) | length) as $unstarted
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
