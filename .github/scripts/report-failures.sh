#!/usr/bin/env bash
# Reports failed runs of the last seven days (failure-reports.yml).
#
# Counted are the runs of this repository on main, the publication after the
# merge of a release, and what somebody starts for a release: the release and
# release candidate runs of any branch and the checks on a release branch. Any
# other run changes no issue. Each workflow file of main has one open issue,
# which gets a comment for each later failure.
#
# A failure is over when every job that failed passed in one newer run.
# - A rerun starts late on its old commit, so it ends only failures of its own
#   run and of runs before it.
# - A release dry run ends nothing. It passes the publish job too, but skips the
#   step that opens the tap PR.
# - The event can decide how much a job does under the same name, so for a
#   workflow with a schedule only a scheduled run counts, the fullest one.
# - Without a schedule a run on main counts, and one on the branch that failed:
#   a main push leaves out jobs that a release runs on its own branch.
# - A failed job that such a run does not know was renamed or removed, if the
#   run is a scheduled one or skipped nothing.
# The issue closes when all its failures are over, or when main has no such
# workflow.
#
# There is no list of workflows to keep: they come from the checkout. A line in
# each report names its run and attempt, so the next call skips it. Text of a
# run (names, branches, annotations) only passes through jq.
set -euo pipefail
: "${REPO:?owner/name}"
workflows=$PWD/.github/workflows
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
since=$(jq -nr 'now - 7 * 86400 | floor | todate')
month=$(jq -nr 'now - 30 * 86400 | floor | todate')

get() { gh api --method GET --paginate "repos/$REPO/$1" -f per_page=100 "${@:2}"; }
comment() { gh api --method POST "repos/$REPO/issues/$1/comments" -F body=@text.md --silent; }
close() { comment "$1"; gh api --method PATCH "repos/$REPO/issues/$1" -f state=closed --silent; }
# The runs that the bot named in issues or comments. Only a line of its own
# counts, so no text of a run hides a failure.
reported() {
  jq -r '.[] | select(.user.login == "github-actions[bot]") | .body // "" | split("\n")[]
    | select(startswith("<!-- agent-guard-ci-run:")) | ltrimstr("<!-- agent-guard-ci-run:") | rtrimstr(" -->")'
}
jobs() {
  mkdir -p "jobs/${1%/*}"
  [ -f "jobs/$1" ] || get "actions/runs/${1%/*}/attempts/${1#*/}/jobs" \
    | jq -s 'map(.jobs[] | {id, name, conclusion, failed: (.conclusion | IN("success", "skipped", "neutral") | not),
        dry: (.conclusion == "success" and any(.steps[]?; .name == "Open Homebrew tap PR" and .conclusion == "skipped"))})' > "jobs/$1"
}

# Writes text.md about a run that failed. The file stays empty for a cancelled
# run that is no failure: replaced before its first job, replaced later or
# stopped by hand. A job that ran out of time also ends its run as cancelled.
# Of the annotations it tells only these two causes: other text stays in the run.
describe() {
  jobs "$1"
  for job in $(jq '.[] | select(.failed).id' "jobs/$1"); do
    get "check-runs/$job/annotations" | jq -s --argjson job "$job" '[.[][].message] as $notes | {id: $job,
      late: any($notes[]; contains("exceeded the maximum execution time")),
      lost: any($notes[]; contains("was not acquired by Runner")),
      stopped: any($notes[]; startswith("The run was canceled by") or startswith("Canceling since a higher priority"))}'
  done > notes.json
  jq -r --arg key "$1" --slurpfile jobs "jobs/$1" --slurpfile notes notes.json '
    def code: "`" + gsub("[`\\s]+"; " ") + "`";
    any($notes[]; .late) as $late
    | .[] | select(.key == $key)
    | select(.conclusion != "cancelled" or $late or ($notes != [] and all($notes[]; .stopped | not)))
    | "\(.name | code) 검사가 실패했습니다: [실행 \(.id), 시도 \(.attempt)](\(.url)), \(.event | code), \(.head_branch | code), \(.head_sha[:8] | code), \(.run_started_at)",
      "",
      if .conclusion == "cancelled" and ($late | not) then "GitHub는 취소라고만 적고 이유를 알려 주지 않습니다.", "" else empty end,
      ($jobs[][] | select(.failed) | .id as $id | ($notes[] | select(.id == $id)) as $note | "- \(.name | code)"
        + (if $note.lost then ": 러너를 받지 못했습니다" elif $note.late then ": 시간 제한을 넘겼습니다" else "" end)),
      "",
      "<!-- agent-guard-ci-run:\(.key) -->"' check.json > text.md
}

run='{id, name, path, conclusion, event, head_branch, head_sha, run_started_at, attempt: .run_attempt,
  key: "\(.id)/\(.run_attempt)", url: "\(.html_url)/attempts/\(.run_attempt)"}'
# A run for a pull request takes the workflow file of its branch. Only that of
# a merged release publishes, by the same two marks that release.yml asks for.
get actions/workflows/release.yml/runs -f event=pull_request -f created=">=$since" > publications.json
for branch in $(jq -r '.workflow_runs[] | select(.conclusion != "skipped").head_branch' publications.json | sort -u); do
  get pulls -f state=closed -f head="${REPO%/*}:$branch" \
    | jq '.[] | select(.merged_at != null and any(.labels[]; .name == "release")).head.sha'
done > released.json
{
  jq --slurpfile released released.json \
    '.workflow_runs |= map(select(.head_sha | IN($released[])) | .head_branch = "main")' publications.json
  for event in push schedule workflow_dispatch; do
    get actions/runs -f event="$event" -f created=">=$since"
    # A rerun, possible for 30 days, keeps the date of the first attempt.
    get actions/runs -f event="$event" -f created=">=$month" -f status=failure
  done
} | jq -s --arg repo "$REPO" --arg since "$since" 'map(
    if .total_count > 1000 then error("GitHub lists only 1000 of \(.total_count) runs") else .workflow_runs[] end
    | select(.head_repository.full_name == $repo and .status == "completed" and .run_started_at >= $since)
    | select(.conclusion | IN("success", "failure", "timed_out", "startup_failure", "cancelled"))
    | select(.head_branch == "main" or (.event == "workflow_dispatch" and ((.path | IN(".github/workflows/release.yml", ".github/workflows/release-candidate.yml"))
          or (.head_branch // "" | test("^(release/|v[0-9])")))))
    | '"$run)" > runs.json

get issues -f state=open | jq -s 'add | map(select(.pull_request == null and .user.login == "github-actions[bot]"))' > open.json
{ get issues -f state=all -f since="$since"; get issues/comments -f since="$since"; } | reported > reported.txt

for file in "$workflows"/*.yml; do
  title="$(sed -n 's/^name: //p' "$file") 검사 실패"
  printf '%s\n' "$title" >> titles.txt
  event=
  if grep -q '^  schedule:' "$file"; then event=schedule; fi
  number=$(jq -r --arg title "$title" 'map(select(.title == $title).number) | max // empty' open.json)

  # The failures that the open issue names count at any age.
  if [ -n "$number" ]; then
    { jq --arg title "$title" 'map(select(.title == $title))' open.json; get "issues/$number/comments"; } | reported
  fi | sort -u > named.txt
  while read -r key; do
    get "actions/runs/${key%/*}/attempts/${key#*/}" | jq "$run"
  done < named.txt > named.json
  jq --arg path ".github/workflows/${file##*/}" --slurpfile named named.json 'map(select(.path == $path)) + $named
    | unique_by(.key) | sort_by(.run_started_at) | reverse' runs.json > check.json

  # left.txt: the failures that are not over, the newest first.
  : > left.txt
  over=
  for key in $(jq -r '.[] | select(.conclusion != "success").key' check.json); do
    if [ -z "$number" ] && grep -qxF "$key" reported.txt; then continue; fi
    done=
    for pass in $(jq -r --arg key "$key" --arg event "$event" '(.[] | select(.key == $key)) as $failed
        | .[] | select(.conclusion == "success" and .id >= $failed.id and .run_started_at > $failed.run_started_at)
        | select(if $event == "" then .head_branch | IN("main", $failed.head_branch) else .event == $event end).key' check.json); do
      jobs "$key"
      jobs "$pass"
      done=$(jq -r --arg event "$event" --slurpfile passed "jobs/$pass" '($passed[0] | map({key: .name, value: .conclusion}) | from_entries) as $now
        | ($event == "schedule" or all($now[]; . != "skipped")) as $full
        | if any($passed[0][]; .dry) then "" elif all(.[] | select(.failed); $now[.name] == "success" or ($full and $now[.name] == null)) then "yes" else "" end' "jobs/$key")
      if [ -n "$done" ]; then
        over=${over:-$pass}
        break
      fi
    done
    if [ -z "$done" ]; then echo "$key" >> left.txt; fi
  done

  { grep -vxFf reported.txt left.txt || true; } > new.txt
  if [ -n "$number" ]; then
    if [ "$(wc -l < left.txt)" -gt "$(wc -l < new.txt)" ]; then over=; fi
    for key in $(jq -Rrs 'split("\n") | reverse[] | select(. != "")' new.txt); do
      describe "$key"
      [ -s text.md ] || continue
      comment "$number"
      over=
    done
    if [ -n "$over" ]; then
      jq -r --arg key "$over" '.[] | select(.key == $key) | "실패했던 job이 모두 다시 통과했습니다: \(.url)"' check.json > text.md
      close "$number"
    fi
    continue
  fi
  for key in $(<new.txt); do
    describe "$key"
    [ -s text.md ] || continue
    jq -r --arg key "$key" --rawfile new new.txt 'map(select((.key | IN($new | split("\n")[])) and .key != $key and .conclusion != "cancelled"))
      | if . == [] then empty else "", "그 전에 실패했고 아직 다시 통과하지 않은 실행:", "", (.[] | "- \(.url)"), "", (.[] | "<!-- agent-guard-ci-run:\(.key) -->") end' check.json >> text.md
    printf '\n%s\n' '이 검사의 다음 실패는 여기에 댓글로 붙습니다. 실패한 job이 새 실행 하나에서 모두 통과하면 이슈가 닫힙니다. 정기 실행이 있는 검사는 정기 실행만 셉니다.' >> text.md
    gh api --method POST "repos/$REPO/issues" -f title="$title" -F body=@text.md --silent
    break
  done
done

for number in $(jq --rawfile titles titles.txt '.[] | select(.title | endswith(" 검사 실패"))
    | select(.title | IN($titles | split("\n")[]) | not).number' open.json); do
  echo '이 검사는 main에서 없어졌습니다. 다시 통과할 수 없어 이슈를 닫습니다.' > text.md
  close "$number"
done
