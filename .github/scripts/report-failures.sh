#!/usr/bin/env bash
# Reports failed runs of the last seven days (failure-reports.yml).
#
# - Runs on main, release and release candidate runs of any branch, and failures
#   of the checks that a release starts on its branch: one open issue per
#   workflow. It opens when the newest result is a failure, gets a comment for
#   each later failure and closes when the workflow passes again on main or is
#   gone from main.
# - Runs that somebody started on another branch: one comment per workflow on
#   the open pull request, whose own list shows only its pull_request runs.
#
# There is no list of workflows to keep: the names come from the checkout. A
# line in each report names its run and attempt, so the next call skips it.
# Text of a run (names, branches, annotations) only passes through jq.
set -euo pipefail
: "${REPO:?owner/name}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
grep -h '^name: ' .github/workflows/*.yml | jq -R 'ltrimstr("name: ")' > "$work/names.json"
cd "$work"
since=$(jq -nr 'now - 7 * 86400 | floor | todate')

get() { gh api --method GET --paginate "repos/$REPO/$1" -f per_page=100 "${@:2}"; }
comment() { gh api --method POST "repos/$REPO/issues/$1/comments" -F body=@text.md --silent; }
close() { comment "$1"; gh api --method PATCH "repos/$REPO/issues/$1" -f state=closed --silent; }

# Writes text.md about a run that failed. The file stays empty for a cancelled
# run that is no failure: replaced before its first job, replaced later or
# stopped by hand. A job that ran out of time also ends its run as cancelled.
# Of the annotations it tells only these two causes: other text stays in the run.
describe() {
  get "actions/runs/${1%/*}/attempts/${1#*/}/jobs" \
    | jq '.jobs[] | select(.conclusion | IN("success", "skipped", "neutral") | not) | {id, name}' > jobs.json
  for job in $(jq .id jobs.json); do
    get "check-runs/$job/annotations" | jq -s --argjson job "$job" '[.[][].message] as $notes | {id: $job,
      late: any($notes[]; contains("exceeded the maximum execution time")),
      lost: any($notes[]; contains("was not acquired by Runner")),
      stopped: any($notes[]; startswith("The run was canceled by") or startswith("Canceling since a higher priority"))}'
  done > notes.json
  jq -r --arg key "$1" --slurpfile jobs jobs.json --slurpfile notes notes.json '
    def code: "`" + gsub("[`\\s]+"; " ") + "`";
    any($notes[]; .late) as $late
    | .[] | select(.key == $key)
    | select(.conclusion != "cancelled" or $late or ($jobs != [] and all($notes[]; .stopped | not)))
    | "\(.name | code) 검사가 실패했습니다: [실행 \(.id), 시도 \(.attempt)](\(.url)), \(.event | code), \(.head_branch | code), \(.head_sha[:8] | code), \(.run_started_at)",
      "",
      if .conclusion == "cancelled" and ($late | not) then "GitHub는 취소라고만 적고 이유를 알려 주지 않습니다.", "" else empty end,
      ($jobs[] | .id as $id | ($notes[] | select(.id == $id)) as $note | "- \(.name | code)"
        + (if $note.lost then ": 러너를 받지 못했습니다" elif $note.late then ": 시간 제한을 넘겼습니다" else "" end)),
      "",
      "<!-- agent-guard-ci-run:\(.key) -->"' runs.json > text.md
}

# A pull_request run of release.yml is the publication after the merge.
{
  for event in push schedule workflow_dispatch; do
    get actions/runs -f event="$event" -f created=">=$since"
  done
  get actions/workflows/release.yml/runs -f event=pull_request -f created=">=$since"
} | jq -s 'map(.workflow_runs[] | select(.status == "completed")
    | select(.conclusion | IN("success", "failure", "timed_out", "startup_failure", "cancelled"))
    | (.path | IN(".github/workflows/release.yml", ".github/workflows/release-candidate.yml")) as $publishes
    | (.head_branch // "" | test("^(release/|v[0-9])")) as $released
    | select($publishes or ($released | not) or .conclusion != "success")
    | {id, name, conclusion, event, head_branch, head_sha, run_started_at, attempt: .run_attempt,
       key: "\(.id)/\(.run_attempt)", url: "\(.html_url)/attempts/\(.run_attempt)",
       branch: (if $publishes or $released then "main" else .head_branch end)})
  | sort_by(.run_started_at) | reverse' > runs.json
jq 'group_by([.branch, .name]) | map({branch: .[0].branch, name: .[0].name, runs: .})' runs.json > checks.json

get issues -f state=open | jq '.[] | select(.pull_request == null and .user.login == "github-actions[bot]")
  | {title, number}' > open.json
# Only a line of its own by the bot counts, so no text of a run hides a failure.
{ get issues -f state=all -f since="$since"; get issues/comments -f since="$since"; } \
  | jq '.[] | select(.user.login == "github-actions[bot]") | .body // "" | split("\n")[]
    | select(startswith("<!-- agent-guard-ci-run:")) | ltrimstr("<!-- agent-guard-ci-run:") | rtrimstr(" -->")' > reported.json

for i in $(jq --slurpfile names names.json 'to_entries[]
    | select(.value.branch == "main" and (.value.name | IN($names[]))).key' checks.json); do
  title="$(jq -r ".[$i].name" checks.json) 검사 실패"
  number=$(jq -rs --arg title "$title" 'map(select(.title == $title).number) | max // empty' open.json)
  # The runs since the last pass or the last reported failure, for an open
  # issue in their order. A new issue starts with the newest failure alone.
  jq --slurpfile reported reported.json --arg number "$number" ".[$i].runs"'
    | (map(.conclusion == "success" or (.key | IN($reported[]))) | index(true)) as $end
    | {passed: (if $end then .[$end] | select(.conclusion == "success").url else empty end) // null,
       keys: (.[:$end] | map(.key) | if $number == "" then . else reverse end)}' checks.json > check.json
  failed=
  for key in $(jq -r '.keys[]' check.json); do
    describe "$key"
    [ -s text.md ] || continue
    failed=1
    if [ -n "$number" ]; then
      comment "$number"
    else
      printf '\n%s\n' '이 검사의 다음 실패는 여기에 댓글로 붙습니다. main에서 다시 통과하면 이슈가 닫힙니다.' >> text.md
      gh api --method POST "repos/$REPO/issues" -f title="$title" -F body=@text.md --silent
      break
    fi
  done
  if [ -z "$failed" ] && [ -n "$number" ] && jq -e .passed check.json > /dev/null; then
    jq -r '"다시 통과했습니다: \(.passed)"' check.json > text.md
    close "$number"
  fi
done

for number in $(jq --slurpfile names names.json 'select(.title | endswith(" 검사 실패"))
    | select(.title | rtrimstr(" 검사 실패") | IN($names[]) | not).number' open.json); do
  echo '이 검사는 main에서 없어졌습니다. 다시 통과할 수 없어 이슈를 닫습니다.' > text.md
  close "$number"
done

get pulls -f state=open | jq '.[] | {branch: .head.ref, repo: .head.repo.full_name, number}' > pulls.json
for i in $(jq --arg repo "$REPO" --slurpfile pulls pulls.json 'to_entries[]
    | select(.value.branch | IN($pulls[] | select(.repo == $repo).branch)).key' checks.json); do
  number=$(jq --slurpfile pulls pulls.json ".[$i].branch"' as $branch | [$pulls[] | select(.branch == $branch).number] | max' checks.json)
  marker="<!-- agent-guard-ci-check:$(jq -r ".[$i].name" checks.json) -->"
  get "issues/$number/comments" | jq -s --arg marker "$marker" 'add // [] | map(select(.user.login == "github-actions[bot]"
    and (.body | split("\n") | index($marker)))) | last // {}' > comment.json
  for key in $(jq -r ".[$i].runs[].key" checks.json); do
    if jq -e --arg key "$key" '.body // "" | contains("agent-guard-ci-run:\($key) ")' comment.json > /dev/null; then break; fi
    if jq -e --arg key "$key" '.[] | select(.key == $key).conclusion == "success"' runs.json > /dev/null; then
      jq -e .id comment.json > /dev/null || break
      jq -r --arg key "$key" '.[] | select(.key == $key) | "이 브랜치에서 다시 통과했습니다: \(.url)", "", "<!-- agent-guard-ci-run:\(.key) -->"' runs.json > text.md
    else
      describe "$key"
    fi
    [ -s text.md ] || continue
    printf '%s\n' "$marker" >> text.md
    if id=$(jq -e .id comment.json); then
      gh api --method PATCH "repos/$REPO/issues/comments/$id" -F body=@text.md --silent
    else
      comment "$number"
    fi
    break
  done
done
