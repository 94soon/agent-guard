#!/bin/sh
# Which failed runs open an issue, extend it or change nothing, and when it
# closes (.github/scripts/report-failures.sh), from recorded GitHub answers.
# shellcheck disable=SC2016 # backticks are text of the reports
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
FIX="$ROOT/tests/fixtures/github-api/failure-reports"
CASE=$(mktemp -d)
trap 'rm -rf "$CASE"' 0
fail() { printf 'not ok - %s\n' "$1"; cat "$CASE/writes"; exit 1; }
export REPO=94soon/agent-guard ANSWERS="$CASE/answers" WRITES="$CASE/writes"

# gh answers each read from its file and keeps each write with its text.
mkdir -p "$CASE/bin" "$ANSWERS" "$CASE/main/.github/workflows"
cp "$FIX"/*.json "$ANSWERS/"
cat > "$CASE/bin/gh" <<'GH'
#!/bin/sh
if [ "$1 $2 $3 $4" != 'api --method GET --paginate' ]; then
  printf '> %s\n' "$*" >> "$WRITES"
  case "$*" in *' body=@text.md'*) cat text.md >> "$WRITES" ;; esac
  exit
fi
path=${5#"repos/$REPO/"}
case "$path $*" in
  actions/runs\ *status=failure*) file=reruns ;;
  actions/runs\ * | actions/workflows/release.yml/runs\ *) file=${9#event=} ;;
  # A 9 in front makes a recorded run newer (see newer below).
  actions/runs/*/attempts/9/jobs\ *) file=jobs-rerun ;;
  actions/runs/*/jobs\ *) path=${path#actions/runs/} path=${path%%/*} file=jobs-${path#9} ;;
  actions/runs/*) path=${path#actions/runs/}; exec jq ".[] | select(.id == ${path%%/*})" "$ANSWERS/all.json" ;;
  check-runs/*) path=${path#check-runs/} file=annotations-${path%%/*} ;;
  issues/*comments\ *) file=comments ;;
  issues\ *) file=issues ;;
  pulls\ *) file=pulls ;;
esac
cat "$ANSWERS/$file.json"
GH
chmod +x "$CASE/bin/gh"
while read -r file name; do
  { printf 'name: %s\non:\n' "$name"; case "$file" in release*) ;; *) echo '  schedule:' ;; esac; } \
    > "$CASE/main/.github/workflows/$file.yml"
done <<'FILES'
bash-parity Bash parity
gitleaks-helper Warm gitleaks helper
native-platforms Native platform artifacts
native-redaction Experimental native redactor
performance Performance evidence
release release
release-candidate release candidate
FILES

# github RUNS_FILTER [ISSUES [COMMENTS]]: what GitHub answers from now on. The
# newest of these runs started an hour ago, the others as long before it as
# they really did.
github() {
  jq "[.workflow_runs[] | $1]" "$FIX/runs.json" > "$CASE/runs.json"
  jq -n --slurpfile runs "$CASE/runs.json" --slurpfile all "$FIX/runs.json" '
    (now - 3600 - ([$runs[][].run_started_at | fromdate] | max // 0) | floor) as $shift
    | def recent: .run_started_at |= (fromdate + $shift | todate);
      {runs: ($runs[] | map(recent)), all: ($all[].workflow_runs | map(recent))}' > "$CASE/shifted.json"
  jq .all "$CASE/shifted.json" > "$ANSWERS/all.json"
  for event in push schedule workflow_dispatch pull_request; do
    jq --arg event "$event" '.runs | map(select(.event == $event)) | {total_count: length, workflow_runs: .}' \
      "$CASE/shifted.json" > "$ANSWERS/$event.json"
  done
  echo '{"total_count": 0, "workflow_runs": []}' > "$ANSWERS/reruns.json"
  # The pull request of each pull_request run is a merged release.
  jq '[.workflow_runs[] | {merged_at: "2026-12-27T19:31:59Z", labels: [{name: "release"}], head: {sha: .head_sha}}]' \
    "$ANSWERS/pull_request.json" > "$ANSWERS/pulls.json"
  printf '%s\n' "${2:-[]}" > "$ANSWERS/issues.json"
  printf '%s\n' "${3:-[]}" > "$ANSWERS/comments.json"
}
# report WRITES DESCRIPTION: runs the reporter and compares its writes.
call() { (cd "$CASE/main" && PATH="$CASE/bin:$PATH" bash "$ROOT/.github/scripts/report-failures.sh"); }
report() {
  : > "$WRITES"
  call || fail "$2: exit $?"
  [ "$(sed -n "s|^> api --method \([A-Z]*\) repos/$REPO/|\1 |p" "$WRITES")" = "$1" ] || fail "$2"
  printf 'ok - %s\n' "$2"
}
says() { grep -Fq -- "$1" "$WRITES" || fail "the text says: $1"; }
only() { printf 'select(.id | IN(%s))' "$1"; }
# later ID: this run started after all the others, as a rerun does.
later() { printf 'if .id == %s then .run_started_at = "2026-12-30T00:00:00Z" else . end' "$1"; }
# newer ID: and it is also a newer run, with 9 in front of its ID.
newer() { printf '%s | if .id == %s then .id = 9%s else . end' "$(later "$1")" "$1" "$1"; }
ran() { printf '<!-- agent-guard-ci-run:%s -->' "$1"; }
# written TEXT [TITLE [USER]]: an issue or a comment that is on GitHub.
written() {
  jq -nc --arg body "$1" --arg title "${2:-}" --arg user "${3:-github-actions[bot]}" \
    '[{id: 7, number: 1059, title: $title, body: $body, user: {login: $user}}]'
}
# job RUN NAME CONCLUSION: changes how a job of a recorded run ended.
job() {
  jq --arg name "$2" --arg end "$3" '.jobs |= map(if .name == $name then .conclusion = $end else . end | select(.conclusion != "gone"))' \
    "$FIX/jobs-$1.json" > "$ANSWERS/jobs-$1.json"
}
opens() { printf 'POST issues -f title=%s 검사 실패 -F body=@text.md --silent' "$1"; }
ADDS='POST issues/1059/comments -F body=@text.md --silent'
CLOSES="$ADDS
PATCH issues/1059 -f state=closed --silent"
NATIVE='Native platform artifacts 검사 실패'

# 1. One open issue gathers the failures of a check.
github "$(only 52175066645,52423929645)"
report "$(opens 'Warm gitleaks helper')" 'a failure of a scheduled run opens an issue'
says '`Warm gitleaks helper (macos-15)`: 러너를 받지 못했습니다'
says 'https://github.com/94soon/agent-guard/actions/runs/52423929645/attempts/1'
github "$(only 52177545115,52426323436)" "$(written "$(ran 52177545115/2)" "$NATIVE")"
report "$ADDS" 'the next failure goes to the open issue'
says "$(ran 52426323436/2)"
github "$(only 52426323436)" "$(written '' "$NATIVE")" "$(written "$(ran 52426323436/2)")"
report '' 'a failure is reported once'
github "$(only 52423929645)" '[]' "$(written "$(ran 52423929645/1)" '' somebody)"
report "$(opens 'Warm gitleaks helper')" 'the comment of somebody else hides no failure'
github "$(only 52177545115,52426323436)"
report "$(opens 'Native platform artifacts')" 'a new issue names every failure that is not over'
says "$(ran 52426323436/2)"
says "$(ran 52177545115/2)"

# 2. A newer run ends a failure only if it ran and passed what had failed.
helper=$(written "$(ran 52423929645/1)" 'Warm gitleaks helper 검사 실패')
passes="$(only 52175066645,52423929645) | $(newer 52175066645)"
github "$passes" "$helper"
report "$CLOSES" 'a scheduled pass of the failed jobs closes the issue'
says '다시 통과했습니다: https://github.com/94soon/agent-guard/actions/runs/52175066645/attempts/1'
github "$passes"
report '' 'a failure that is over opens no issue'
github "$(only 52175066645,52423929645) | if .id == 52175066645 then .id = 952175066645 else . end" "$helper"
report '' 'a pass of a newer run before the failed attempt leaves the issue open'
github "$(only 52175066645,52423929645) | $(later 52175066645)" "$helper"
report '' 'a rerun of an older run that passes leaves the issue open'
github "$(only 52423929645) | .run_attempt = 9 | .conclusion = \"success\"" "$helper"
jq '.jobs |= map(.conclusion = "success")' "$FIX/jobs-52423929645.json" > "$ANSWERS/jobs-rerun.json"
jq 'map(.run_started_at |= (fromdate - 3600 | todate))' "$ANSWERS/all.json" > "$CASE/all" && cp "$CASE/all" "$ANSWERS/all.json"
report "$CLOSES" 'a rerun of the failed run that passes closes the issue'
two="$(only 52051317940,52175066645,52423929645) | if .id == 52051317940 then .conclusion = \"failure\" else . end"
github "$two" "$(written "$(ran 52051317940/1)" 'Warm gitleaks helper 검사 실패')"
report "$ADDS" 'a new failure keeps the issue open after the first is over'
github "$two" "$helper" "$(written "$(ran 52051317940/1)")"
report '' 'a reported failure keeps the issue open after the first is over'
github "$passes | if .id == 952175066645 then .event = \"push\" else . end" "$helper"
report '' 'a push with jobs of the same name does not end a scheduled failure'
github "$passes | if .id == 952175066645 then .head_branch = \"work\" else . end" "$helper"
report '' 'a pass on another branch leaves the issue open'
github "$(only 52175066645) | $(newer 52175066645)" "$helper"
report "$CLOSES" 'an issue of a failure older than the list closes'
job 52175066645 'Warm gitleaks helper (macos-15)' skipped
report '' 'a scheduled run that skipped the failed job leaves the issue open'
job 52175066645 'Warm gitleaks helper (macos-15)' gone
report "$CLOSES" 'a scheduled run that does not know the failed job closes the issue'
cp "$FIX/jobs-52175066645.json" "$ANSWERS/"
# Two nights of Bash parity: the pushes that started later and passed skip the
# golden tables and run one part of the differential instead of eight.
for night in 51686944986,51713421669 52020629448,52020678943,52045922854,52051317949,52054871490; do
  github "$(only "$night")"
  report "$(opens 'Bash parity')" "a lighter push does not hide the failure of ${night%%,*}"
  says "$(ran "${night%%,*}/1")"
  github "$(only "$night")" "$(written "$(ran "${night%%,*}/1")" 'Bash parity 검사 실패')"
  report '' "a lighter push does not close the issue of ${night%%,*}"
done
github "$(only 0)" "$(written '' 'Deleted check 검사 실패')"
report "$CLOSES" 'an issue of a check that main has no more is closed'
says 'main에서 없어졌습니다'
# Without a schedule: any newer run on main or on the branch that failed.
candidate=$(written "$(ran 52179559540/1)" 'release candidate 검사 실패')
passes="$(only 52179559540,52130060890) | $(newer 52130060890) | if .id == 952130060890 then .conclusion = \"success\" else . end"
job 52130060890 'Release candidate (aarch64-apple-darwin)' success
github "$passes" "$candidate"
report "$CLOSES" 'a candidate that passes on the branch that failed closes the issue'
github "$passes | if .id == 952130060890 then .head_branch = \"other\" else . end" "$candidate"
report '' 'a candidate that passes on another branch leaves the issue open'
github "$passes" "$candidate"
echo '{"jobs":[{"id":1,"name":"Release candidate","conclusion":"success"}]}' > "$ANSWERS/jobs-52130060890.json"
report "$CLOSES" 'a run that skipped nothing and does not know the failed job closes the issue'
echo '{"jobs":[{"id":1,"name":"Release candidate","conclusion":"success"},{"id":2,"name":"other","conclusion":"skipped"}]}' \
  > "$ANSWERS/jobs-52130060890.json"
report '' 'a run that skipped a job proves no removal'

# 3. A failed run on another branch or of another repository changes no issue.
for start in workflow_dispatch push; do
  work="$(only 52127257364) | .head_branch = \"work\" | .event = \"$start\""
  github "$work"
  report '' "a failure on another branch ($start) opens no issue"
  github "$work" "$(written '' 'Performance evidence 검사 실패')"
  report '' "a failure on another branch ($start) adds nothing to an open issue"
done
publication=$(written "$(ran 50630139434/1)" 'release 검사 실패')
published="$(only 50630139434,52160225143) | $(later 52160225143)"
foreign='.head_repository.full_name = "stranger/agent-guard"'
github "$(only 50630139434) | $foreign"
report '' 'a failure of another repository opens no issue'
github "$published | if .id == 52160225143 then $foreign else . end" "$publication"
report '' 'a pass of another repository closes no issue'
for change in '.merged_at = null' '.labels = []'; do
  github "$(only 50630139434)"
  jq "map($change)" "$ANSWERS/pulls.json" > "$CASE/pulls" && cp "$CASE/pulls" "$ANSWERS/pulls.json"
  report '' "a pull request that releases nothing opens no issue ($change)"
  github "$published" "$publication"
  jq "map($change)" "$ANSWERS/pulls.json" > "$CASE/pulls" && cp "$CASE/pulls" "$ANSWERS/pulls.json"
  report '' "a pull request that releases nothing closes no issue ($change)"
done
github "$(only 52423929645) | .name = \"release\""
report "$(opens 'Warm gitleaks helper')" 'the file of a run decides its check, not the name in the run'

# 4. Pushes to main and releases of any branch count. A time limit is a
# failure although GitHub calls the run cancelled.
github "$(only 52423929645) | .event = \"push\""
report "$(opens 'Warm gitleaks helper')" 'a failure of a push to main opens an issue'
github "$(only 50630139434)"
report "$(opens release)" 'a failed publication opens an issue'
github "$published" "$publication"
report "$CLOSES" 'the next publication closes the issue'
dispatched="$published | if .id == 52160225143 then .event = \"workflow_dispatch\" | .head_branch = \"main\" else . end"
github "$dispatched" "$publication"
job 52160225143 publish skipped
report '' 'a release run that does not publish leaves the issue open'
# A recorded dry run on main, whose skipped step has the name it has now.
step=$(grep -B1 "^ *if: .*needs.plan.outputs.dry_run != 'true'" "$ROOT/.github/workflows/release.yml" | sed -n 's/^ *- name: //p')
jq --arg step "$step" '(.jobs[].steps[]? | select(.conclusion == "skipped")).name = $step' \
  "$FIX/jobs-48426690196.json" > "$ANSWERS/jobs-52160225143.json"
report '' 'a dry run leaves the issue of a failed publication open'
job 50630139434 verify failure
job 50630139434 publish skipped
report '' 'a dry run leaves the issue of a publication that failed before its last job open'
cp "$FIX/jobs-50630139434.json" "$ANSWERS/"
github "$dispatched | if .id == 50630139434 then .run_started_at = \"2026-12-29T00:00:00Z\" else . end"
report "$(opens release)" 'a dry run does not hide a failed publication'
cp "$FIX/jobs-52160225143.json" "$ANSWERS/"
github "$(only 52127257364)"
report "$(opens 'Performance evidence')" 'a failed check of a release branch opens an issue'
github "$(only 52127257364,52148569940)" "$(written "$(ran 52127257364/1)" 'Performance evidence 검사 실패')"
report '' 'a pass on a release branch does not end a failure of a scheduled check'
github "$(only 52179559540)"
report "$(opens 'release candidate')" 'a failed release candidate of a branch opens an issue'
github "$(only 52423929645)"
mv "$ANSWERS/schedule.json" "$ANSWERS/reruns.json"
echo '{"total_count": 0, "workflow_runs": []}' > "$ANSWERS/schedule.json"
report "$(opens 'Warm gitleaks helper')" 'a failed rerun of an older run opens an issue'
jq '.workflow_runs[].run_started_at |= (fromdate - 7 * 86400 | todate)' "$ANSWERS/reruns.json" > "$CASE/reruns" \
  && cp "$CASE/reruns" "$ANSWERS/reruns.json"
report '' 'a failure of more than seven days ago opens no issue'
github "$(only 51296178517)"
report "$(opens 'release candidate')" 'a run that hit its time limit opens an issue'
says ': 시간 제한을 넘겼습니다'
if grep -Fq '이유를 알려 주지 않습니다' "$WRITES"; then fail 'a time limit is a known reason'; fi
cp "$FIX/jobs-52130060890.json" "$ANSWERS/"
github "$(only 52130060890,52060517016,52051317940)"
report '' 'a run that was stopped by hand or replaced is no failure'
github "$(only 51296178517)"
echo '{"jobs":[]}' > "$ANSWERS/jobs-51296178517.json"
report '' 'a run that was replaced before its first job is no failure'
cp "$FIX/jobs-51296178517.json" "$ANSWERS/"
echo '[]' > "$ANSWERS/annotations-158490033895.json"
report "$(opens 'release candidate')" 'a run that was cancelled for no known reason is reported'
says '이유를 알려 주지 않습니다'

# 5. Text of a run is never run, and a read that fails is no clean result.
evil='x$(touch pwned)`touch pwned`;touch pwned'
quoted=$(jq -n --arg evil "$evil" '$evil')
printf 'name: %s\n' "$evil" > "$CASE/main/.github/workflows/evil.yml"
github "$(only 52179559540) | .name = $quoted | .head_branch = \"main\" | .path = \".github/workflows/evil.yml\""
report "$(opens "$evil")" 'the name of a check stays text'
github "$(only 52179559540) | .head_branch = $quoted"
report "$(opens 'release candidate')" 'the name of a branch stays text'
says "touch pwned ;touch pwned\`"
[ -z "$(find "$CASE" -name pwned)" ] || fail 'text of a run was executed'
jq '.total_count = 1001' "$ANSWERS/push.json" > "$CASE/push" && cp "$CASE/push" "$ANSWERS/push.json"
if call > /dev/null 2>&1; then fail 'a list that GitHub cuts off fails the job'; fi
rm "$ANSWERS/push.json"
if call > /dev/null 2>&1; then fail 'a failed read fails the job'; fi

# The workflow: one call at a time, no right beyond these, and the names that
# the script takes from the files are the names of the runs.
workflow="$ROOT/.github/workflows/failure-reports.yml"
[ "$(awk '/^concurrency:/ { on = 1; next } /^[^ ]/ { on = 0 } on' "$workflow")" = '  group: failure-reports
  cancel-in-progress: false' ] || fail 'two calls never run together'
[ "$(grep -E '^ +[a-z-]+: (read|write)$' "$workflow" | sed 's/^ *//' | sort -u)" = 'actions: read
contents: read
issues: write' ] || fail 'the token reads runs and writes issues only'
for file in "$ROOT"/.github/workflows/*.yml; do
  [ "$(grep -c '^name: [A-Za-z][A-Za-z ]*$' "$file")" -eq 1 ] || fail "${file##*/} has one plain name"
done
printf 'ok - the workflow runs alone and with the least rights\n'
