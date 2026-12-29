#!/bin/sh
# Which failed runs become an issue, a comment or nothing, and when an issue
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
case "$path" in
  actions/runs) file=${9#event=} ;;
  actions/runs/*/jobs) path=${path#actions/runs/} file=jobs-${path%%/*} ;;
  actions/workflows/release.yml/runs) file=${9#event=} ;;
  check-runs/*) path=${path#check-runs/} file=annotations-${path%%/*} ;;
  issues/*comments) file=comments ;;
  issues | pulls) file=$path ;;
esac
cat "$ANSWERS/$file.json"
GH
chmod +x "$CASE/bin/gh"
for name in 'Warm gitleaks helper' 'Native platform artifacts' 'Performance evidence' \
  'Experimental native redactor' 'release' 'release candidate'; do
  printf 'name: %s\non: push\n' "$name" > "$CASE/main/.github/workflows/$name.yml"
done

# github RUNS_FILTER [ISSUES [COMMENTS]]: what GitHub answers from now on.
github() {
  for event in push schedule workflow_dispatch pull_request; do
    jq --arg event "$event" "{workflow_runs: [.workflow_runs[] | $1 | select(.event == \$event)]}" "$FIX/runs.json" > "$ANSWERS/$event.json"
  done
  printf '%s\n' "${2:-[]}" > "$ANSWERS/issues.json"
  printf '%s\n' "${3:-[]}" > "$ANSWERS/comments.json"
  echo '[{"number":1053,"head":{"ref":"work","repo":{"full_name":"94soon/agent-guard"}}}]' > "$ANSWERS/pulls.json"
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
# written TEXT [TITLE [USER]]: an issue or a comment that is on GitHub.
written() {
  jq -nc --arg body "$1" --arg title "${2:-}" --arg user "${3:-github-actions[bot]}" \
    '[{id: 7, number: 1059, title: $title, body: $body, user: {login: $user}}]'
}
opens() { printf 'POST issues -f title=%s 검사 실패 -F body=@text.md --silent' "$1"; }
ADDS='POST issues/1059/comments -F body=@text.md --silent'
CLOSES="$ADDS
PATCH issues/1059 -f state=closed --silent"
TELLS='POST issues/1053/comments -F body=@text.md --silent'
HELPER='Warm gitleaks helper 검사 실패'
NATIVE='Native platform artifacts 검사 실패'

# 1. One open issue gathers the failures of a check.
github "$(only 52175066645,52423929645)"
report "$(opens 'Warm gitleaks helper')" 'a failure of a scheduled run opens an issue'
says '`Warm gitleaks helper (macos-15)`: 러너를 받지 못했습니다'
says 'https://github.com/94soon/agent-guard/actions/runs/52423929645/attempts/1'
github "$(only 52177545115,52426323436)" "$(written '<!-- agent-guard-ci-run:52177545115/2 -->' "$NATIVE")"
report "$ADDS" 'the next failure goes to the open issue'
says '<!-- agent-guard-ci-run:52426323436/2 -->'
github "$(only 52426323436)" "$(written '' "$NATIVE")" "$(written '<!-- agent-guard-ci-run:52426323436/2 -->')"
report '' 'a failure is reported once'
github "$(only 52423929645)" '[]' "$(written '<!-- agent-guard-ci-run:52423929645/1 -->' '' somebody)"
report "$(opens 'Warm gitleaks helper')" 'the comment of somebody else hides no failure'
github "$(only 52177545115,52426323436)"
report "$(opens 'Native platform artifacts')" 'a new issue starts with the newest failure alone'
says '<!-- agent-guard-ci-run:52426323436/2 -->'

# 2. An issue closes when its check passes again, or is gone from main.
passes="$(only 52423929645) | .conclusion = \"success\""
github "$passes" "$(written '' "$HELPER")"
report "$CLOSES" 'a pass on main closes the issue'
says '다시 통과했습니다: https://github.com/94soon/agent-guard/actions/runs/52423929645/attempts/1'
github "$(only 52175066645,52423929645)" "$(written '' "$HELPER")"
report "$ADDS" 'a failure after the pass keeps the issue open'
github "$passes | .head_branch = \"work\"" "$(written '' "$HELPER")"
report '' 'a pass on another branch leaves the issue open'
github "$(only 0)" "$(written '' 'Deleted check 검사 실패')"
report "$CLOSES" 'an issue of a check that main has no more is closed'
says 'main에서 없어졌습니다'

# 3. A run that somebody started for a pull request is told there, once.
work='.head_branch = "work"'
github "$(only 52127257364) | $work"
report "$TELLS" 'a failure on the branch of a pull request opens no issue'
says '`Packaged performance evidence`'
told='<!-- agent-guard-ci-run:52127257364/1 -->
<!-- agent-guard-ci-check:Performance evidence -->'
github "$(only 52127257364) | $work" '[]' "$(written "$told")"
report '' 'the pull request hears of a failure once'
github "$(only 52127257364,52148569940) | $work" '[]' "$(written "$told")"
report 'PATCH issues/comments/7 -F body=@text.md --silent' 'the comment says that the check passes again'
says '다시 통과했습니다: https://github.com/94soon/agent-guard/actions/runs/52148569940/attempts/1'
github "$(only 52127257364,52148569940) | $work"
report '' 'a failure that a pass followed needs no comment'

# 4. Pushes to main and releases of any branch count. A time limit is a
# failure although GitHub calls the run cancelled.
github "$(only 52423929645) | .event = \"push\""
report "$(opens 'Warm gitleaks helper')" 'a failure of a push to main opens an issue'
github "$(only 50630139434)"
report "$(opens release)" 'a failed publication opens an issue'
github "$(only 52127257364)"
report "$(opens 'Performance evidence')" 'a failed check of a release branch opens an issue'
github "$(only 52148569940)" "$(written '' 'Performance evidence 검사 실패')"
report '' 'a pass on a release branch leaves the issue open'
github "$(only 52179559540)"
report "$(opens 'release candidate')" 'a failed release candidate of a branch opens an issue'
github "$(only 51296178517)"
report "$(opens 'release candidate')" 'a run that hit its time limit opens an issue'
says ': 시간 제한을 넘겼습니다'
if grep -Fq '이유를 알려 주지 않습니다' "$WRITES"; then fail 'a time limit is a known reason'; fi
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
github "$(only 52423929645) | .name = $quoted"
report "$(opens "$evil")" 'the name of a check stays text'
github "$(only 52127257364) | .name = $quoted | .head_branch = $quoted"
echo '[{"number":1053,"head":{"repo":{"full_name":"94soon/agent-guard"}}}]' | jq ".[0].head.ref = $quoted" > "$ANSWERS/pulls.json"
report "$TELLS" 'the name of a branch stays text'
[ -z "$(find "$CASE" -name pwned)" ] || fail 'text of a run was executed'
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
