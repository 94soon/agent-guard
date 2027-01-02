#!/bin/sh
# Which commit a release publishes and which checks it needs. Synthetic API
# responses and real Git trees, never release evidence.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d)
trap 'rm -rf "$case_dir"' 0
export RELEASE_FIXTURE_DIR="$case_dir" GITHUB_REPOSITORY=test/repo
REAL_GIT=$(command -v git)
export REAL_GIT
mkdir -p "$case_dir/bin" "$case_dir/repo/plugins/agent-guard/.claude-plugin"
cat > "$case_dir/bin/git" <<'MOCK'
#!/bin/sh
if [ "$1" = fetch ]; then exit 0; fi
exec "$REAL_GIT" "$@"
MOCK
cat > "$case_dir/bin/gh" <<'MOCK'
#!/bin/sh
case " $* " in
  *check-runs*)
    [ ! -f "$RELEASE_FIXTURE_DIR/api-error" ] || exit 1
    cat "$RELEASE_FIXTURE_DIR/checks.json"
    if [ -f "$RELEASE_FIXTURE_DIR/after-checks.json" ]; then
      mv "$RELEASE_FIXTURE_DIR/after-checks.json" "$RELEASE_FIXTURE_DIR/checks.json"
    fi ;;
  *actions/workflows/*.yml/runs*)
    [ ! -f "$RELEASE_FIXTURE_DIR/workflow-api-error" ] || exit 1
    for arg in "$@"; do
      case "$arg" in
        repos/*/actions/workflows/*)
          workflow=${arg##*/workflows/}
          workflow=${workflow%%/*}
          cat "$RELEASE_FIXTURE_DIR/$workflow.json"
          exit ;;
      esac
    done
    exit 2 ;;
  *' workflow run '*) printf '%s\n' "$*" >> "$RELEASE_FIXTURE_DIR/dispatch.log" ;;
  *pulls/1*) cat "$RELEASE_FIXTURE_DIR/pr.json" ;;
  *commits/*) cat "$RELEASE_FIXTURE_DIR/merge.json" ;;
  *) exit 2 ;;
esac
MOCK
printf '#!/bin/sh\nprintf "waited\\n" >> "$RELEASE_FIXTURE_DIR/sleep.log"\n' > "$case_dir/bin/sleep"
chmod 755 "$case_dir/bin/git" "$case_dir/bin/gh" "$case_dir/bin/sleep"
export PATH="$case_dir/bin:$PATH"
fail() { printf 'not ok - %s\n' "$1" >&2; exit 1; }
reject() {
  if "$@" > "$case_dir/rejected.out" 2> "$case_dir/rejected.err"; then fail "unexpected success: $*"; fi
}
# edit FILE JQ: changes a response.
edit() { jq "$2" "$case_dir/$1" > "$case_dir/changed" && mv "$case_dir/changed" "$case_dir/$1"; }
cd "$case_dir/repo"
git init -q
git config user.name Fixture
git config user.email fixture@example.invalid
printf '{"version":"1.0.0"}\n' > plugins/agent-guard/.claude-plugin/plugin.json
git add .
git commit -qm base
base=$(git rev-parse HEAD)
printf '{"version":"1.0.1"}\n' > plugins/agent-guard/.claude-plugin/plugin.json
git add .
git commit -qm candidate
head=$(git rev-parse HEAD)
tree=$(git rev-parse 'HEAD^{tree}')
merge=$(printf 'release squash\n' | git commit-tree "$tree" -p "$base")
git update-ref refs/remotes/origin/main "$merge"
pr() {
  jq -n --arg head "$head" --arg merge "$merge" --arg base "$base" \
    '{number:1,merged:true,merged_at:"synthetic",state:"closed",merge_commit_sha:$merge,
      base:{ref:"main",sha:$base},head:{sha:$head,ref:"release/v1.0.1",repo:{full_name:"test/repo"}},
      user:{login:"github-actions[bot]"},labels:[{name:"release"}],body:"<!-- agent-guard-release:publish -->"}' > "$case_dir/pr.json"
  jq -n --arg base "$base" '{parents:[{sha:$base}]}' > "$case_dir/merge.json"
}
# passed SHA: every required check passed in a dispatched run at SHA.
passed() {
  : > "$case_dir/check-rows"
  while IFS="$(printf '\t')" read -r workflow name; do
    suite=$(printf '%s' "$workflow" | cksum | cut -d ' ' -f1)
    jq -nc --arg name "$name" --arg sha "$1" --argjson suite "$suite" \
      '{id:1,name:$name,head_sha:$sha,check_suite:{id:$suite},app:{slug:"github-actions"},status:"completed",conclusion:"success",details_url:"https://example.invalid/check"}' >> "$case_dir/check-rows"
    jq -nc --arg workflow "$workflow" --arg sha "$1" --argjson suite "$suite" \
      '[{workflow_runs:[{id:1,event:"workflow_dispatch",head_sha:$sha,path:(".github/workflows/"+$workflow),check_suite_id:$suite,status:"completed",conclusion:"success"}]}]' > "$case_dir/$workflow.json"
  done < "$ROOT/.github/release-checks.tsv"
  jq -s '[{check_runs:.}]' "$case_dir/check-rows" > "$case_dir/checks.json"
}
checks() { passed "$head"; }
required() { sh "$ROOT/.github/scripts/release-checks.sh" "$head" 0 "$@"; }
target() { sh "$ROOT/.github/scripts/release-target.sh" 1 1.0.1 "${1:-false}"; }
# published SHA MESSAGE: the release takes the checks at SHA.
published() {
  target > "$case_dir/target"
  grep -Fxq "source_sha=$1" "$case_dir/target" || fail "$2"
}
pr
checks

# The list of the required checks must be there and readable.
mkdir -p "$case_dir/other-list/.github/scripts"
cp "$ROOT/.github/scripts/release-checks.sh" "$case_dir/other-list/.github/scripts/"
with_list() { reject sh "$case_dir/other-list/.github/scripts/release-checks.sh" "$head" 0; }
: > "$case_dir/other-list/.github/release-checks.tsv"
with_list
grep -Fq 'Invalid required check manifest' "$case_dir/rejected.err" || fail 'an empty list is refused'
printf 'not a workflow or tab-separated check\n' > "$case_dir/other-list/.github/release-checks.tsv"
with_list
printf 'ci.yml\tAgent Guard\nci.yml\tLint' > "$case_dir/other-list/.github/release-checks.tsv"
edit checks.json '(.[0].check_runs[] | select(.name == "Lint")).conclusion="failure"'
with_list
grep -Fq "'Lint'" "$case_dir/rejected.err" || fail 'the last check counts without an end of line'
printf 'ok - the list of required checks is read whole or refused\n'

checks
required
published "$head" 'the checks of the reviewed tree are reused'
printf 'ok - a squash of the reviewed tree takes the checks of the pull request\n'

# shellcheck disable=SC2016 # a jq variable
edit merge.json ".parents += [{sha:\"$head\"}]"
published "$merge" 'a merge with two parents needs its own checks'
pr
edit merge.json ".parents[0].sha=\"$head\""
published "$merge" 'a merge onto another commit needs its own checks'
pr
printf 'ok - any other merge needs the checks of the merge commit\n'

for change in \
  'checks.json .[0].check_runs[0].check_suite.id=42' \
  'ci.yml.json .[0].workflow_runs[0].path=".github/workflows/unrelated.yml"' \
  'ci.yml.json .[0].workflow_runs[0].head_sha="0000000000000000000000000000000000000000"' \
  'checks.json (.[0].check_runs[]|select(.name=="Lint")).app.slug="other-app"'; do
  checks
  edit "${change%% *}" "${change#* }"
  reject required
done
printf 'ok - a check counts only from the required workflow at this commit\n'

checks
cp "$case_dir/checks.json" "$case_dir/after-checks.json"
edit checks.json '.[0].check_runs[0].status="queued"'
sh "$ROOT/.github/scripts/release-checks.sh" "$head" 60 > "$case_dir/waited"
grep -Fxq waited "$case_dir/sleep.log" || fail 'unfinished checks are awaited'
printf 'ok - queued checks are awaited until they succeed\n'

edit checks.json '.[0].check_runs |= .[1:]'
reject required
grep -Fq missing "$case_dir/rejected.out" || fail 'a missing check is named'
published "$merge" 'without checks of the pull request, the merge commit needs its own'
checks
edit checks.json '.[0].check_runs[0].conclusion="failure"'
reject required
grep -Fq 'failed: failure' "$case_dir/rejected.err" || fail 'a failed check is named'
checks
edit checks.json '.[0].check_runs[0].status="in_progress"'
reject required
grep -Fq in_progress "$case_dir/rejected.out" || fail 'an unfinished check is named'
checks
for error in api-error workflow-api-error; do
  touch "$case_dir/$error"
  reject required
  rm "$case_dir/$error"
done
printf 'ok - missing, failed, unfinished and unreadable checks do not count\n'

ci_suite=$(printf '%s' ci.yml | cksum | cut -d ' ' -f1)
ci_run() { # id event suite status conclusion
  jq -nc --argjson id "$1" --arg event "$2" --argjson suite "$3" --arg status "$4" --arg conclusion "$5" --arg sha "$head" \
    '{id:$id,event:$event,head_sha:$sha,path:".github/workflows/ci.yml",check_suite_id:$suite,status:$status,conclusion:(if $conclusion == "" then null else $conclusion end)}'
}
ci_runs() { jq -s '[{workflow_runs:.}]' > "$case_dir/ci.yml.json"; }

{ ci_run 1 workflow_dispatch "$ci_suite" completed success; ci_run 9 pull_request 777 completed success; } | ci_runs
required || fail 'a newer pull_request run does not hide the dispatched run'
{ ci_run 1 push "$ci_suite" completed success; ci_run 9 pull_request 777 in_progress ''; } | ci_runs
required || fail 'a newer unfinished pull_request run does not hide the push run'
{ ci_run 1 pull_request "$ci_suite" completed success; ci_run 9 workflow_dispatch 888 queued ''; } | ci_runs
reject required ci.yml
printf 'ok - the newest push or workflow_dispatch run counts, never a pull_request run\n'

{ ci_run 1 workflow_dispatch "$ci_suite" completed success; ci_run 9 workflow_dispatch 888 queued ''; } | ci_runs
required || fail 'an earlier successful run stands in for a queued one'
required ci.yml || fail 'the dispatch step skips a workflow with a successful run'
edit checks.json '.[0].check_runs |= map(select(.name != "Lint"))'
reject required ci.yml
grep -Fq "Required check 'Lint'" "$case_dir/rejected.out" || fail 'an earlier run without a required check does not count'
checks
{ ci_run 1 workflow_dispatch "$ci_suite" completed failure; ci_run 9 workflow_dispatch 888 queued ''; } | ci_runs
reject required ci.yml
for state in queued: pending: in_progress: completed:cancelled; do
  { ci_run 1 push 555 "${state%:*}" "${state#*:}"; ci_run 9 workflow_dispatch "$ci_suite" completed success; } | ci_runs
  required ci.yml > /dev/null || fail "the newer dispatched run counts over a $state push run"
done
{ ci_run 1 workflow_dispatch "$ci_suite" completed success; ci_run 9 workflow_dispatch 888 completed failure; } | ci_runs
edit checks.json ".[0].check_runs += [{id:2,name:\"Lint\",head_sha:\"$head\",check_suite:{id:888},app:{slug:\"github-actions\"},status:\"completed\",conclusion:\"failure\"}]"
reject required ci.yml
grep -Fq 'failed: failure' "$case_dir/rejected.err" || fail 'a failed newest run still fails'
reject required not-in-the-list.yml
checks
printf 'ok - a whole successful run stands in for a newer one only while that is unfinished\n'

edit pr.json '.labels=[]'
reject target
pr
edit pr.json '.head.ref="release/v1.0.2"'
reject target
pr
printf 'ok - release label and candidate version are mandatory\n'

printf 'new main content\n' > moved
git add moved
git commit -qm moved
merge=$(printf 'different squash\n' | git commit-tree 'HEAD^{tree}' -p "$base")
git update-ref refs/remotes/origin/main "$merge"
pr
published "$merge" 'another tree needs its own checks'
git update-ref refs/remotes/origin/main "$head"
reject target
printf 'ok - changed trees require main checks and advanced main cannot publish\n'

pr
edit pr.json '.merged=false | .state="open" | .head.ref="release/dry-run-1/v1.0.1" | .body="<!-- agent-guard-release:dry-run -->"'
target true > "$case_dir/target"
grep -Fxq "release_sha=$head" "$case_dir/target" || fail 'a dry run takes the head of its pull request'
reject target false
printf 'ok - a dry run cannot authorize real publication\n'

# Publication falls back to the merge commit when the reviewed tree differs.
# Workflows that never run on a push must then be dispatched there, or their
# required checks never report on that SHA.
pub="$case_dir/publish-fallback"
mkdir -p "$pub/.github"
cp -R "$ROOT/.github/workflows" "$ROOT/.github/scripts" "$ROOT/.github/release-checks.tsv" "$pub/.github/"
awk '/^      - name: Dispatch the checks that no push started$/ { on = 1; next } on && /^      - name:/ { exit }
  on && /^        run: \|$/ { body = 1; next } body { print substr($0, 11) }' "$ROOT/.github/workflows/release.yml" > "$case_dir/dispatch-step.sh"
[ -s "$case_dir/dispatch-step.sh" ] || fail 'the dispatch step has a run block'
git -C "$pub" init -q
git -C "$pub" add .
git -C "$pub" -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm pub
current=$(git -C "$pub" rev-parse HEAD)
git -C "$pub" update-ref refs/remotes/origin/main "$current"
dispatch() {
  : > "$case_dir/dispatch.log"
  (cd "$pub" && MODE=publish SOURCE_SHA="$current" RELEASE_SHA="$current" RELEASE_BRANCH=main bash "$case_dir/dispatch-step.sh" > /dev/null 2>&1)
}
dispatch || fail 'the dispatch step runs'
cut -f1 "$ROOT/.github/release-checks.tsv" | sort -u > "$case_dir/workflows"
while IFS= read -r workflow; do
  if awk '/^on:$/ { on = 1; next } on && /^[a-z]/ { exit } on' "$ROOT/.github/workflows/$workflow" | grep -Eq '^  push:'; then
    if grep -Fq "workflow run $workflow " "$case_dir/dispatch.log"; then fail "$workflow, which a push starts, is not dispatched again"; fi
  else
    grep -Fxq "workflow run $workflow --ref main" "$case_dir/dispatch.log" || fail "$workflow is dispatched"
  fi
done < "$case_dir/workflows"
grep -Fxq 'workflow run native-platforms.yml --ref main' "$case_dir/dispatch.log" || fail 'the programs are built at the merge commit'
passed "$current"
dispatch || fail 'the dispatch step runs again'
[ ! -s "$case_dir/dispatch.log" ] || fail 'a workflow that passed is not dispatched again'
printf 'ok - the merge commit gets the required checks that a push does not start\n'

# Main moves after the step's first look: refuse rather than dispatch a newer
# commit.
checks
moved=$(git -C "$pub" -c user.name=Fixture -c user.email=fixture@example.invalid commit-tree 'HEAD^{tree}' -p HEAD -m moved)
: > "$case_dir/fetches"
printf '#!/bin/sh\nif [ "$1" = fetch ]; then echo x >> "$RELEASE_FIXTURE_DIR/fetches"; [ "$(wc -l < "$RELEASE_FIXTURE_DIR/fetches")" -lt 2 ] || "$REAL_GIT" update-ref refs/remotes/origin/main %s; exit 0; fi\nexec "$REAL_GIT" "$@"\n' "$moved" > "$case_dir/bin/git"
if dispatch; then fail 'a moved main is refused before the dispatch'; fi
[ ! -s "$case_dir/dispatch.log" ] || fail 'nothing is dispatched once main moved'
[ "$(wc -l < "$case_dir/fetches")" -ge 2 ] || fail 'main is looked at again right before the dispatch'
printf 'ok - nothing is dispatched on a main that moved\n'
