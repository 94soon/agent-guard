#!/bin/sh
# Which pull requests start a workflow, what the GitHub Action does with a found
# secret, and which run a release takes its programs from.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-workflows.XXXXXX")
trap 'rm -rf "$case_dir"' EXIT INT TERM
fail() { printf 'not ok - %s\n' "$1"; exit 1; }
ok() { printf 'ok - %s\n' "$1"; }

# A check that passed for another base would satisfy the protection of main
# after the base changes.
# limited FILE: its pull requests are those to main.
limited() {
  trigger=$(awk '/^  pull_request/ { on = 1; print; next } on && !/^    / { exit } on' "$1")
  [ -z "$trigger" ] || printf '%s\n' "$trigger" | grep -Fxq '    branches: [main]'
}
for workflow in "$ROOT"/.github/workflows/*.yml; do
  name=${workflow##*/}
  case $name in
    pr-ticket.yml) ;; # It reads the pull request alone, which is the same for each base.
    secret-scan.yml)
      job=$(sed -n 's/^    name: //p' "$workflow")
      [ -n "$job" ] || fail "$name: no name of a job"
      if grep -Fq "$job" "$ROOT/.github/release-checks.tsv" "$ROOT/.github/workflows/ci.yml"; then
        fail "$name: its job has the name of a required check"
      fi ;;
    *) limited "$workflow" || fail "$name: a pull request to any branch starts it" ;;
  esac
done
if limited "$ROOT/.github/workflows/secret-scan.yml"; then fail 'control: an unlimited trigger is not seen'; fi
ok 'a pull request to another branch gets no check that main requires'

# The step of action.yml as it is, with a program that tells its arguments.
sed -n '/^      run: |$/,$p' "$ROOT/action.yml" | sed -e 1d -e 's/^        //' >"$case_dir/step"
mkdir -p "$case_dir/plugins/agent-guard/bin"
cat >"$case_dir/plugins/agent-guard/bin/agent-guard" <<'STUB'
#!/bin/sh
printf '%s|' "$@" "${AGENT_GUARD_GITLEAKS_CONFIG-unset}"
exit "$STATUS"
STUB
chmod 755 "$case_dir/plugins/agent-guard/bin/agent-guard"
for code in 0 1 2; do
  status=0
  told=$(STATUS=$code GITHUB_ACTION_PATH=$case_dir AGENT_GUARD_PATHS='a b/*.c' AGENT_GUARD_GITLEAKS_CONFIG='' \
    bash "$case_dir/step") || status=$?
  [ "$status" = "$code" ] || fail "the action ends with $status where the scan ends with $code"
  [ "$told" = 'scan-path|--|a|b/*.c|unset|' ] || fail "the action scans $told"
done
ok 'the action ends with the status of the scan'

# mutants-result.sh, with the files of cargo-mutants.
result="$case_dir/mutants.out"
mkdir "$result"
# mutants CAUGHT MISSED TIMEOUT UNVIABLE: the numbers of a run that tried these.
mutants() {
  printf '{"caught": %s, "missed": %s, "timeout": %s, "unviable": %s}' "$@" >"$result/outcomes.json"
  for list in "missed $2" "timeout $3"; do
    awk -v n="${list#* }" -v name="${list% *}" 'BEGIN { while (i++ < n) print name " change " i }' >"$result/${list% *}.txt"
  done
  sh "$ROOT/.github/scripts/mutants-result.sh" "$result" >"$case_dir/told" 2>&1
}
mutants 3 0 0 1 || fail 'a run fails where the tests noticed each change'
mutants 3 0 2 1 || fail 'a run fails where a test never ended'
grep -Fxq '::warning title=Ran out of time::timeout change 2' "$case_dir/told" || fail 'a change that ran out of time has no name in the result'
for tried in '3 1 0 1' '3 1 2 1' '0 0 0 0' '0 0 0 9' '0 0 3 0' '0 0 3 1'; do
  # shellcheck disable=SC2086 # Four numbers.
  if mutants $tried; then fail "a run passes with $tried"; fi
done
mutants 3 1 0 1 || grep -Fxq '::error title=No test notices::missed change 1' "$case_dir/told" || fail 'a change that no test notices has no name in the result'
mutants 3 0 0 1
rm "$result/missed.txt"
for shell in sh bash dash zsh; do
  command -v "$shell" >/dev/null || continue
  if "$shell" "$ROOT/.github/scripts/mutants-result.sh" "$result" >/dev/null 2>&1; then
    fail "a run without the list of missed changes passes in $shell"
  fi
done
rm "$result/outcomes.json"
if sh "$ROOT/.github/scripts/mutants-result.sh" "$result" >/dev/null 2>&1; then fail 'a run without a result passes'; fi
# Both kinds of runs end with it, because a release cannot tell them apart.
grep -Fxq '          sh .github/scripts/mutants-result.sh "$RUNNER_TEMP/mutants.out"' "$ROOT/.github/workflows/mutants.yml" ||
  fail 'the result of a run is not judged'
ok 'a run of Mutants passes only if the tests noticed each change'

# commit-release-programs.sh, with a gh that lists $RUNS.
repo="$case_dir/repo"
mkdir -p "$repo/scripts" "$case_dir/bin"
cp "$ROOT/scripts/commit-release-programs.sh" "$repo/scripts/"
cat >"$case_dir/bin/gh" <<'STUB'
#!/bin/sh
case $1 in
  api) printf '%s\n' "$RUNS" ;;
  run)
    printf '%s\n' "$3" >>"$TAKEN"
    while [ "$1" != --dir ]; do shift; done
    mkdir -p "$2"
    : >"$2/agent-guard" ;;
esac
STUB
chmod 755 "$case_dir/bin/gh"
export PATH="$case_dir/bin:$PATH" TAKEN="$case_dir/taken" RUNS
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
git init -q "$repo"
git -C "$repo" add .
git -C "$repo" commit -q -m release
sha=$(git -C "$repo" rev-parse HEAD)
# taken RUN...: which run the programs come from, each given as
# ID:EVENT:STATUS:CONCLUSION.
taken() {
  RUNS=$(printf '%s\n' "$@" | jq -Rn --arg sha "$sha" '{workflow_runs: [inputs | split(":")
    | {id: (.[0] | tonumber), event: .[1], status: .[2], conclusion: .[3], head_sha: $sha}]}')
  : >"$TAKEN"
  git -C "$repo" checkout -q --detach "$sha"
  sh "$repo/scripts/commit-release-programs.sh" "$sha" >/dev/null 2>&1 || true
  sort -u "$TAKEN"
}
own=workflow_dispatch:completed
[ "$(taken "5:$own:success" "7:$own:success" "6:$own:failure")" = 7 ] || fail 'an older run gives the programs'
[ "$(taken "5:$own:success" 7:workflow_dispatch:in_progress:)" = 5 ] || fail 'a run that goes on gives the programs'
[ -z "$(taken "5:$own:success" "7:$own:failure")" ] || fail 'a failed newer run is passed over'
[ -z "$(taken 5:pull_request:completed:success 7:schedule:completed:success)" ] || fail 'a run for another event gives the programs'
ok 'a release takes the programs of the newest run that was started for it'
