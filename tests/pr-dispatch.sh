#!/bin/sh
# scripts/pr-dispatch.sh in a throwaway repository holding the current tree,
# against the fake gh: one plan per selection rule, and the dispatch and wait.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-pr-dispatch.XXXXXX")
trap 'rm -rf "$CASE"' EXIT INT TERM
fail() { printf 'not ok - pr-dispatch: %s\n' "$*"; exit 1; }

REPO=$CASE/repo
mkdir "$REPO" "$CASE/bin" "$CASE/rules"
(cd "$ROOT" && tar -cf - .github scripts tests plugins) | tar -xf - -C "$REPO"
g() { git -C "$REPO" -c user.name=t -c user.email=t@example.invalid -c core.hooksPath=/dev/null "$@"; }
g init -q
g add -A
g commit -qm base
g update-ref refs/remotes/origin/main HEAD
g checkout -qb topic

# change PATH...: a branch off main that appends a comment to each path.
change() {
  g checkout -qB topic refs/remotes/origin/main
  for path in "$@"; do
    mkdir -p "$REPO/${path%/*}"
    printf '# changed\n' >>"$REPO/$path"
  done
  g add -A
  g commit -qm change
}

# expect_plan "WORKFLOW ..." PATH...
expect_plan() {
  expected=$1
  shift
  change "$@"
  got=$(sh "$REPO/scripts/pr-dispatch.sh" --plan 2>"$CASE/err" | cut -f1 | sort | tr '\n' ' ') \
    || fail "--plan [$*] exits non-zero: $(cat "$CASE/err")"
  [ "${got% }" = "$expected" ] || fail "--plan [$*]: got '${got% }', expected '$expected'"
}

expect_plan '' docs/installation.md
# A changed workflow; release.yml requires inputs and is never dispatched.
expect_plan hol-plugin-scanner.yml .github/workflows/hol-plugin-scanner.yml .github/workflows/release.yml
grep -q 'not dispatchable: release.yml' "$CASE/err" || fail 'a skipped workflow is named'
expect_plan pr-ticket.yml .github/scripts/pr-ticket.sh
expect_plan native-platforms.yml native/hook-core/src/main.rs
expect_plan 'native-platforms.yml performance.yml' bench/native/run-packaged.sh
expect_plan ci.yml tests/rundir-cleanup.sh
expect_plan mutation-check.yml tests/mutation-check.sh
# Two rules select native-platforms.yml: its script, and the native-redaction
# paths. The second selection is a no-op, not a failure.
expect_plan 'gitleaks-helper.yml legacy-tools.yml native-platforms.yml native-redaction.yml' .github/scripts/heavy-scope.sh

# A file moved out of a selected path still counts. Must fail: the same plan
# with rename detection sees only the new path.
g checkout -qB topic refs/remotes/origin/main
g mv .github/scripts/pr-ticket.sh docs-pr-ticket.sh
g commit -qm rename
[ "$(sh "$REPO/scripts/pr-dispatch.sh" --plan | cut -f1)" = pr-ticket.yml ] \
  || fail 'a script moved away does not select the workflow that calls it'
sed 's/ --no-renames / -M /' "$REPO/scripts/pr-dispatch.sh" >"$REPO/scripts/renames.sh"
[ -z "$(sh "$REPO/scripts/renames.sh" --plan)" ] || fail 'control: rename detection still sees the old path'

# --wait, on a change that selects native-platforms.yml only.
change native/hook-core/src/main.rs
g update-ref refs/remotes/origin/topic HEAD
fixtures=$ROOT/tests/fixtures/github-api
run_id=$(jq '.[0].databaseId' "$fixtures/dispatch-runs.json")
export FAKE_RESPONSES="$CASE/rules" FAKE_CALL_LOG="$CASE/calls"
# The fake gh keeps no state, so the dispatch itself makes the run appear.
cat >"$CASE/bin/gh" <<SH
#!/bin/sh
case "\$1 \$2" in 'workflow run') cp "$CASE/after.json" "$CASE/rules/list.json" ;; esac
exec "$ROOT/tests/helpers/fake-gh" "\$@"
SH
chmod +x "$CASE/bin/gh"
printf 'match run list --workflow native-platforms.yml *\nbody list.json\n' >"$CASE/rules/1.rule"
printf 'match workflow run native-platforms.yml --ref topic\n' >"$CASE/rules/2.rule"
printf 'match run view %s *\nbody view.json\n' "$run_id" >"$CASE/rules/4.rule"

# scenario CONCLUSION RUNS_BEFORE: the new run ends with CONCLUSION.
scenario() {
  status=0
  [ "$1" = success ] || status=1
  printf 'match run watch %s --exit-status *\nstatus %s\n' "$run_id" "$status" >"$CASE/rules/3.rule"
  printf '%s\n' "$2" >"$CASE/rules/list.json"
  cp "$fixtures/dispatch-runs.json" "$CASE/after.json"
  jq --arg c "$1" '.conclusion = $c' "$fixtures/dispatch-run-view.json" >"$CASE/rules/view.json"
  : >"$CASE/calls"
}
wait_run() { # [SCRIPT]
  got=0
  PATH="$CASE/bin:$PATH" sh "$REPO/scripts/${1:-pr-dispatch.sh}" --wait >"$CASE/out" 2>&1 || got=$?
}

scenario success '[]'
wait_run
[ "$got" -eq 0 ] || fail "a successful run exits $got: $(cat "$CASE/out")"
grep -Fq 'native-platforms.yml: success https://github.com/' "$CASE/out" || fail 'the run URL is printed'
grep -q '^  [a-z]* .* https://github.com/' "$CASE/out" || fail 'job conclusions and URLs are printed'

scenario failure '[]'
wait_run
[ "$got" -eq 1 ] || fail "a failed run exits $got, expected 1"

# Must fail: a copy that ignores conclusions passes the same failed run.
sed 's/>\/dev\/null || failed=1$/>\/dev\/null || :/' "$REPO/scripts/pr-dispatch.sh" >"$REPO/scripts/mutant.sh"
if cmp -s "$REPO/scripts/pr-dispatch.sh" "$REPO/scripts/mutant.sh"; then fail 'the mutant did not apply'; fi
scenario failure '[]'
wait_run mutant.sh
[ "$got" -eq 0 ] || fail "the mutant still sees the failure (exit $got)"

scenario success "$(jq -c '.[0].conclusion = "success"' "$fixtures/dispatch-runs.json")"
wait_run
[ "$got" -eq 0 ] || fail "a commit that already passed exits $got"
if grep -q '^workflow run' "$CASE/calls"; then fail 'a commit that already passed is dispatched again'; fi

# A dispatch that adds no run fails: with none at all, and with only an older
# failed one on the same commit.
printf '#!/bin/sh\n' >"$CASE/bin/sleep"
chmod +x "$CASE/bin/sleep"
for before in '[]' "$(jq -c '.[0].conclusion = "failure"' "$fixtures/dispatch-runs.json")"; do
  scenario success "$before"
  printf '%s\n' "$before" >"$CASE/after.json"
  wait_run
  [ "$got" -eq 1 ] || fail "no new run after $before exits $got, expected 1"
  grep -q 'no run appeared' "$CASE/out" || fail "no new run after $before is not named"
done

for branch in main release/v9.9.9; do
  g checkout -qB "$branch"
  : >"$CASE/calls"
  wait_run
  [ "$got" -eq 2 ] || fail "$branch exits $got, expected 2"
  [ ! -s "$CASE/calls" ] || fail "$branch calls gh"
done

printf 'ok - pr-dispatch: selection rules, dispatch and wait, skip and refusal\n'
