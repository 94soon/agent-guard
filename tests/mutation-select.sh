#!/bin/sh
# The pull request mutation selector (.github/scripts/mutation-select.sh) on a
# scratch repository, and the workflow step that turns its answer into the
# mutants a pull request runs. A change must run the mutants of the functions
# it edits, and everything the pull request cannot afford waits for the main
# push.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
SELECT=$ROOT/.github/scripts/mutation-select.sh
WORKFLOW=$ROOT/.github/workflows/mutation-check.yml
tmp=$(mktemp -d "${TMPDIR:-/tmp}/mutation-select.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' 0
trap 'exit 2' HUP INT TERM
pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
not_ok() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; }

GIT_CONFIG_NOSYSTEM=1
GIT_CONFIG_GLOBAL=$tmp/gitconfig
export GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL
printf '[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n' >"$GIT_CONFIG_GLOBAL"

repo=$tmp/repo
mkdir -p "$repo/.github/scripts" "$repo/plugins/agent-guard/bin/lib" "$repo/tests/fixtures" "$repo/docs"
cp "$SELECT" "$repo/.github/scripts/mutation-select.sh"
# shellcheck disable=SC2016 # the fixture is shell text
printf '%s\n' '#!/bin/sh' 'VERSION=1' 'umask 077' 'TABLE="a $VERSION b"' 'COUNT=$(echo 1)' \
  'alpha() {' '  echo alpha-rule' '  echo alpha-tail' '}' '' \
  '# A comment between functions.' \
  'beta() (' '  echo beta-rule' ')' \
  "CLIENT='x=1" 'gamma() {' '  echo gamma-embedded' '}' "'" \
  'delta() {' "  awk '" 'function f(s) {' '  return s' '}' '{ print "delta-rule" }' "'" \
  '  cat <<EOF' '}' 'EOF' '  echo delta-after' '}' \
  >"$repo/plugins/agent-guard/bin/agent-guard"
printf '%s\n' 'epsilon() {' '  echo epsilon-rule' '}' >"$repo/plugins/agent-guard/bin/lib/mod.sh"
# shellcheck disable=SC2016
printf '%s\n' 'cat "$ROOT/tests/fixtures/alpha.txt"' >"$repo/tests/t-alpha.sh"
printf '%s\n' 'echo beta' >"$repo/tests/t-beta.sh"
printf '%s\n' 'echo delta' >"$repo/tests/t-delta.sh"
printf '%s\n' alpha >"$repo/tests/fixtures/alpha.txt"
printf '%s\n' other >"$repo/tests/fixtures/other.txt"
printf '%s\n' doc >"$repo/docs/x.md"
jq -n '[
  {id: "m-alpha", rule: "r", old: "echo alpha-rule", new: ":", tests: ["tests/t-alpha.sh"]},
  {id: "m-beta", rule: "r", old: "echo beta-rule", new: ":", tests: ["tests/t-beta.sh"]},
  {id: "m-gamma", rule: "r", old: "echo gamma-embedded", new: ":", tests: ["tests/t-beta.sh"]},
  {id: "m-delta", rule: "r", old: "{ print \"delta-rule\" }", new: "{}", tests: ["tests/t-delta.sh"]},
  {id: "m-epsilon", rule: "r", file: "plugins/agent-guard/bin/lib/mod.sh", old: "echo epsilon-rule", new: ":", tests: ["tests/t-alpha.sh"]}
]' >"$repo/tests/mutations.json"
git -C "$repo" init -q && git -C "$repo" add -A && git -C "$repo" commit -qm base || exit 1
base=$(git -C "$repo" rev-parse HEAD)
sh -n "$repo/plugins/agent-guard/bin/agent-guard" || { echo 'not ok - the fixture CLI parses'; exit 1; }

# replace FILE OLD NEW: OLD, a whole line, becomes NEW (lines joined by \n).
replace() {
  awk -v old="$2" -v new="$3" '!done && $0 == old { gsub(/\\n/, "\n", new); print new; done = 1; next } { print }' \
    "$repo/$1" >"$tmp/edit" && mv "$tmp/edit" "$repo/$1"
}

# check NAME EXPECTED COMMAND...: COMMAND edits the base tree; the selector
# must print EXPECTED (ids blank-separated, "all", or "" for none).
check() {
  ck_name=$1 ck_want=$2
  shift 2
  git -C "$repo" checkout -q --detach "$base" && git -C "$repo" clean -qfd || exit 1
  "$@" || { not_ok "$ck_name: the edit applies"; return; }
  git -C "$repo" add -A && git -C "$repo" commit -qm change || exit 1
  ck_got=$(sh "$repo/.github/scripts/mutation-select.sh" "$base" HEAD 2>"$tmp/err" | tr '\n' ' ' | sed 's/ $//')
  if [ "$ck_got" = "$ck_want" ]; then ok "$ck_name"; else not_ok "$ck_name: got [$ck_got], want [$ck_want]"; sed 's/^/  /' "$tmp/err"; fi
}

check 'an edited function runs its mutants only' m-alpha \
  replace plugins/agent-guard/bin/agent-guard '  echo alpha-tail' '  echo alpha-tail2'
check 'a line removed from a function runs its mutants' m-alpha \
  replace plugins/agent-guard/bin/agent-guard '  echo alpha-tail' ''
check 'a subshell function is a function' m-beta \
  replace plugins/agent-guard/bin/agent-guard '  echo beta-rule' '  echo beta-rule\n  :'
check 'an awk "}" and a here-document "}" do not end a function' m-delta \
  replace plugins/agent-guard/bin/agent-guard '  echo delta-after' '  echo delta-later'
check 'a renamed function runs its mutants' m-alpha \
  replace plugins/agent-guard/bin/agent-guard 'alpha() {' 'alpha2() {'
check 'a function of a code module runs its mutants' m-epsilon \
  replace plugins/agent-guard/bin/lib/mod.sh '  echo epsilon-rule' '  echo epsilon-rule\n  :'
check 'an edit that repeats another mutant old text runs that mutant too' 'm-alpha m-beta' \
  replace plugins/agent-guard/bin/agent-guard '  echo beta-rule' '  echo beta-rule\n  echo alpha-rule'
check 'a comment outside every function runs none' '' \
  replace plugins/agent-guard/bin/agent-guard '# A comment between functions.' '# Another comment.'
check 'top-level code runs every mutant' all \
  replace plugins/agent-guard/bin/agent-guard 'umask 077' 'umask 022'
check 'a top-level assignment that runs a command is top-level code' all \
  replace plugins/agent-guard/bin/agent-guard 'COUNT=$(echo 1)' 'COUNT=$(echo 2)'
check 'a literal assignment runs the mutants inside it only' '' \
  replace plugins/agent-guard/bin/agent-guard 'VERSION=1' 'VERSION=2'
check 'a double-quoted literal with a plain expansion is a literal' '' \
  replace plugins/agent-guard/bin/agent-guard 'TABLE="a $VERSION b"' 'TABLE="a $VERSION c"'
check 'a function inside a top-level string belongs to the string' m-gamma \
  replace plugins/agent-guard/bin/agent-guard '  echo gamma-embedded' '  echo gamma-embedded\n  :'
check 'an assignment-shaped line inside a top-level string is not an assignment' m-gamma \
  replace plugins/agent-guard/bin/agent-guard 'gamma() {' 'Y=1\ngamma() {'
check 'a new top-level command between functions runs every mutant' all \
  replace plugins/agent-guard/bin/agent-guard '# A comment between functions.' 'trap "" PIPE'
check 'a function that does not end in a closing line runs every mutant' all \
  replace plugins/agent-guard/bin/agent-guard 'alpha() {' 'eta() {\n  echo eta\n  }\nalpha() {'
check 'a listed test runs the mutants that list it' 'm-beta m-gamma' \
  replace tests/t-beta.sh 'echo beta' 'echo beta2'
check 'a fixture a listed test names runs that test'\''s mutants' 'm-alpha m-epsilon' \
  replace tests/fixtures/alpha.txt alpha alpha2
check 'a fixture no listed test names runs none' '' \
  replace tests/fixtures/other.txt other other2
check 'documentation runs none' '' replace docs/x.md doc doc2
edit_list() { jq "$1" "$repo/tests/mutations.json" >"$tmp/list" && mv "$tmp/list" "$repo/tests/mutations.json"; }
check 'an edited list entry runs that mutant' m-beta edit_list '(.[] | select(.id == "m-beta") | .new) = "true"'
check 'a new list entry runs that mutant' m-new \
  edit_list '. + [{id: "m-new", rule: "r", old: "echo alpha-tail", new: ":", tests: ["tests/t-delta.sh"]}]'
add() { mkdir -p "$repo/$(dirname "$1")" && printf 'x\n' >"$repo/$1"; }
for shared in tests/helpers/h.sh tests/x.py tests/fixtures/mock-gitleaks tests/mutation-check.sh \
  .github/workflows/mutation-check.yml plugins/agent-guard/config/deny-bash-patterns.txt \
  plugins/agent-guard/bin/other; do
  check "$shared runs every mutant" all add "$shared"
done
check 'a path git quotes runs every mutant' all add "$(printf 'tests/a\tb.txt')"
if sh "$repo/.github/scripts/mutation-select.sh" no-such-base HEAD >/dev/null 2>&1; then
  not_ok 'an unreadable diff fails the selector'
else
  ok 'an unreadable diff fails the selector'
fi

# The workflow step, run as GitHub runs it, against a stand-in selector.
step=$tmp/step
mkdir -p "$step/.github/scripts"
# run_block STEP_NAME: the shell text of that workflow step.
run_block() {
  awk -v head="      - name: $1" '$0 == head { on = 1; next }
    on && /^      - name:|^  [a-z]/ { exit }
    on && /^        run: [|]$/ { body = 1; next }
    on && body { print substr($0, 11) }' "$WORKFLOW"
}
run_block 'Select the mutations this run checks' >"$step/step.sh"
[ -s "$step/step.sh" ] && ok 'the select step has a run block' || not_ok 'the select step has a run block'
cap=$(sed -n "s/^ *MAX_MUTANTS: '\([0-9]*\)'\$/\1/p" "$WORKFLOW")
[ "$cap" -gt 0 ] 2>/dev/null && ok "the time cap is $cap mutants" || { not_ok 'the time cap is a number'; cap=30; }
# shellcheck disable=SC2016
printf '%s\n' '[ -z "${STUB_FAIL:-}" ] || exit 2' 'cat "$STUB_OUT"' >"$step/.github/scripts/mutation-select.sh"
# step_case NAME WANT_RUN LINES...: the selector prints LINES, one per line.
step_case() {
  sc_name=$1 sc_want=$2
  shift 2
  : >"$step/out" && : >"$step/summary" && : >"$step/selected-ids"
  [ "$#" -eq 0 ] || printf '%s\n' "$@" >"$step/selected-ids"
  if (cd "$step" && STUB_OUT="$step/selected-ids" STUB_FAIL=${STUB_FAIL:-} MAX_MUTANTS=$cap RUNNER_TEMP="$step" \
    GITHUB_OUTPUT="$step/out" GITHUB_STEP_SUMMARY="$step/summary" bash --noprofile --norc -eo pipefail step.sh >/dev/null 2>&1); then
    if [ "$(sed -n 's/^run=//p' "$step/out")" = "$sc_want" ]; then ok "$sc_name"; else not_ok "$sc_name: $(cat "$step/out")"; fi
  else
    [ "$sc_want" = fail ] && ok "$sc_name" || not_ok "$sc_name: the step failed"
  fi
}
step_case 'a selection that fits runs' true m-a m-b
grep -Fxq 'ids=m-a m-b ' "$step/out" && ok 'the step passes the selected ids' || not_ok 'the step passes the selected ids'
over=$(awk -v n="$((cap + 1))" 'BEGIN { for (i = 1; i <= n; i++) printf "m-%d\n", i }')
exact=$(printf '%s\n' "$over" | head -n "$cap")
# shellcheck disable=SC2086 # one id per line
step_case 'a selection of exactly the cap runs' true $exact
# shellcheck disable=SC2086
step_case 'a selection over the cap is deferred' false $over
grep -Fq 'main push' "$step/summary" && ok 'the summary says the main push runs every group' || not_ok 'the summary says the main push runs every group'
step_case 'every mutant selected is deferred' false all
grep -Fq 'main push' "$step/summary" && ok 'the summary of every mutant mentions the main push' || not_ok 'the summary of every mutant mentions the main push'
step_case 'no mutant selected runs nothing' false
STUB_FAIL=1
step_case 'a failed selector fails the step' fail m-a
STUB_FAIL=

# The selected job hands the ids to the checker, and its result reaches the gate.
step_case 'the selection the next job reads' true m-a m-b
run_block 'Run the selected mutations' >"$step/selected.sh"
mkdir -p "$step/tests"
# shellcheck disable=SC2016
printf '%s\n' 'printf "[%s]" "$@" >args' 'exit "$STUB_RC"' >"$step/tests/mutation-check.sh"
# selected_case NAME STUB_RC WANT: a checker exit of STUB_RC ends the job, and
# then the gate, with WANT.
selected_case() {
  result=success
  (cd "$step" && IDS=$(sed -n 's/^ids=//p' out) STUB_RC=$2 bash --noprofile --norc -eo pipefail selected.sh) || result=failure
  gate=success
  SCOPE_RESULT=success RUN=true RESULTS=$result sh "$ROOT/.github/scripts/heavy-gate.sh" 2>/dev/null || gate=failure
  if [ "$result $gate" = "$3 $3" ]; then ok "$1"; else not_ok "$1: job $result, gate $gate"; fi
}
selected_case 'caught mutants pass the job and the gate' 0 success
[ "$(cat "$step/args")" = '[m-a][m-b]' ] && ok 'the checker gets one argument per id' || not_ok "the checker gets one argument per id: $(cat "$step/args")"
selected_case 'a surviving mutant fails the job and the gate' 1 failure
# shellcheck disable=SC2016 # GitHub expressions
for line in '      run: ${{ steps.select.outputs.run }}' '      ids: ${{ steps.select.outputs.ids }}' \
  '          IDS: ${{ needs.select.outputs.ids }}' '    needs: [select, selected]' \
  '          SCOPE_RESULT: ${{ needs.select.result }}' '          RUN: ${{ needs.select.outputs.run }}' \
  '          RESULTS: ${{ needs.selected.result }}' '        run: sh .github/scripts/heavy-gate.sh'; do
  grep -Fxq -- "$line" "$WORKFLOW" && ok "workflow: ${line#"${line%%[! ]*}"}" || not_ok "workflow: ${line#"${line%%[! ]*}"}"
done

# Only a pull request has a gate, and it always reports. No other event may
# report under its name, not even as skipped.
for line in "    name: \${{ github.event_name == 'pull_request' && 'Rule mutation gate' || 'Rule mutation gate (pull requests only)' }}" \
  "    if: always() && github.event_name == 'pull_request'" \
  "    if: github.event_name != 'pull_request'" "    if: needs.select.outputs.run == 'true'"; do
  grep -Fxq -- "$line" "$WORKFLOW" && ok "workflow: ${line#*: }" || not_ok "workflow: ${line#*: }"
done

printf '1..%s\n' "$((pass + fail))"
[ "$fail" -eq 0 ]
