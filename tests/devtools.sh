#!/bin/sh
# Developer tool option, resource and failure-gate contracts; no interpreter is required.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
TOOLS=${1:?absolute devtools binary required}
CASE=$(mktemp -d)
trap 'rm -rf "$CASE"' 0
"$TOOLS" --help >"$CASE/help"
"$TOOLS" measure-selected-bash --help >"$CASE/command-help"
if "$TOOLS" measure-selected-bash --unknown-option >"$CASE/unknown-output" 2>"$CASE/unknown-error"; then
  echo 'unknown option was silently accepted' >&2; exit 1
fi
grep -q 'unknown option' "$CASE/unknown-error"
status=0
"$TOOLS" resource-sample "$CASE/resources.json" sh -c 'exit 7' || status=$?
test "$status" = 7
jq -e '.wall_seconds >= 0 and .user_cpu_seconds >= 0 and .system_cpu_seconds >= 0 and .max_child_peak_rss_kib > 0' "$CASE/resources.json" >/dev/null
"$TOOLS" measure-selected-bash >"$CASE/locations.json"
jq -e '.denominator > 0 and .observed > 0 and .definition_only_observed == 0' "$CASE/locations.json" >/dev/null
# Each selected function's lines are counted in the file that defines it.
jq -e '[.functions[] | select(.function == "sh_squote" or .function == "deny_path_pin_char_pattern") | .source]
  == ["plugins/agent-guard/bin/agent-guard", "plugins/agent-guard/bin/lib/bash-paths.sh"]' "$CASE/locations.json" >/dev/null
# Refresh only a disposable repository, never the checked-in pin during tests.
mkdir -p "$CASE/pins/plugins/agent-guard/bin" "$CASE/pins/tests/helpers"
cp tests/helpers/extract-functions.sh "$CASE/pins/tests/helpers/"
printf 'sample() {\n  :\n}\n' >"$CASE/pins/plugins/agent-guard/bin/agent-guard"
printf '{"sample":{"relative_lines":[2],"body_sha256":"stale","note":"keep"}}\n' >"$CASE/pins/tests/selected-bash-locations.json"
cp "$CASE/pins/tests/selected-bash-locations.json" "$CASE/before.json"
if (cd "$CASE/pins" && "$TOOLS" measure-selected-bash) >"$CASE/stale-output" 2>"$CASE/stale-error"; then
  echo 'measurement accepted a stale pin' >&2; exit 1
fi
grep -F 'sh scripts/devtools.sh refresh-selected-bash' "$CASE/stale-error"
cmp "$CASE/before.json" "$CASE/pins/tests/selected-bash-locations.json"
if (cd "$CASE/pins" && CI=true "$TOOLS" refresh-selected-bash) >"$CASE/ci-output" 2>"$CASE/ci-error"; then
  echo 'refresh was allowed in CI' >&2; exit 1
fi
cmp "$CASE/before.json" "$CASE/pins/tests/selected-bash-locations.json"
(unset CI; cd "$CASE/pins" && "$TOOLS" refresh-selected-bash)
sh tests/helpers/extract-functions.sh "$CASE/pins/plugins/agent-guard/bin/agent-guard" "$CASE" sample
expected=$(shasum -a 256 "$CASE/sample.sh" | awk '{ print $1 }')
jq -e --arg expected "$expected" '.sample.body_sha256 == $expected and .sample.relative_lines == [2] and .sample.note == "keep"' "$CASE/pins/tests/selected-bash-locations.json" >/dev/null
cp "$CASE/pins/tests/selected-bash-locations.json" "$CASE/refreshed.json"
(unset CI; cd "$CASE/pins" && "$TOOLS" refresh-selected-bash)
cmp "$CASE/refreshed.json" "$CASE/pins/tests/selected-bash-locations.json"
# Extraction failure leaves every original pin intact.
printf 'missing() {\n  :\n}\n' >"$CASE/pins/plugins/agent-guard/bin/agent-guard"
if (unset CI; cd "$CASE/pins" && "$TOOLS" refresh-selected-bash) >"$CASE/missing-output" 2>"$CASE/missing-error"; then
  echo 'refresh accepted a missing selected function' >&2; exit 1
fi
cmp "$CASE/refreshed.json" "$CASE/pins/tests/selected-bash-locations.json"
# Masking latency: one run of one case, checked against what the CLI must do.
"$TOOLS" masking-latency --binary plugins/agent-guard/bin/agent-guard --runs 1 --case small-clean >"$CASE/latency.json"
jq -e '.runs == 1 and (.cases | length) == 1 and .cases[0].name == "small-clean" and .cases[0].verified' "$CASE/latency.json" >/dev/null
# CLI differential: a build compared with itself has no difference. A build
# whose message changed differs in output only, one whose deny list lost entries
# differs in decision, exit code and audit state, and no report holds the
# text of an input or an output.
GUARD="$ROOT/plugins/agent-guard/bin/agent-guard"
"$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --out "$CASE/parity-same.json" >"$CASE/parity-same-summary.json"
jq -e --slurpfile corpus tests/fixtures/cli-differential.json '.differences == 0 and (.cases | length) == ($corpus[0] | length)
  and ([.cases[] | select(.equal | not)] | length) == 0
  and ([.cases[].steps[] | select(.status[0] != .status[1] or .decision[0] != .decision[1] or (.state.equal | not))] | length) == 0
  and ([.cases[].steps[].decision[0]] | unique | (index("block") != null and index("allow") != null))' "$CASE/parity-same.json" >/dev/null
jq -e '.differences == 0 and (has("cases") | not)' "$CASE/parity-same-summary.json" >/dev/null
"$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --candidate-shell /bin/sh \
  --case pre-bash-protected-path --case post-bash-key-block --entry direct --out "$CASE/parity-shell.json" >/dev/null
jq -e '.differences == 0 and (.cases | length) == 2' "$CASE/parity-shell.json" >/dev/null
"$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --entry manifest \
  --case pre-bash-protected-path --case codex-post-bash-key-block --case cli-version --out "$CASE/parity-manifest.json" >/dev/null
jq -e '.differences == 0 and .entry == "manifest" and (.cases | length) == 3' "$CASE/parity-manifest.json" >/dev/null
mkdir "$CASE/message" "$CASE/decision"
cp -R plugins/agent-guard "$CASE/message/agent-guard"
cp -R plugins/agent-guard "$CASE/decision/agent-guard"
sed 's/blocked shell command referencing a deny-listed path/blocked shell command naming a deny-listed path/' "$GUARD" >"$CASE/message/agent-guard/bin/agent-guard"
if cmp -s "$GUARD" "$CASE/message/agent-guard/bin/agent-guard"; then
  echo 'the message mutation changed nothing' >&2; exit 1
fi
# The two deny-list entries that cover the case's file are gone. An empty
# list would fail closed instead.
grep -vxF -e '.env*' -e '*.env' plugins/agent-guard/config/deny-read-paths.txt >"$CASE/decision/agent-guard/config/deny-read-paths.txt"
if cmp -s plugins/agent-guard/config/deny-read-paths.txt "$CASE/decision/agent-guard/config/deny-read-paths.txt"; then
  echo 'the decision mutation changed nothing' >&2; exit 1
fi
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$CASE/message/agent-guard/bin/agent-guard" \
    --case pre-bash-protected-path --case pre-bash-clean --out "$CASE/parity-message.json" >"$CASE/parity-message-summary.json" 2>/dev/null; then
  echo 'cli-differential accepted a changed message' >&2; exit 1
fi
jq -e '.differences == 1 and ([.cases[] | select(.equal | not) | .name] == ["pre-bash-protected-path"])
  and (.cases[] | select(.name == "pre-bash-protected-path") | .steps[0]
    | (.stderr.equal | not) and .stderr.first_difference > 0 and .stdout.equal and .state.equal
      and .status == [2, 2] and .decision == ["block", "block"])' "$CASE/parity-message.json" >/dev/null
if grep -q 'deny-listed' "$CASE/parity-message.json" "$CASE/parity-message-summary.json"; then
  echo 'a differential report holds output text' >&2; exit 1
fi
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$CASE/decision/agent-guard/bin/agent-guard" \
    --case pre-bash-protected-path --case pre-read-protected-path --case pre-bash-clean --out "$CASE/parity-decision.json" >/dev/null 2>&1; then
  echo 'cli-differential accepted a changed decision' >&2; exit 1
fi
jq -e '.differences == 2 and (.cases[] | select(.name == "pre-bash-protected-path") | .steps[0]
    | .status == [2, 0] and .decision == ["block", "allow"] and (.state.equal | not))
  and (.cases[] | select(.name == "pre-bash-clean") | .equal)' "$CASE/parity-decision.json" >/dev/null
# The report names no state file: a file name can hold the session identifier
# of an input.
jq -c '[.[] | select(.name == "config-missing-open") | .steps[0].input.session_id = "sample-customer-session"]' \
  tests/fixtures/cli-differential.json >"$CASE/session-corpus.json"
"$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --corpus "$CASE/session-corpus.json" \
  --out "$CASE/parity-session.json" >"$CASE/parity-session-summary.json" 2>/dev/null
jq -e '.differences == 0 and (.cases[0].steps[0].state.changes.baseline | length) > 0' "$CASE/parity-session.json" >/dev/null
if grep -q 'sample-customer-session' "$CASE/parity-session.json" "$CASE/parity-session-summary.json"; then
  echo 'a differential report holds a session identifier' >&2; exit 1
fi
# A build that leaves a file in the home directory and an empty directory
# differs although every output is the same.
mkdir "$CASE/litter"
cp -R plugins/agent-guard "$CASE/litter/agent-guard"
awk 'NR == 2 { print; print ": >\"$HOME/left-behind\"; mkdir -p \"${TMPDIR:-/tmp}/left-empty\""; next } { print }' \
  "$GUARD" >"$CASE/litter/agent-guard/bin/agent-guard"
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$CASE/litter/agent-guard/bin/agent-guard" \
    --case pre-read-clean --out "$CASE/parity-litter.json" >/dev/null 2>&1; then
  echo 'cli-differential missed files outside the state directory' >&2; exit 1
fi
jq -e '.differences == 1 and (.cases[0].steps[0] | .stdout.equal and .stderr.equal and .status == [0, 0] and (.state.equal | not)
  and .state.changes.candidate["home-file"] == 1 and .state.changes.candidate["temporary-directory"] == 1)' "$CASE/parity-litter.json" >/dev/null
# A manifest whose matcher changed dispatches other tools, whatever the
# command does.
mkdir "$CASE/matcher"
cp -R plugins/agent-guard "$CASE/matcher/agent-guard"
jq '.hooks.PreToolUse[0].matcher = "apply_patch"' plugins/agent-guard/hooks.json >"$CASE/matcher/agent-guard/hooks.json"
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$CASE/matcher/agent-guard/bin/agent-guard" --entry manifest \
    --case codex-pre-bash-clean --out "$CASE/parity-matcher.json" >/dev/null 2>&1; then
  echo 'cli-differential missed a changed manifest matcher' >&2; exit 1
fi
jq -e '.different_cases == ["manifest-dispatch-codex"]' "$CASE/parity-matcher.json" >/dev/null
# A copy of the CLI that runs one more line first.
mutant() {
  mkdir "$CASE/$1"
  cp -R plugins/agent-guard "$CASE/$1/agent-guard"
  awk -v line="$2" 'NR == 2 { print; print line; next } { print }' "$GUARD" >"$CASE/$1/agent-guard/bin/agent-guard"
}
# A comparison that cannot finish replaces an earlier report and says so.
mutant slow '[ "${1:-}" != hook-user-prompt ] || sleep 30'
cp "$CASE/parity-same.json" "$CASE/parity-stale.json"
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$CASE/slow/agent-guard/bin/agent-guard" --timeout 5 \
    --case pre-read-clean --case prompt-clean --out "$CASE/parity-stale.json" >/dev/null 2>&1; then
  echo 'cli-differential passed a comparison that timed out' >&2; exit 1
fi
jq -e '(.complete | not) and .aborted.case == "prompt-clean" and ([.cases[].name] == ["pre-read-clean"])' "$CASE/parity-stale.json" >/dev/null
# State that cannot be read is not state that is absent (root reads anything).
if [ "$(id -u)" != 0 ]; then
  mkdir "$CASE/locked"
  cp -R plugins/agent-guard "$CASE/locked/agent-guard"
  awk 'NR == 2 { print; print "mkdir -p \"${TMPDIR:-/tmp}/locked\" && chmod 000 \"${TMPDIR:-/tmp}/locked\""; next } { print }' \
    "$GUARD" >"$CASE/locked/agent-guard/bin/agent-guard"
  if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$CASE/locked/agent-guard/bin/agent-guard" \
      --case pre-read-clean --out "$CASE/parity-locked.json" >/dev/null 2>"$CASE/locked.err"; then
    echo 'cli-differential passed state it could not read' >&2; exit 1
  fi
  jq -e '(.complete | not)' "$CASE/parity-locked.json" >/dev/null
  # The run still removes its own sandbox, unreadable directory included.
  locked=$(sed -n 's/^sandbox //p' "$CASE/locked.err")
  if [ -z "$locked" ] || [ -e "$locked" ]; then
    echo 'cli-differential left its sandbox behind' >&2; exit 1
  fi
fi
# A corpus with an unknown placeholder or without steps is refused.
printf '%s\n' '[{"name":"bad","steps":[{"args":["version"],"stdin":"{{NO_SUCH}}"}]}]' >"$CASE/bad-corpus.json"
printf '%s\n' '[{"name":"empty","steps":[]}]' >"$CASE/empty-corpus.json"
for bad in bad-corpus.json empty-corpus.json; do
  if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --corpus "$CASE/$bad" --out "$CASE/parity-bad.json" >/dev/null 2>&1; then
    echo "cli-differential accepted $bad" >&2; exit 1
  fi
  jq -e '(.complete | not) and (.aborted.error | type) == "string" and (has("cases") | not)' "$CASE/parity-bad.json" >/dev/null
done
# A request that fails before anything runs still replaces an earlier report.
cp "$CASE/parity-same.json" "$CASE/parity-replaced.json"
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --case no-such-case --out "$CASE/parity-replaced.json" >/dev/null 2>&1; then
  echo 'cli-differential accepted an unknown case' >&2; exit 1
fi
jq -e '(.complete | not)' "$CASE/parity-replaced.json" >/dev/null
# The report names only commands it knows, and a corpus cannot point the CLI's
# writes outside the sandbox both sides are rebuilt from.
printf '%s\n' '[{"name":"odd","steps":[{"args":["customer-file-name.txt"],"stdin":""}]}]' >"$CASE/odd-corpus.json"
"$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --corpus "$CASE/odd-corpus.json" --out "$CASE/parity-odd.json" >/dev/null 2>&1
jq -e '.differences == 0 and .cases[0].steps[0].command == "other"' "$CASE/parity-odd.json" >/dev/null
if grep -q 'customer-file-name' "$CASE/parity-odd.json"; then
  echo 'a differential report holds a corpus argument' >&2; exit 1
fi
for dir in "$CASE/outside" '/nonexistent/../tmp/outside' 'relative/outside'; do
  jq -c --arg dir "$dir" '[.[] | select(.name == "config-missing-open") | .env.AGENT_GUARD_WARNING_DIR = $dir]' \
    tests/fixtures/cli-differential.json >"$CASE/outside-corpus.json"
  if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --corpus "$CASE/outside-corpus.json" --out "$CASE/parity-outside.json" >/dev/null 2>&1; then
    echo "cli-differential let a corpus name the path $dir" >&2; exit 1
  fi
  jq -e '(.complete | not)' "$CASE/parity-outside.json" >/dev/null
done
test ! -e "$CASE/outside"
# Two builds that leave the same files with other permission bits differ.
mkdir "$CASE/modes"
cp -R plugins/agent-guard "$CASE/modes/agent-guard"
awk 'NR == 2 { print; print ": >\"$HOME/mode-probe\"; chmod 644 \"$HOME/mode-probe\""; next } { print }' "$GUARD" >"$CASE/modes/agent-guard/bin/agent-guard"
awk 'NR == 2 { print; print ": >\"$HOME/mode-probe\"; chmod 600 \"$HOME/mode-probe\""; next } { print }' "$GUARD" >"$CASE/litter/agent-guard/bin/agent-guard"
if "$TOOLS" cli-differential --baseline "$CASE/litter/agent-guard/bin/agent-guard" --candidate "$CASE/modes/agent-guard/bin/agent-guard" \
    --case pre-read-clean --out "$CASE/parity-modes.json" >/dev/null 2>&1; then
  echo 'cli-differential missed a permission change' >&2; exit 1
fi
jq -e '.differences == 1 and (.cases[0].steps[0] | .stdout.equal and .stderr.equal and (.state.equal | not)
  and .state.changes.baseline == .state.changes.candidate)' "$CASE/parity-modes.json" >/dev/null
# A manifest command no step ran is compared as text.
mkdir "$CASE/unrun"
cp -R plugins/agent-guard "$CASE/unrun/agent-guard"
jq '.hooks.SessionStart[0].hooks[0].command += " # changed"' plugins/agent-guard/hooks.json >"$CASE/unrun/agent-guard/hooks.json"
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$CASE/unrun/agent-guard/bin/agent-guard" --entry manifest \
    --case codex-pre-bash-clean --out "$CASE/parity-unrun.json" >/dev/null 2>&1; then
  echo 'cli-differential missed a manifest command it did not run' >&2; exit 1
fi
jq -e '.different_cases == ["manifest-dispatch-codex"] and .manifest_commands_run == ["codex PreToolUse"]' "$CASE/parity-unrun.json" >/dev/null
differs() {
  if "$TOOLS" cli-differential --baseline "$CASE/$1/agent-guard/bin/agent-guard" --candidate "$CASE/$2/agent-guard/bin/agent-guard" \
      --case pre-read-clean --out "$CASE/parity-$2.json" >/dev/null 2>&1; then
    echo "cli-differential missed the $2 change" >&2; exit 1
  fi
}
mutant plain ':'
# The directories a reset rebuilds are compared themselves.
mutant top 'chmod 700 "$HOME"'
differs plain top
jq -e '.differences == 1 and (.cases[0].steps[0].state.equal | not)' "$CASE/parity-top.json" >/dev/null
# Only what is declared unstable is left out: a number in any other file counts.
mutant stamp-one 'echo 1 >"$TMPDIR/stamp"'
mutant stamp-two 'echo 2 >"$TMPDIR/stamp"'
differs stamp-one stamp-two
jq -e '.differences == 1 and (.cases[0].steps[0].state | (.equal | not) and .changes.baseline == .changes.candidate)' "$CASE/parity-stamp-two.json" >/dev/null
# The report cannot replace a file the comparison reads.
cp tests/fixtures/cli-differential.json "$CASE/aliased.json"
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --corpus "$CASE/aliased.json" \
    --case pre-read-clean --out "$CASE/aliased.json" >/dev/null 2>&1; then
  echo 'cli-differential wrote its report over its corpus' >&2; exit 1
fi
cmp -s tests/fixtures/cli-differential.json "$CASE/aliased.json"
# Nor a code module either CLI sources.
mkdir "$CASE/module-copy"
cp -R plugins/agent-guard "$CASE/module-copy/agent-guard"
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$CASE/module-copy/agent-guard/bin/agent-guard" \
    --case pre-read-clean --out "$CASE/module-copy/agent-guard/bin/lib/masking.sh" >/dev/null 2>&1; then
  echo 'cli-differential wrote its report over a CLI module' >&2; exit 1
fi
cmp -s plugins/agent-guard/bin/lib/masking.sh "$CASE/module-copy/agent-guard/bin/lib/masking.sh"
# A side whose module cannot be read is still compared and reported.
rm "$CASE/module-copy/agent-guard/bin/lib/masking.sh"
if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$CASE/module-copy/agent-guard/bin/agent-guard" \
    --case pre-read-clean --out "$CASE/parity-missing-module.json" >/dev/null 2>&1; then
  echo 'cli-differential passed a candidate without its module' >&2; exit 1
fi
jq -e '(.candidate.sha256 | startswith("unreadable")) and (.baseline.sha256 | startswith("unreadable") | not) and (.cases | length) == 1' "$CASE/parity-missing-module.json" >/dev/null
# Whatever a step leaves in the sandbox counts, beside the four directories too.
mutant beside ': >"$HOME/../left-behind"'
differs plain beside
jq -e '.complete and .differences == 1' "$CASE/parity-beside.json" >/dev/null
# The staged mode and the flags of an index entry are state.
mutant staged-mode 'git update-index --chmod=+x README.md'
mutant staged-flag 'git update-index --assume-unchanged README.md'
differs staged-mode staged-flag
jq -e '.complete and .differences == 1 and (.cases[0].steps[0].state.equal | not)' "$CASE/parity-staged-flag.json" >/dev/null
# A side that removes the repository is a difference, not a run that failed.
mutant no-repo 'rm -rf "$HOME/../repo"'
differs plain no-repo
jq -e '.complete and .differences == 1' "$CASE/parity-no-repo.json" >/dev/null
# The corpus holds no value that is already masked: the default mode rewrites
# the output of this case, and with redaction off the same output passes.
if grep -qF 'REDACTED' tests/fixtures/cli-differential.json; then
  echo 'the differential corpus holds a masked value' >&2; exit 1
fi
"$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --case post-bash-assignment --case output-redact-off \
  --out "$CASE/parity-redact.json" >/dev/null 2>&1
jq -e '.differences == 0 and ([.cases[].steps[0].stdout.bytes[0]] | .[0] > 0 and .[0] != .[1])' "$CASE/parity-redact.json" >/dev/null
# --locale sets LC_ALL for every hook to the name this system lists, whatever
# spelling was given, and the report says which. Without it the hooks get no
# locale variable at all, not the caller's either.
listed=$(locale -a 2>/dev/null | grep -i -E '\.utf-?8$' | head -n 1) || :
mutant needs-locale '[ "${LC_ALL:-}${LANG:-}${LC_CTYPE:-}" = "'"$listed"'" ] && [ -n "${LC_ALL:-}" ] || exit 3'
if [ -n "$listed" ]; then
  # The name as listed, and the same name spelled another way.
  for spelling in "$listed" "$(printf %s "$listed" | tr '[:lower:]' '[:upper:]' | sed 's/\.UTF-*8$/.utf8/')"; do
    "$TOOLS" cli-differential --baseline "$CASE/needs-locale/agent-guard/bin/agent-guard" --candidate "$CASE/needs-locale/agent-guard/bin/agent-guard" \
      --locale "$spelling" --case pre-read-clean --out "$CASE/parity-locale.json" >/dev/null 2>&1
    jq -e --arg listed "$listed" '.differences == 0 and .locale == $listed and .cases[0].steps[0].status == [0, 0]' "$CASE/parity-locale.json" >/dev/null
  done
else
  echo 'skip - no UTF-8 locale is installed: --locale is checked for refusals only' >&2
fi
LC_ALL=${listed:-C} LANG=${listed:-C} LC_CTYPE=${listed:-C} "$TOOLS" cli-differential --baseline "$CASE/needs-locale/agent-guard/bin/agent-guard" \
  --candidate "$CASE/needs-locale/agent-guard/bin/agent-guard" --case pre-read-clean --out "$CASE/parity-no-locale.json" >/dev/null 2>&1
jq -e '.locale == null and .cases[0].steps[0].status == [3, 3]' "$CASE/parity-no-locale.json" >/dev/null
# A locale this system does not have would be read as C by both sides without
# a word: it is refused, and so is a value that is not a locale name.
for locale in xx_XX.UTF-8 'C.UTF-8 FOO=1' ''; do
  if "$TOOLS" cli-differential --baseline "$GUARD" --candidate "$GUARD" --locale "$locale" \
      --case pre-read-clean --out "$CASE/parity-bad-locale.json" >/dev/null 2>&1; then
    echo "cli-differential accepted the locale '$locale'" >&2; exit 1
  fi
  jq -e '(.complete | not)' "$CASE/parity-bad-locale.json" >/dev/null
done
printf 'Developer tools: option parsing, resource status, source-location, latency and differential contracts passed\n'
