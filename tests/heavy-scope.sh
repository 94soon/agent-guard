#!/bin/sh
# Which pull requests run the path-filtered heavy workflows, and that each
# workflow starts on every pull request and has a gate job that stays green
# when its heavy jobs are skipped.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
SCRIPT=$ROOT/.github/scripts/heavy-scope.sh
fail() { printf 'not ok - %s\n' "$1"; exit 1; }
# $1 workflow, $2 event, $3 expected, $4 changed paths (newline separated)
check() {
  got=$(printf '%s' "$4" | sh "$SCRIPT" "$1" "$2") || fail "$1 $2 exits non-zero"
  [ "$got" = "run=$3" ] || fail "$1 $2 [$4]: got '$got', expected run=$3"
}

while IFS='	' read -r workflow expected path; do
  check "$workflow" pull_request "$expected" "$path"
done <<'EOF'
native-redaction	true	native/hook-core/src/main.rs
native-redaction	true	bench/native/run-packaged.sh
native-redaction	true	scripts/build-hook-core.sh
native-redaction	true	plugins/agent-guard/hooks/launch.sh
native-redaction	true	tests/native-suite.sh
native-redaction	true	tests/redaction-plan.sh
native-redaction	true	tests/fixtures/native-hook-helper-pins.sha256
native-redaction	true	tests/fixtures/cli-differential.json
native-redaction	true	.github/workflows/native-redaction.yml
native-redaction	true	.github/workflows/ci.yml
native-redaction	true	.github/scripts/heavy-scope.sh
native-redaction	true	.github/scripts/merge-hook-core-parts.sh
native-redaction	true	plugins/agent-guard/config/deny-read-paths.txt
native-redaction	true	plugins/agent-guard/config/deny-bash-patterns.txt
native-redaction	true	plugins/agent-guard/config/gitleaks.toml
native-redaction	true	tests/fixtures/masking-fixture-hashes.json
native-redaction	true	tests/selected-bash-locations.json
native-redaction	true	tests/helpers/extract-functions.sh
native-redaction	true	tests/audit-log.sh
native-redaction	true	tests/fixtures/mock-gitleaks
native-redaction	true	plugins/agent-guard/hooks.json
native-redaction	true	plugins/agent-guard/hooks/hooks.json
native-redaction	true	tests/secret-probes.sh
native-redaction	true	tests/fixtures/secret-probe-shapes.tsv
native-redaction	true	tests/verdict/cases.jsonl
native-redaction	false	native/gitleaks-helper/main.go
native-redaction	false	plugins/agent-guard/bin/agent-guard
native-redaction	false	tests/run.sh
native-redaction	false	plugins/agent-guard/bin/lib/gate.sh
native-redaction	true	plugins/agent-guard/bin/lib/data-lockfiles.sh
native-redaction	false	README.md
legacy-tools	true	plugins/agent-guard/bin/agent-guard
legacy-tools	true	plugins/agent-guard/config/deny-read-paths.txt
legacy-tools	true	plugins/agent-guard/hooks/hooks.json
legacy-tools	true	tests/helpers/extract-functions.sh
legacy-tools	true	tests/policy-pack-mask.sh
legacy-tools	true	tests/key-name-masking.sh
legacy-tools	true	tests/fixtures/mock-gitleaks
legacy-tools	true	tests/fixtures/assignment-leftmost.json
legacy-tools	true	.github/workflows/legacy-tools.yml
legacy-tools	true	.github/scripts/heavy-scope.sh
legacy-tools	false	plugins/agent-guard/skills/verify/SKILL.md
legacy-tools	false	tests/fixtures/native-contracts.json
legacy-tools	false	docs/installation.md
gitleaks-rules	true	plugins/agent-guard/config/gitleaks.toml
gitleaks-rules	true	plugins/agent-guard/bin/lib/masking.sh
gitleaks-rules	true	tests/secret-probes.sh
gitleaks-rules	true	tests/fixtures/secret-probe-shapes.tsv
gitleaks-rules	true	tests/helpers/agent-guard-personal
gitleaks-rules	true	.github/scripts/ci-scope.sh
gitleaks-rules	false	plugins/agent-guard/bin/agent-guard
gitleaks-rules	false	plugins/agent-guard/bin/lib/setup.sh
gitleaks-rules	false	tests/run.sh
gitleaks-rules	false	tests/secret-probes-other.sh
gitleaks-helper	true	native/gitleaks-helper/main.go
gitleaks-helper	true	scripts/build-gitleaks-helper.sh
gitleaks-helper	true	bench/gitleaks-helper/compare-off.sh
gitleaks-helper	true	plugins/agent-guard/bin/lib/gitleaks.sh
gitleaks-helper	true	plugins/agent-guard/config/gitleaks.toml
gitleaks-helper	true	plugins/agent-guard/config/gitleaks-helper.sha256
gitleaks-helper	true	tests/gitleaks-helper-corpus.sh
gitleaks-helper	true	tests/fixtures/fake-gitleaks-helper.py
gitleaks-helper	true	.github/scripts/helper-call-sites.sh
gitleaks-helper	true	.github/workflows/gitleaks-helper.yml
gitleaks-helper	true	.github/scripts/heavy-scope.sh
gitleaks-helper	true	plugins/agent-guard/bin/agent-guard
gitleaks-helper	true	plugins/agent-guard/bin/lib/gate.sh
gitleaks-helper	true	tests/helpers/extract-functions.sh
gitleaks-helper	true	LICENSE
gitleaks-helper	true	THIRD_PARTY_NOTICES.md
gitleaks-helper	false	plugins/agent-guard/config/deny-read-paths.txt
gitleaks-helper	false	tests/run.sh
gitleaks-helper	false	tests/fixtures/native-contracts.json
gitleaks-helper	false	CONTRIBUTING.md
native-platforms	true	native/hook-core/src/main.rs
native-platforms	true	native/gitleaks-helper/main.go
native-platforms	true	bench/native/run-packaged.sh
native-platforms	true	install.sh
native-platforms	true	bootstrap.sh
native-platforms	true	plugins/agent-guard/hooks/launch.sh
native-platforms	true	scripts/build-native-artifact.sh
native-platforms	true	tests/native-install.sh
native-platforms	true	tests/gitleaks-helper.sh
native-platforms	true	.github/workflows/native-platforms.yml
native-platforms	true	.github/scripts/heavy-scope.sh
native-platforms	false	plugins/agent-guard/bin/agent-guard
native-platforms	false	plugins/agent-guard/bin/lib/gate.sh
native-platforms	false	plugins/agent-guard/config/gitleaks.toml
native-platforms	false	tests/run.sh
native-platforms	false	tests/fixtures/mock-gitleaks
native-platforms	false	README.md
EOF

for workflow in native-redaction legacy-tools gitleaks-helper native-platforms; do
  check "$workflow" pull_request true 'README.md
"docs/a\tb.md"'
  check "$workflow" pull_request true ''
  check "$workflow" pull_request false 'README.md
docs/installation.md'
  for event in push schedule workflow_dispatch; do
    check "$workflow" "$event" true ''
  done
done
# One matching path among others is enough.
check legacy-tools pull_request true 'README.md
tests/helpers/extract-functions.sh'
# A change under native/gitleaks-helper/ must not hide a native/ change beside it.
check native-redaction pull_request true 'native/gitleaks-helper/main.go
native/hook-core/src/main.rs'

if printf 'README.md\n' | sh "$SCRIPT" unknown-workflow pull_request >/dev/null 2>&1; then
  fail 'an unknown workflow is refused'
else
  [ $? -eq 2 ] || fail 'an unknown workflow exits 2'
fi

# Only the secret scan and PR ticket run for a pull request to a branch other
# than main. The others filter at the trigger: a job-level condition would
# leave a skipped check that counts as passed once the base changes to main.
main_only() { # $1 workflow: each pull request trigger, if any, is limited to main
  awk '/^on:.*pull_request/ { seen++ }
    /^on:$/ { on = 1; next } on && /^[a-z]/ { exit }
    on && /^ *- *pull_request/ { seen++ }
    on && /^  [a-z_]+:/ { pr = /^  pull_request(_target)?:/; seen += pr; next }
    pr && $0 == "    branches: [main]" { limited++ }
    END { exit seen != limited }' "$1"
}
for wf in "$ROOT"/.github/workflows/*.yml; do
  case ${wf##*/} in pr-ticket.yml | secret-scan.yml) continue ;; esac
  main_only "$wf" || fail "${wf##*/} runs on pull requests to a branch other than main"
done
grep -Fxq '    branches-ignore: [main]' "$ROOT/.github/workflows/secret-scan.yml" \
  || fail 'the secret scan runs on every pull request CI does not'
# Must fail: the same check on a copy without the condition, and on the other
# ways to write a trigger, which have none.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
mutant=$tmp/mutant.yml
grep -Fvx '    branches: [main]' "$ROOT/.github/workflows/ci.yml" > "$mutant"
if main_only "$mutant"; then fail 'control: a missing base condition is not seen'; fi
for on in 'on:\n  - push\n  - pull_request\n' 'on:\n- pull_request_target\n' 'on: [push, pull_request_target]\n' \
  'on:\n  pull_request_target:\n    types: [opened]\n' \
  'on:\n  pull_request:\n    branches: [main]\n  pull_request_target:\n'; do
  printf "${on}jobs:\n" > "$mutant"
  if main_only "$mutant"; then fail "control: no base condition in: $on"; fi
done
printf 'on:\n  pull_request_target:\n    branches: [main]\njobs:\n' > "$mutant"
main_only "$mutant" || fail 'a pull_request_target limited to main is refused'

# A pass of the secret scan must not count as a required check, and its scanner
# is the one ci.yml pins: its own command, run beside a ci.yml with other pins,
# must print those.
jq -r '.protection.required_status_checks.contexts[]' "$ROOT/tests/fixtures/github-api/release/main-branch.json" > "$tmp/required"
mkdir -p "$tmp/.github/workflows"
sed -e 's/^  GITLEAKS_VERSION: ".*"$/  GITLEAKS_VERSION: "0.0.1"/' \
  -e 's/^  GITLEAKS_CHECKSUM_LINUX_X64: ".*"$/  GITLEAKS_CHECKSUM_LINUX_X64: "other"/' \
  "$ROOT/.github/workflows/ci.yml" > "$tmp/.github/workflows/ci.yml"
own_scan() { # $1 workflow
  sed -n 's/^    name: //p' "$1" > "$tmp/names"
  [ -s "$tmp/names" ] && ! grep -Fxq -f "$tmp/required" "$tmp/names" || return 1
  : > "$tmp/pin"
  (cd "$tmp" && GITHUB_OUTPUT=pin sh -c "$(grep '^ *sed .*GITHUB_OUTPUT' "$1")" 2>/dev/null) || return 1
  [ "$(cat "$tmp/pin")" = 'version=0.0.1
checksum=other' ] \
    && grep -Fq 'gitleaks-version: ${{ steps.pin.outputs.version }}' "$1" \
    && grep -Fq 'gitleaks-checksum: ${{ steps.pin.outputs.checksum }}' "$1"
}
own_scan "$ROOT/.github/workflows/secret-scan.yml" \
  || fail 'secret-scan.yml shares a required check name or does not read its scanner pin from ci.yml'
for change in 's/^    name: .*/    name: Agent Guard/' 's/workflows\/ci\.yml/workflows\/release.yml/' \
  's/steps\.pin\.outputs\.version/env.GITLEAKS_VERSION/' 's/steps\.pin\.outputs\.checksum/env.CHECKSUM/'; do
  sed "$change" "$ROOT/.github/workflows/secret-scan.yml" > "$mutant"
  if own_scan "$mutant"; then fail "control: the secret scan passes after: $change"; fi
done

# Every heavy workflow starts on each pull request to main (a path filter would leave
# its required check pending) and ends in one gate that runs even when the
# scope or a heavy job failed.
for workflow in native-redaction legacy-tools gitleaks-helper native-platforms; do
  wf=$ROOT/.github/workflows/$workflow.yml
  on=$(awk '/^on:$/ { on = 1; next } on && /^[a-z]/ { exit } on' "$wf")
  printf '%s\n' "$on" | grep -Fxq '  pull_request:' || fail "$workflow.yml does not start on pull requests"
  if printf '%s\n' "$on" | grep -Eq '^    (paths|paths-ignore):'; then
    fail "$workflow.yml filters a trigger by path"
  fi
  [ "$(grep -c '^    if: always()$' "$wf")" -eq 1 ] || fail "$workflow.yml has no single always() gate"
  grep -Fq 'run: sh .github/scripts/heavy-gate.sh' "$wf" || fail "$workflow.yml gate does not run heavy-gate.sh"
done
# The gate: every result combination of the scope and the heavy jobs.
gate() { # $1 expected (pass|fail), $2 scope result, $3 run, $4 job results
  if SCOPE_RESULT=$2 RUN=$3 RESULTS=$4 sh "$ROOT/.github/scripts/heavy-gate.sh" >/dev/null 2>&1; then got=pass; else got=fail; fi
  [ "$got" = "$1" ] || fail "gate scope=$2 run=$3 jobs=[$4]: got $got, expected $1"
}
gate pass success true 'success success'
gate fail success true 'success failure'
gate fail success true 'success cancelled'
gate fail success true 'success skipped'
gate pass success false 'skipped skipped'
gate fail success false 'skipped success'
gate fail failure true 'success success'
gate fail failure false 'skipped skipped'
gate fail cancelled false 'skipped skipped'

printf 'ok - heavy workflows run on the paths they cover, skip otherwise and end in a gate\n'
