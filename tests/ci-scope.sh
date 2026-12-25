#!/usr/bin/env sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
pass=0
pr_legs=4
check() {
  event=$1 branch=$2 scope=$3 changed=${4-} tests=${5:-true}
  actual=$(printf '%s' "$changed" | sh "$ROOT/.github/scripts/ci-scope.sh" "$event" "$branch" ${ordinary+"$ordinary"})
  case "$scope" in
    full) expected=$(printf '%s\n' 'oses=["ubuntu-latest","macos-latest"]' 'check_prefix=Test') ;;
    subset) expected=$(printf '%s\n' 'oses=["ubuntu-latest"]' 'check_prefix=PR subset test') ;;
    main) expected=$(printf '%s\n' 'oses=["ubuntu-latest"]' 'check_prefix=Main subset test') ;;
  esac
  # Linux runs all three scanner parts, while full runs add the macOS legs.
  include=$(printf '%s\n' "$actual" | sed -n 's/^include=//p')
  printf '%s\n' "$include" | jq -e 'type == "array" and length == 8 and all(.[]; (.os // "ubuntu-latest") == "ubuntu-latest") and ([.[] | select(.shards == "4") | .part] | sort) == ["1","2","3"]' > /dev/null \
    || { printf 'not ok - include is the Linux suites for %s\n' "$event"; exit 1; }
  macos=$(printf '%s\n' "$actual" | sed -n 's/^macos=//p')
  macos_legs=$(printf '%s\n' "$macos" | jq '[.[] | select(.os == "macos-latest" and (.suite | type) == "string" and (.shards | type) == "string" and .timeout_minutes == 25)] | length') \
    || { printf 'not ok - macos is JSON for %s\n' "$event"; exit 1; }
  [ "$macos_legs" = "$(printf '%s\n' "$macos" | jq length)" ] || { printf 'not ok - every macOS leg is complete for %s\n' "$event"; exit 1; }
  # An ordinary pull request with no readable list gets the pull request's
  # macOS legs: the core and the three scanner parts.
  legs=${6-}
  if [ -z "$legs" ]; then
    case "$scope" in full) legs=11 ;; *) legs=0 ;; esac
    case "$scope:$changed:$branch" in subset::release/*) ;; subset::*) legs=$pr_legs ;; esac
  fi
  [ "$macos_legs" = "$legs" ] || { printf 'not ok - macOS legs for %s/%s [%s]: %s\n' "$event" "$branch" "$changed" "$macos_legs"; exit 1; }
  if [ "$scope" = subset ] && [ "$macos_legs" = "$pr_legs" ]; then
    [ "$(printf '%s\n' "$macos" | jq -r 'map(.bundle + " " + .shards + "/" + (.part // "")) | join(",")')" \
      = 'core 1/,scanner 4/1,scanner-cache 4/2,scanner-failure 4/3' ] \
      || { printf 'not ok - a pull request runs the core and scanner macOS legs: %s\n' "$macos"; exit 1; }
  fi
  # The macOS run step passes a leg's part, as the Linux one does.
  [ "$scope" != full ] || printf '%s\n' "$macos" | jq -e '[.[] | select(.shards == "4") | .part] == ["1","2","3"]' >/dev/null \
    || { printf 'not ok - a full run runs the three scanner parts on macOS\n'; exit 1; }
  # gitleaks_rules has rows of its own, by the rule suites below.
  actual=$(printf '%s\n' "$actual" | grep -v '^include=\|^macos=\|^gitleaks_rules=')
  # A pull request kills a sample of a hook call's forks, anything else all.
  sweep=all
  [ "$scope" != subset ] || sweep=sample
  expected=$(printf '%s\ntests=%s\nfork_sweep=%s' "$expected" "$tests" "$sweep")
  if [ "$actual" != "$expected" ]; then
    printf 'not ok - CI scope for %s/%s [%s]\n' "$event" "$branch" "$changed"
    exit 1
  fi
  pass=$((pass + 1))
}

check pull_request feature/ci subset
check pull_request main subset
check pull_request '' subset
check pull_request release subset
check pull_request prerelease/v1 subset
check pull_request feature/release/v1 subset
check pull_request Release/v1 subset
check pull_request 'release-x/v1' subset
# Release verification dispatches the full run at the release PR's SHA, so
# the release PR's own run skips the suites.
check pull_request release/ subset '' false
check pull_request release/v1.2.3 subset '' false
check pull_request release/nested/version subset '' false
check push main full
check push release/v1.2.3 full
check push refs/tags/v1.2.3 full
check workflow_dispatch feature/ci full
check workflow_dispatch main full
check release v1.2.3 full
# Documentation-only pull requests skip the suites; any other path, an
# unreadable list or a quoted path runs them. Main never skips; a release PR
# always does, whatever it changes.
check pull_request feature/docs subset 'docs/installation.md' false
check pull_request feature/docs subset 'README.md
README.ko.md
docs/verification.ja.md
CONTRIBUTING.md' false
check pull_request feature/docs subset 'docs/installation.md
plugins/agent-guard/bin/agent-guard' true
check pull_request feature/docs subset 'CHANGELOG.md' true
check pull_request feature/docs subset 'docs.sh' true
check pull_request feature/docs subset '"docs/a\tb.md"' true "$pr_legs"
check pull_request feature/docs subset '' true
check pull_request release/v1.2.3 subset 'docs/installation.md' false
check pull_request release/v1.2.3 subset 'plugins/agent-guard/bin/agent-guard' false
check push main full 'docs/installation.md' true
# A pull request that changes a macOS-sensitive file runs the macOS legs.
for path in install.sh bootstrap.sh plugins/agent-guard/hooks/launch.sh \
    native/gitleaks-helper/internal/local/peer_darwin.go scripts/build-hook-core.sh \
    scripts/install-native-test-tools.sh tests/fixtures/fork-crash.c \
    .github/scripts/ci-scope.sh .github/workflows/ci.yml '"a\tb"'; do
  check pull_request feature/mac subset "$path" true "$pr_legs"
done
check pull_request feature/mac subset 'docs/installation.md
install.sh' true "$pr_legs"
for path in plugins/agent-guard/bin/agent-guard native/gitleaks-helper/internal/local/peer_linux.go \
    tools/install.sh tests/native-install.sh; do
  check pull_request feature/mac subset "$path" true 0
done
check pull_request release/v1.2.3 subset 'install.sh' false 0

# A main push of an ordinary PR merge runs every suite on Linux only; the
# macOS legs run on release merges and manual runs (release verification).
# Only an explicit ordinary=true narrows it.
ordinary=true
check push main main
check push main main 'docs/installation.md' true
check pull_request feature/ci subset
check pull_request release/v1.2.3 subset '' false
check workflow_dispatch main full
for ordinary in false '' TRUE yes; do
  check push main full
done
unset ordinary

# Pin the wiring as well as the producer: no event-specific name fallback.
grep -Fq 'name: ${{ needs.secret-guard.outputs.check_prefix }} (${{ matrix.os }})' "$ROOT/.github/workflows/ci.yml"
grep -Fq 'needs: [secret-guard, test-shard, test-shard-macos, release-evidence, long-input]' "$ROOT/.github/workflows/ci.yml"
grep -Fq 'check_prefix: ${{ steps.scope.outputs.check_prefix }}' "$ROOT/.github/workflows/ci.yml"
# macOS legs and the suites are gated on the same scope decision; every
# Linux leg still starts, so each required name reports.
grep -Fq 'include: ${{ fromJSON(needs.secret-guard.outputs.include) }}' "$ROOT/.github/workflows/ci.yml"
grep -Fq 'macos: ${{ steps.scope.outputs.macos }}' "$ROOT/.github/workflows/ci.yml"
# The macOS legs are a job of their own, so that one cap holds the account's
# macOS runners; their check names are the ones release.yml consumes.
macos_job=$(awk '/^  test-shard-macos:$/ { on = 1; next } on && /^  [a-z-]+:$/ { exit } on' "$ROOT/.github/workflows/ci.yml")
printf '%s\n' "$macos_job" | grep -Fxq '    name: ${{ matrix.suite }} (${{ matrix.os }})' \
  && printf '%s\n' "$macos_job" | grep -Fxq '        include: ${{ fromJSON(needs.secret-guard.outputs.macos) }}' \
  && printf '%s\n' "$macos_job" | grep -Fxq '      max-parallel: 4' \
  && printf '%s\n' "$macos_job" | grep -Fxq '          AGENT_GUARD_TEST_PART: ${{ matrix.part }}' \
  && printf '%s\n' "$macos_job" | grep -Fq "needs.secret-guard.outputs.macos != '[]'" \
  || { printf 'not ok - the macOS legs are one capped job named by suite and OS\n'; exit 1; }
linux_job=$(awk '/^  test-shard:$/ { on = 1; next } on && /^  [a-z-]+:$/ { exit } on' "$ROOT/.github/workflows/ci.yml")
printf '%s\n' "$linux_job" | grep -Fxq '        os: [ubuntu-latest]' || { printf 'not ok - the shard job runs Linux only\n'; exit 1; }
grep -Fxq '      fork_sweep: ${{ steps.scope.outputs.fork_sweep }}' "$ROOT/.github/workflows/ci.yml" \
  && printf '%s\n' "$linux_job" | grep -Fxq '          AGENT_GUARD_TEST_FORK_SWEEP: ${{ needs.secret-guard.outputs.fork_sweep }}' \
  || { printf 'not ok - the shard job passes the fork sweep the scope chose\n'; exit 1; }
# The bundle runner takes every leg's partition list: it checks the list
# before it needs a runner's directories.
sh "$ROOT/.github/scripts/ci-scope.sh" workflow_dispatch main </dev/null \
  | sed -nE 's/^(include|macos)=//p' | jq -r '.[].shards' | sort -u \
  | while IFS= read -r shards; do
    # shellcheck disable=SC2086
    said=$(env -u RUNNER_TEMP bash "$ROOT/.github/scripts/run-test-bundle.sh" $shards 2>&1) || :
    case $said in
      *RUNNER_TEMP*) ;;
      *) printf 'not ok - the bundle runner refuses the partitions %s: %s\n' "$shards" "$said"; exit 1 ;;
    esac
  done
# Every macOS check name release.yml requires is a leg of a full run.
full_macos=$(sh "$ROOT/.github/scripts/ci-scope.sh" workflow_dispatch main </dev/null | sed -n 's/^macos=//p' \
  | jq -r '.[] | "\(.suite) (\(.os))"')
awk -F '\t' '$1 == "ci.yml" && $2 ~ /[(]macos-latest[)]$/ && $2 !~ /^Test / { print $2 }' "$ROOT/.github/release-checks.tsv" \
  | while IFS= read -r name; do
    printf '%s\n' "$full_macos" | grep -Fxq -- "$name" || { printf 'not ok - release requires a macOS leg a full run lacks: %s\n' "$name"; exit 1; }
  done || exit 1
# The matrix context does not exist in a job-level condition.
if awk '/^    if:/ { on = 1 } on && /matrix[.]/ { found = 1 } /^    [a-z-]+:/ && !/^    if:/ { on = 0 } END { exit !found }' "$ROOT/.github/workflows/ci.yml"; then
  fail 'no job-level condition reads the matrix'
fi
[ "$(grep -c "needs.secret-guard.outputs.tests == 'true'" "$ROOT/.github/workflows/ci.yml")" -ge 7 ]
# Heavy workflows use the same complete jobs on the daily and release dispatches.
triggers() { awk '/^on:$/ { on = 1; next } on && /^[a-z]/ { exit } on && /^  [a-z_]+:/ { sub(/^  /, ""); sub(/:.*$/, ""); print }' "$1" | tr '\n' ' '; }
trigger_tmp=$(mktemp -d)
for workflow in mutation-check native-redaction gitleaks-helper legacy-tools native-platforms; do
  file="$ROOT/.github/workflows/$workflow.yml"
  # The path-filtered ones also start on a pull request (heavy-scope.sh), and
  # native-redaction on a main push.
  case "$workflow" in
    native-redaction|gitleaks-helper|mutation-check) want='schedule workflow_dispatch pull_request push ' ;;
    *) want='schedule workflow_dispatch pull_request ' ;;
  esac
  [ "$(triggers "$file")" = "$want" ] || fail "$workflow runs on $want only"
  [ "$(grep -c '^    - cron:' "$file")" -eq 1 ] || fail "$workflow has one daily schedule"
  grep -F 'for file in ' "$ROOT/.github/workflows/performance.yml" | grep -Fwq "$workflow.yml" \
    || fail "failures of $workflow reach the issue writer"
done
# CI has no nightly run either: a main push covers its Linux checks and the
# macOS legs belong to release verification (about 2.6 runner hours a day).
[ "$(triggers "$ROOT/.github/workflows/ci.yml")" = 'workflow_dispatch pull_request push ' ] \
  || { printf 'not ok - CI runs on dispatch, pull requests and pushes only: %s\n' "$(triggers "$ROOT/.github/workflows/ci.yml")"; rm -rf "$trigger_tmp"; exit 1; }
awk '{ print } /^on:$/ { print "  schedule:" }' "$ROOT/.github/workflows/ci.yml" > "$trigger_tmp/ci.yml"
[ "$(triggers "$trigger_tmp/ci.yml")" != 'workflow_dispatch pull_request push ' ] \
  || { printf 'not ok - control: a CI schedule is not seen\n'; rm -rf "$trigger_tmp"; exit 1; }
! grep -Fq 'schedule' "$ROOT/.github/workflows/ci.yml" \
  || { printf 'not ok - ci.yml has no schedule condition left\n'; rm -rf "$trigger_tmp"; exit 1; }
rm -rf "$trigger_tmp"

# Performance measurement runs nightly, manually and on release PRs, outside
# the native qualification run that release reads. Only the schedule-only
# notify job may write issues, and release only warns about performance.
fail() {
  printf 'not ok - %s\n' "$1"
  exit 1
}
# Execute the aggregate's real shell block: a missing, skipped or failed
# timing matrix must not be hidden by successful ordinary shards.
aggregate=$(awk '/^  test:$/ { on = 1; next } on && /^  [a-z-]+:/ { exit } on' "$ROOT/.github/workflows/ci.yml")
printf '%s\n' "$aggregate" | grep -Fq 'LONG_INPUT_RESULT: ${{ needs.long-input.result }}' \
  || fail 'the aggregate receives the timing matrix result'
aggregate_tmp=$(mktemp -d)
trap 'rm -rf "$aggregate_tmp"' 0
printf '%s\n' "$aggregate" | awk '/^        run: \|$/ { on = 1; next } on && /^          / { print substr($0, 11) }' \
  >"$aggregate_tmp/check.sh"
[ -s "$aggregate_tmp/check.sh" ] || fail 'the aggregate has an executable result check'
# A subset run selects no macOS leg; the cases below the loop give a full run.
export MACOS_LEGS='[]' MACOS_RESULT=skipped
REUSED=false EVIDENCE_RESULT=skipped SHARDS_RESULT=success LONG_INPUT_RESULT=success sh "$aggregate_tmp/check.sh" || fail 'both successful inputs pass'
for result in failure cancelled skipped ''; do
  # A full run, or a scope that could not be read, needs every macOS leg.
  for legs in '[{"os":"macos-latest"}]' ''; do
    if MACOS_LEGS=$legs MACOS_RESULT=$result REUSED=false EVIDENCE_RESULT=skipped SHARDS_RESULT=success LONG_INPUT_RESULT=success \
        sh "$aggregate_tmp/check.sh" >/dev/null 2>&1; then
      fail "a non-successful macOS leg fails the aggregate ($result, legs '$legs')"
    fi
  done
  if REUSED=false EVIDENCE_RESULT=skipped SHARDS_RESULT=success LONG_INPUT_RESULT="$result" sh "$aggregate_tmp/check.sh" >/dev/null 2>&1; then
    fail 'a non-successful timing matrix fails the aggregate'
  fi
  if REUSED=false EVIDENCE_RESULT=skipped SHARDS_RESULT="$result" LONG_INPUT_RESULT=success sh "$aggregate_tmp/check.sh" >/dev/null 2>&1; then
    fail 'a non-successful shard fails the aggregate'
  fi
done
REUSED=true EVIDENCE_RESULT=success SHARDS_RESULT=skipped LONG_INPUT_RESULT=skipped sh "$aggregate_tmp/check.sh" \
  || fail 'evidence from the identical tested tree can replace the skipped jobs'
MACOS_LEGS='[{"os":"macos-latest"}]' MACOS_RESULT=success REUSED=false EVIDENCE_RESULT=skipped SHARDS_RESULT=success LONG_INPUT_RESULT=success \
  sh "$aggregate_tmp/check.sh" || fail 'a full run passes with every leg'
# The same for the two legs of a pull request, as ci-scope.sh prints them.
pr_legs=$(printf 'install.sh\n' | sh "$ROOT/.github/scripts/ci-scope.sh" pull_request feature/mac | sed -n 's/^macos=//p')
MACOS_LEGS=$pr_legs MACOS_RESULT=success REUSED=false EVIDENCE_RESULT=skipped SHARDS_RESULT=success LONG_INPUT_RESULT=success \
  sh "$aggregate_tmp/check.sh" || fail 'a pull request passes when its macOS legs pass'
if MACOS_LEGS=$pr_legs MACOS_RESULT=failure REUSED=false EVIDENCE_RESULT=skipped SHARDS_RESULT=success LONG_INPUT_RESULT=success \
    sh "$aggregate_tmp/check.sh" >/dev/null 2>&1; then
  fail 'a failed macOS leg of a pull request fails the aggregate'
fi
MACOS_LEGS='[{"os":"macos-latest"}]' MACOS_RESULT=skipped REUSED=true EVIDENCE_RESULT=success SHARDS_RESULT=skipped LONG_INPUT_RESULT=success \
  sh "$aggregate_tmp/check.sh" || fail 'verified release evidence replaces the macOS legs too'
printf '%s\n' "$aggregate" | grep -Fq 'MACOS_LEGS: ${{ needs.secret-guard.outputs.macos }}' \
  && printf '%s\n' "$aggregate" | grep -Fq 'MACOS_RESULT: ${{ needs.test-shard-macos.result }}' \
  || fail 'the aggregate receives the macOS legs and their result'
unset MACOS_LEGS MACOS_RESULT
rm -rf "$aggregate_tmp"
trap - 0
pass=$((pass + 25))
# Publication and release-tree reuse share the required-check manifest.
for variant in mawk gawk busybox; do
  check=$(printf 'ci.yml\tLarge hook inputs (%s)' "$variant")
  grep -Fxq "$check" "$ROOT/.github/release-checks.tsv" || fail 'release requires all three awk timings'
done
check=$(printf 'ci.yml\tCore, host adapters and Git (partition 3) (macos-latest)')
grep -Fxq "$check" "$ROOT/.github/release-checks.tsv" || fail 'release requires the macOS partition 3 check'
for name in 'Core, host adapters and Git (partition 6) (macos-latest)' 'Command policies (partition 7) (macos-latest)' 'Command policies (partition 8) (macos-latest)'; do
  check=$(printf 'ci.yml\t%s' "$name")
  grep -Fxq "$check" "$ROOT/.github/release-checks.tsv" || fail "release requires the macOS check $name"
done
pass=$((pass + 4))
grep -Fq 'env AGENT_GUARD_TEST_REQUIRE_AWKS= AGENT_GUARD_TEST_LONG_INPUT_AWKS=default sh' "$ROOT/tests/run.sh" \
  || fail 'the default-awk subset clears inherited implementation requirements'
# Overridable so a must-fail control can point the checks at a mutated copy.
perf=${CI_SCOPE_PERFORMANCE_WORKFLOW:-$ROOT/.github/workflows/performance.yml}
perf_scope=${CI_SCOPE_PERFORMANCE_SCOPE:-$ROOT/.github/scripts/performance-scope.sh}
native="$ROOT/.github/workflows/native-platforms.yml"
[ -f "$perf" ] || fail 'performance workflow exists'
if grep -Eq '^  push:' "$perf"; then fail 'performance does not run on push'; fi
grep -Fq "    - cron: '" "$perf" || fail 'performance runs on a schedule'
grep -Fq '  workflow_dispatch:' "$perf" || fail 'performance runs on dispatch'
# Every pull request runs the workflow, so the shell instruction count exists
# on each one and can be required; the scope script picks what it measures.
awk '/^on:$/ { on = 1; next } on && /^[a-z]/ { exit } on' "$perf" | grep -Fxq '  pull_request:' \
  || fail 'performance runs on pull requests'
if awk '/^on:$/ { on = 1; next } on && /^[a-z]/ { exit } on' "$perf" | grep -Eq '^    (paths|paths-ignore):'; then
  fail 'no path filter can keep the shell instruction count off a pull request to main'
fi
perf_case() { # $1 event, $2 packaged, $3 instruction_count, $4 changed paths (newline separated)
  got=$(printf '%s' "$4" | sh "$perf_scope" "$1" | tr '\n' ' ') \
    || fail "performance scope runs for $1"
  [ "$got" = "packaged=$2 instruction_count=$3 " ] || fail "performance scope for $1 [$4]: got '$got'"
  pass=$((pass + 1))
}
perf_case schedule true true ''
perf_case workflow_dispatch true true ''
perf_case pull_request true true 'plugins/agent-guard/.claude-plugin/plugin.json'
perf_case pull_request true true '.github/workflows/performance.yml'
perf_case pull_request true true '.github/scripts/performance-scope.sh'
perf_case pull_request true true 'bench/instruction-count/run.sh'
perf_case pull_request true false 'bench/native/run-packaged.sh'
perf_case pull_request true false 'native/devtools/src/main.rs'
perf_case pull_request true false 'scripts/build-native-artifact.sh'
perf_case pull_request true false 'scripts/install-native-test-tools.sh'
perf_case pull_request false true 'plugins/agent-guard/bin/agent-guard'
perf_case pull_request false true 'plugins/agent-guard/config/gitleaks.toml'
perf_case pull_request false true 'plugins/agent-guard/hooks/hooks.json'
perf_case pull_request false true 'bench/process-count/fake-gitleaks.c'
perf_case pull_request false true 'tests/fixtures/mock-gitleaks'
perf_case pull_request false true '.github/scripts/write-performance-source.sh'
perf_case pull_request false true "README.md
plugins/agent-guard/bin/agent-guard"
# A path git still quotes cannot be matched; it counts as relevant to both.
perf_case pull_request true true '"plugins/agent-guard/a\tb"'
perf_case pull_request false false 'README.md'
perf_case pull_request false false 'docs/installation.ko.md'
perf_case pull_request false false 'tests/run.sh'
perf_case pull_request false false 'tests/fixtures/mock-gitleaks-extra'
perf_case pull_request false false 'xplugins/agent-guard/bin/agent-guard'
perf_case pull_request false false 'bench/process-count/run.sh'
perf_case pull_request false false ''
[ "$(awk '/^permissions:/ { on = 1; next } /^[^ ]/ { on = 0 } on' "$perf")" = '  contents: read' ] \
  || fail 'performance workflow token is read-only'
[ "$(grep -c 'issues: write' "$perf")" -eq 1 ] || fail 'one job writes issues'
notify=$(awk '/^  notify:/ { on = 1 } on' "$perf")
printf '%s\n' "$notify" | grep -Fq 'issues: write' || fail 'notify job holds the issue permission'
printf '%s\n' "$notify" | grep -Fq 'select(.head_repository.full_name == $repo' || fail 'notify accepts heavy results only from this repository'
printf '%s\n' "$notify" | grep -Fq '.event == "workflow_dispatch" or (.event == "schedule" and $file != "performance.yml")' || fail 'notify accepts only daily and dispatched heavy results'
printf '%s\n' "$notify" | grep -Fq "if [ \"\$EVENT_SCHEDULE\" = '13 */2 * * *' ]; then" || fail 'a separate schedule reports heavy run failures'
printf '%s\n' "$notify" | grep -Fq "if: github.event.schedule != '13 */2 * * *'" || fail 'notify avoids downloading evidence from other runs'
watch=$(mktemp -d)
trap 'rm -rf "$watch"' 0
printf '%s\n' "$notify" | awk '/^          if \[ "\$EVENT_SCHEDULE"/ { on = 1 }
  on { print substr($0, 11) } on && /^          fi$/ { exit }' > "$watch/step.sh"
[ -s "$watch/step.sh" ] || fail 'the issue schedule has a run block'
cp "$ROOT/tests/helpers/fake-gh" "$watch/gh"
mkdir "$watch/rules"
# Five runs of the recorded response, patched into the cases the step must tell apart.
jq '[{workflow_runs: (
  .workflow_runs[0] + {head_repository:{full_name:"fixture/guard"}, event:"workflow_dispatch",
    conclusion:"failure", name:"Rule mutation check", head_sha:"fixture", run_attempt:1}
  | [(. + {id:23}), (. + {id:24}),
     (. + {id:25,event:"pull_request"}),
     (. + {id:26,head_repository:{full_name:"foreign/guard"}}),
     (. + {id:27,conclusion:"success"})]
)}]' "$ROOT/tests/fixtures/github-api/actions-runs.json" > "$watch/rules/mutation-runs.json"
printf '[{"workflow_runs":[]}]\n' > "$watch/rules/no-runs-synthetic.json"
printf '[[{"user":{"login":"github-actions[bot]"},"body":"<!-- agent-guard-ci-run:24/1 -->"}]]\n' > "$watch/rules/issues-synthetic.json"
printf 'match *actions/workflows/mutation-check.yml/runs*\nbody mutation-runs.json\n' > "$watch/rules/1.rule"
printf 'match *actions/workflows/*/runs*\nbody no-runs-synthetic.json\n' > "$watch/rules/2.rule"
printf 'match *fixture/guard/issues*\nbody issues-synthetic.json\n' > "$watch/rules/3.rule"
printf 'match issue create*\n' > "$watch/rules/4.rule"
printf '#!/bin/sh\necho 2026-01-01T00:00:00Z\n' > "$watch/date"
chmod +x "$watch/date"
PATH="$watch:$PATH" EVENT_SCHEDULE='13 */2 * * *' REPO=fixture/guard GITHUB_SERVER_URL=https://example.invalid \
  RUNNER_TEMP="$watch" FAKE_RESPONSES="$watch/rules" FAKE_CALL_LOG="$watch/calls" \
  bash -eo pipefail "$watch/step.sh" || fail 'the issue-only schedule runs with fixture data'
[ "$(grep -c '^issue create ' "$watch/calls")" -eq 1 ] \
  && [ "$(grep -c '^실행: ' "$watch/issue.md")" -eq 1 ] \
  && grep -Fq 'https://example.invalid/fixture/guard/actions/runs/23' "$watch/issue.md" \
  || fail 'only a new failed dispatch from this repository opens an issue'
rm -rf "$watch"
trap - 0
# continue-on-error would turn a failed measurement into success for needs.*.result.
if awk '/^jobs:/ { on = 1 } /^  notify:/ { on = 0 } on' "$perf" | grep -Fq 'continue-on-error'; then
  fail 'measurement failures reach notify'
fi
printf '%s\n' "$notify" | grep -Fxq '    needs: [build, instruction-count, performance]' || fail 'notify waits for every measurement'
for result in failure cancelled skipped; do
  printf '%s\n' "$notify" | grep -Fq "contains(needs.*.result, '$result')" || fail "notify reports a $result measurement"
done
# No concurrency group: a pending notify job would be cancelled and its report lost.
if printf '%s\n' "$notify" | grep -Fq 'concurrency:'; then fail 'notify is never cancelled as pending'; fi
printf '%s\n' "$notify" | grep -Fq 'gh issue close "$created"' || fail 'overlapping notify runs fold into one issue'
printf '%s\n' "$notify" | grep -Fq '[ "$number" -lt "$created" ]' || fail 'notify folds only into a smaller issue number'
printf '%s\n' "$notify" | grep -Fq 'sh .github/scripts/performance-issue-body.sh "$RUNNER_TEMP/evidence" "$failed"' \
  || fail 'notify builds the body with the tested script'
# The body and verdict scripts read evidence/<artifact>/ (#715).
for artifact in packaged-performance instruction-count; do
  printf '%s\n' "$notify" | grep -A1 -Fx "          name: $artifact" \
    | grep -Fxq "          path: \${{ runner.temp }}/evidence/$artifact" \
    || fail "notify downloads $artifact into its own evidence directory"
done
# Run notify's own body lines where the script is missing, as after a failed checkout.
fallback=$(mktemp -d)
printf '%s\n' "$notify" | awk '/^      - name: Open or update the nightly performance issue$/ { job = 1 } job && /^          body="\$RUNNER_TEMP\/issue.md"$/ { on = 1 } on { print substr($0, 11) } on && /^          fi$/ { exit }' \
  > "$fallback/body-lines.sh"
(cd "$fallback" && RUNNER_TEMP="$fallback" RUN_URL=https://example.invalid/run HEAD_SHA=synthetic-sha \
  failed='- Packaged performance evidence: failure' sh -eu body-lines.sh 2>/dev/null) \
  && grep -Fxq 'nightly run: https://example.invalid/run' "$fallback/issue.md" \
  && grep -Fxq '커밋: synthetic-sha' "$fallback/issue.md" \
  && grep -Fxq '이슈 본문을 만들지 못했습니다. run 로그와 artifact를 확인하세요.' "$fallback/issue.md" \
  && grep -Fxq -- '- Packaged performance evidence: failure' "$fallback/issue.md" \
  || { rm -rf "$fallback"; fail 'a body script failure still opens the issue with the run, commit and jobs'; }
rm -rf "$fallback"
sh "$ROOT/tests/performance-issue-body.sh" > /dev/null || fail 'nightly issue body fixtures'
# Performance evidence gates shell instructions against the latest release:
# a 5% rise beyond the script-size share, or no measurement, fails the job.
shell_gate=$(awk '/^  instruction-count:$/ { on = 1 } on && /^  [a-z-]+:$/ && !/^  instruction-count:$/ { exit } on' "$perf")
[ -n "$shell_gate" ] || fail 'performance evidence has the shell instruction count job'
printf '%s\n' "$shell_gate" | grep -Fq 'name: Shell instruction count against the latest release' \
  && printf '%s\n' "$shell_gate" | grep -Fq 'release=$(git -C head merge-base "$candidate" HEAD) || continue' \
  && printf '%s\n' "$shell_gate" | grep -Fq 'git -C head worktree add --detach ../base "$release"' \
  || fail 'the shell gate measures against the latest release tag other than the measured commit'
printf '%s\n' "$shell_gate" | grep -Fq 'sh head/bench/instruction-count/run.sh base head "$tsv" 2> "$out/errors.txt" || status=$?' \
  && printf '%s\n' "$shell_gate" | grep -Fq 'sh head/bench/instruction-count/run.sh --check "$tsv" 5 > "$out/over-limit.txt" 2>> "$out/errors.txt" || gate=$?' \
  && printf '%s\n' "$shell_gate" | grep -Fxq '          [ "$gate" -eq 0 ]' \
  || fail 'the shell gate fails above 5% with the tested script'
printf '%s\n' "$shell_gate" | grep -Fq "if: failure() && steps.count.outcome == 'skipped'" \
  && printf '%s\n' "$shell_gate" | grep -Fq 'uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9' \
  && printf '%s\n' "$shell_gate" | grep -Fq 'sudo timeout --kill-after=5 55 apt-get' \
  && printf '%s\n' "$shell_gate" | grep -Fq 'timeout-minutes: 10' \
  || fail 'the shell gate reports a run that never measured and reuses the valgrind cache'
printf '%s\n' "$shell_gate" | grep -Fxq "    if: github.event.schedule != '13 */2 * * *'" || fail 'the shell gate runs only on measurement events'
if printf '%s\n' "$shell_gate" | grep -Eq '^    needs:|continue-on-error'; then fail 'the required shell gate reports independently'; fi
awk '/^  build:$/ { on = 1; next } on && /^  [a-z-]+:$/ { exit } on' "$perf" \
  | grep -Fxq "    if: github.event.schedule == '23 17 * * *' || github.event_name == 'workflow_dispatch'" \
  || fail 'packaged measurement runs only on the daily and dispatched runs'
# Each step after the scope decision measures only when the change reaches the
# measured path; the setup-failure report and the evidence upload still run
# when the decision itself failed.
gate_steps=$(printf '%s\n' "$shell_gate" | awk '
  /^      - / { if (s != "") print s "|" g; s = $0; g = "none"; next }
  /^        if: / { g = substr($0, 13) }
  END { if (s != "") print s "|" g }')
[ "$(printf '%s\n' "$gate_steps" | sed -n 2p)" = '      - name: Decide whether the change reaches the measured path|none' ] \
  || fail 'the shell gate decides its scope right after the checkout'
printf '%s\n' "$gate_steps" | sed -n '3,$p' | while IFS= read -r step; do
  case $step in
    *"|steps.scope.outputs.instruction_count == 'true'"|*"|steps.scope.outputs.instruction_count == 'true' && "*) ;;
    *'Report a run that never reached the measurement|'"failure() && steps.count.outcome == 'skipped'") ;;
    *"upload-artifact@"*"|always() && steps.scope.outputs.instruction_count != 'false'") ;;
    *) fail "the shell gate step is not scoped: $step" ;;
  esac
done || exit 1
[ "$(printf '%s\n' "$gate_steps" | wc -l | tr -d ' ')" -ge 11 ] || fail 'the shell gate keeps its measuring steps'
# Run the job's own scope step on a real history: a docs-only change passes
# at once with a summary that says so, and a CLI change runs the measurement.
scope_step=$(printf '%s\n' "$shell_gate" | awk '
  /^      - name: Decide whether the change reaches the measured path$/ { on = 1; next }
  on && /^      - / { exit }
  on && /^        run: \|$/ { run = 1; next }
  run && /^          / { print substr($0, 11) }')
[ -n "$scope_step" ] || fail 'the shell gate scope step has a run block'
gate_tmp=$(mktemp -d)
trap 'rm -rf "$gate_tmp"' 0
(
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_CEILING_DIRECTORIES="$gate_tmp"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
printf '%s\n' "$scope_step" > "$gate_tmp/scope.sh" || exit 1
for change in docs cli; do
  run="$gate_tmp/$change"
  mkdir -p "$run/head/.github/scripts" "$run/head/plugins/agent-guard/bin" "$run/temp" || exit 1
  cp "$perf_scope" "$run/head/.github/scripts/" || exit 1
  printf '#!/bin/sh\n' > "$run/head/plugins/agent-guard/bin/agent-guard" && printf '# demo\n' > "$run/head/README.md" || exit 1
  git init -q "$run/head" && git -C "$run/head" add . \
    && git -C "$run/head" -c user.email=t@example.test -c user.name=t commit -qm base || exit 1
  case $change in
    docs) printf 'more\n' >> "$run/head/README.md" ;;
    cli) printf ':\n' >> "$run/head/plugins/agent-guard/bin/agent-guard" ;;
  esac || exit 1
  git -C "$run/head" -c user.email=t@example.test -c user.name=t commit -qam "$change" || exit 1
  : > "$run/output" && : > "$run/summary" && cp "$gate_tmp/scope.sh" "$run/" || exit 1
  (cd "$run" && EVENT_NAME=pull_request RUNNER_TEMP="$run/temp" GITHUB_OUTPUT="$run/output" \
    GITHUB_STEP_SUMMARY="$run/summary" sh -e scope.sh) < /dev/null \
    || fail "the shell gate scope step runs on a $change change"
  case $change in
    docs)
      grep -Fxq instruction_count=false "$run/output" || fail 'a docs-only change skips the measurement'
      grep -Fq '측정하지 않고 통과합니다' "$run/summary" || fail 'a skipped measurement says so in the summary' ;;
    cli)
      grep -Fxq instruction_count=true "$run/output" || fail 'a CLI change runs the measurement'
      [ ! -s "$run/summary" ] || fail 'a measured change writes no skip summary' ;;
  esac
done
# A diff that cannot run fails the step rather than skip the measurement.
run="$gate_tmp/nohistory"
mkdir -p "$run/head" "$run/temp" && git init -q "$run/head" || exit 1
cp "$gate_tmp/scope.sh" "$run/" || exit 1
if (cd "$run" && EVENT_NAME=pull_request RUNNER_TEMP="$run/temp" GITHUB_OUTPUT="$run/output" \
    GITHUB_STEP_SUMMARY="$run/summary" sh -e scope.sh) > /dev/null 2>&1 < /dev/null; then
  fail 'a scope diff that cannot run fails the shell gate'
fi
) || exit 1
rm -rf "$gate_tmp"
trap - 0
pass=$((pass + 3))
grep -Fq '    needs: [build, instruction-count, performance' "$perf" \
  && grep -Fq '          name: instruction-count' "$perf" \
  || fail 'the nightly issue waits for and reads the shell gate'
grep -Fq 'name: Packaged performance evidence' "$perf" || fail 'packaged measurement moved'
for text in 'Packaged performance evidence' 'continue-on-error: true'; do
  if grep -Fq "$text" "$native"; then fail "native qualification has no $text"; fi
done
grep -Fq 'needs: [scope, platform, installation, hook-core-build, hook-core-part, hook-core, gate]' "$native" || fail 'native aggregate waits for the platform, installation and hook core jobs'
# No push run exists to reuse, so every run executes the platforms itself: the
# aggregate has no reuse path that passes without them.
if grep -Eq 'release-evidence|reuse-release-tree|REUSED' "$native"; then fail 'native platforms has no reused-tree path'; fi
# Release verification treats the aggregate check as the end of the run and
# publish then takes artifacts only from a completed run (#840's dry run).
native_jobs=$(awk '/^jobs:$/ { on = 1; next } on && /^[^ ]/ { exit } on && /^  [a-z0-9_-]+:$/ { sub(/^  /, ""); sub(/:$/, ""); print }' "$native")
native_complete=$(awk '/^  complete:$/ { on = 1; next } on && /^  [^ ]/ { exit } on' "$native")
# Run the aggregate's own shell block: it passes only when the platforms, the
# installation and the hook core all succeeded. Must fail: any other result.
native_agg_tmp=$(mktemp -d)
printf '%s\n' "$native_complete" | awk '/^        run: \|$/ { on = 1; next } on && /^          / { print substr($0, 11) }' > "$native_agg_tmp/aggregate.sh"
[ -s "$native_agg_tmp/aggregate.sh" ] || fail 'the native aggregate has a run block'
for outcome in 'success success success success success 0' 'success success success success skipped 0' \
  'failure success success success success 1' 'success failure success success success 1' 'success success failure success success 1' \
  'skipped success success success success 1' 'success success skipped success success 1' 'success success success failure success 1' \
  'success success success skipped skipped 1' 'success success success success failure 1' 'success success success success cancelled 1'; do
  # shellcheck disable=SC2086
  set -- $outcome
  got=0
  SCOPE=success GATE=success RESULT=$1 INSTALL=$2 HOOK_CORE=$3 HOOK_CORE_BUILD=$4 HOOK_CORE_PART=$5 sh -e "$native_agg_tmp/aggregate.sh" > /dev/null 2>&1 || got=1
  [ "$got" = "$6" ] || fail "native aggregate with platform=$1 installation=$2 hook-core=$3 build=$4 parts=$5 exits $got, want $6"
done
for env in 'SCOPE=failure GATE=success' 'SCOPE=success GATE=failure'; do
  # shellcheck disable=SC2086
  if env $env RESULT=success INSTALL=success HOOK_CORE=success HOOK_CORE_BUILD=success HOOK_CORE_PART=success sh -e "$native_agg_tmp/aggregate.sh" > /dev/null 2>&1; then
    fail "native aggregate with $env passes"
  fi
done
rm -rf "$native_agg_tmp"
native_needs=$(printf '%s\n' "$native_complete" | sed -n 's/^    needs: \[\(.*\)\]$/\1/p' | tr -d ' ' | tr ',' '\n')
[ -n "$native_jobs" ] && [ -n "$native_needs" ] || fail 'native jobs and aggregate needs are readable'
for job in $native_jobs; do
  [ "$job" = complete ] && continue
  printf '%s\n' "$native_needs" | grep -Fxq -- "$job" || fail "native aggregate waits for $job"
  printf '%s\n' "$native_complete" | grep -Fq "needs.$job.result" || fail "native aggregate reads the $job result"
  pass=$((pass + 1))
done
printf '%s\n' "$native_complete" | grep -Fxq '          test "$HOOK_CORE" = success' \
  || fail 'native aggregate fails without a hook core'
grep -Fq 'sh .github/scripts/release-performance.sh "$SOURCE_SHA"' "$ROOT/.github/workflows/release.yml" \
  || fail 'release requires the shared performance classification'
grep -Fq 'performance-verdict.sh' "$ROOT/.github/scripts/release-performance.sh" \
  && grep -Fq 'threshold_exceeded)' "$ROOT/.github/scripts/release-performance.sh" \
  && grep -Fq 'exit 1' "$ROOT/.github/scripts/release-performance.sh" \
  || fail 'only completed threshold excess warns; failed measurement blocks'
grep -Fq 'performance-cause.sh' "$perf" \
  && grep -Fq 'contains($marker)' "$perf" \
  || fail 'different nightly causes receive separate issues'
# Hook PRs get a base-versus-head instruction count that reports and never
# gates on a rise; it fails only when it could not measure.
count="$ROOT/.github/workflows/hook-instruction-count.yml"
sh "$ROOT/tests/hook-instruction-count.sh" > /dev/null || fail 'hook instruction count fixtures'
awk '/^  pull_request:$/ { on = 1; next } on && /^    paths:$/ { paths = 1; next } paths && !/^      - / { exit } paths' "$count" \
  | grep -Fxq "      - 'plugins/agent-guard/bin/agent-guard'" || fail 'hook PRs run the instruction count'
awk '/^  pull_request:$/ { on = 1; next } on && /^    paths:$/ { paths = 1; next } paths && !/^      - / { exit } paths' "$count" \
  | grep -Fxq "      - 'plugins/agent-guard/bin/lib/**'" || fail 'PRs that change bin/lib run the instruction count'
grep -Fq 'sh head/bench/instruction-count/run.sh base head "$tsv" || status=$?' "$count" \
  && grep -Fq 'sh head/bench/instruction-count/run.sh --render "$tsv"' "$count" \
  || fail 'the instruction count runs the tested script'
grep -Fq '::warning title=Hook instruction count::' "$count" || fail 'an instruction rise is a warning'
[ "$(grep -Eo 'exit[[:space:]]+[^[:space:];]+' "$count" | tr '\n' ' ')" = 'exit 1 exit 1 ' ] \
  || fail 'the instruction count fails only when it could not measure'
grep -Fq 'git -C head worktree add --detach ../base HEAD^1' "$count" || fail 'the instruction count base is the merge parent'
grep -Fq 'sudo timeout --kill-after=5 55 apt-get' "$count" && grep -Fq 'for attempt in 1 2 3; do' "$count" \
  && grep -Fq 'install -y --no-install-recommends --no-download valgrind' "$count" \
  || fail 'the valgrind download is retried with a per-attempt limit and installed without a download'
grep -Fq "if: failure() && steps.count.outcome == 'skipped'" "$count" || fail 'a run that never measured says so'
grep -Fq 'uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9' "$count" \
  && grep -Fq 'uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9' "$count" \
  && grep -Fq "if: steps.restore.outputs.cache-hit != 'true'" "$count" \
  && grep -Fq 'install -qq --print-uris --no-install-recommends valgrind' "$count" \
  || fail 'the valgrind packages are cached under a key from the planned package list'
[ "$(triggers "$count")" = 'pull_request ' ] || fail 'the PR comparison is not repeated on push'
# Both platforms are qualified on a schedule and before release.
helper_script=$ROOT/.github/scripts/gitleaks-helper-scope.sh
helper_scope() { # $1 event, stdin changed paths -> the platform list
  sh "$helper_script" "$1" | sed -n 's/^matrix=//p' | jq -r '[.include[].os] | join(" ")'
}
helper_case() { # $1 event, $2 expected platforms, $3 changed paths (newline separated)
  got=$(printf '%s' "$3" | helper_scope "$1") || fail "helper scope runs for $1"
  [ "$got" = "$2" ] || fail "helper scope for $1 [$3]: got '$got', want '$2'"
  pass=$((pass + 1))
}
both='ubuntu-24.04 macos-15'
helper_case push "$both" ''
helper_case workflow_dispatch "$both" ''
helper_case schedule "$both" ''
# Release verification takes the macOS check from the push to main.
grep -Fxq "$(printf 'gitleaks-helper.yml\tWarm gitleaks helper (macos-15)')" "$ROOT/.github/release-checks.tsv" || fail 'release requires the helper macOS check'
grep -Fq 'name: Warm gitleaks helper (${{ matrix.os }})' "$ROOT/.github/workflows/gitleaks-helper.yml" || fail 'the helper job name carries its platform'
pass=$((pass + 3))
helper_case pull_request "$both" 'native/gitleaks-helper/cmd/agent-guard-scan/main.go'
helper_case pull_request "$both" 'scripts/build-gitleaks-helper.sh'
helper_case pull_request "$both" 'scripts/gitleaks-helper-notices.sh'
helper_case pull_request ubuntu-24.04 'tests/gitleaks-helper-notices.sh'
helper_case pull_request "$both" 'tests/gitleaks-helper.sh'
helper_case pull_request "$both" 'tests/gitleaks-helper-corpus.sh'
helper_case pull_request "$both" 'tests/fixtures/fake-gitleaks-helper.py'
helper_case pull_request "$both" '.github/workflows/gitleaks-helper.yml'
helper_case pull_request "$both" '.github/scripts/gitleaks-helper-scope.sh'
helper_case pull_request "$both" "plugins/agent-guard/bin/agent-guard
native/gitleaks-helper/go.sum"
helper_case pull_request ubuntu-24.04 'plugins/agent-guard/bin/agent-guard'
# A path git still quotes cannot be matched; it fails safe to both platforms.
# A name that is not valid UTF-8 comes out raw; it must match in any locale.
# (Passed as bytes: macOS cannot create such a file.)
for locale in C.UTF-8 en_US.UTF-8; do
  got=$(printf 'native/gitleaks-helper/ff\377\n' | LC_ALL=$locale helper_scope pull_request) \
    && [ "$got" = "$both" ] || fail "a helper path that is not UTF-8 selects macOS under $locale: got '$got'"
  pass=$((pass + 1))
done
helper_case pull_request "$both" '"native/gitleaks-helper/a\tb.txt"'
helper_case pull_request ubuntu-24.04 'tests/fixtures/mock-gitleaks'
helper_case pull_request ubuntu-24.04 'plugins/agent-guard/config/gitleaks.toml'
helper_case pull_request ubuntu-24.04 'tests/gitleaks-helper-routing.sh'
helper_case pull_request ubuntu-24.04 'bench/gitleaks-helper/compare-off.sh'
helper_case pull_request ubuntu-24.04 'docs/native/gitleaks-helper/notes.md'
helper_case pull_request ubuntu-24.04 ''
helper_wf="$ROOT/.github/workflows/gitleaks-helper.yml"
grep -Fq 'matrix: ${{ fromJSON(needs.scope.outputs.matrix) }}' "$helper_wf" \
  && grep -Fq 'sh .github/scripts/gitleaks-helper-scope.sh "$GITHUB_EVENT_NAME" < "$RUNNER_TEMP/changed" >> "$GITHUB_OUTPUT"' "$helper_wf" \
  || fail 'the helper picks its platforms from the changed paths'
# The off-state comparison puts an unusable helper beside the unset state in
# one tree, and adds the base only when the diff touches the helper call sites.
off_job=$(awk '/^  off-state:/ { on = 1 } on' "$helper_wf")
printf '%s\n' "$off_job" | grep -Fq 'runs-on: ubuntu-24.04' \
  || fail 'the helper-off comparison runs on Linux'
printf '%s\n' "$off_job" | grep -Fxq '    name: Unusable helper equals unset in the same tree' \
  && printf '%s\n' "$off_job" | grep -Fxq '    timeout-minutes: 20' \
  || fail 'the helper-off job is named for what it compares, with the original time limit'
# The job runs only daily and at release, where HEAD^1 is just the last
# commit: the base must be the merge base of the latest stable release tag.
# Release tags sit beside main, so git describe would stop at an older tag.
printf '%s\n' "$off_job" | grep -Fxq '          fetch-depth: 0' \
  && printf '%s\n' "$off_job" | grep -Fq 'base=$(git merge-base "$tag" HEAD)' \
  && printf '%s\n' "$off_job" | grep -Fq "git tag --list 'v*' --sort=-version:refname" \
  && ! printf '%s\n' "$off_job" | grep -Fq 'git describe' \
  && printf '%s\n' "$off_job" | grep -Fq 'helper-call-sites.sh "$base" HEAD' \
  || fail 'the helper-off job asks the call-site script about the latest stable release'
printf '%s\n' "$off_job" | grep -Fq 'git worktree add --detach base-checkout "$SITES_BASE"' \
  && printf '%s\n' "$off_job" | grep -Fq 'compare-off.sh "$RUNNER_TEMP/official/gitleaks" "$GITHUB_WORKSPACE/base-checkout" "$SITES_SCOPE"' \
  && ! printf '%s\n' "$off_job" | grep -Fq 'HEAD^1' \
  || fail 'the helper-off comparison base is the latest stable release, not HEAD^1'
printf '%s\n' "$off_job" | grep -Fxq '              sh bench/gitleaks-helper/compare-off.sh "$RUNNER_TEMP/official/gitleaks"' \
  && printf '%s\n' "$off_job" | grep -Fq 'exit 1' \
  || fail 'the helper-off comparison runs without a base when untouched and fails without an answer'
# The call-site script on real diffs of the CLI: the variants a same-tree
# comparison misses (work added where both states run, a plain branch folded
# into the wrapper, a wrapper call dropped) are found, a change unrelated to
# the helper is not, and a diff that cannot run is an error, not "none".
sites_script="$ROOT/.github/scripts/helper-call-sites.sh"
sites_cli=plugins/agent-guard/bin/agent-guard
sites_lib=plugins/agent-guard/bin/lib/gitleaks.sh
sites_mask=plugins/agent-guard/bin/lib/masking.sh
sites_tmp=$(mktemp -d)
trap 'rm -rf "$sites_tmp"' 0
(
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_CEILING_DIRECTORIES="$sites_tmp"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
repo="$sites_tmp/repo"
git init -q "$repo" && mkdir -p "$repo/plugins/agent-guard/bin/lib" && cp "$ROOT/$sites_cli" "$repo/$sites_cli" \
  && cp "$ROOT/$sites_lib" "$repo/$sites_lib" && cp "$ROOT/$sites_mask" "$repo/$sites_mask" \
  && git -C "$repo" add . && git -C "$repo" -c user.email=t@example.test -c user.name=t commit -qm base || exit 1
base_rev=$(git -C "$repo" rev-parse HEAD) || exit 1
sites_case() { # $1 description, $2 expected output, $3 awk program applied to $5 (default: the CLI), $4 .gitattributes
  rm -f "$repo/.gitattributes"
  git -C "$repo" checkout -q "$base_rev" -- . || exit 1
  sites_file=${5:-$sites_cli}
  awk "$3" "$ROOT/$sites_file" >"$repo/$sites_file.new" && mv "$repo/$sites_file.new" "$repo/$sites_file" || exit 1
  [ -z "${4:-}" ] || { printf '%s\n' "$4" >"$repo/.gitattributes" && git -C "$repo" add .gitattributes || exit 1; }
  git -C "$repo" diff --quiet "$base_rev" -- . && fail "the $1 variant changes the CLI"
  git -C "$repo" -c user.email=t@example.test -c user.name=t commit -qam "$1" || exit 1
  got=$(cd "$repo" && sh "$sites_script" "$base_rev" HEAD 2>/dev/null) || fail "call-site script on the $1 variant"
  [ "$got" = "$2" ] || fail "the $1 variant gives '$got', not '$2'"
}
sites_case 'work before the helper case' scope=full '{ print } /^gitleaks_helper_selected\(\) \{/ { print "  jq -n null >/dev/null" }' '' "$sites_lib"
sites_case 'plain branch through the wrapper' scope=cost '/^          "\$gl" stdin "\$GITLEAKS_HOOK_INPUT_FLAG" --report-format json/ && !done { sub(/"\$gl"/, "gitleaks_exec \"$gl\""); done = 1 } { print }' '' "$sites_mask"
sites_case 'wrapper call dropped' scope=cost '/gitleaks_exec "\$ag_gs_dir" "\$GITLEAKS_BIN" "\$@"/ && !done { sub(/gitleaks_exec /, ""); done = 1 } { print }' '' "$sites_lib"
sites_case 'work in a function that calls the wrapper' scope=cost '{ print } /^gitleaks_scan\(\) \{/ { print "  jq -n null >/dev/null" }' '' "$sites_lib"
sites_case 'output change in a function that calls the wrapper' scope=cost '{ sub(/secret-like value detected in/, "secret-like value found in") } { print }' '' "$sites_lib"
sites_case 'file sourced from an unrelated function' scope=full '{ print } /^block_on_scan_status\(\) \{/ { print "  . ./extra.sh" }'
sites_case 'helper function definition line' scope=full '{ sub(/^gitleaks_helper_selected\(\) \{/, "gitleaks_helper_selected() { :;") } { print }' '' "$sites_lib"
sites_case 'work on the definition line of a caller function' scope=cost '/^detect_output_secret_records\(\) \(/ { sub(/\(\) \(/, "() ( jq -n null >/dev/null;") } { print }' '' "$sites_mask"
sites_case 'helper function defined with a space before the parentheses' scope=full '/^block_on_scan_status\(\) \{/ { print "gitleaks_helper_extra () {\n  :\n}\n" } { print }'
sites_case 'indented helper function inside a caller' scope=full '{ print } /^gitleaks_scan\(\) \{/ { print "  gitleaks_helper_extra() { :; }" }' '' "$sites_lib"
sites_case 'work before the helper case, file marked -diff' scope=full '{ print } /^gitleaks_helper_selected\(\) \{/ { print "  jq -n null >/dev/null" }' 'plugins/agent-guard/bin/lib/gitleaks.sh -diff' "$sites_lib"
sites_case 'work in a caller, file given another diff driver' scope=cost '{ print } /^gitleaks_scan\(\) \{/ { print "  jq -n null >/dev/null" }' 'plugins/agent-guard/bin/lib/gitleaks.sh diff=cpp' "$sites_lib"
sites_case 'conditional sourcing in an unrelated function' scope=full '{ print } /^block_on_scan_status\(\) \{/ { print "  if [ -r ./extra.sh ]; then . ./extra.sh; fi" }'
sites_case 'change unrelated to the helper' scope=none '{ print } /^block_on_scan_status\(\) \{/ { print "  jq -n null >/dev/null" }'
git -C "$repo" checkout -q "$base_rev" -- . || exit 1
got=$(cd "$repo" && sh "$sites_script" "$base_rev" HEAD) && [ "$got" = scope=none ] || fail 'no change leaves the call sites untouched'
# No function names the helper in either revision: the callers list is empty.
mini="$sites_tmp/mini"
git init -q "$mini" && mkdir -p "$mini/plugins/agent-guard/bin" && printf 'f() {\n  echo a\n}\n' >"$mini/$sites_cli" \
  && git -C "$mini" add . && git -C "$mini" -c user.email=t@example.test -c user.name=t commit -qm base || exit 1
mini_base=$(git -C "$mini" rev-parse HEAD) || exit 1
printf 'f() {\n  . ./extra.sh\n  echo a\n}\n' >"$mini/$sites_cli" \
  && git -C "$mini" -c user.email=t@example.test -c user.name=t commit -qam sourcing || exit 1
got=$(cd "$mini" && sh "$sites_script" "$mini_base" HEAD 2>/dev/null) && [ "$got" = scope=full ] || fail 'sourcing is found when no function names the helper'
if (cd "$repo" && sh "$sites_script" no-such-revision HEAD >/dev/null 2>&1); then fail 'a diff that cannot run is an error'; fi
) || exit 1
pass=$((pass + 17))
rm -rf "$sites_tmp"
trap - 0
# Evidence wiring: a main push of a tested tree reuses the PR run's results; a
# failed lookup runs everything.
ci_yml="$ROOT/.github/workflows/ci.yml"
evidence=$(awk '/^  release-evidence:$/ { on = 1; next } on && /^  [a-z-]+:$/ { exit } on' "$ci_yml")
printf '%s\n' "$evidence" | grep -Fq 'sh .github/scripts/reuse-release-tree.sh >> "$GITHUB_OUTPUT"' || fail 'release merges keep release evidence'
printf '%s\n' "$evidence" | grep -Fq 'sh .github/scripts/reuse-tested-tree.sh ci.yml >> "$GITHUB_OUTPUT"' || fail 'CI reads its own tested-tree evidence'
printf '%s\n' "$evidence" | grep -Fq "reuse: \${{ steps.release.outputs.reuse == 'true' || steps.tested.outputs.reuse == 'true' }}" || fail 'either evidence reuses'
printf '%s\n' "$evidence" | grep -Fq 'ordinary: ${{ steps.tested.outputs.ordinary }}' || fail 'evidence reports an ordinary merge'
guard=$(awk '/^  secret-guard:$/ { on = 1; next } on && /^  [a-z-]+:$/ { exit } on' "$ci_yml")
printf '%s\n' "$guard" | grep -Fq 'ORDINARY: ${{ needs.release-evidence.outputs.ordinary }}' || fail 'scope reads the ordinary merge'
printf '%s\n' "$guard" | grep -Fq 'sh .github/scripts/ci-scope.sh "$EVENT_NAME" "$HEAD_REF" "$ORDINARY"' || fail 'scope receives the ordinary merge'
# Only a PR run whose suites ran records the tree its main push may reuse.
printf '%s\n' "$guard" | grep -Fq "if: github.event_name == 'pull_request' && steps.scope.outputs.tests == 'true'" || fail 'only a PR run whose suites ran records its tree'
printf '%s\n' "$guard" | grep -Fq 'name: tested-tree' || fail 'the PR run uploads the tested tree'
# The record follows the scan and never fails the required job.
printf '%s\n' "$guard" | awk '/name: Scan for secrets/ { scan = NR } /name: Record the tested tree/ { rec = NR } END { exit !(scan && rec > scan) }' \
  || fail 'the secret scan runs before the tree record'
[ "$(grep -c 'continue-on-error: true' "$ci_yml")" -eq 2 ] || fail 'a failed tree record never fails CI'
grep -Fq 'overwrite: true' "$ci_yml" || fail 'a re-run replaces the CI tree record'
native_redaction="$ROOT/.github/workflows/native-redaction.yml"
if grep -Eq 'tested-tree|reuse-tested-tree|continue-on-error' "$native_redaction"; then
  fail 'the native redactor neither records nor reuses a tested tree'
fi
# A failed evidence job reuses nothing.
grep -Fq "if: \${{ !cancelled() && needs.secret-guard.result == 'success' && needs.release-evidence.outputs.reuse != 'true' }}" "$ci_yml" || fail 'shards run when evidence fails'
grep -Fq "if: \${{ !cancelled() && needs.release-evidence.outputs.reuse != 'true' }}" "$ci_yml" || fail 'Lint runs when evidence fails'
printf '%s\n' "$evidence" | grep -Fxq "    if: github.event_name == 'push'" || fail 'only main pushes look up evidence'
printf '%s\n' "$evidence" | grep -Fq "fetch-depth: \${{ github.event_name == 'push' && '0' || '1' }}" || fail 'a main push keeps full history'
# release-evidence is skipped on PRs, and a skip passes down every needs
# chain: a job with needs and no status function never reports its check.
unguarded=$(awk '
  /^  [a-z][a-z0-9-]*:[[:space:]]*$/ { if (job != "" && needs && !guarded) print job; job = $1; needs = 0; guarded = 0; next }
  /^    needs:/ { needs = 1 }
  /^    if:/ && (/!cancelled\(\)/ || /always\(\)/) { guarded = 1 }
  END { if (job != "" && needs && !guarded) print job }' "$ci_yml" | grep -v '^push:$\|^schedule:$' || :)
[ -z "$unguarded" ] || fail "jobs skipped on PRs with release-evidence: $unguarded"
# Agent Guard must report even when the evidence job fails.
printf '%s\n' "$guard" | grep -Fxq '    if: ${{ !cancelled() }}' || fail 'Agent Guard does not depend on evidence success'
# Partition 4 runs as parts 1-3: part 1 in the contracts job, the others in the
# scanner partition matrix, so no part is left out of the workflow.
run_parts=$(sed -n 's/^if in_part \([0-9]*\); then$/\1/p' "$ROOT/tests/run.sh" | sort -u | tr '\n' ' ')
[ "$run_parts" = '1 2 3 ' ] || fail "run.sh parts: $run_parts"
grep -Fxq "          AGENT_GUARD_TEST_PART: '1'" "$ROOT/.github/workflows/native-redaction.yml" || fail 'the contracts job runs part 1'
grep -Fxq '        part: [2, 3]' "$ROOT/.github/workflows/native-redaction.yml" || fail 'the scanner partition matrix runs parts 2 and 3'
# The macOS hook core comparison runs in parts: the merge expects as many as
# the matrix has, a release requires each of them and the merge, and the gate
# reads the result of every other job.
macos_parts_required() { # WORKFLOW CHECKS
  parts=$(awk '$0 == "  developer-tools:" { on = 1; next } on && /^  [^ ]/ { exit } on' "$1" | sed -n 's/^        part: \[\(.*\)\]$/\1/p' | tr -d ,)
  # shellcheck disable=SC2086
  set -- "$1" "$2" $parts
  [ "$#" -gt 3 ] && grep -Fq "tests/fixtures/native-hook-differential.json $(($# - 2)) " "$1" || return 1
  for part in $parts; do
    grep -Fxq "$(printf 'native-redaction.yml\tDeveloper tools (macos-latest, part %s)' "$part")" "$2" || return 1
  done
  grep -Fxq "$(printf 'native-redaction.yml\tNative hook core differential (macos-latest)')" "$2" || return 1
  # A merge step that is skipped reads as a comparison that passed.
  awk '$0 == "  hook-core-differential:" { on = 1; next } on && /^  [^ ]/ { exit } on' "$1" \
    | sed -n '/^      - name: The parts compared every corpus case once$/{n;p;}' \
    | grep -Fxq "        if: needs.developer-tools.outputs.built != 'false'" || return 1
  gate=$(awk '$0 == "  gate:" { on = 1; next } on && /^  [^ ]/ { exit } on' "$1")
  for job in $(awk '/^jobs:$/ { on = 1; next } on && /^  [a-z0-9-]+:$/ { sub(/:$/, ""); print $1 }' "$1"); do
    [ "$job" = gate ] || { printf '%s\n' "$gate" | sed -n 's/^    needs: //p' | tr -c 'a-z0-9-' '\n' | grep -Fxq -- "$job" \
      && printf '%s\n' "$gate" | grep -Fq "needs.$job.result"; } || return 1
  done
}
macos_parts_required "$native_redaction" "$ROOT/.github/release-checks.tsv" \
  || fail 'the gate, the merge and the release require every part of the macOS hook core comparison'
# Must fail: each of them with one part or job left out.
macos_parts_tmp=$(mktemp -d)
trap 'rm -rf "$macos_parts_tmp"' 0
for change in 's/part: \[1, 2\]/part: [1]/' 's/part: \[1, 2\]/part: [1, 2, 3]/' 's/ \${{ needs.hook-core-differential.result }}//' \
  's/, developer-tools, hook-core-differential\]/, developer-tools]/' \
  "s/built != 'false'\$/built == 'true'/"; do
  sed "$change" "$native_redaction" >"$macos_parts_tmp/workflow"
  if macos_parts_required "$macos_parts_tmp/workflow" "$ROOT/.github/release-checks.tsv"; then fail "control: not seen: $change"; fi
done
for row in 'part 1)' 'part 2)' 'Native hook core differential'; do
  grep -Fv "$row" "$ROOT/.github/release-checks.tsv" >"$macos_parts_tmp/checks"
  if macos_parts_required "$native_redaction" "$macos_parts_tmp/checks"; then fail "control: a release without '$row' is not seen"; fi
done
rm -rf "$macos_parts_tmp"
trap - 0
pass=$((pass + 1))
# The release PR and the native core test after a bump run the same script.
grep -Fxq '        run: sh scripts/bump-release-version.sh "$RELEASE_VERSION"' "$ROOT/.github/workflows/release.yml" \
  || fail 'release bumps the version with scripts/bump-release-version.sh'
grep -Fxq '          sh scripts/bump-release-version.sh 99.0.0' "$ROOT/.github/workflows/native-redaction.yml" \
  || fail 'the native core is tested after a release bump'
pass=$((pass + 5))
mutation_workflow="$ROOT/.github/workflows/mutation-check.yml"
groups=$(sed -n 's/^        group: \[\(.*\)\]$/\1/p' "$mutation_workflow" | tr -d ' ' | tr ',' '\n')
[ "$(printf '%s\n' "$groups" | grep -c .)" -ge 2 ] || fail 'mutation groups are read from the workflow'
# Exactly the matrix groups: a missing one is never required, a stale one
# never reports and times the release out.
expected_mutation_checks=$(printf '%s\n' "$groups" | sed 's/.*/Rule mutations fail a test (&)/' | LC_ALL=C sort)
listed_mutation_checks=$(awk -F '\t' '$1 == "mutation-check.yml" { print $2 }' "$ROOT/.github/release-checks.tsv" | LC_ALL=C sort)
[ "$listed_mutation_checks" = "$expected_mutation_checks" ] \
  || fail "release requires exactly the mutation groups: $listed_mutation_checks"
grep -Fq "name: Rule mutations fail a test (\${{ matrix.group }})" "$mutation_workflow" || fail 'mutation check names follow the group'
awk '/^on:$/ { on = 1; next } on && /^[a-z]/ { exit } on' "$mutation_workflow" | grep -Fxq '  workflow_dispatch:' \
  || fail 'release verification can dispatch the mutation check'
pass=$((pass + 4))
# The suites that check gitleaks.toml against the real scanner run as a step
# of the Linux Codex navigation job, whose check is required. A pull request
# that changes the scanner config, one of those suites, a fixture of theirs or
# the driver must run that job with its suites, and the step must fail the job.
rules_driver="$ROOT/tests/real-gitleaks-rules.sh"
rule_suites=$(sed -n "s/^run_suite '.*' \([a-z0-9-]*[.]sh\)\$/\1/p" "$rules_driver" | LC_ALL=C sort)
expected_rule_suites=$(printf '%s\n' figma-file-key.sh force-with-lease-sha.sh \
  gitleaks-contract.sh personal-exceptions-gitleaks.sh plain-address-allowlist.sh prefixed-uuid-key.sh prompt-issue-reference.sh prompt-prose-reference.sh prompt-route-reference.sh \
  redaction-doc-prose.sh reference-id-allowlist.sh search-key-path-operand.sh secret-probes-contract.sh secret-probes.sh \
  write-content-object-id.sh write-suggest-placeholder.sh)
[ "$rule_suites" = "$expected_rule_suites" ] || fail "the rule suite driver runs exactly the real-gitleaks suites: $(printf '%s ' $rule_suites)"
for rule_path in plugins/agent-guard/config/gitleaks.toml tests/real-gitleaks-rules.sh \
    tests/fixtures/prompt-issue-reference.txt tests/fixtures/prompt-prose-reference.txt \
    tests/fixtures/prompt-route-reference.txt tests/fixtures/secret-probe-shapes.tsv $(printf 'tests/%s ' $rule_suites); do
  [ -f "$ROOT/$rule_path" ] || fail "a rule suite input exists: $rule_path"
  rule_scope=$(printf '%s' "$rule_path" | sh "$ROOT/.github/scripts/ci-scope.sh" pull_request feature/rules)
  printf '%s\n' "$rule_scope" | grep -Fxq 'tests=true' || fail "a change to $rule_path runs the suites"
  printf '%s\n' "$rule_scope" | grep -Fxq 'gitleaks_rules=true' || fail "a change to $rule_path runs the rule suite step"
  printf '%s\n' "$rule_scope" | sed -n 's/^include=//p' \
    | jq -e '[.[] | select(.bundle == "navigation-codex" and .suite == "Shell navigation (Codex)" and (has("os") | not))] | length == 1' >/dev/null \
    || fail "a change to $rule_path runs the Linux Codex navigation job"
done
shards_job=$(awk '/^  test-shard:$/ { on = 1; next } on && /^  [a-z-]+:$/ { exit } on' "$ci_yml")
if printf '%s\n' "$shards_job" | grep -Fq 'continue-on-error'; then fail 'no step of a test job may fail without failing the job'; fi
rules_step=$(printf '%s\n' "$shards_job" | awk '/^      - name: Real gitleaks rule suites \(Linux\)$/ { on = 1; next } on && /^      - name:/ { exit } on')
printf '%s\n' "$rules_step" | grep -Fxq "        if: runner.os == 'Linux' && matrix.bundle == 'navigation-codex' && needs.secret-guard.outputs.tests == 'true' && needs.secret-guard.outputs.gitleaks_rules != 'false'" \
  || fail 'the rule suites run in the Linux Codex navigation job whenever the suites run, unless the scope says false'
skip_step=$(printf '%s\n' "$shards_job" | awk '/^      - name: Real gitleaks rule suites skipped \(Linux\)$/ { on = 1; next } on && /^      - name:/ { exit } on')
printf '%s\n' "$skip_step" | grep -Fxq "        if: runner.os == 'Linux' && matrix.bundle == 'navigation-codex' && needs.secret-guard.outputs.tests == 'true' && needs.secret-guard.outputs.gitleaks_rules == 'false'" \
  && printf '%s\n' "$skip_step" | grep -Fq 'GITHUB_STEP_SUMMARY' \
  || fail 'a skipped rule suite step says so in the job summary'
grep -Fxq '      gitleaks_rules: ${{ steps.scope.outputs.gitleaks_rules }}' "$ci_yml" || fail 'the scope job passes gitleaks_rules on'
# A pull request that changes none of the files the suites read skips them;
# an empty or unreadable list, a quoted path, a release pull request, main and
# manual runs do not.
for rule_off in tests/run.sh plugins/agent-guard/bin/agent-guard plugins/agent-guard/bin/lib/setup.sh docs/configuration.md; do
  printf '%s\n' "$rule_off" | sh "$ROOT/.github/scripts/ci-scope.sh" pull_request feature/rules | grep -Fxq 'gitleaks_rules=false' \
    || fail "a change to only $rule_off skips the rule suite step"
done
for rule_on in '' '"quoted\tname"'; do
  printf '%s\n' "$rule_on" | sh "$ROOT/.github/scripts/ci-scope.sh" pull_request feature/rules | grep -Fxq 'gitleaks_rules=true' \
    || fail "a pull request change list [$rule_on] runs the rule suite step"
done
for rule_run in 'pull_request release/v1.2.3' 'push main' 'push main true' 'workflow_dispatch main'; do
  # shellcheck disable=SC2086
  printf 'tests/run.sh\n' | sh "$ROOT/.github/scripts/ci-scope.sh" $rule_run | grep -Fxq 'gitleaks_rules=true' \
    || fail "every $rule_run run keeps the rule suite step"
done
printf '%s\n' "$rules_step" | grep -Fxq '        run: sh tests/real-gitleaks-rules.sh' || fail 'the step runs the rule suite driver and nothing else'
printf '%s\n' "$shards_job" | grep -Fxq "        if: runner.os == 'Linux' && (matrix.part != '' || matrix.bundle == 'navigation-codex') && needs.secret-guard.outputs.tests == 'true'" \
  || fail 'the Codex navigation job installs the same pinned gitleaks as the scanner job'
# Without that step tests/run.sh still starts the suites, through the
# probe-cache suite: three of them check prompt blocking and output masking on
# the mock when there is no real gitleaks, which is every macOS job. Only the
# workflow with the step may turn that off, on Linux, and every run of it has
# the job with the step.
grep -Fxq 'if [ -n "${AGENT_GUARD_TEST_RULE_SUITES_STEP:-}" ]; then' "$ROOT/tests/gitleaks-probe-cache.sh" \
  || fail 'the probe-cache suite leaves the rule suites out only when a workflow step runs them'
grep -Fxq '    sh "$ROOT/tests/real-gitleaks-rules.sh"' "$ROOT/tests/gitleaks-probe-cache.sh" \
  || fail 'without a workflow step the probe-cache suite starts the rule suites'
[ "$(grep -rl AGENT_GUARD_TEST_RULE_SUITES_STEP "$ROOT/.github")" = "$ci_yml" ] || fail 'only ci.yml moves the rule suites to a step'
printf '%s\n' "$shards_job" | grep -Fxq "          AGENT_GUARD_TEST_RULE_SUITES_STEP: \${{ runner.os == 'Linux' && '1' || '' }}" \
  || fail 'ci.yml moves the rule suites to a step on Linux only'
for rule_run in 'pull_request release/v1.2.3' 'push main' 'push main true' 'workflow_dispatch main'; do
  # shellcheck disable=SC2086
  sh "$ROOT/.github/scripts/ci-scope.sh" $rule_run </dev/null | sed -n 's/^include=//p' \
    | jq -e 'any(.[]; .bundle == "navigation-codex" and (has("os") | not))' >/dev/null \
    || fail "every run has the Linux Codex navigation job: $rule_run"
done
# The driver's own contract, on a copy with stand-in suites. A failing suite
# fails it everywhere. On Linux CI a skipped suite and a missing gitleaks fail
# it too; elsewhere the suites still start without one.
rules_tmp=$(mktemp -d)
trap 'rm -rf "$rules_tmp"' 0
mkdir -p "$rules_tmp/tree/tests" "$rules_tmp/bin" "$rules_tmp/linux"
cp "$rules_driver" "$rules_tmp/tree/tests/"
for rule_suite in $rule_suites; do printf 'echo "ok - stand-in"\n' >"$rules_tmp/tree/tests/$rule_suite"; done
# One stand-in changes directory, as a suite with a fixture repository does.
# shellcheck disable=SC2016
printf '%s\n' 'cd / || exit 1' \
  '[ -z "${AGENT_GUARD_TEST_REAL_GITLEAKS:-}" ] || [ -x "$AGENT_GUARD_TEST_REAL_GITLEAKS" ] || { echo "not ok - scanner path"; exit 1; }' \
  'echo "ok - stand-in"' >"$rules_tmp/tree/tests/figma-file-key.sh"
cp "$ROOT/tests/fixtures/mock-gitleaks" "$rules_tmp/bin/gitleaks"
printf '#!/bin/sh\necho Linux\n' >"$rules_tmp/linux/uname"
cp "$rules_tmp/bin/gitleaks" "$rules_tmp/bin/gitleaks-other"
chmod +x "$rules_tmp/bin/gitleaks" "$rules_tmp/bin/gitleaks-other" "$rules_tmp/linux/uname"
rules_run() { # arguments: environment assignments for the driver
  env "$@" sh "$rules_tmp/tree/tests/real-gitleaks-rules.sh" >"$rules_tmp/out" 2>&1
}
rules_run CI= AGENT_GUARD_TEST_REAL_GITLEAKS="$rules_tmp/bin/gitleaks" || fail 'the rule suite driver passes when every suite passes'
[ "$(grep -c '^ok - ' "$rules_tmp/out")" -eq 16 ] || fail 'the rule suite driver reports each suite'
printf 'echo "not ok - stand-in"\nexit 1\n' >"$rules_tmp/tree/tests/prefixed-uuid-key.sh"
if rules_run CI= AGENT_GUARD_TEST_REAL_GITLEAKS="$rules_tmp/bin/gitleaks"; then fail 'a failing rule suite fails the driver'; fi
grep -q '^not ok - .*(prefixed-uuid-key[.]sh, exit 1' "$rules_tmp/out" || fail 'the driver names the failing rule suite'
grep -Fxq '  not ok - stand-in' "$rules_tmp/out" || fail "the driver shows a failing rule suite's output"
printf 'echo "skip - real gitleaks is not installed"\n' >"$rules_tmp/tree/tests/prefixed-uuid-key.sh"
printf 'echo "skip - could not run"\nexit 3\n' >"$rules_tmp/tree/tests/secret-probes.sh"
rules_run CI= AGENT_GUARD_TEST_REAL_GITLEAKS= || fail 'outside Linux CI a suite may skip without a real gitleaks'
[ "$(grep -c '^ok - ' "$rules_tmp/out")" -eq 14 ] || fail 'without a real gitleaks the other suites still run'
grep -q '^skip - .*(prefixed-uuid-key[.]sh)$' "$rules_tmp/out" || fail 'the driver reports the skipped rule suite'
if rules_run CI=true PATH="$rules_tmp/linux:$PATH" AGENT_GUARD_TEST_REAL_GITLEAKS="$rules_tmp/bin/gitleaks"; then
  fail 'on Linux CI a skipped rule suite fails the driver'
fi
printf 'echo "ok - stand-in"\n' >"$rules_tmp/tree/tests/prefixed-uuid-key.sh"
printf 'echo "ok - stand-in"\n' >"$rules_tmp/tree/tests/secret-probes.sh"
rules_run CI=true PATH="$rules_tmp/linux:$PATH" AGENT_GUARD_TEST_REAL_GITLEAKS="$rules_tmp/bin/gitleaks" \
  || fail 'on Linux CI the driver passes when every suite ran'
if rules_run CI=true PATH="$rules_tmp/linux:$PATH" AGENT_GUARD_TEST_REAL_GITLEAKS=; then fail 'Linux CI without gitleaks fails the driver'; fi
(cd "$rules_tmp/bin" && rules_run CI= AGENT_GUARD_TEST_REAL_GITLEAKS=./gitleaks) \
  || fail 'a relative scanner path still names the same file after a suite changes directory'
if rules_run CI= AGENT_GUARD_TEST_REAL_GITLEAKS="$rules_tmp/bin/gitleaks-other"; then
  fail 'a scanner the suites would not run by name is refused'
fi
mkdir -p "$rules_tmp/dir/gitleaks"
if rules_run CI= AGENT_GUARD_TEST_REAL_GITLEAKS="$rules_tmp/dir/gitleaks"; then fail 'a scanner that is not a file is refused'; fi
chmod -x "$rules_tmp/bin/gitleaks"
if rules_run CI= AGENT_GUARD_TEST_REAL_GITLEAKS="$rules_tmp/bin/gitleaks"; then fail 'a scanner that is not executable is refused'; fi
# A signal still removes the driver's workspace, also under dash.
# shellcheck disable=SC2016
printf '%s\n' ': >"$RULES_STARTED"' 'sleep 2' >"$rules_tmp/tree/tests/reference-id-allowlist.sh"
chmod +x "$rules_tmp/bin/gitleaks"
mkdir "$rules_tmp/tmp"
env CI= RULES_STARTED="$rules_tmp/started" TMPDIR="$rules_tmp/tmp" \
  AGENT_GUARD_TEST_REAL_GITLEAKS="$rules_tmp/bin/gitleaks" \
  sh "$rules_tmp/tree/tests/real-gitleaks-rules.sh" >"$rules_tmp/out" 2>&1 &
rules_pid=$!
rules_tries=0
until [ -e "$rules_tmp/started" ] || [ "$rules_tries" -ge 100 ]; do
  sleep 0.1
  rules_tries=$((rules_tries + 1))
done
[ -n "$(ls -A "$rules_tmp/tmp")" ] || fail 'the rule suite driver keeps its workspace under TMPDIR'
kill -TERM "$rules_pid"
rules_status=0
wait "$rules_pid" || rules_status=$?
[ "$rules_status" -eq 143 ] || fail "a terminated rule suite driver stops with status 143: $rules_status"
[ -z "$(ls -A "$rules_tmp/tmp")" ] || fail 'a terminated rule suite driver removes its workspace'
rm -rf "$rules_tmp"
trap - 0
pass=$((pass + 26))
# The off-state comparison itself, on stub CLIs under a stand-in strace that
# records the programs and forks each stub reports: against the base, fewer
# programs or forks pass and are listed, more fail, and a run that gains one
# fails even when another run loses as many; the same-tree comparison stays
# exact, so a decrease there fails too. Four fixtures (a PreToolUse, a
# PostToolUse, SessionStart and Stop) keep the stub runs short.
off_tmp=$(mktemp -d)
trap 'rm -rf "$off_tmp"' 0
mkdir -p "$off_tmp/bin"
cat >"$off_tmp/bin/strace" <<'EOF'
#!/bin/sh
while [ "$#" -gt 0 ]; do
  case $1 in
    -o) trace=$2; shift 2 ;;
    -e) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
: >"$trace" || exit 1
STUB_TRACE=$trace exec "$@"
EOF
cat >"$off_tmp/stub" <<'EOF'
#!/bin/sh
# counts: "<command> <programs> <forks>" lines, first match wins, * matches any.
cat >/dev/null
dir=$(dirname -- "$0")
set -- $(awk -v c="$1" '$1 == c || $1 == "*" { print $2, $3; exit }' "$dir/counts")
execs=$1 forks=$2
if [ -n "${AGENT_GUARD_GITLEAKS_HELPER-}" ] && [ -f "$dir/helper-delta" ]; then
  execs=$((execs + $(cat "$dir/helper-delta")))
fi
n=0
while [ "$n" -lt "$execs" ]; do
  printf '1 execve("/usr/bin/true", ["true"], 0x1 /* 1 var */) = 0\n' >>"$STUB_TRACE"
  n=$((n + 1))
done
n=0
while [ "$n" -lt "$forks" ]; do
  printf '1 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|SIGCHLD) = 2\n' >>"$STUB_TRACE"
  n=$((n + 1))
done
printf 'ok\n'
EOF
chmod +x "$off_tmp/bin/strace" "$off_tmp/stub"
# $1 expected status, $2 base counts (empty: no base), $3 this tree's counts,
# $4 scope, $5 the helper's extra programs in this tree; output in out.
off_case() {
  for side in base head; do
    rm -rf "$off_tmp/$side"
    mkdir -p "$off_tmp/$side/plugins/agent-guard/bin" "$off_tmp/$side/bench/gitleaks-helper" || exit 1
    cp "$off_tmp/stub" "$off_tmp/$side/plugins/agent-guard/bin/agent-guard" || exit 1
  done
  cp "$ROOT/bench/gitleaks-helper/compare-off.sh" "$off_tmp/head/bench/gitleaks-helper/" || exit 1
  printf '%s\n' "$3" >"$off_tmp/head/plugins/agent-guard/bin/counts"
  [ -z "$5" ] || printf '%s\n' "$5" >"$off_tmp/head/plugins/agent-guard/bin/helper-delta"
  if [ -n "$2" ]; then
    printf '%s\n' "$2" >"$off_tmp/base/plugins/agent-guard/bin/counts"
    set -- "$1" "$off_tmp/base" "$4"
  else
    set -- "$1"
  fi
  off_want=$1
  shift
  off_status=0
  PATH="$off_tmp/bin:$PATH" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1 COMPARE_OFF_FIXTURES="${off_fixtures-1 8 13 14}" sh "$off_tmp/head/bench/gitleaks-helper/compare-off.sh" "$off_tmp/bin/strace" "$@" \
    >"$off_tmp/out" 2>&1 || off_status=$?
  [ "$off_status" = "$off_want" ] || { sed 's/^/  /' "$off_tmp/out" >&2; return 1; }
}
off_has() { grep -Fq -- "$1" "$off_tmp/out"; }
off_none() { ! grep -Eq "$1" "$off_tmp/out"; }
off_base_line() { grep -F 'base and this tree' "$off_tmp/out" | grep -v '^DECREASE\|^DIFFER'; }
off_case 0 '* 5 3' '* 5 3' full '' \
  && off_has 'base and this tree, helper unset: decreases: 0' && off_none '^(DECREASE|DIFFER)' \
  || fail 'the off-state comparison passes a base with equal programs and forks'
off_case 0 '* 5 3' 'hook-post-tool 4 2
* 5 3' full '' \
  && off_has 'DECREASE execs fixture 8 host claude log on (base / this tree): 5 / 4' \
  && off_has 'DECREASE forks fixture 8 host codex log off (base / this tree): 3 / 2' \
  && off_has 'base and this tree, helper unset: decreases: 8' && off_none '^DIFFER' \
  && off_base_line | grep -Fq 'differences: 0' \
  || fail 'the off-state comparison passes and lists fewer programs and forks than the base'
off_case 0 '* 5 3' 'hook-post-tool 4 3
* 5 3' cost '' \
  && off_has 'base and this tree, helper unset, programs and forks only: decreases: 4' \
  || fail 'the cost-only off-state comparison passes and lists fewer programs than the base'
off_case 1 '* 5 3' '* 6 3' full '' \
  && off_has 'DIFFER execs fixture 1 host claude log on (base / this tree): 5 / 6' && off_none '^DECREASE' \
  || fail 'the off-state comparison fails more programs than the base'
off_case 1 '* 5 3' 'hook-stop 5 4
* 5 3' cost '' \
  && off_has 'DIFFER forks fixture 14 host claude log on (base / this tree): 3 / 4' \
  || fail 'the cost-only off-state comparison fails more forks than the base'
off_case 1 '* 5 3' 'hook-stop 6 3
hook-session-start 4 3
* 5 3' full '' \
  && off_has 'DIFFER execs fixture 14 host claude log on' && off_has 'DECREASE execs fixture 13 host claude log on' \
  && off_base_line | grep -Fq 'programs executed: base 80, this tree 80' \
  || fail 'the off-state comparison fails a run with more programs even when another run has fewer'
off_case 1 '* 5 3' '* 4 4' full '' \
  && off_has 'DIFFER forks fixture 1 host claude log on (base / this tree): 3 / 4' \
  || fail 'the off-state comparison fails more forks even with fewer programs'
off_case 0 '' '* 5 3' '' '' && off_none 'decreases|^(DECREASE|DIFFER)' \
  || fail 'the same-tree off-state comparison passes equal states and lists no decreases'
off_fixtures=99 off_case 1 '' '* 5 3' '' '' && off_has 'same tree: no fixture selected' \
  || fail 'the off-state comparison fails when its fixture list selects none'
unset off_fixtures
off_case 1 '' '* 5 3' '' -1 \
  && off_has 'DIFFER execs fixture 1 host claude log on (unset / unusable): 5 / 4' && off_none '^DECREASE' \
  || fail 'the same-tree off-state comparison stays exact: fewer programs with an unusable helper fail'
rm -rf "$off_tmp"
trap - 0
pass=$((pass + 10))

# A stale native CLI pin may skip only events outside the expected core scope.
pin_tmp=$(mktemp -d /tmp/ag-bash-pin.XXXXXX)
trap 'rm -rf "$pin_tmp"' 0
pin_build=$ROOT/.github/scripts/bash-parity-build-status.sh
(
  cd "$pin_tmp"
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1
  git init -q
  pin_commit() { git -c user.name=Fixture -c user.email=53788601+JeongJaeSoon@users.noreply.github.com commit -qm fixture; }
  : >README.md
  git add README.md
  pin_commit
  printf 'unrelated change\n' >> README.md
  git add README.md
  pin_commit
  [ "$(sh "$pin_build" pull_request 3 2>/dev/null)" = 'built=false' ] || fail 'an unrelated PR can skip a stale pin'

  for path in native/hook-core/example.rs plugins/agent-guard/bin/agent-guard plugins/agent-guard/bin/lib/example.sh; do
    mkdir -p "$(dirname "$path")"
    printf 'changed\n' >"$path"
    git add "$path"
    pin_commit
    for event in pull_request push; do
      pin_status=0
      sh "$pin_build" "$event" 3 >out 2>err || pin_status=$?
      [ "$pin_status" = 3 ] && [ ! -s out ] || fail "$event must fail a stale pin after changing $path"
    done
  done
  for event in schedule workflow_dispatch; do
    [ "$(sh "$pin_build" "$event" 3 2>/dev/null)" = 'built=false' ] || fail "$event can skip a stale pin"
  done
  [ "$(sh "$pin_build" pull_request 0)" = 'built=true' ] || fail 'a built core runs the differential'

  # native-platforms.yml hands its build status to the same script. Run its own
  # steps: here HEAD changed the pinned shell, and "-" is a lost built output.
  native_step() {
    awk -v name="      - name: $1" '$0 == name { on = 1; next } on && /^      - / { exit }
      on && /^        run: \|$/ { run = 1; next } run && /^          / { print substr($0, 11) }' "$native"
  }
  mkdir -p bin scripts .github/scripts plugins/agent-guard/libexec
  cp "$pin_build" .github/scripts/
  for tool in rustc cargo file otool vtool; do printf '#!/bin/sh\n' >"bin/$tool"; done
  chmod +x bin/*
  printf 'cd plugins/agent-guard/libexec; : >agent-guard-hook; : >agent-guard-hook.sha256; exit "$STUB"\n' >scripts/build-hook-core.sh
  native_step 'Build the hook core' >build-step
  native_step 'Require the build and every part' >parts-step
  for row in 'pull_request 0 0 built=true' 'pull_request 1 1' 'pull_request 3 3' 'schedule 3 0 built=false'; do
    # shellcheck disable=SC2086
    set -- $row
    : >out; got=0
    PATH="$PWD/bin:$PATH" STUB=$2 GITHUB_EVENT_NAME=$1 RUNNER_TEMP=$PWD GITHUB_OUTPUT=out bash -e build-step >/dev/null 2>&1 || got=$?
    [ "$got" = "$3" ] && [ "$(cat out)" = "${4-}" ] || fail "native hook core build on $1 with status $2 exits $got with [$(cat out)], want $3 [${4-}]"
  done
  for row in 'success true success 0 merge=true' 'success false skipped 0 merge=false' 'success - skipped 1' \
    'success true failure 1' 'success true cancelled 1' 'success true skipped 1' \
    'failure true success 1' 'cancelled false skipped 1' 'skipped - skipped 1'; do
    # shellcheck disable=SC2086
    set -- $row
    : >out; got=0
    BUILD=$1 BUILT=$2 PARTS=$3 GITHUB_OUTPUT=out bash -e parts-step >/dev/null 2>&1 || got=$?
    [ "$got" = "$4" ] && [ "$(cat out)" = "${5-}" ] || fail "native hook core with build=$1 built=$2 parts=$3 exits $got with [$(cat out)], want $4 [${5-}]"
  done
)
printf 'ok - a stale pin fails Bash parity for PR and push changes to the core or pinned shell\n'
printf 'ok - the native hook core job needs the build and every part, or a build that said it has no core\n'
printf 'CI scope fixtures passed: %s; matrix, aggregate and performance schedule wiring verified\n' "$pass"
