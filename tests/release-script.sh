#!/bin/sh
# scripts/release.sh stops on a bad argument, an unknown check state or a
# hash mismatch, never dispatches or merges before its preflight passes, reruns
# only a runner shortage, and continues a release that stopped at any step.
# gh is a stub over a small model of a release; job lists, required checks and
# held runs are recorded responses (tests/fixtures/github-api/release).
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-release-script.XXXXXX")
trap 'rm -rf "$case_dir"' EXIT INT TERM

# A tiny repository that holds the script, a pinned file and the plugin version.
repo="$case_dir/repo"
mkdir -p "$repo/scripts" "$repo/native/hook-core" "$repo/plugins/agent-guard/bin" \
  "$repo/plugins/agent-guard/.claude-plugin" "$case_dir/bin"
cp "$ROOT/scripts/release.sh" "$ROOT/scripts/collecting-steps.awk" "$repo/scripts/"
mkdir "$repo/.github"
cp -R "$ROOT/.github/workflows" "$ROOT/.github/scripts" "$repo/.github/"
printf 'cli\n' >"$repo/plugins/agent-guard/bin/agent-guard"
(cd "$repo" && shasum -a 256 plugins/agent-guard/bin/agent-guard >native/hook-core/reviewed-cli.sha256 && git init -q)
# main_at VERSION: the checkout and main are at a commit of this version.
main_at() {
  printf '{"version":"%s"}\n' "$1" >"$repo/plugins/agent-guard/.claude-plugin/plugin.json"
  git -C "$repo" add -A
  git -C "$repo" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m "$1"
  STUB_MAIN=$(git -C "$repo" rev-parse HEAD)
}
main_at 3.22.1
head=$STUB_MAIN

# The stub prints JSON and applies the --jq expression with the real jq, so the
# script's own expressions run against it.
cat >"$case_dir/bin/gh" <<'STUB'
#!/bin/sh
has() { [ -e "$STUB_STATE/$1" ]; }
# After the first call that matches $STUB_STOP, nothing answers any more.
if has stopped; then exit 1; fi
printf '%s\n' "$*" >>"$STUB_CALLS"
expr= prev=
for arg in "$@"; do
  [ "$prev" = --jq ] && expr=$arg
  prev=$arg
done
emit() { if [ -n "$expr" ]; then jq -r "$expr"; else cat; fi; }
# A run file holds one "status conclusion" line per look; the last one repeats.
look() {
  line=$(sed -n 1p "$STUB_STATE/run-$1")
  [ "$(wc -l <"$STUB_STATE/run-$1")" -le 1 ] || sed -i.bak 1d "$STUB_STATE/run-$1"
  printf '{"databaseId":%s,"status":"%s","conclusion":"%s"}' "$1" "${line%% *}" "${line#* }"
}
# The first call that matches $STUB_LIMIT meets the API limit.
if [ -n "${STUB_LIMIT:-}" ] && ! has limited; then
  case "$*" in $STUB_LIMIT) touch "$STUB_STATE/limited"; echo 'gh: API rate limit exceeded for user ID 1. (HTTP 403)' >&2; exit 1 ;; esac
fi
if [ -n "${STUB_STOP:-}" ]; then
  case "$*" in $STUB_STOP) touch "$STUB_STATE/stopped" ;; esac
fi
# Call number $STUB_FAIL_AT that matches $STUB_FAIL meets a server error.
if [ -n "${STUB_FAIL:-}" ]; then
  case "$*" in $STUB_FAIL)
    echo >>"$STUB_STATE/matched"
    [ "$(wc -l <"$STUB_STATE/matched")" -ne "$STUB_FAIL_AT" ] || { echo 'gh: HTTP 502: Bad Gateway' >&2; exit 1; } ;;
  esac
fi
case " $* " in
  *" run list "*" --workflow ci.yml "*)
    set -- ${STUB_CI:-$STUB_MAIN completed success}
    printf '[{"headSha":"%s","status":"%s","conclusion":"%s"}]' "$1" "$2" "${3-}" | emit ;;
  # With $STUB_MOVE, main moves once the held runs are approved.
  *"commits/main"*)
    if [ -n "${STUB_MOVE:-}" ] && has approved; then echo '{"sha":"moved"}'; else printf '{"sha":"%s"}' "$STUB_MAIN"; fi | emit ;;
  # The release commit sits on the main of the dispatch.
  *"commits/ba6a52e87793467257599610d5baa60e4de039d0 "*) printf '{"parents":[{"sha":"%s"}]}' "$(cat "$STUB_STATE/dispatched")" | emit ;;
  *"branches/main"*)
    jq --argjson names "${STUB_REQUIRED:-null}" '.protection.required_status_checks.contexts |= ($names // .)' \
      "$FIXTURES/main-branch.json" | emit ;;
  *" release list "*) printf '[{"publishedAt":"%s"}]' "${STUB_PUBLISHED:-2000-01-01T00:00:00Z}" | emit ;;
  *" release view "*" --json "*) echo '{"url":"https://example.invalid/release"}' | emit ;;
  *" release view v3.22.1 "*) ;;
  *" release view "*) has released || { echo 'release not found' >&2; exit 1; } ;;
  # Run 1001 is the release run, 1101 and 1102 are candidate runs, and 2001 is
  # the publish run.
  *" run list "*" --workflow release.yml "*" --event workflow_dispatch "*)
    if has dispatched; then echo "[$(look 1001)]"; else echo '[]'; fi | emit ;;
  *" run list "*" --event pull_request "*)
    if has merged && [ "${STUB_PUBLISH:-1}" = 1 ]; then echo "[$(look 2001)]"; else echo '[]'; fi | emit ;;
  *" run list "*" --branch "*)
    { for id in 1101 1102; do look "$id"; done; echo '{"databaseId":1100,"status":"completed","conclusion":"failure","old":1}'; } \
      | jq -sc 'map(. + {headSha: (if .old then "older" else "ba6a52e87793467257599610d5baa60e4de039d0" end), workflowName: (if .databaseId == 1101 then env.STUB_WORKFLOW else null end // "workflow \(.databaseId)")})' | emit ;;
  # The recorded measurement; $STUB_VERDICT replaces the verdict it left.
  *"/performance.yml/runs?"*) emit <"$FIXTURES/performance/runs.json" ;;
  *"/jobs?filter=all"*) emit <"$FIXTURES/performance/jobs.json" ;;
  *" run download "*)
    while [ "$1" != --name ]; do shift; done
    cp -R "$FIXTURES/performance/$2" "$4"
    [ -z "${STUB_VERDICT:-}" ] || printf '%s\n' "$STUB_VERDICT" >"$4/verdict.txt" ;;
  *" run view "*)
    case " $* " in
      *" attempt "*) printf '{"attempt":%s}' "$(cat "$STUB_STATE/attempt-$3" 2>/dev/null || echo 1)" | emit ;;
      *)
        state=$(look "$3")
        case $3:$state in 2001:*success*) touch "$STUB_STATE/released" ;; esac
        printf '%s' "$state" | emit ;;
    esac ;;
  *" run rerun "*)
    echo "completed success" >"$STUB_STATE/run-$3"
    echo $(( $(cat "$STUB_STATE/attempt-$3" 2>/dev/null || echo 1) + 1 )) >"$STUB_STATE/attempt-$3" ;;
  *"/jobs?"*) id=${2#*/runs/}; emit <"$STUB_STATE/jobs-${id%%/*}.json" ;;
  *"status=action_required"*)
    if has approved; then echo '{"workflow_runs":[]}'; else jq '.workflow_runs[].conclusion = "action_required"' "$FIXTURES/pr-runs.json"; fi | emit ;;
  *"/approve "*) touch "$STUB_STATE/approved" ;;
  *" workflow run "*) printf '%s\n' "$STUB_MAIN" >"$STUB_STATE/dispatched" ;;
  # The first $STUB_CHECKS_EMPTY reads of each pull request fail like gh does
  # before any check exists.
  *" pr checks "*)
    n=$(( $(cat "$STUB_STATE/checks-$3" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$STUB_STATE/checks-$3"
    [ "$n" -gt "${STUB_CHECKS_EMPTY:-0}" ] || { echo "no checks reported" >&2; exit 1; }
    case $3 in
      900) jq --arg absent "${STUB_ABSENT:-}" 'map(select(.name != $absent))' "$FIXTURES/required-checks.json" ;;
      *) echo '[{"name":"audit","bucket":"pass"}]' ;;
    esac | emit ;;
  *" pr view "*) echo '{"headRefOid":"ba6a52e87793467257599610d5baa60e4de039d0"}' | emit ;;
  *" pr merge 900 "*) touch "$STUB_STATE/merged" ;;
  *" pr merge "*) touch "$STUB_STATE/tapped" ;;
  *" pr list "*homebrew-tap*)
    if has released && ! has tapped; then echo '[{"number":120,"headRefOid":"tapsha"}]'; else echo '[]'; fi | emit ;;
  *" pr list "*)
    if has dispatched && ! has merged; then
      echo '[{"number":900,"headRefName":"release/v3.22.2","headRefOid":"ba6a52e87793467257599610d5baa60e4de039d0","author":{"login":"app/github-actions"}}]'
    else echo '[]'; fi | emit ;;
  *) echo "unexpected gh call: $*" >&2; exit 99 ;;
esac
! has stopped
STUB
chmod +x "$case_dir/bin/gh"
export PATH="$case_dir/bin:$PATH" STUB_CALLS="$case_dir/calls" STUB_STATE="$case_dir/state" STUB_MAIN \
  FIXTURES="$ROOT/tests/fixtures/github-api/release" RELEASE_POLL_SECONDS=0

failed=0
# The calls no check may make unless it sets $forbidden to nothing.
forbidden='^(workflow run|pr merge|run rerun)'
# check NAME EXPECTED_STATUS OUTPUT_PATTERN COMMAND...
check() {
  name=$1 want=$2 pattern=$3
  shift 3
  : >"$STUB_CALLS"
  status=0
  out=$("$@" 2>&1) || status=$?
  if [ "$status" = "$want" ] && printf '%s' "$out" | grep -q -- "$pattern" \
    && { [ -z "$forbidden" ] || ! grep -qE "$forbidden" "$STUB_CALLS"; }; then
    printf 'ok - %s\n' "$name"
  else
    printf 'not ok - %s (status %s, output: %s)\n' "$name" "$status" "$out"
    failed=1
  fi
}
expect() { # NAME COMMAND...
  name=$1
  shift
  if "$@"; then printf 'ok - %s\n' "$name"; else printf 'not ok - %s:\n%s\n' "$name" "$(cat "$STUB_CALLS")"; failed=1; fi
}
# reset_state RELEASE_RUN_STATE [JOBS]: no release has started; candidate run
# 1101 failed with the recorded JOBS, if named, and 1102 is still running.
reset_state() {
  rm -rf "$STUB_STATE"
  mkdir "$STUB_STATE"
  printf '%s\n' "$1" >"$STUB_STATE/run-1001"
  printf 'completed success\n' >"$STUB_STATE/run-2001"
  printf 'completed success\n' >"$STUB_STATE/run-1101"
  printf 'in_progress \ncompleted success\n' >"$STUB_STATE/run-1102"
  cp "$FIXTURES/jobs-release.json" "$STUB_STATE/jobs-1001.json"
  [ -z "${2:-}" ] || {
    printf 'completed failure\n' >"$STUB_STATE/run-1101"
    cp "$FIXTURES/jobs-$2.json" "$STUB_STATE/jobs-1101.json"
  }
}
# jobs_1101 JQ: change the job list of candidate run 1101.
jobs_1101() {
  jq "$1" "$STUB_STATE/jobs-1101.json" >"$STUB_STATE/jobs.new"
  mv "$STUB_STATE/jobs.new" "$STUB_STATE/jobs-1101.json"
}

release="$repo/scripts/release.sh"
reset_state 'completed success'
check 'a major bump halts' 1 'usage' sh "$release" major
check 'a missing bump halts' 1 'usage' sh "$release"
check 'an unknown option halts' 1 'unknown argument' sh "$release" patch --now
check 'preflight passes on a green main' 0 'preflight passed' sh "$release" minor --preflight

check 'an unknown CI state halts' 1 'main CI is not green' env STUB_CI="$head completed banana" sh "$release" patch --preflight
check 'a running CI halts' 1 'main CI is not green' env STUB_CI="$head in_progress " sh "$release" patch --preflight
check 'a checkout behind main halts' 1 'not at the current main' env STUB_MAIN=0000000000000000000000000000000000000000 sh "$release" patch --preflight
check 'a release published today halts' 1 'already published today' env STUB_PUBLISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)" sh "$release" patch --preflight

# --preflight names an unfinished release and changes nothing.
touch "$STUB_STATE/dispatched"
check 'preflight names an open release PR' 0 'continuing the unfinished release: a release PR is open' sh "$release" patch --preflight
check 'a bump that does not fit the open release PR halts' 1 'v3.22.2, which is not a minor release' sh "$release" minor

# A runner shortage, as recorded from four runs.
forbidden=
for jobs in shards scope-gate native-platforms native-hook-core; do
  reset_state 'completed failure' "$jobs"
  check "a runner shortage is rerun ($jobs)" 0 'tag: v3.22.2' sh "$release" patch
  expect "the release run is rerun after the candidate ($jobs)" \
    awk '/^run rerun 1101/ { first = NR } /^run rerun 1001/ { last = NR } END { exit !(first && last > first) }' "$STUB_CALLS"
done
# The last shortage run approved the held runs: exactly those of the workflows
# that hold a required check of main.
jq -r '.[] | .name' "$FIXTURES/required-checks.json" | sort >"$case_dir/recorded"
jq -r '.protection.required_status_checks.contexts[]' "$FIXTURES/main-branch.json" | sort >"$case_dir/required"
expect 'the recorded pull request reports every required check' cmp -s "$case_dir/recorded" "$case_dir/required"
jq -r '.[].workflow' "$FIXTURES/required-checks.json" | sort -u >"$case_dir/want"
sed -n 's|.*/runs/\([0-9]*\)/approve$|\1|p' "$STUB_CALLS" | while read -r id; do
  jq -r --argjson id "$id" '.workflow_runs[] | select(.id == $id) | .name' "$FIXTURES/pr-runs.json"
done | sort >"$case_dir/approved"
expect 'every held run with a required check is approved' cmp -s "$case_dir/want" "$case_dir/approved"

# A complete measurement over the performance threshold is a warning that names
# its numbers, and is not measured again.
export STUB_WORKFLOW='Performance evidence'
forbidden='^run rerun 1101'
reset_state 'completed failure' real-failure
check 'a performance threshold warns with its numbers' 0 \
  'warning: Threshold exceeded .*runs/51530069908 (.*legacy claude/small-clean: latency +11.9%, CPU +0.3%' sh "$release" patch
expect 'and the release goes on after the warning' grep -q '^pr merge 120 ' "$STUB_CALLS"
reset_state 'completed failure' real-failure
check 'the API limit during the look at the numbers is waited for' 0 'tag: v3.22.2' \
  env STUB_LIMIT='*/performance.yml/runs*' sh "$release" patch

# Anything else halts, and the candidate is not rerun.
forbidden='^(run rerun|pr merge)'
reset_state 'completed failure' real-failure
check 'a broken measurement halts' 1 'HALT: candidate run 1101 ' env STUB_VERDICT=measurement_error sh "$release" patch
reset_state 'completed failure' real-failure
check 'a measurement that GitHub does not return halts' 1 'HALT: candidate run 1101 ' \
  env STUB_FAIL='run download *' STUB_FAIL_AT=1 sh "$release" patch
unset STUB_WORKFLOW
reset_state 'completed failure' real-failure
check 'a failure without a missing runner halts' 1 'HALT: candidate run 1101 .*no job was cancelled without a runner' sh "$release" patch
reset_state 'completed failure' shards
jobs_1101 '.jobs += [{"name":"Shard","conclusion":"failure","steps":[{"name":"Run tests","conclusion":"failure"}]}]'
check 'a failed test beside a missing runner halts' 1 'HALT: candidate run 1101 .*(Shard)' sh "$release" patch
for job in 'Native hook core build' 'Native hook core part'; do
  reset_state 'completed failure' native-hook-core
  jobs_1101 '(.jobs[] | select(.name | startswith("'"$job"'"))) |=
    (.conclusion = "failure" | .steps = [{name: "Run tests", conclusion: "failure"}])'
  check "a failure beside a missing runner halts ($job)" 1 "HALT: candidate run 1101 .*($job [^,]*)\$" sh "$release" patch
done
reset_state 'completed failure' native-hook-core
jobs_1101 '(.jobs[] | select(.name == "Native hook core (aarch64-apple-darwin)").steps) += [{name: "Merge the parts'"'"' reports", conclusion: "failure"}]'
check 'a job that also fails outside its collecting step halts' 1 'HALT: candidate run 1101 .*(Native hook core (aarch64-apple-darwin))$' sh "$release" patch
reset_state 'completed failure' scope-gate
jobs_1101 '(.jobs[].steps[] | select(.conclusion == "failure").name) = "Another step"'
check 'a gate job that fails in another step halts' 1 'HALT: candidate run 1101 .*(Gitleaks helper gate)' sh "$release" patch
reset_state 'completed failure' shards
echo 10 >"$STUB_STATE/attempt-1101"
check 'a run out of attempts halts' 1 'HALT: run 1101 still fails after 10 attempts' sh "$release" patch
reset_state 'completed failure'
jq '(.jobs[].steps[] | select(.conclusion == "failure").name) = "Another step"' "$FIXTURES/jobs-release.json" >"$STUB_STATE/jobs-1001.json"
check 'a release run that fails in another step halts' 1 'HALT: release run 1001 failed (verify: Another step)' sh "$release" patch

enter_lane() { # NAME: a lane has its own checkout, calls and state
  lane="$case_dir/$1"
  mkdir "$lane"
  cp -R "$repo" "$lane/repo"
  repo="$lane/repo" release="$lane/repo/scripts/release.sh" STUB_CALLS="$lane/calls" STUB_STATE="$lane/state"
}

# Each lookup fails once with a server error: the script halts there. N is the
# number of the matching call that fails. The first lookups run in --preflight.
failed_lookups() { # LANE FORBIDDEN [--preflight], with "N PATTERN" lines on stdin
  enter_lane "$1"
  forbidden=$2
  while read -r n pattern; do
    reset_state 'completed failure' shards
    check "a failed lookup halts: $pattern ($n)" 1 'HALT: .*could not' \
      env STUB_FAIL="$pattern" STUB_FAIL_AT="$n" sh "$release" patch ${3:+"$3"}
  done
  return "$failed"
}
(failed_lookups lookups-1 '^(workflow run|pr merge|run rerun)' --preflight) <<'LOOKUPS' &
1 api */commits/main *
1 run list * --event workflow_dispatch *.databaseId // empty*
1 run list * --event workflow_dispatch *.status // empty*
1 pr list -R 94soon/agent-guard *
1 release view v3.22.1 *
1 pr list -R JeongJaeSoon/homebrew-tap *
1 run list * --event pull_request *
1 run list * --workflow ci.yml *
1 release list *
LOOKUPS
lookups_1=$!
(failed_lookups lookups-2 '^pr merge') <<'LOOKUPS' &
2 run list * --event workflow_dispatch *.databaseId // empty*
1 run view 1001 * status,conclusion *
1 api */runs/1001/jobs*
2 pr list -R 94soon/agent-guard *
1 run list * --branch release/v3.22.2 *
1 api */runs/1101/jobs*
1 run view 1101 * attempt *
2 run view 1101 * attempt *
1 api *status=action_required*
1 api */branches/main *
1 pr checks 900 *
1 pr view 900 *
1 api */commits/ba6a52e87793467257599610d5baa60e4de039d0 *
2 api */commits/main *
LOOKUPS
lookups_2=$!
# After the release PR is merged, only the tap PR is left to protect.
(failed_lookups lookups-3 '^pr merge 120') <<'LOOKUPS' || failed=1
2 run list * --event pull_request *
2 pr list -R JeongJaeSoon/homebrew-tap *
LOOKUPS
(failed_lookups lookups-4 '') <<'LOOKUPS' || failed=1
1 release view v3.22.2 *
LOOKUPS

forbidden=
# The script stops after each of these calls, and the same command finishes the
# release: one dispatch and one merge of each pull request in all.
continue_after() { # LANE STOP...
  enter_lane "$1"
  shift
  for stop in "$@"; do
    main_at 3.22.1
    reset_state 'completed failure' shards
    check "the release stops after: $stop" 1 '' env STUB_STOP="$stop" sh "$release" patch
    mv "$STUB_CALLS" "$lane/first"
    expect "the stop happened: $stop" rm "$STUB_STATE/stopped"
    [ ! -e "$STUB_STATE/merged" ] || main_at 3.22.2
    check "and the same command continues after: $stop" 0 'tag: v3.22.2' sh "$release" patch
    cat "$lane/first" >>"$STUB_CALLS"
    expect "nothing was dispatched or merged twice: $stop" [ \
      "$(sed -nE 's/^(workflow run|pr merge [0-9]+).*/\1/p' "$STUB_CALLS" | sort | tr '\n' ,)" = 'pr merge 120,pr merge 900,workflow run,' ]
  done
  return "$failed"
}
(continue_after lane-1 'workflow run *' 'run view 1001 *' 'run rerun 1101 *' 'run rerun 1001 *') &
early=$!
(continue_after lane-2 '*/approve' 'pr checks 900 *' 'pr merge 900 *' 'run view 2001 *' 'pr checks 120 *') || failed=1
for lane in "$early" "$lookups_1" "$lookups_2"; do wait "$lane" || failed=1; done

main_at 3.22.2
reset_state 'completed success'
printf 'in_progress \n' >"$STUB_STATE/run-2001"
touch "$STUB_STATE/dispatched" "$STUB_STATE/merged" "$STUB_STATE/released" "$STUB_STATE/tapped"
check 'a publish run that has not opened the tap PR yet is waited for' 0 'the publish run of v3.22.2 is still in progress' \
  sh "$release" patch --preflight
main_at 3.22.1

reset_state 'completed success'
check 'a publish run that never starts halts' 1 'the publish run of v3.22.2 did not start' env STUB_PUBLISH=0 sh "$release" patch
reset_state 'completed success'
check 'an answer that the API limit is used up is asked again' 0 'asking again later' env STUB_LIMIT='run view 1001 *' sh "$release" patch
reset_state 'completed success'
check 'checks that appear late are waited for' 0 'tag: v3.22.2' env STUB_CHECKS_EMPTY=3 sh "$release" patch
forbidden='^pr merge'
reset_state 'completed success'
check 'checks that never appear halt' 1 'HALT: 94soon/agent-guard#900 never reported: ' env STUB_CHECKS_EMPTY=99 sh "$release" patch
reset_state 'completed success'
check 'one required check that never appears halts' 1 'HALT: 94soon/agent-guard#900 never reported: PR ticket$' env STUB_ABSENT='PR ticket' sh "$release" patch
reset_state 'completed success'
check 'an empty list of required checks halts' 1 'HALT: main has no required checks' env STUB_REQUIRED='[]' sh "$release" patch

# The release PR is merged only on the main it was made from.
moved='HALT: main moved from .* close the PR, delete the branch release/v3.22.2'
reset_state 'completed success'
check 'main that moves during the run halts' 1 "$moved" env STUB_MOVE=1 sh "$release" patch
reset_state 'completed success'
printf '%s\n' "$STUB_MAIN" >"$STUB_STATE/dispatched"
main_at 3.22.1
check 'a continued release PR behind main halts' 1 "$moved" sh "$release" patch

forbidden='^(workflow run|pr merge|run rerun)'
reset_state 'completed success'
printf 'changed\n' >"$repo/plugins/agent-guard/bin/agent-guard"
check 'a hash mismatch halts' 1 'reviewed-cli.sha256 does not match' sh "$release" patch --preflight

# The script must not push, tag, force or bypass checks.
if grep -nE 'git +(push|tag)|--force|--admin|--no-verify' "$ROOT/scripts/release.sh" >/dev/null; then
  printf 'not ok - release.sh contains a forbidden command\n'
  failed=1
else
  printf 'ok - release.sh contains no push, tag, force or admin command\n'
fi
exit "$failed"
