#!/bin/sh
# scripts/release.sh stops on a bad argument, an unknown check state or a
# hash mismatch, and never dispatches or merges before its preflight passes.
# gh is a stub that answers the preflight queries from environment variables.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-release-script.XXXXXX")
trap 'rm -rf "$case_dir"' EXIT INT TERM

# A tiny repository that holds the script, a pinned file and the plugin version.
repo="$case_dir/repo"
mkdir -p "$repo/scripts" "$repo/native/hook-core" "$repo/plugins/agent-guard/bin" \
  "$repo/plugins/agent-guard/.claude-plugin" "$case_dir/bin"
cp "$ROOT/scripts/release.sh" "$repo/scripts/release.sh"
printf '{"version":"3.22.1"}\n' >"$repo/plugins/agent-guard/.claude-plugin/plugin.json"
printf 'cli\n' >"$repo/plugins/agent-guard/bin/agent-guard"
(cd "$repo" && shasum -a 256 plugins/agent-guard/bin/agent-guard >native/hook-core/reviewed-cli.sha256 \
  && git init -q && git add -A \
  && git -c user.name=t -c user.email=t@example.com commit -qm fixture)
head=$(git -C "$repo" rev-parse HEAD)

# The stub prints JSON and applies the --jq expression with the real jq, so the
# script's own expressions run against it.
cat >"$case_dir/bin/gh" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_CALLS"
expr= prev=
for arg in "$@"; do
  [ "$prev" = --jq ] && expr=$arg
  prev=$arg
done
emit() { if [ -n "$expr" ]; then jq -r "$expr"; else cat; fi; }
ci() { printf '[{"headSha":"%s","status":"%s","conclusion":"%s"}]' "$1" "$2" "${3-}"; }
case " $* " in
  *" run list "*" --status "*)
    if [ "${STUB_ACTIVE:-0}" = 1 ]; then echo '[{"databaseId":1}]'; else echo '[]'; fi | emit ;;
  *" run list "*" --workflow ci.yml "*) ci ${STUB_CI:-$STUB_MAIN completed success} | emit ;;
  *"commits/main"*) printf '{"sha":"%s"}' "$STUB_MAIN" | emit ;;
  *" release list "*) printf '[{"publishedAt":"%s"}]' "${STUB_PUBLISHED:-2000-01-01T00:00:00Z}" | emit ;;
  *" release view "*" --json "*) echo '{"url":"https://example.invalid/release"}' | emit ;;
  *" release view "*) exit "${STUB_RELEASE_VIEW:-0}" ;;
  # The rest answers a whole release from the files in $STUB_STATE. A run file
  # holds one "status conclusion" line per view, and the last line repeats.
  *" run list "*" --workflow release.yml "*" --event workflow_dispatch "*)
    if [ -e "$STUB_STATE/dispatched" ]; then echo '[{"databaseId":1001}]'; else echo '[]'; fi | emit ;;
  *" run list "*" --event pull_request "*)
    if [ "${STUB_PUBLISH:-0}" = 1 ]; then echo '[{"databaseId":2001}]'; else echo '[]'; fi | emit ;;
  *" run list "*" --branch "*) cat "$STUB_STATE/candidates.json" | emit ;;
  *" run view "*)
    id=$3
    [ -n "$id" ] || { echo "accepts 1 arg(s), received 0" >&2; exit 1; }
    case " $* " in
      *" attempt "*) printf '{"attempt":%s}' "$(cat "$STUB_STATE/attempt-$id" 2>/dev/null || echo 1)" | emit ;;
      *)
        line=$(sed -n 1p "$STUB_STATE/run-$id")
        [ "$(wc -l <"$STUB_STATE/run-$id")" -le 1 ] || sed -i.bak 1d "$STUB_STATE/run-$id"
        case $line in completed*) echo "completed $id" >>"$STUB_CALLS" ;; esac
        printf '{"status":"%s","conclusion":"%s"}' "${line%% *}" "${line#* }" | emit ;;
    esac ;;
  *" run rerun "*)
    echo "completed success" >"$STUB_STATE/run-$3"
    echo $(( $(cat "$STUB_STATE/attempt-$3" 2>/dev/null || echo 1) + 1 )) >"$STUB_STATE/attempt-$3" ;;
  *"/jobs?"*) id=${2#*/runs/}; cat "$STUB_STATE/jobs-${id%%/*}.json" | emit ;;
  *"status=action_required"*) echo '{"workflow_runs":[]}' | emit ;;
  *" workflow run "*) touch "$STUB_STATE/dispatched" ;;
  # The first $STUB_CHECKS_EMPTY reads of each pull request fail like gh does
  # before any check exists.
  *" pr checks "*)
    n=$(( $(cat "$STUB_STATE/checks-$3" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$STUB_STATE/checks-$3"
    [ "$n" -gt "${STUB_CHECKS_EMPTY:-0}" ] || { echo "no checks reported" >&2; exit 1; }
    echo '[{"bucket":"pass"}]' | emit ;;
  *" pr view "*) echo '{"headRefOid":"headsha"}' | emit ;;
  *" pr merge 900 "*) touch "$STUB_STATE/merged" ;;
  *" pr merge "*) ;;
  *" pr list "*homebrew-tap*)
    if [ "${STUB_TAP_OPEN:-0}" = 1 ] || [ -e "$STUB_STATE/merged" ]; then echo '[{"number":120,"headRefOid":"tapsha"}]'; else echo '[]'; fi | emit ;;
  *" pr list "*)
    if [ "${STUB_OPEN_RELEASES:-0}" = 1 ] || [ -e "$STUB_STATE/dispatched" ]; then
      echo '[{"number":900,"headRefName":"release/v3.22.2","headRefOid":"headsha","author":{"login":"app/github-actions"}}]'
    else echo '[]'; fi | emit ;;
  *) echo "unexpected gh call: $*" >&2; exit 99 ;;
esac
STUB
chmod +x "$case_dir/bin/gh"
export PATH="$case_dir/bin:$PATH" STUB_CALLS="$case_dir/calls" STUB_STATE="$case_dir/state" STUB_MAIN="$head"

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

release="$repo/scripts/release.sh"
check 'a major bump halts' 1 'usage' sh "$release" major
check 'a missing bump halts' 1 'usage' sh "$release"
check 'an unknown option halts' 1 'unknown argument' sh "$release" patch --now
check 'preflight passes on a green main' 0 'preflight passed' sh "$release" minor --preflight

check 'an unknown CI state halts' 1 'main CI is not green' env STUB_CI="$head completed banana" sh "$release" patch --preflight
check 'a running CI halts' 1 'main CI is not green' env STUB_CI="$head in_progress " sh "$release" patch --preflight
check 'a running release halts' 1 'still in progress' env STUB_ACTIVE=1 sh "$release" patch --preflight
check 'an open release PR halts' 1 'already open' env STUB_OPEN_RELEASES=1 sh "$release" patch --preflight
check 'a checkout behind main halts' 1 'not at the current main' env STUB_MAIN=0000000000000000000000000000000000000000 sh "$release" patch --preflight

# A release that stopped after its release PR merged must not start another one.
check 'a release published today halts' 1 'already published today' env STUB_PUBLISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)" sh "$release" patch --preflight
check 'a version without a GitHub release halts' 1 'v3.22.1 has no GitHub release' env STUB_RELEASE_VIEW=1 sh "$release" patch --preflight
check 'an open tap PR halts' 1 'tap PR for v3.22.1 is still open' env STUB_TAP_OPEN=1 sh "$release" patch --preflight

# Whole releases against the stub. Run 1001 is the release run, 1101 and 1102
# are candidate runs, and 2001 is the publish run.
forbidden=
export RELEASE_POLL_SECONDS=0
reset_state() {
  rm -rf "$STUB_STATE"
  mkdir "$STUB_STATE"
  printf '%s\n' "$1" >"$STUB_STATE/run-1001"
  printf 'completed success\n' >"$STUB_STATE/run-2001"
  printf '[{"databaseId":1101,"headSha":"headsha"},{"databaseId":1102,"headSha":"headsha"},{"databaseId":1100,"headSha":"older"}]' \
    >"$STUB_STATE/candidates.json"
  printf 'completed failure\n' >"$STUB_STATE/run-1101"
  printf 'in_progress \ncompleted success\n' >"$STUB_STATE/run-1102"
}
# Runner shortage (CI run 50129522063): a leaf job cancelled with no steps, and
# the aggregate test jobs ending failure or cancelled with only their final
# step failing.
shortage='{"jobs":[
  {"name":"Shard","conclusion":"cancelled","steps":[]},
  {"name":"Test (ubuntu-latest)","conclusion":"failure","steps":[{"name":"Set up job","conclusion":"success"},{"name":"Require every test shard to pass","conclusion":"failure"}]},
  {"name":"Test (macos-latest)","conclusion":"cancelled","steps":[{"name":"Set up job","conclusion":"success"},{"name":"Require every test shard to pass","conclusion":"failure"},{"name":"Complete job","conclusion":"success"}]},
  {"name":"Lint","conclusion":"success","steps":[{"name":"Set up job","conclusion":"success"}]},
  {"name":"Docs","conclusion":"skipped","steps":[]}]}'

reset_state 'completed failure'
printf '%s' "$shortage" >"$STUB_STATE/jobs-1101.json"
check 'a runner shortage is rerun after every candidate run finished' 0 'tag: v3.22.2' env STUB_PUBLISH=1 sh "$release" patch
if awk '/^completed 1102/ && !done {done = NR} /^run rerun 1101/ {first = NR} /^run rerun 1001/ {last = NR}
  END {exit !(done && first > done && last > first)}' "$STUB_CALLS"; then
  printf 'ok - the reruns follow the last candidate run, then the release run\n'
else
  printf 'not ok - the reruns are out of order:\n%s\n' "$(cat "$STUB_CALLS")"
  failed=1
fi

reset_state 'completed failure'
printf '%s' "$shortage" | jq -c '.jobs += [{"name":"Shard (macos)","conclusion":"failure","steps":[{"name":"Run tests","conclusion":"failure"}]}]' \
  >"$STUB_STATE/jobs-1101.json"
check 'a failed test job is not rerun' 1 'did not fail from a runner shortage (Shard (macos))' env STUB_PUBLISH=1 sh "$release" patch
! grep -q '^run rerun' "$STUB_CALLS" || { printf 'not ok - a failed test job was rerun\n'; failed=1; }

reset_state 'completed success'
check 'a publish run that never starts halts' 1 'the publish run did not start' sh "$release" patch

reset_state 'completed success'
check 'checks that appear late are waited for' 0 'tag: v3.22.2' env STUB_CHECKS_EMPTY=3 STUB_PUBLISH=1 sh "$release" patch
reset_state 'completed success'
check 'checks that never appear halt' 1 'no checks were reported for 94soon/agent-guard#900' env STUB_CHECKS_EMPTY=99 STUB_PUBLISH=1 sh "$release" patch

forbidden='^(workflow run|pr merge|run rerun)'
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
