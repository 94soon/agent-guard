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
  *" release view "*) exit "${STUB_RELEASE_VIEW:-0}" ;;
  *" pr list "*homebrew-tap*)
    if [ "${STUB_TAP_OPEN:-0}" = 1 ]; then echo '[{"number":120}]'; else echo '[]'; fi | emit ;;
  *" pr list "*)
    if [ "${STUB_OPEN_RELEASES:-0}" = 1 ]; then echo '[{"number":900}]'; else echo '[]'; fi | emit ;;
  *) echo "unexpected gh call: $*" >&2; exit 99 ;;
esac
STUB
chmod +x "$case_dir/bin/gh"
export PATH="$case_dir/bin:$PATH" STUB_CALLS="$case_dir/calls" STUB_MAIN="$head"

failed=0
# check NAME EXPECTED_STATUS OUTPUT_PATTERN COMMAND...
check() {
  name=$1 want=$2 pattern=$3
  shift 3
  : >"$STUB_CALLS"
  status=0
  out=$("$@" 2>&1) || status=$?
  if [ "$status" = "$want" ] && printf '%s' "$out" | grep -q -- "$pattern" \
    && ! grep -qE '^(workflow run|pr merge|run rerun)' "$STUB_CALLS"; then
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
