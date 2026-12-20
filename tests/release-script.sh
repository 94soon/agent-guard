#!/bin/sh
# scripts/release.sh stops on a bad argument, an unknown check state or a
# hash mismatch, and never dispatches or merges before its preflight passes.
# gh is a stub that answers the preflight queries from environment variables.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-release-script.XXXXXX")
trap 'rm -rf "$case_dir"' EXIT INT TERM

# A tiny repository that holds the script and a pinned file.
repo="$case_dir/repo"
mkdir -p "$repo/scripts" "$repo/native/hook-core" "$repo/plugins/agent-guard/bin" "$case_dir/bin"
cp "$ROOT/scripts/release.sh" "$repo/scripts/release.sh"
printf 'cli\n' >"$repo/plugins/agent-guard/bin/agent-guard"
(cd "$repo" && shasum -a 256 plugins/agent-guard/bin/agent-guard >native/hook-core/reviewed-cli.sha256 \
  && git init -q && git add -A \
  && git -c user.name=t -c user.email=t@example.com commit -qm fixture)
head=$(git -C "$repo" rev-parse HEAD)

cat >"$case_dir/bin/gh" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_CALLS"
case " $* " in
  *" --workflow release.yml "*) printf '%s\n' "${STUB_ACTIVE:-0}" ;;
  *" --workflow ci.yml "*) printf '%s\n' "${STUB_CI:-$STUB_MAIN completed success}" ;;
  *"commits/main"*) printf '%s\n' "$STUB_MAIN" ;;
  *"pr list"*) printf '%s\n' "${STUB_OPEN_RELEASES:-0}" ;;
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
