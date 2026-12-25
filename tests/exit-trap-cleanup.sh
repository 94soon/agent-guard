#!/usr/bin/env sh
set -u

# A command that runs in the CLI's own shell and needs a temp directory must
# not replace the process EXIT trap. That trap also removes the run directory,
# stops leftover gitleaks probes and completes the audit record. setup --install
# and smoke-test are such commands, so neither may leave anything in TMPDIR or
# an audit record without an end. The two commands have no record of their own:
# the one checked here belongs to the pre-commit hook that smoke-test runs.

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
GUARD=${AGENT_GUARD_TEST_BINARY:-$ROOT/plugins/agent-guard/bin/agent-guard}
CASE=$(mktemp -d "${TMPDIR:-/tmp}/exit-trap-cleanup.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'rm -rf "$CASE"' 0
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$CASE/home" "$CASE/tmp" "$CASE/state" "$CASE/tools" "$CASE/download" || exit 1

# No gitleaks here, so setup --install downloads one and smoke-test uses it.
for tool in sh dirname pwd jq git awk mktemp rm mkdir rmdir wc tr sleep head tail grep sed cat chmod \
  uname shasum tar gzip mv cp ln date env od cut sort touch setsid perl ps kill basename stat id find xargs ls; do
  tool_path=$(command -v "$tool" 2>/dev/null || :)
  case $tool_path in /*) ln -s "$tool_path" "$CASE/tools/$tool" ;; esac
done
cp "$ROOT/tests/helpers/fake-curl" "$CASE/tools/curl" || exit 1
cp "$ROOT/tests/fixtures/mock-gitleaks" "$CASE/download/gitleaks" || exit 1
tar -czf "$CASE/download/gitleaks.tar.gz" -C "$CASE/download" gitleaks || exit 1
printf 'match *-o *\nbody gitleaks.tar.gz\n' >"$CASE/download/archive.rule"
checksum=$(shasum -a 256 "$CASE/download/gitleaks.tar.gz" | awk '{print $1}')

pass=0 fail=0
expect() {
  if eval "$2"; then
    pass=$((pass + 1)); printf 'ok - %s\n' "$1"
  else
    fail=$((fail + 1)); printf 'not ok - %s\n' "$1"
    sed 's/^/  /' "$CASE/out"
  fi
}
records() { find "$CASE/state" -type f -name 'event-*' -exec cat {} +; }

run_and_check() {
  (cd "$CASE" && env -i HOME="$CASE/home" TMPDIR="$CASE/tmp" XDG_STATE_HOME="$CASE/state" \
    PATH="$CASE/tools" FAKE_RESPONSES="$CASE/download" AGENT_GUARD_RELEASE_CHECK=off \
    AGENT_GUARD_GITLEAKS_HELPER=off "$GUARD" "$@") >"$CASE/out" 2>&1
  status=$?
  leftover=$(find "$CASE/tmp" -mindepth 1 -maxdepth 1 -name 'agent-guard*')
  expect "$1 exits 0" '[ "$status" -eq 0 ]'
  expect "$1 leaves no agent-guard temp directory" '[ -z "$leftover" ]'
  expect "$1 leaves no audit record without an end" \
    'records | jq -se "group_by(.run_id) | all(any(.phase == \"finished\"))" >/dev/null'
}

run_and_check setup --install --gitleaks-checksum "$checksum"
expect "setup --install installed the downloaded gitleaks" '[ -x "$CASE/home/.agent-guard/bin/gitleaks" ]'
run_and_check smoke-test
expect "the pre-commit scan inside smoke-test records its exit status" \
  'records | jq -se "any(.command == \"scan-staged\" and .phase == \"finished\" and .exit_code == 1)" >/dev/null'

printf '%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
