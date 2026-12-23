#!/bin/sh
# tests/secret-probes.sh itself: it reports a disabled masking step as a
# regression, --accept moves that row aside but never the control row, a missing
# scanner is "could not run", and nothing it prints can hold a generated value.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-probe-contract.XXXXXX") || exit 1
trap 'rm -rf "$CASE"' 0
trap 'exit 130' INT
trap 'exit 143' TERM
unset AGENT_GUARD_RUST_CORE_BIN AGENT_GUARD_PROBE_HEAD
failed=0
ok() { printf 'ok - secret probes: %s\n' "$1"; }
not_ok() {
  failed=1
  printf 'not ok - secret probes: %s\n' "$1"
  sed 's/^/  /' "$CASE/out"
}
probes() { sh "$ROOT/tests/secret-probes.sh" "$@" >"$CASE/out" 2>&1; }
# Every line of $CASE/out, stdout and stderr, is one of the report's own forms
# for the rows asked for, so no line has room for a value.
report_only() {
  ! grep -Evx \
    -e 'id expect claude-post codex-post claude-pre codex-pre awk result' \
    -e '(CTL|A1) (mask|block)( [MVE](>[MVE])?){5} (ok|accepted|FAIL( regression)?( shown)?)' \
    -e 'rust: not run \(AGENT_GUARD_RUST_CORE_BIN is not set\)' \
    -e 'summary: 2 rows, [01] failed, [01] accepted, 0 could not run' \
    "$CASE/out" >/dev/null
}

# Not probes(): an assignment before a function call outlives it in sh.
env AGENT_GUARD_TEST_REAL_GITLEAKS= sh "$ROOT/tests/secret-probes.sh" --only A1 >"$CASE/out" 2>&1
status=$?
if [ "$status" -eq 3 ] && grep -qx 'skip - could not run: real gitleaks is not installed' "$CASE/out"; then
  ok 'without a real gitleaks it could not run'
else
  not_ok "without a real gitleaks: exit $status"
fi

GITLEAKS=${AGENT_GUARD_TEST_REAL_GITLEAKS-$(command -v gitleaks 2>/dev/null || :)}
if [ -z "$GITLEAKS" ]; then
  printf 'skip - real gitleaks is not installed\n'
  exit "$failed"
fi

# A core that answers the start-up question and nothing else: jq masks every row.
cat >"$CASE/core" <<'CORE'
#!/bin/sh
grep -q '"secrets":\[\]' && echo '{}'
CORE
chmod +x "$CASE/core"
env AGENT_GUARD_RUST_CORE_BIN="$CASE/core" sh "$ROOT/tests/secret-probes.sh" --only A1 >"$CASE/out" 2>&1
status=$?
if [ "$status" -eq 3 ] && grep -q '^summary: 2 rows, 0 failed' "$CASE/out" \
  && grep -qx 'could not run: the Rust core failed a call and jq answered instead' "$CASE/out"; then
  ok 'a Rust core that fails its calls could not run'
else
  not_ok "a Rust core that fails its calls: exit $status"
fi

# A copy of the plugin that never calls the core.
cp -R "$ROOT/plugins/agent-guard" "$CASE/plugin" || exit 1
awk '{ print } $0 == "select_rust_redactor() {" { print "  rust_core=; return 0"; found++ }
  END { exit found != 1 }' "$ROOT/plugins/agent-guard/bin/lib/masking.sh" >"$CASE/plugin/bin/lib/masking.sh" \
  || { echo 'not ok - secret probes: select_rust_redactor is not where the control expects it'; exit 1; }
env AGENT_GUARD_RUST_CORE_BIN="$CASE/core" AGENT_GUARD_PROBE_HEAD="$CASE/plugin" \
  sh "$ROOT/tests/secret-probes.sh" --only A1 >"$CASE/out" 2>&1
status=$?
if [ "$status" -eq 3 ] && grep -q '^summary: 2 rows, 0 failed' "$CASE/out" \
  && grep -qx 'could not run: the Rust core was never called' "$CASE/out"; then
  ok 'a Rust core that is never called could not run'
else
  not_ok "a Rust core that is never called: exit $status"
fi

# The same copy, with key-name value masking that finds nothing instead.
awk '{ print } $0 == "secretish_env_values() {" { print "  cat >/dev/null; return 0"; found++ }
  END { exit found != 1 }' "$ROOT/plugins/agent-guard/bin/lib/masking.sh" >"$CASE/plugin/bin/lib/masking.sh" \
  || { echo 'not ok - secret probes: secretish_env_values is not where the control expects it'; exit 1; }
export AGENT_GUARD_PROBE_HEAD="$CASE/plugin"

probes --base HEAD --only A1
status=$?
if [ "$status" -eq 1 ] && grep -qx 'A1 mask M>V M>V V>V V>V M>V FAIL regression shown' "$CASE/out" \
  && grep -qx 'CTL block M>M M>M M>M M>M M>M ok' "$CASE/out" && report_only; then
  ok 'a disabled masking step is a regression on row A1'
else
  not_ok "a disabled masking step: exit $status"
fi

echo A1 >"$CASE/accept"
probes --base HEAD --accept "$CASE/accept" --only A1
status=$?
if [ "$status" -eq 0 ] && grep -qx 'A1 mask M>V M>V V>V V>V M>V accepted' "$CASE/out" && report_only; then
  ok '--accept moves the row to accepted'
else
  not_ok "--accept: exit $status"
fi

# The mock scanner finds no token, so the control row fails too.
echo CTL >>"$CASE/accept"
env AGENT_GUARD_TEST_REAL_GITLEAKS="$ROOT/tests/fixtures/mock-gitleaks" sh "$ROOT/tests/secret-probes.sh" \
  --accept "$CASE/accept" --only A1 >"$CASE/out" 2>&1
status=$?
if [ "$status" -eq 1 ] && grep -qx 'CTL block V V V V V FAIL shown' "$CASE/out" \
  && grep -qx 'summary: 2 rows, 1 failed, 1 accepted, 0 could not run' "$CASE/out" && report_only; then
  ok '--accept never accepts the control row'
else
  not_ok "--accept with the control row: exit $status"
fi
exit "$failed"
