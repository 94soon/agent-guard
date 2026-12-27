#!/bin/sh
# Hooks cap a remote PII request at 5 seconds. The hook tells the adapter
# through an argument, and nothing in the environment sets the cap:
# AGENT_GUARD_PII_HOOK_REQUEST, which did before, has no effect. A stand-in
# curl records the --max-time it was given.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
GUARD="$ROOT/plugins/agent-guard/bin/agent-guard"
CASE=$(mktemp -d "${TMPDIR:-/tmp}/ag-pii-request.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' 0
trap 'exit 1' HUP INT TERM
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; [ ! -s "$CASE/err" ] || sed 's/^/  stderr: /' "$CASE/err"; [ ! -s "$CASE/times" ] || sed 's/^/  max-time: /' "$CASE/times"; }
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

mkdir -p "$CASE/bin" "$CASE/home"
cat >"$CASE/bin/curl" <<'STUB'
#!/bin/sh
while [ "$#" -gt 0 ]; do
  [ "$1" = --max-time ] && { shift; printf '%s\n' "$1" >>"$AG_TEST_TIMES"; }
  shift
done
jq -c '{redacted_text: .text}'
STUB
chmod +x "$CASE/bin/curl"
export AG_TEST_TIMES="$CASE/times"
# Inherited PII settings would change what is tested.
PII_UNSET="-u AGENT_GUARD_PII_HOOK_REQUEST -u AGENT_GUARD_PII_SKIP -u AGENT_GUARD_PII_LANGUAGE"
pii() { # settings... -> pii-filter on a fixed text
  : >"$CASE/times"
  printf 'plain text' | env $PII_UNSET PATH="$CASE/bin:$PATH" HOME="$CASE/home" \
    AGENT_GUARD_LOG_MODE=off AGENT_GUARD_PII_PROVIDER=http AGENT_GUARD_PII_REDACT_URL=http://pii.example.invalid/redact \
    AGENT_GUARD_PII_TIMEOUT_SECONDS=30 "$@" "$GUARD" pii-filter >"$CASE/out" 2>"$CASE/err"
  echo "$?" >"$CASE/status"
}
# The text comes back, the request had $1 seconds, and stderr is empty.
filtered_in() {
  [ "$(cat "$CASE/status")" = 0 ] && [ "$(cat "$CASE/out")" = "plain text" ] \
    && [ "$(cat "$CASE/times")" = "$1" ] && [ ! -s "$CASE/err" ]
}

pii
expect "pii-filter uses AGENT_GUARD_PII_TIMEOUT_SECONDS" 'filtered_in 30'
pii AGENT_GUARD_PII_HOOK_REQUEST=1
expect "AGENT_GUARD_PII_HOOK_REQUEST=1 has no effect: the timeout setting stands, without a warning" 'filtered_in 30'
pii AGENT_GUARD_PII_TIMEOUT_SECONDS=5
expect "AGENT_GUARD_PII_TIMEOUT_SECONDS=5 gives the 5 seconds the flag gave" 'filtered_in 5'

# Each host's hook caps its own request. The hook takes the provider and
# scanner only from the personal settings file the shim writes under HOME.
for host in claude codex; do
  : >"$CASE/times"
  jq -nc --arg s "pii-request-$host-$$" '{hook_event_name:"UserPromptSubmit",session_id:$s,prompt:"plain text"}' \
    | env $PII_UNSET PATH="$CASE/bin:$PATH" HOME="$CASE/home" XDG_STATE_HOME="$CASE/state" \
      AGENT_GUARD_LOG_MODE=off AGENT_GUARD_HOOK_HOST=$host AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks" \
      AGENT_GUARD_PII_HOOK_MODE=block AGENT_GUARD_PII_PROVIDER=http AGENT_GUARD_PII_REDACT_URL=http://pii.example.invalid/redact \
      AGENT_GUARD_PII_TIMEOUT_SECONDS=30 AGENT_GUARD_WARNING_DIR="$CASE/warn" \
      AG_TEST_CLI="$GUARD" AG_TEST_HOME_ROOT="$CASE" \
      "$ROOT/tests/helpers/agent-guard-personal" hook-user-prompt >"$CASE/out" 2>"$CASE/err"
  hook_status=$?
  expect "$host: a hook's PII request is capped at 5 seconds" \
    '[ "$hook_status" = 0 ] && [ -s "$CASE/times" ] && ! grep -qvx 5 "$CASE/times"'
done

printf '\npassed: %s\nfailed: %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
