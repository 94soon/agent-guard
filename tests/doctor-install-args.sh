#!/bin/sh
# doctor only diagnoses: it refuses setup's install arguments, changes nothing
# and names the setup command, without repeating an argument's value. --help,
# a bare doctor and setup itself are unchanged.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
GUARD="$ROOT/plugins/agent-guard/bin/agent-guard"
CASE=$(mktemp -d "${TMPDIR:-/tmp}/ag-doctor-args.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' 0
trap 'exit 1' HUP INT TERM
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; [ ! -s "$CASE/err" ] || sed 's/^/  stderr: /' "$CASE/err"; }
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

mkdir -p "$CASE/gl" "$CASE/home"
cat >"$CASE/gl/gitleaks" <<'STUB'
#!/bin/sh
case "${1:-}" in version) printf '%s\n' 8.30.1 ;; stdin) cat >/dev/null ;; esac
exit 0
STUB
chmod +x "$CASE/gl/gitleaks"
SUM=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
run() { # $1 command, then its arguments
  env -u AGENT_GUARD_GITLEAKS_BIN_DIR HOME="$CASE/home" XDG_STATE_HOME="$CASE/state" \
    AGENT_GUARD_GITLEAKS_BIN="$CASE/gl/gitleaks" AGENT_GUARD_GITLEAKS_HELPER=off AGENT_GUARD_LOG_MODE=off \
    AGENT_GUARD_RELEASE_CHECK=off AGENT_GUARD_CODEX_TRUST_CHECK=off \
    "$GUARD" "$@" >"$CASE/out" 2>"$CASE/err" </dev/null
  echo "$?" >"$CASE/status"
}
status() { cat "$CASE/status"; }
refused() { grep -F 'doctor: install arguments are not accepted' "$CASE/err" | grep -qF ' setup with --install'; }

for args in --install "--install --gitleaks-checksum $SUM" --install-gitleaks-helper \
    "--gitleaks-version 8.30.1" --gitleaks-version=8.30.1 "--gitleaks-checksum $SUM" "--gitleaks-checksum=$SUM"; do
  run doctor $args
  # One line of output: setup's checks and install path never start.
  expect "doctor $(printf '%s' "$args" | cut -c1-30) is refused with status 2, names setup and repeats no value" \
    '[ "$(status)" = 2 ] && refused && [ "$(wc -l <"$CASE/err")" -eq 1 ] && ! grep -qF -e "$SUM" -e 8.30.1 "$CASE/err"'
done
run setup --install --gitleaks-checksum "$SUM"
expect "setup --install still runs the install path" \
  '[ "$(status)" = 0 ] && grep -qF "skipping --install" "$CASE/err" && ! refused'
run doctor
expect "a bare doctor still diagnoses" '[ "$(status)" = 0 ] && grep -qF "setup ok" "$CASE/err"'
run doctor --help
expect "doctor --help still prints usage" '[ "$(status)" = 0 ] && grep -qF "Usage:" "$CASE/err"'
run doctor --bogus
expect "an unknown argument is still refused with status 2" \
  '[ "$(status)" = 2 ] && grep -qF "unknown argument" "$CASE/err" && ! refused'

printf '\npassed: %s\nfailed: %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
