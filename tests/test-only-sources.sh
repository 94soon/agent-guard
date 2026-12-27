#!/bin/sh
# AGENT_GUARD_GITLEAKS_CHECKSUMS_URL (the checksum command's source) and
# AGENT_GUARD_REPO (the installer's source repository) are test seams: they are
# read only with AG_PLUGIN_TEST_MODE=1 and have no effect otherwise. A stand-in
# curl records every URL it is asked for, so the source that was really used is
# observed.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/ag-testseam.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' 0
trap 'exit 1' HUP INT TERM
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() {
  fail=$((fail + 1)); printf 'not ok - %s\n' "$1"
  [ ! -s "$CASE/err" ] || sed 's/^/  stderr: /' "$CASE/err"
  [ ! -s "$CASE/urls" ] || sed 's/^/  url: /' "$CASE/urls"
}
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

mkdir -p "$CASE/bin"
cp "$ROOT/tests/helpers/fake-curl" "$CASE/bin/curl"
mkdir "$CASE/rules"
cp "$ROOT/tests/fixtures/gitleaks-checksums-mock.txt" "$CASE/rules/checksums.txt"
printf 'match *checksums*\nbody checksums.txt\n' >"$CASE/rules/checksums.rule"
# Every other download has no rule, so the installer stops before it writes anything.
export FAKE_CALL_LOG="$CASE/urls" FAKE_RESPONSES="$CASE/rules"
SEAM="https://checksums.example.invalid/sums-checksums.txt"
FORK=example-fork/agent-guard-fork

run() { # settings... then the command
  : >"$CASE/urls"
  env -u AGENT_GUARD_GITLEAKS_CHECKSUMS_URL -u AGENT_GUARD_REPO -u AG_PLUGIN_TEST_MODE \
    PATH="$CASE/bin:$PATH" HOME="$CASE/home" "$@" >"$CASE/out" 2>"$CASE/err" </dev/null
  echo "$?" >"$CASE/status"
}
GUARD="$ROOT/plugins/agent-guard/bin/agent-guard"

# --- checksum ---------------------------------------------------------------
checksum_from() { # $1 the only URL fetched
  [ "$(cat "$CASE/status")" = 0 ] && [ "$(cat "$CASE/urls")" = "-fsSL $1" ] && grep -q "linux/x64:" "$CASE/out"
}
PUBLISHED=https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt
run "$GUARD" checksum 8.30.1
expect "checksum fetches the published gitleaks checksums" 'checksum_from "$PUBLISHED"'
cp "$CASE/out" "$CASE/out.plain"
cp "$CASE/err" "$CASE/err.plain"
for mode in 0 ''; do
  run AG_PLUGIN_TEST_MODE="$mode" AGENT_GUARD_GITLEAKS_CHECKSUMS_URL="$SEAM" "$GUARD" checksum 8.30.1
  expect "with AG_PLUGIN_TEST_MODE='$mode' the checksum URL has no effect: same source and output" \
    'checksum_from "$PUBLISHED" && cmp -s "$CASE/out" "$CASE/out.plain" && cmp -s "$CASE/err" "$CASE/err.plain"'
done
run AG_PLUGIN_TEST_MODE=1 AGENT_GUARD_GITLEAKS_CHECKSUMS_URL="$SEAM" "$GUARD" checksum 8.30.1
expect "with AG_PLUGIN_TEST_MODE=1 the checksum URL is used" 'checksum_from "$SEAM"'

# --- bootstrap.sh -------------------------------------------------------------
installs_from() { # $1 the repository of every download
  grep -qF "https://github.com/$1/releases/download/v9.9.9/" "$CASE/urls" \
    && ! grep -vF "https://github.com/$1/" "$CASE/urls" | grep -q .
}
run AGENT_GUARD_VERSION=9.9.9 sh "$ROOT/bootstrap.sh"
expect "the installer downloads from the project repository" 'installs_from 94soon/agent-guard'
run AGENT_GUARD_REPO="$FORK" AGENT_GUARD_VERSION=9.9.9 sh "$ROOT/bootstrap.sh"
expect "outside tests AGENT_GUARD_REPO has no effect, and nothing mentions it" \
  'installs_from 94soon/agent-guard && ! grep -qF -e AGENT_GUARD_REPO -e "$FORK" "$CASE/err"'
run AG_PLUGIN_TEST_MODE=1 AGENT_GUARD_REPO="$FORK" AGENT_GUARD_VERSION=9.9.9 sh "$ROOT/bootstrap.sh"
expect "with AG_PLUGIN_TEST_MODE=1 the installer downloads from AGENT_GUARD_REPO" 'installs_from "$FORK"'

printf '\npassed: %s\nfailed: %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
