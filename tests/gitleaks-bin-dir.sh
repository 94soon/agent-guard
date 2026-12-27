#!/bin/sh
# AGENT_GUARD_GITLEAKS_BIN_DIR alone selects the private gitleaks directory
# (default ~/.agent-guard/bin). AGENT_GUARD_BIN_DIR is the installer's public
# link directory: a gitleaks or a warm helper in it changes nothing for the
# hooks or the CLI. Scans run through a logging stand-in gitleaks, so the
# scanner that ran is observed, not inferred.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
GUARD="$ROOT/plugins/agent-guard/bin/agent-guard"
CASE=$(mktemp -d "${TMPDIR:-/tmp}/ag-bindir.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' 0
trap 'exit 1' HUP INT TERM
# A looser setting reaches agent-facing commands only from the personal
# settings file; the shim writes each call's settings under the case's HOME.
export AG_TEST_CLI="$GUARD" AG_TEST_HOME_ROOT="$CASE"
GUARD="$ROOT/tests/helpers/agent-guard-personal"
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() {
  fail=$((fail + 1)); printf 'not ok - %s\n' "$1"
  [ ! -s "$CASE/err" ] || sed 's/^/  stderr: /' "$CASE/err"
  [ ! -s "$CASE/out" ] || sed 's/^/  stdout: /' "$CASE/out"
}
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
VERSION=$(sed -n 's/^VERSION=//p' "$AG_TEST_CLI")

# Tools without any gitleaks, so only the directories under test can supply one.
TOOLS="$CASE/tools"
mkdir -p "$TOOLS"
for tool in sh dirname pwd jq git awk mktemp rm mkdir rmdir wc tr sleep head tail grep sed cat chmod \
  uname shasum tar mv cp ln date env od cut sort tee touch setsid perl gzip ps kill basename stat id find xargs ls; do
  tool_path=$(command -v "$tool" 2>/dev/null || true)
  case $tool_path in /*) ln -s "$tool_path" "$TOOLS/$tool" ;; esac
done

make_gitleaks() { # $1 directory
  mkdir -p "$1"
  cp "$ROOT/tests/fixtures/mock-gitleaks" "$1/gitleaks"
}

LINKS="$CASE/links"   # the installer's link directory, holding a gitleaks and a helper
NEW="$CASE/new-bin"   # named by AGENT_GUARD_GITLEAKS_BIN_DIR
make_gitleaks "$LINKS"
make_gitleaks "$NEW"
mkdir "$LINKS/gitleaks-helper"
cat >"$LINKS/gitleaks-helper/agent-guard-scan" <<'STUB'
#!/bin/sh
printf '%s client\n' "$0" >>"$AGENT_GUARD_TEST_GITLEAKS_LOG"
gitleaks=$2
while [ "$1" != -- ]; do shift; done
shift
exec "$gitleaks" "$@"
STUB
chmod +x "$LINKS/gitleaks-helper/agent-guard-scan"
# The CLI runs a helper whose recorded sums are its pins for this platform.
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) target=aarch64-apple-darwin ;;
  Linux-x86_64) target=x86_64-unknown-linux-musl ;;
  Linux-aarch64|Linux-arm64) target=aarch64-unknown-linux-musl ;;
  *) target= ;;
esac
[ -z "$target" ] || sed -n "s|  $target/|  |p" "$ROOT/plugins/agent-guard/config/gitleaks-helper.sha256" \
  >"$LINKS/gitleaks-helper/SHA256SUMS"

run() { # $1 home, then settings and the command; stdin is $CASE/in
  home=$1; shift
  rm -rf "$CASE/state" "$CASE/warn"; mkdir -p "$CASE/state" "$home"
  : >"$CASE/log"
  env -u AGENT_GUARD_BIN_DIR -u AGENT_GUARD_GITLEAKS_BIN_DIR -u AGENT_GUARD_GITLEAKS_BIN \
    -u AGENT_GUARD_GITLEAKS_HELPER -u AGENT_GUARD_INFRA_FAILURE_MODE \
    HOME="$home" XDG_STATE_HOME="$CASE/state" PATH="$TOOLS" AGENT_GUARD_LOG_MODE=off \
    AGENT_GUARD_RELEASE_CHECK=off AGENT_GUARD_CODEX_TRUST_CHECK=off AGENT_GUARD_SHELL_INIT_VERSION="$VERSION" \
    AGENT_GUARD_TEST_GITLEAKS_LOG="$CASE/log" AGENT_GUARD_WARNING_DIR="$CASE/warn" "$@" \
    <"$CASE/in" >"$CASE/out" 2>"$CASE/err"
  echo "$?" >"$CASE/status"
}
status() { cat "$CASE/status"; }
# Every logged call ran the gitleaks of directory $1, and one of them was $2.
scanned_with() {
  [ "$(status)" = 0 ] && grep -qxF "$1/gitleaks $2" "$CASE/log" && ! grep -qvF "$1/gitleaks " "$CASE/log"
}

H="$CASE/home"
make_gitleaks "$H/.agent-guard/bin"

# --- hooks --------------------------------------------------------------------
for host in claude codex; do
  printf '%s' '{"session_id":"bindir-'"$$-$host"'","tool_name":"Write","tool_input":{"content":"ordinary"}}' >"$CASE/in"
  run "$H" AGENT_GUARD_HOOK_HOST=$host AGENT_GUARD_BIN_DIR="$LINKS" "$GUARD" hook-pre-tool
  expect "$host: a hook scan ignores the gitleaks in AGENT_GUARD_BIN_DIR" 'scanned_with "$H/.agent-guard/bin" stdin'
  run "$H" AGENT_GUARD_HOOK_HOST=$host AGENT_GUARD_BIN_DIR="$LINKS" AGENT_GUARD_GITLEAKS_BIN_DIR="$NEW" "$GUARD" hook-pre-tool
  expect "$host: a hook scan uses AGENT_GUARD_GITLEAKS_BIN_DIR of the personal settings file" 'scanned_with "$NEW" stdin'
  : >"$CASE/in"
  run "$H" AGENT_GUARD_HOOK_HOST=$host AGENT_GUARD_BIN_DIR="$LINKS" "$GUARD" hook-session-start
  expect "$host: SessionStart says nothing about AGENT_GUARD_BIN_DIR" '[ "$(status)" = 0 ] && [ ! -s "$CASE/out" ]'
done

# --- CLI ------------------------------------------------------------------------
: >"$CASE/in"
mkdir "$CASE/clean"
for command in setup doctor "scan-path $CASE/clean"; do
  run "$H" "$GUARD" $command
  cp "$CASE/err" "$CASE/err.plain"
  cp "$CASE/log" "$CASE/log.plain"
  run "$H" AGENT_GUARD_BIN_DIR="$LINKS" "$GUARD" $command
  expect "${command%% *}: AGENT_GUARD_BIN_DIR changes neither the output nor the scanner" \
    '[ "$(status)" = 0 ] && cmp -s "$CASE/err" "$CASE/err.plain" && cmp -s "$CASE/log" "$CASE/log.plain"'
done
run "$H" AGENT_GUARD_GITLEAKS_BIN_DIR="$LINKS" "$GUARD" scan-path "$CASE/clean"
expect "scan-path uses the same directory when AGENT_GUARD_GITLEAKS_BIN_DIR names it" 'scanned_with "$LINKS" dir'
# The helper runs only with the log on. The second case proves it could run.
if [ -n "$target" ]; then
  run "$H" AGENT_GUARD_LOG_MODE=on AGENT_GUARD_BIN_DIR="$LINKS" "$GUARD" scan-path "$CASE/clean"
  expect "scan-path does not run the warm helper in AGENT_GUARD_BIN_DIR" 'scanned_with "$H/.agent-guard/bin" dir'
  run "$H" AGENT_GUARD_LOG_MODE=on AGENT_GUARD_GITLEAKS_BIN_DIR="$LINKS" "$GUARD" scan-path "$CASE/clean"
  expect "scan-path runs that warm helper when AGENT_GUARD_GITLEAKS_BIN_DIR names the directory" \
    '[ "$(status)" = 0 ] && grep -qxF "$LINKS/gitleaks-helper/agent-guard-scan client" "$CASE/log"'
else
  printf 'skip - no warm helper is pinned for this platform\n'
fi
run "$H" AGENT_GUARD_BIN_DIR="$LINKS" AGENT_GUARD_GITLEAKS_BIN="$NEW/gitleaks" env -u HOME "$GUARD" scan-path "$CASE/clean"
expect "without HOME scan-path uses the chosen AGENT_GUARD_GITLEAKS_BIN" 'scanned_with "$NEW" dir'

# --- setup --install: where gitleaks goes ------------------------------------
ARCH="$CASE/archive"
make_gitleaks "$ARCH/payload"
tar -czf "$ARCH/gitleaks.tar.gz" -C "$ARCH/payload" gitleaks
SUM=$(shasum -a 256 "$ARCH/gitleaks.tar.gz" | awk '{print $1}')
cp "$ROOT/tests/helpers/fake-curl" "$TOOLS/curl"
printf 'match *-o *\nbody gitleaks.tar.gz\n' >"$ARCH/archive.rule"
export FAKE_RESPONSES="$ARCH"
install() { # $1 home, then settings
  home=$1; shift
  run "$home" AGENT_GUARD_GITLEAKS_HELPER=off "$@" \
    "$GUARD" setup --install --gitleaks-version 8.30.1 --gitleaks-checksum "$SUM"
}
# Other bytes than the archive's gitleaks, so an overwrite would show.
printf '# links\n' >>"$LINKS/gitleaks"
cp "$LINKS/gitleaks" "$CASE/links-gitleaks"
install "$CASE/home-install" AGENT_GUARD_BIN_DIR="$LINKS"
expect "setup --install installs into ~/.agent-guard/bin and leaves AGENT_GUARD_BIN_DIR alone" \
  '[ "$(status)" = 0 ] && [ -x "$CASE/home-install/.agent-guard/bin/gitleaks" ] \
   && cmp -s "$LINKS/gitleaks" "$CASE/links-gitleaks" && ! grep -qF AGENT_GUARD_BIN_DIR "$CASE/err"'
install "$CASE/home-install-new" AGENT_GUARD_GITLEAKS_BIN_DIR="$NEW-install"
expect "setup --install installs into AGENT_GUARD_GITLEAKS_BIN_DIR" \
  '[ "$(status)" = 0 ] && [ -x "$NEW-install/gitleaks" ] && [ ! -e "$CASE/home-install-new/.agent-guard" ]'

# env -u HOME after run's own HOME: no home directory to default to.
mkdir "$CASE/empty-links"
install "$CASE/home-none" AGENT_GUARD_BIN_DIR="$CASE/empty-links" env -u HOME
expect "without HOME setup --install refuses and asks for AGENT_GUARD_GITLEAKS_BIN_DIR" \
  '[ "$(status)" = 2 ] && [ ! -e "$CASE/empty-links/gitleaks" ] && grep -qF "set AGENT_GUARD_GITLEAKS_BIN_DIR" "$CASE/err"'
install "$CASE/home-none" AGENT_GUARD_GITLEAKS_BIN="$NEW/gitleaks" env -u HOME
expect "without HOME a setup --install with nothing to install succeeds" \
  '[ "$(status)" = 0 ] && grep -qF "skipping --install" "$CASE/err"'

printf '\npassed: %s\nfailed: %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
