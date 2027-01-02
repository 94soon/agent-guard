#!/usr/bin/env sh
# Installs and updates agent-guard from an archive of this tree. Only the
# downloads are replaced: the checksum, the installation, the update and the
# shell setup are real. Needs the program in the plugin's libexec
# (scripts/build-program.sh).
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
# Exit before the cleanup trap exists: an empty CASE_ROOT would make
# `cd -- ""` resolve to the current directory, which the trap then removes.
CASE_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-update-test.XXXXXX") || exit 1
[ -n "$CASE_ROOT" ] || exit 1
CASE_ROOT=$(CDPATH= cd -- "$CASE_ROOT" && pwd -P) || exit 1
trap 'rm -rf "$CASE_ROOT"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$CASE_ROOT/download/bin" "$CASE_ROOT/home"
cat >"$CASE_ROOT/download/bin/curl" <<'STUB'
#!/bin/sh
out=
while [ "$#" -gt 0 ]; do
  case "$1" in -o) shift; out=${1:-} ;; esac
  shift
done
case "$out" in
  '') cat "$QA_SOURCE/bootstrap.sh" ;;
  *.tar.gz) cp "$QA_DOWNLOAD/agent-guard-2.0.0.tar.gz" "$out" ;;
  *.tar.gz.sha256) cp "$QA_DOWNLOAD/agent-guard-2.0.0.tar.gz.sha256" "$out" ;;
  *) exit 2 ;;
esac
STUB
chmod +x "$CASE_ROOT/download/bin/curl"
export QA_SOURCE="$ROOT" QA_DOWNLOAD="$CASE_ROOT/download"
# All install and shell state belongs to this one temporary test environment.
unset XDG_STATE_HOME XDG_CONFIG_HOME ZDOTDIR
export HOME="$CASE_ROOT/home" SHELL=/bin/zsh AGENT_GUARD_VERSION=2.0.0
export PATH="$CASE_ROOT/download/bin:/usr/bin:/bin"
export AGENT_GUARD_HOME="$CASE_ROOT/payload"

check() { printf 'ok - %s\n' "$1"; }
run() { "$@" >"$CASE_ROOT/out" 2>"$CASE_ROOT/err" || { cat "$CASE_ROOT/err" >&2; return 1; }; }
refused() { if "$@" >"$CASE_ROOT/out" 2>"$CASE_ROOT/err"; then echo "not refused: $*" >&2; exit 1; fi; }
sign() { (cd "$CASE_ROOT/download" && shasum -a 256 agent-guard-2.0.0.tar.gz >agent-guard-2.0.0.tar.gz.sha256); }
# offer FOLDER: makes the release archive of it.
offer() {
  tar -C "$1" -czf "$CASE_ROOT/download/agent-guard-2.0.0.tar.gz" .
  sign
}
healthy() {
  [ ! -L "$AGENT_GUARD_HOME/bin/agent-guard" ]
  "$1" version | grep -q agent-guard
  run "$1" smoke-test
  for readme in README.md README.ko.md README.ja.md; do
    cmp -s "$ROOT/$readme" "$AGENT_GUARD_HOME/$readme" || return 1
  done
}
installed_state_unchanged() {
  [ "$payload_before" = "$(shasum -a 256 "$AGENT_GUARD_HOME/bin/agent-guard")" ]
  [ "$public_target_before" = "$(readlink "$CASE_ROOT/custom bin/agent-guard")" ]
  grep -q 'keep user data' "$AGENT_GUARD_HOME/local-note"
  healthy "$CASE_ROOT/custom bin/agent-guard"
}

"$ROOT/scripts/build-release-tarball.sh" 2.0.0 "$CASE_ROOT/download/agent-guard-2.0.0.tar.gz"
sign
cp "$CASE_ROOT/download/agent-guard-2.0.0.tar.gz" "$CASE_ROOT/valid.tar.gz"

# A setting before a function would outlive the call in some shells, so `env`
# gives it or a subshell ends it.
run env AGENT_GUARD_BIN_DIR="$CASE_ROOT/custom bin" sh "$ROOT/bootstrap.sh"
healthy "$CASE_ROOT/custom bin/agent-guard"
printf 'keep user data\n' >"$AGENT_GUARD_HOME/local-note"
# The link is on PATH, as an installation leaves it.
export PATH="$CASE_ROOT/custom bin:$PATH"
run agent-guard update
healthy "$CASE_ROOT/custom bin/agent-guard"
[ "$(readlink "$CASE_ROOT/custom bin/agent-guard")" = "$AGENT_GUARD_HOME/bin/agent-guard" ]
[ ! -e "$HOME/.local/bin/agent-guard" ]
grep -q 'keep user data' "$AGENT_GUARD_HOME/local-note"
check 'an update keeps the link where the user has it, and unrelated files'

(cd "$CASE_ROOT" && run './custom bin/agent-guard' update)
healthy "$CASE_ROOT/custom bin/agent-guard"
run "$AGENT_GUARD_HOME/bin/agent-guard" update
healthy "$AGENT_GUARD_HOME/bin/agent-guard"
healthy "$CASE_ROOT/custom bin/agent-guard"
check 'an update by a relative link or by the installed file makes no link to itself'

run env AGENT_GUARD_BIN_DIR="$CASE_ROOT/override" agent-guard update
healthy "$CASE_ROOT/override/agent-guard"
check 'an update takes the folder for the link that the user names'

mkdir "$CASE_ROOT/recorder"
cat >"$CASE_ROOT/recorder/bootstrap.sh" <<'STUB'
#!/bin/sh
printf 'test settings: %s %s\n' "${AG_PLUGIN_TEST_MODE-unset}" "${AGENT_GUARD_REPO-unset}"
STUB
(export QA_SOURCE="$CASE_ROOT/recorder" AG_PLUGIN_TEST_MODE=1 AGENT_GUARD_REPO=example/test
  run agent-guard update)
grep -qxF 'test settings: unset unset' "$CASE_ROOT/out"
check 'an update starts the installer without test settings'

# The files of Homebrew and of a plugin are not for the updater, which must say
# so before a download.
mkdir -p "$CASE_ROOT/no-curl-bin"
cat >"$CASE_ROOT/no-curl-bin/curl" <<EOF
#!/bin/sh
: >"$CASE_ROOT/curl-called"
exit 99
EOF
chmod +x "$CASE_ROOT/no-curl-bin/curl"
printf 'homebrew\n' >"$AGENT_GUARD_HOME/.agent-guard-homebrew"
refused env PATH="$CASE_ROOT/no-curl-bin:$PATH" "$CASE_ROOT/custom bin/agent-guard" update
grep -q 'brew upgrade agent-guard' "$CASE_ROOT/err"
rm "$AGENT_GUARD_HOME/.agent-guard-homebrew"
for copy in homebrew/Cellar/agent-guard/3.1.1/libexec plugin-cache/2.0.0; do
  mkdir -p "$CASE_ROOT/$copy"
  cp -R "$AGENT_GUARD_HOME/." "$CASE_ROOT/$copy/"
  refused env PATH="$CASE_ROOT/no-curl-bin:$PATH" "$CASE_ROOT/$copy/bin/agent-guard" update
  case $copy in
    homebrew*) grep -q 'brew upgrade agent-guard' "$CASE_ROOT/err" ;;
    *) grep -q 'claude plugin update' "$CASE_ROOT/err" ;;
  esac
done
[ ! -e "$CASE_ROOT/curl-called" ]
check 'an installation of Homebrew or of a plugin host is not updated'

ln -s "$AGENT_GUARD_HOME/bin" "$CASE_ROOT/bin-alias"
run env AGENT_GUARD_BIN_DIR="$CASE_ROOT/bin-alias" sh "$ROOT/bootstrap.sh"
healthy "$CASE_ROOT/bin-alias/agent-guard"
check 'another name of the installed folder gets no link to itself'

# In an old layout the installed bin is a link to the public folder. tar puts
# the archive's own folder in its place, so only the paths after the extraction
# say whether a public link is needed.
legacy_empty_home="$CASE_ROOT/legacy-empty-home"
legacy_empty_public="$CASE_ROOT/legacy-empty-public"
mkdir -p "$legacy_empty_home" "$legacy_empty_public"
printf 'preserve empty public data\n' >"$legacy_empty_public/user-note"
ln -s "$legacy_empty_public" "$legacy_empty_home/bin"
(AGENT_GUARD_HOME="$legacy_empty_home" AGENT_GUARD_BIN_DIR="$legacy_empty_public" \
  run sh "$ROOT/bootstrap.sh")
[ -d "$legacy_empty_home/bin" ] && [ ! -L "$legacy_empty_home/bin" ]
[ -f "$legacy_empty_home/bin/agent-guard" ] && [ ! -L "$legacy_empty_home/bin/agent-guard" ]
run "$legacy_empty_public/agent-guard" version
[ "$(readlink "$legacy_empty_public/agent-guard")" = "$legacy_empty_home/bin/agent-guard" ]
grep -q 'preserve empty public data' "$legacy_empty_public/user-note"
check 'an installed bin that was a link gets the public link it needs'

legacy_stale_home="$CASE_ROOT/legacy-stale-home"
legacy_stale_public="$CASE_ROOT/legacy-stale-public"
legacy_external="$CASE_ROOT/legacy-external-agent-guard"
mkdir -p "$legacy_stale_home" "$legacy_stale_public"
printf '#!/bin/sh\nprintf stale-external\\n\n' >"$legacy_external"
chmod +x "$legacy_external"
legacy_external_before=$(shasum -a 256 "$legacy_external")
ln -s "$legacy_external" "$legacy_stale_public/agent-guard"
ln -s "$legacy_stale_public" "$legacy_stale_home/bin"
(AGENT_GUARD_HOME="$legacy_stale_home" AGENT_GUARD_BIN_DIR="$legacy_stale_public" \
  refused sh "$ROOT/bootstrap.sh")
[ "$(readlink "$legacy_stale_home/bin")" = "$legacy_stale_public" ]
[ "$(readlink "$legacy_stale_public/agent-guard")" = "$legacy_external" ]
[ "$legacy_external_before" = "$(shasum -a 256 "$legacy_external")" ]
check 'a public link to some other file is refused and left as it is'

mv "$AGENT_GUARD_HOME/install.sh" "$CASE_ROOT/external-installer"
external_before=$(shasum -a 256 "$CASE_ROOT/external-installer")
ln -s "$CASE_ROOT/external-installer" "$AGENT_GUARD_HOME/install.sh"
run "$CASE_ROOT/custom bin/agent-guard" update
healthy "$CASE_ROOT/custom bin/agent-guard"
[ ! -L "$AGENT_GUARD_HOME/install.sh" ]
[ -x "$AGENT_GUARD_HOME/install.sh" ]
[ "$external_before" = "$(shasum -a 256 "$CASE_ROOT/external-installer")" ]
check 'an update replaces a link to an installer and leaves its target'

payload_before=$(shasum -a 256 "$AGENT_GUARD_HOME/bin/agent-guard")
public_target_before=$(readlink "$CASE_ROOT/custom bin/agent-guard")
install_again() { AGENT_GUARD_BIN_DIR="$CASE_ROOT/custom bin" sh "$ROOT/bootstrap.sh"; }

mkdir -p "$CASE_ROOT/no-program" "$CASE_ROOT/no-installer" "$CASE_ROOT/with-link"
for folder in no-program no-installer with-link; do
  tar -xzf "$CASE_ROOT/valid.tar.gz" -C "$CASE_ROOT/$folder"
done
rm -r "$CASE_ROOT/no-program/libexec"
offer "$CASE_ROOT/no-program"
refused install_again
grep -q 'there is no program for' "$CASE_ROOT/err"
installed_state_unchanged
check 'an archive without a program for this computer changes nothing'

rm "$CASE_ROOT/no-installer/install.sh"
offer "$CASE_ROOT/no-installer"
refused install_again
installed_state_unchanged
check 'an archive that is not complete changes nothing'

ln -s "$legacy_external" "$CASE_ROOT/with-link/link"
offer "$CASE_ROOT/with-link"
refused install_again
grep -q 'symlink or special file' "$CASE_ROOT/err"
installed_state_unchanged
check 'an archive with a link in it changes nothing'

for name in extra .extra; do
  mkdir -p "$CASE_ROOT/with$name"
  tar -xzf "$CASE_ROOT/valid.tar.gz" -C "$CASE_ROOT/with$name"
  : >"$CASE_ROOT/with$name/$name"
  offer "$CASE_ROOT/with$name"
  refused install_again
  grep -q "unexpected entry: $name" "$CASE_ROOT/err"
  installed_state_unchanged
done
check 'an archive with a file that no release has changes nothing'

cp "$CASE_ROOT/valid.tar.gz" "$CASE_ROOT/download/agent-guard-2.0.0.tar.gz"
refused install_again
installed_state_unchanged
check 'an archive with another checksum changes nothing'
sign

mkdir -p "$CASE_ROOT/directory-target/agent-guard"
printf 'preserve\n' >"$CASE_ROOT/directory-target/agent-guard/note"
(AGENT_GUARD_BIN_DIR="$CASE_ROOT/directory-target" refused sh "$ROOT/bootstrap.sh")
grep -q preserve "$CASE_ROOT/directory-target/agent-guard/note"
installed_state_unchanged
check 'a folder where the link should go is refused and left as it is'

# Failures at each step of the installation itself. The old program, the public
# link and an unrelated file must all survive.
export QA_REAL_TAR QA_REAL_MV
QA_REAL_TAR=$(command -v tar)
QA_REAL_MV=$(command -v mv)
mkdir "$CASE_ROOT/fault-bin"
cat >"$CASE_ROOT/fault-bin/tar" <<'FAULT'
#!/bin/sh
previous= destination=
for arg do
  if [ "$previous" = -C ]; then destination=$arg; fi
  previous=$arg
done
case "$destination:${QA_INSTALL_FAULT:-}" in
  */.agent-guard-update.*/next:extract)
    printf 'broken staged file\n' >"$destination/bin/agent-guard"
    exit 2 ;;
esac
exec "$QA_REAL_TAR" "$@"
FAULT
cat >"$CASE_ROOT/fault-bin/mv" <<'FAULT'
#!/bin/sh
case "$1:${QA_INSTALL_FAULT:-}" in
  */.agent-guard-update.*/next:commit) exit 2 ;;
esac
case "${2:-}:${QA_INSTALL_FAULT:-}" in
  */.agent-guard-link.*/agent-guard:link) exit 2 ;;
esac
"$QA_REAL_MV" "$@" || exit $?
for destination do :; done
case "$destination:${QA_INSTALL_FAULT:-}" in
  */.agent-guard-update.*/previous:interrupt) kill -TERM "$PPID" ;;
  */.agent-guard-update.*/previous:interrupt-int) kill -INT "$PPID" ;;
esac
FAULT
chmod +x "$CASE_ROOT/fault-bin/tar" "$CASE_ROOT/fault-bin/mv"
# A shell cannot restore a signal that was ignored when it started, as SIGINT is
# for a background job, so perl starts the installer.
for fault in extract commit interrupt interrupt-int link; do
  fault_status=0
  PATH="$CASE_ROOT/fault-bin:$PATH" QA_INSTALL_FAULT="$fault" \
    AGENT_GUARD_BIN_DIR="$CASE_ROOT/custom bin" \
    perl -e '$SIG{INT} = "DEFAULT"; $SIG{TERM} = "DEFAULT"; exec @ARGV; die "exec installer: $!"' \
      sh "$ROOT/bootstrap.sh" >"$CASE_ROOT/out" 2>"$CASE_ROOT/err" || fault_status=$?
  case "$fault" in
    interrupt) [ "$fault_status" -eq 143 ] ;;
    interrupt-int) [ "$fault_status" -eq 130 ] ;;
    *) [ "$fault_status" -ne 0 ] ;;
  esac
  installed_state_unchanged
  check "a failure at $fault leaves the old installation as it was"
done

mkdir -p "$AGENT_GUARD_HOME/libexec"
for name in agent-guard-redact-x86_64-apple-darwin agent-guard-hook other; do
  printf 'old\n' >"$AGENT_GUARD_HOME/libexec/$name"
done
run install_again
[ "$(cd "$AGENT_GUARD_HOME/libexec" && ls -d agent-guard-* other 2>/dev/null)" = other ]
check 'an update removes the programs of version 3 and nothing else'
