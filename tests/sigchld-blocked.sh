#!/bin/sh
# A caller may start agent-guard with SIGCHLD blocked, which fork and exec
# keep. The check must still end, with the answer it gives without the block.
# SIGCHLD_PLUGIN_ROOT runs the same cases against another plugin tree.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
PLUGIN=${SIGCHLD_PLUGIN_ROOT:-$ROOT/plugins/agent-guard}
CASE=$(mktemp -d "${TMPDIR:-/tmp}/ag-sigchld.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' 0
trap 'exit 1' HUP INT TERM
mkdir -m 700 "$CASE/home" "$CASE/tmp" "$CASE/repo" "$CASE/scanner" || exit 1
# The real probe, whose waits this covers, runs against a scanner that finds
# nothing.
cat >"$CASE/scanner/gitleaks" <<'SCANNER'
#!/bin/sh
case "${1:-}" in
  version) echo 8.30.1 ;;
  *) cat >/dev/null ;;
esac
SCANNER
chmod +x "$CASE/scanner/gitleaks"
git -C "$CASE/repo" init -q || exit 1
echo text >"$CASE/repo/new.txt"
git -C "$CASE/repo" add new.txt || exit 1
cd "$CASE/repo" || exit 1

pass=0
fail=0
# run MASK INPUT COMMAND...: sets status; 99 when COMMAND has not ended in 15
# seconds, and 98 when it could not be started that way.
run() {
  mask=$1
  input=$2
  shift 2
  rm -rf "$CASE/state"
  mkdir -m 700 "$CASE/state"
  status=0
  env -i HOME="$CASE/home" TMPDIR="$CASE/tmp" XDG_STATE_HOME="$CASE/state" \
    PATH="$CASE/scanner:$PATH" \
    AGENT_GUARD_HOOK_HOST=claude AGENT_GUARD_RELEASE_CHECK=off AGENT_GUARD_LOG_MODE="$log" \
    perl -MPOSIX=:signal_h,:sys_wait_h -e '
      my $mask = shift;
      my $pid = fork;
      defined $pid or exit 98;
      if (!$pid) {
        POSIX::setpgid(0, 0);
        my $set = POSIX::SigSet->new($mask eq "blocked" ? SIGCHLD : ());
        sigprocmask(SIG_SETMASK, $set) or POSIX::_exit(98);
        exec @ARGV;
        POSIX::_exit(98);
      }
      for (1 .. 300) {
        exit($? & 127 ? 128 + ($? & 127) : $? >> 8) if waitpid($pid, WNOHANG) == $pid;
        select undef, undef, undef, 0.05;
      }
      kill "KILL", -$pid;
      waitpid $pid, 0;
      exit 99;
    ' "$mask" "$@" <"$input" >"$CASE/$mask.out" 2>"$CASE/$mask.err" || status=$?
}
# check LABEL WANT INPUT COMMAND...: COMMAND exits WANT and prints the same
# with SIGCHLD blocked and not.
check() {
  label=$1
  want=$2
  shift 2
  run clear "$@"
  clear=$status
  run blocked "$@"
  if [ "$clear" -eq "$want" ] && [ "$status" -eq "$want" ] \
      && cmp -s "$CASE/clear.out" "$CASE/blocked.out" && cmp -s "$CASE/clear.err" "$CASE/blocked.err"; then
    pass=$((pass + 1))
    printf 'ok - %s\n' "$label"
  else
    fail=$((fail + 1))
    printf 'not ok - %s (want %s, without the block %s, with it %s)\n' "$label" "$want" "$clear" "$status"
    sed 's/^/  stderr: /' "$CASE/blocked.err"
  fi
}

# The first Bash row of each verdict. A fixture of its own would be a seed of
# the golden tables.
payload() {
  jq -e --argjson want "$1" --arg cwd "$CASE/repo" '
    first(.groups[].rows[] | select(.[0] == $want and .[2].tool_name == "Bash") | .[2])
    + {session_id: "sigchld", hook_event_name: "PreToolUse", cwd: $cwd}' "$ROOT/tests/fixtures/pre-tool-verdicts.json"
}
payload 0 >"$CASE/allow" && payload 2 >"$CASE/block" || exit 1
ran=
for shell in /bin/sh /bin/dash /usr/bin/dash; do
  [ -x "$shell" ] || continue
  # One file under two names (/bin -> /usr/bin) is one shell.
  case "$ran" in *" $(readlink -f "$shell" 2>/dev/null || echo "$shell") "*) continue ;; esac
  ran="$ran $(readlink -f "$shell" 2>/dev/null || echo "$shell") "
  for log in on off; do
    check "$shell, log $log: an allowed call" 0 "$CASE/allow" "$shell" "$PLUGIN/bin/agent-guard" hook-pre-tool
    check "$shell, log $log: a blocked call" 2 "$CASE/block" "$shell" "$PLUGIN/bin/agent-guard" hook-pre-tool
  done
  log=on
  check "$shell: a staged scan" 0 /dev/null "$shell" "$PLUGIN/bin/agent-guard" scan-staged
  check "$shell: a call through the launcher" 2 "$CASE/block" "$shell" "$PLUGIN/hooks/launch.sh" claude hook-pre-tool "$PLUGIN"
done
printf '%s passed, %s failed\n' "$pass" "$fail"
[ "$pass" -gt 0 ] && [ "$fail" -eq 0 ]
