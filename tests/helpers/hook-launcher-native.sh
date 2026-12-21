# shellcheck shell=sh
# Sourced by tests/hook-launcher.sh and tests/hook-launcher-native.sh after
# tests/helpers/hook-launcher-timing.sh: the real clock again, and the stand-in
# core and binary of section 19.
# shellcheck disable=SC2034 # read by the suites that source it
PATH=$timing_path
unset FAKE_NOW

# 19. AGENT_GUARD_NATIVE_HOOKS unset, empty or on offers a Claude PreToolUse
# or PostToolUse call, or a prompt from either host, to the native core in
# libexec on macOS arm64 when its .sha256 matches; the core's 0 or 2 is the
# answer, and anything else (3, a crash, a hang) runs the binary on an unread
# copy of the same input. A PreToolUse call the core never answers (any tool
# but Read, Write and Edit) skips the core. Off, nothing changes and no extra
# command runs. uname answers macOS arm64 unless FAKE_UNAME says otherwise,
# so this runs on any runner.
NU="$CASE/native-uname"
mkdir -p "$NU"
{
  printf '#!/bin/sh\nreal=%s\n' "$(command -v uname)"
  cat <<'EOF'
[ "$*" = -sm ] || exec "$real" "$@"
printf '%s\n' "${FAKE_UNAME-Darwin arm64}"
EOF
} >"$NU/uname"
chmod 755 "$NU/uname"
PATH="$NU:$PATH"
# The launcher skips the core for a PreToolUse call that cannot name Read,
# Write or Edit unless it is Bash, so the core must answer no other tool:
# parse_call takes only those, and run answers a Bash call only once its deny
# patterns and the caches the CLI would fill are checked. A change there
# fails here until the launcher's list follows it.
parse_call=$(sed -n '/^fn parse_call(/,/^}/p' "$ROOT/native/hook-core/src/main.rs")
core_run=$(sed -n '/^fn run(/,/^}/p' "$ROOT/native/hook-core/src/main.rs")
pc_label="the core answers a PreToolUse call only for Read, Write, Edit and a checked Bash command, the launcher's list"
case $parse_call in
  *'if !matches!(tool, Some("Read" | "Write" | "Edit" | "Bash")) {'*'return Err("tool");'*'if tool == Some("Bash") {'*'return bash_call(obj, tool_input);'*)
    case $core_run in
      *'return Err("bash-proven")'*) bad "$pc_label" ;;
      *'if let Call::Bash { text, workdir } = &call {'*'bash_patterns_clear('*'state_dir_ok('*'Call::Bash { text, .. } => {'*'deny_path_caches_present('*'clean_cache_entry_hit('*'commit('*)
        ok "$pc_label" ;;
      *) bad "$pc_label" ;;
    esac
    ;;
  *) bad "$pc_label" ;;
esac
# shellcheck disable=SC2016 # expanded by the fake binary, not here
native_bin='IFS= read -r p || :; if (: <&4) 2>/dev/null; then echo fd4-open; fi; if (: <&6) 2>/dev/null; then echo fd6-open; fi; if (: <&7) 2>/dev/null; then echo fd7-open; fi; printf "got=%s\n" "$p"'
# Leading parentheses keep each case pattern balanced inside $(...) for bash 3.2.
native_core=$(cat <<'EOF'
#!/bin/sh
IFS= read -r p || :
if (: <&6) 2>/dev/null; then echo fd6-open >>"$CORE_LOG"; fi
if (: <&7) 2>/dev/null; then echo fd7-open >>"$CORE_LOG"; fi
printf '%s|%s\n' "$*" "$p" >>"$CORE_LOG"
if [ -n "${AGENT_GUARD_NATIVE_TRACE+set}" ]; then
  printf '%s\n' "$AGENT_GUARD_NATIVE_TRACE" >"$CORE_LOG.trace-name"
  ls -l "$AGENT_GUARD_NATIVE_TRACE" >"$CORE_LOG.trace-mode" 2>/dev/null
  case "${CORE_MODE:-defer}" in
    (allow) printf "${CORE_TRACE:-allow\n}" >>"$AGENT_GUARD_NATIVE_TRACE" ;;
    (defer|slow) printf "${CORE_TRACE:-defer test-reason\n}" >>"$AGENT_GUARD_NATIVE_TRACE" ;;
  esac
fi
case "${CORE_MODE:-defer}" in
  (allow) exit 0 ;;
  (block) echo '{"decision":"block"}'; exit 2 ;;
  (slow) sleep 1 ;;
  (gone) exec "$CORE_LOG.no-such-program" ;;
  (crash) kill -SEGV "$$" ;;
  (hang) exec sleep 30 ;;
  (stubborn) trap '' TERM; exec sleep 30 ;;
esac
exit 3
EOF
)
if ! command -v sha256sum >/dev/null 2>&1; then
  printf 'ok - native core tests # SKIP no sha256sum\n'
  shells=
fi
