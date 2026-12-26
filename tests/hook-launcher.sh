#!/usr/bin/env sh
# Direct contract for plugins/agent-guard/hooks/launch.sh, the v1 hook
# launcher every plugin manifest command delegates to. It drives
# `sh launch.sh <host> <hook-subcommand> <host-selected-root>` for both hosts
# over a fake plugin cache, so it proves root selection, recovery and the
# infrastructure-failure policy without the CLI. It cannot prove that a real
# host runs the manifest command or shows its stderr.
# Kept out of tests/run.sh: the monolith is already near ShellCheck's memory
# limit in CI, so each added line there risks the Lint job.
set -u

. "$(dirname -- "$0")/helpers/hook-launcher-setup.sh"

for shell in $shells; do
  for host in claude codex; do
    case "$host" in
      claude) root_var=CLAUDE_PLUGIN_ROOT ;;
      *) root_var=PLUGIN_ROOT ;;
    esac
    T="$shell/$host"
    C="$CASE/cache-$shell-$host"
    W="$CASE/warn-$shell-$host"
    make_cache "$C"
    L="$C/3.0.9/hooks/launch.sh"

    # 1. A complete host-selected root is authoritative over higher siblings.
    printf '{}' | "$PERSONAL" --run "$shell" "$L" "$host" hook-pre-tool "$C/3.0.9" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "selected-3.0.9 host=$host argc=1 args=hook-pre-tool" ] \
       && [ ! -s "$ERR" ] && [ ! -e "$C/current" ]; then
      ok "$T: the complete host-selected root is authoritative"
    else
      bad "$T: the complete host-selected root is authoritative (status $status)"
    fi

    # 2. Deleted root, no current: the highest complete semver sibling. The
    # non-semver, binary-only and version-mismatched directories never win.
    printf '{}' | "$PERSONAL" --run "$shell" "$L" "$host" hook-stop "$C/3.0.0" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "selected-3.0.10 host=$host argc=1 args=hook-stop" ]; then
      ok "$T: a deleted root recovers the highest complete semver sibling"
    else
      bad "$T: a deleted root recovers the highest complete semver sibling (status $status)"
    fi

    # 3. Deleted root with a complete `current`: current wins over siblings.
    ln -s 3.0.9 "$C/current"
    printf '{}' | "$PERSONAL" --run "$shell" "$L" "$host" hook-stop "$C/3.0.0" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "selected-3.0.9 host=$host argc=1 args=hook-stop" ]; then
      ok "$T: a deleted root recovers through a complete current"
    else
      bad "$T: a deleted root recovers through a complete current (status $status)"
    fi

    # 4. Dangling current: the highest complete semver sibling.
    rm -f "$C/current"
    ln -s 2.0.0 "$C/current"
    printf '{}' | "$PERSONAL" --run "$shell" "$L" "$host" hook-stop "$C/3.0.0" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "selected-3.0.10 host=$host argc=1 args=hook-stop" ]; then
      ok "$T: a dangling current falls back to the highest complete semver sibling"
    else
      bad "$T: a dangling current falls back to the highest complete semver sibling (status $status)"
    fi
    rm -f "$C/current"

    # 5. An existing but incomplete root is refused with no substitution, in
    # both policies, even though complete siblings exist.
    for incomplete in 4.0.0 5.0.0; do
      printf '{"session_id":"incomplete-%s"}' "$incomplete" \
        | AGENT_GUARD_WARNING_DIR="$W-incomplete-$incomplete" AGENT_GUARD_INFRA_FAILURE_MODE=open \
          "$PERSONAL" --run "$shell" "$L" "$host" hook-pre-tool "$C/$incomplete" >"$OUT" 2>"$ERR"
      status=$?
      if [ "$status" -eq 0 ] && [ ! -s "$OUT" ] \
         && grep -Fq "agent-guard: $root_var env not set, selected root was incomplete, or no installed binary was found; continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open" "$ERR"; then
        ok "$T: an existing incomplete root $incomplete is refused without sibling substitution (open)"
      else
        bad "$T: an existing incomplete root $incomplete is refused without sibling substitution (open, status $status)"
      fi
      printf '{"session_id":"incomplete-%s"}' "$incomplete" \
        | AGENT_GUARD_WARNING_DIR="$W-incomplete-$incomplete" AGENT_GUARD_INFRA_FAILURE_MODE=closed \
          "$PERSONAL" --run "$shell" "$L" "$host" hook-pre-tool "$C/$incomplete" >"$OUT" 2>"$ERR"
      status=$?
      if [ "$status" -eq 2 ] && [ ! -s "$OUT" ] \
         && grep -Fq 'selected root was incomplete' "$ERR" \
         && grep -Fq 'blocking because AGENT_GUARD_INFRA_FAILURE_MODE=closed' "$ERR"; then
        ok "$T: an existing incomplete root $incomplete is refused without sibling substitution (closed)"
      else
        bad "$T: an existing incomplete root $incomplete is refused without sibling substitution (closed, status $status)"
      fi
    done

    # 6. Closed mode explains every block, including repeats in one session
    # and an unrecognised mode value is read as unset.
    for attempt in first second; do
      printf '{"session_id":"closed-repeat"}' \
        | AGENT_GUARD_WARNING_DIR="$W-closed" AGENT_GUARD_INFRA_FAILURE_MODE=closed \
          "$PERSONAL" --run "$shell" "$L" "$host" hook-pre-tool "$CASE/missing/0.0.0" >"$OUT" 2>"$ERR"
      status=$?
      if [ "$status" -eq 2 ] && grep -Fq 'blocking because AGENT_GUARD_INFRA_FAILURE_MODE=closed' "$ERR"; then
        ok "$T: closed mode explains the $attempt block in a session"
      else
        bad "$T: closed mode explains the $attempt block in a session (status $status)"
      fi
    done
    printf '{"session_id":"odd-mode"}' \
      | AGENT_GUARD_WARNING_DIR="$W-odd" AGENT_GUARD_INFRA_FAILURE_MODE=sometimes \
        "$PERSONAL" --run "$shell" "$L" "$host" hook-stop "$CASE/missing/0.0.0" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 0 ] && grep -Fq 'continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' "$ERR"; then
      ok "$T: an unrecognised policy value is read as unset (Stop continues)"
    else
      bad "$T: an unrecognised policy value is read as unset (Stop continues, status $status)"
    fi
    printf '{"session_id":"odd-mode"}' \
      | AGENT_GUARD_WARNING_DIR="$W-odd" AGENT_GUARD_INFRA_FAILURE_MODE=sometimes \
        "$PERSONAL" --run "$shell" "$L" "$host" hook-pre-tool "$CASE/missing/0.0.0" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 2 ] && grep -Fq "$DEFAULT_BLOCK" "$ERR"; then
      ok "$T: an unrecognised policy value is read as unset (PreToolUse blocks)"
    else
      bad "$T: an unrecognised policy value is read as unset (PreToolUse blocks, status $status)"
    fi

    # 7. Open mode warns once per session across changing parents (Linux
    # starts each hook under a different parent), keyed by session_id.
    : >"$ERR"
    for sub in hook-pre-tool hook-post-tool hook-stop hook-session-start; do
      printf '{"session_id":"open-once"}' \
        | AGENT_GUARD_WARNING_DIR="$W-once" AGENT_GUARD_INFRA_FAILURE_MODE=open \
          "$PERSONAL" --run "$shell" -c '"$0" "$1" "$2" "$3" "$4"; :' "$shell" "$L" "$host" "$sub" "$CASE/missing/0.0.0" \
          >"$OUT" 2>>"$ERR"
    done
    if [ "$(count 'no installed binary was found' "$ERR")" -eq 1 ] \
       && grep -Fq 'continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' "$ERR"; then
      ok "$T: the open warning is deduplicated by session across changing parents"
    else
      bad "$T: the open warning is deduplicated by session across changing parents (count $(count 'no installed binary was found' "$ERR"))"
    fi
    # A different session in the same directory warns again.
    printf '{"session_id":"open-twice"}' \
      | AGENT_GUARD_WARNING_DIR="$W-once" \
        "$PERSONAL" --run "$shell" "$L" "$host" hook-stop "$CASE/missing/0.0.0" >"$OUT" 2>"$ERR"
    if [ "$(count 'no installed binary was found' "$ERR")" -eq 1 ]; then
      ok "$T: a new session gets its own open warning"
    else
      bad "$T: a new session gets its own open warning"
    fi

    # 8. AGENT_GUARD_SESSION_ID overrides the payload's session_id.
    : >"$ERR"
    for sub in hook-pre-tool hook-post-tool; do
      printf '{"session_id":"payload-%s"}' "$sub" \
        | AGENT_GUARD_SESSION_ID=launcher-override AGENT_GUARD_WARNING_DIR="$W-override" \
          AGENT_GUARD_INFRA_FAILURE_MODE=open \
          "$PERSONAL" --run "$shell" "$L" "$host" "$sub" "$CASE/missing/0.0.0" >"$OUT" 2>>"$ERR"
    done
    if [ "$(count 'no installed binary was found' "$ERR")" -eq 1 ]; then
      ok "$T: AGENT_GUARD_SESSION_ID overrides the payload session"
    else
      bad "$T: AGENT_GUARD_SESSION_ID overrides the payload session (count $(count 'no installed binary was found' "$ERR"))"
    fi

    # 9. Without jq the compact session_id is parsed by the shell. Same id
    # across parents warns once; two ids under ONE parent warn twice, which
    # a parent-PID fallback could not produce.
    : >"$ERR"
    for sub in hook-pre-tool hook-post-tool hook-stop; do
      printf '{"session_id":"no-jq"}' \
        | PATH="$NO_JQ_PATH" AGENT_GUARD_WARNING_DIR="$W-nojq" AGENT_GUARD_INFRA_FAILURE_MODE=open \
          "$PERSONAL" --run "$shell" -c '"$0" "$1" "$2" "$3" "$4"; :' "$shell" "$L" "$host" "$sub" "$CASE/missing/0.0.0" \
          >"$OUT" 2>>"$ERR"
    done
    if [ "$(count 'no installed binary was found' "$ERR")" -eq 1 ]; then
      ok "$T: without jq the compact session_id deduplicates across parents"
    else
      bad "$T: without jq the compact session_id deduplicates across parents (count $(count 'no installed binary was found' "$ERR"))"
    fi
    printf '{"tool_name":"Bash","session_id":"no-jq-a"}' >"$CASE/payload-a"
    printf '{"tool_name":"Bash","session_id":"no-jq-b"}' >"$CASE/payload-b"
    PATH="$NO_JQ_PATH" AGENT_GUARD_WARNING_DIR="$W-nojq-two" \
      "$PERSONAL" --run "$shell" -c '"$0" "$1" "$2" "$3" "$4" <"$5"; "$0" "$1" "$2" "$3" "$4" <"$6"; :' \
      "$shell" "$L" "$host" hook-stop "$CASE/missing/0.0.0" "$CASE/payload-a" "$CASE/payload-b" \
      >"$OUT" 2>"$ERR"
    if [ "$(count 'no installed binary was found' "$ERR")" -eq 2 ]; then
      ok "$T: without jq distinct session ids under one parent warn separately"
    else
      bad "$T: without jq distinct session ids under one parent warn separately (count $(count 'no installed binary was found' "$ERR"))"
    fi

    # 10. No session at all: the parent PID keys the marker.
    "$PERSONAL" --run "$shell" -c 'printf "{}" | "$0" "$1" "$2" "$3" "$4"; printf "{}" | "$0" "$1" "$2" "$3" "$4"; :' \
      "$shell" "$L" "$host" hook-stop "$CASE/missing/0.0.0" >"$OUT" 2>"$ERR" \
      </dev/null
    one_parent=$(count 'no installed binary was found' "$ERR")
    : >"$ERR"
    for attempt in 1 2; do
      printf '{}' | AGENT_GUARD_WARNING_DIR="$W-ppid" \
        "$PERSONAL" --run "$shell" -c '"$0" "$1" "$2" "$3" "$4"; :' "$shell" "$L" "$host" hook-stop "$CASE/missing/0.0.0" \
        >"$OUT" 2>>"$ERR"
    done
    if [ "$one_parent" -eq 1 ] && [ "$(count 'no installed binary was found' "$ERR")" -eq 2 ]; then
      ok "$T: without a session id the parent PID keys the open warning"
    else
      bad "$T: without a session id the parent PID keys the open warning (one parent $one_parent, two parents $(count 'no installed binary was found' "$ERR"))"
    fi

    # 11. A marker that cannot be written is not proof of an earlier warning.
    : >"$CASE/not-a-dir"
    : >"$ERR"
    for attempt in 1 2; do
      printf '{"session_id":"unwritable"}' \
        | AGENT_GUARD_WARNING_DIR="$CASE/not-a-dir/warnings" \
          "$PERSONAL" --run "$shell" "$L" "$host" hook-stop "$CASE/missing/0.0.0" >"$OUT" 2>>"$ERR"
      status=$?
      [ "$status" -eq 0 ] || break
    done
    if [ "$status" -eq 0 ] && [ "$(count 'continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' "$ERR")" -eq 2 ]; then
      ok "$T: an uncreatable warning dir still warns on every call"
    else
      bad "$T: an uncreatable warning dir still warns on every call (status $status)"
    fi
    if [ "$(id -u)" -ne 0 ]; then
      mkdir -p "$W-readonly"
      chmod 0500 "$W-readonly"
      printf '{"session_id":"readonly"}' \
        | AGENT_GUARD_WARNING_DIR="$W-readonly" \
          "$PERSONAL" --run "$shell" "$L" "$host" hook-stop "$CASE/missing/0.0.0" >"$OUT" 2>"$ERR"
      status=$?
      chmod 0700 "$W-readonly"
      if [ "$status" -eq 0 ] && grep -Fq 'continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' "$ERR"; then
        ok "$T: a read-only warning dir still warns"
      else
        bad "$T: a read-only warning dir still warns (status $status)"
      fi
    fi

    # 12. stdin reaches the binary byte for byte.
    S="$CASE/stdin-$shell-$host"
    rm -rf "$S"
    mkdir -p "$S"
    fake_version "$S" 3.0.10 3.0.10 complete 'cat'
    printf '{"session_id":"stdin",\n"tool_input":{"command":"printf \\"a\\tb\\""}}\n\n  trailing' >"$CASE/stdin-payload"
    "$PERSONAL" --run "$shell" "$S/3.0.10/hooks/launch.sh" "$host" hook-pre-tool "$S/3.0.10" \
      <"$CASE/stdin-payload" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 0 ] && cmp -s "$CASE/stdin-payload" "$OUT"; then
      ok "$T: stdin reaches the selected binary intact"
    else
      bad "$T: stdin reaches the selected binary intact (status $status)"
    fi
    "$PERSONAL" --run "$shell" "$S/3.0.10/hooks/launch.sh" "$host" hook-pre-tool "$S/3.0.0" \
      <"$CASE/stdin-payload" >"$OUT" 2>"$ERR"
    if cmp -s "$CASE/stdin-payload" "$OUT"; then
      ok "$T: stdin reaches a recovered sibling binary intact"
    else
      bad "$T: stdin reaches a recovered sibling binary intact"
    fi

    # 13. The host pin overrides an inherited AGENT_GUARD_HOOK_HOST, and the
    # binary replaces the launcher process for a hook that continues (Stop
    # here; a hook that carries text under an explicit open, just below).
    P="$CASE/pid-$shell-$host"
    rm -rf "$P"
    mkdir -p "$P"
    # shellcheck disable=SC2016 # expanded by the fake binary, not here
    fake_version "$P" 3.0.9 3.0.9 complete \
      'printf "%s %s\n" "$$" "${AGENT_GUARD_HOOK_HOST-}"'
    printf '{}' | AGENT_GUARD_HOOK_HOST=bogus \
      "$PERSONAL" --run "$shell" -c 'echo "$$" >"$0.pid"; exec "$0" "$1" "$2" "$3" "$4"' \
      "$shell" "$P/3.0.9/hooks/launch.sh" "$host" hook-stop "$P/3.0.9" >"$OUT" 2>"$ERR"
    if [ "$(cat "$OUT")" = "$(cat "$shell.pid" 2>/dev/null) $host" ]; then
      ok "$T: the binary replaces the launcher process with the host pinned"
    else
      bad "$T: the binary replaces the launcher process with the host pinned (wrapper pid $(cat "$shell.pid" 2>/dev/null))"
    fi
    rm -f "$shell.pid"
    printf '{}' | AGENT_GUARD_INFRA_FAILURE_MODE=open \
      "$PERSONAL" --run "$shell" -c 'echo "$$" >"$0.pid"; exec "$0" "$1" "$2" "$3" "$4"' \
      "$shell" "$P/3.0.9/hooks/launch.sh" "$host" hook-pre-tool "$P/3.0.9" >"$OUT" 2>"$ERR"
    if [ "$(cat "$OUT")" = "$(cat "$shell.pid" 2>/dev/null) $host" ]; then
      ok "$T: an explicit open keeps the exec for a hook that carries text"
    else
      bad "$T: an explicit open keeps the exec for a hook that carries text"
    fi
    rm -f "$shell.pid"

    # The hooks whose event carries text to or from the agent block by
    # default when no binary can run, and say why on every call. Stop and
    # SessionStart keep the open default.
    NX="$CASE/noexec-$shell-$host"
    rm -rf "$NX"
    mkdir -p "$NX"
    fake_version "$NX" 3.0.9
    chmod -x "$NX/3.0.9/bin/agent-guard"
    for sub in $TEXT_SUBS; do
      for broken in "missing:$CASE/missing/0.0.0" "not-executable:$NX/3.0.9" "incomplete:$C/4.0.0"; do
        default_ok=yes
        for attempt in first second; do
          printf '{"session_id":"default-block"}' \
            | AGENT_GUARD_WARNING_DIR="$W-default" \
              "$PERSONAL" --run "$shell" "$L" "$host" "$sub" "${broken#*:}" >"$OUT" 2>"$ERR"
          status=$?
          [ "$status" -eq 2 ] && [ ! -s "$OUT" ] && grep -Fq "$DEFAULT_BLOCK" "$ERR" \
            && grep -Fq 'reinstall or update the agent-guard plugin' "$ERR" \
            && ! grep -Fq '=open' "$ERR" || default_ok=no
          case "$sub" in
            hook-post-tool*)
              grep -Fq 'the tool output was not checked and could not be withheld' "$ERR" || default_ok=no ;;
            *) ! grep -Fq 'could not be withheld' "$ERR" || default_ok=no ;;
          esac
        done
        if [ "$default_ok" = yes ]; then
          ok "$T: $sub blocks by default when the binary is ${broken%%:*}"
        else
          bad "$T: $sub blocks by default when the binary is ${broken%%:*} (status $status)"
        fi
      done
    done
    for sub in hook-stop hook-session-start; do
      printf '{"session_id":"default-open"}' \
        | AGENT_GUARD_WARNING_DIR="$W-default-$sub" \
          "$PERSONAL" --run "$shell" "$L" "$host" "$sub" "$CASE/missing/0.0.0" >"$OUT" 2>"$ERR"
      status=$?
      if [ "$status" -eq 0 ] && grep -Fq 'continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' "$ERR"; then
        ok "$T: $sub keeps the open default with no binary"
      else
        bad "$T: $sub keeps the open default with no binary (status $status)"
      fi
    done
    printf '{"session_id":"explicit-open"}' \
      | AGENT_GUARD_WARNING_DIR="$W-explicit-open" AGENT_GUARD_INFRA_FAILURE_MODE=open \
        "$PERSONAL" --run "$shell" "$L" "$host" hook-user-prompt "$CASE/missing/0.0.0" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 0 ] && grep -Fq 'continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' "$ERR"; then
      ok "$T: an explicit open lets a hook that carries text continue with no binary"
    else
      bad "$T: an explicit open lets a hook that carries text continue with no binary (status $status)"
    fi

    # A binary that starts and ends with a status other than 0 or 2 did not
    # finish its check: for the hooks that carry text that is a block with the
    # reason. 0 and 2 pass through untouched, and so does everything under an
    # explicit open or for the other hooks.
    K="$CASE/crash-$shell-$host"
    rm -rf "$K"
    mkdir -p "$K"
    fake_version "$K" 1.0.0 1.0.0 complete 'cat >/dev/null; echo fine; exit 0'
    fake_version "$K" 1.0.1 1.0.1 complete 'cat >/dev/null; echo partial; exit 1'
    fake_version "$K" 1.0.2 1.0.2 complete 'cat >/dev/null; echo verdict; echo reason >&2; exit 2'
    # shellcheck disable=SC2016 # expanded by the fake binary, not here
    fake_version "$K" 1.0.9 1.0.9 complete 'cat >/dev/null; kill -KILL "$$"'
    for sub in $TEXT_SUBS; do
      crash_ok=yes
      printf '{}' | "$PERSONAL" --run "$shell" "$K/1.0.1/hooks/launch.sh" "$host" "$sub" "$K/1.0.1" >"$OUT" 2>"$ERR"
      status=$?
      [ "$status" -eq 2 ] && grep -Fq 'ended with status 1 before it finished its check' "$ERR" \
        && grep -Fq "$DEFAULT_BLOCK" "$ERR" || crash_ok=no
      printf '{}' | "$PERSONAL" --run "$shell" "$K/1.0.9/hooks/launch.sh" "$host" "$sub" "$K/1.0.9" >"$OUT" 2>"$ERR"
      status=$?
      [ "$status" -eq 2 ] && grep -Fq 'ended with status 137 before it finished its check' "$ERR" || crash_ok=no
      if [ "$crash_ok" = yes ]; then
        ok "$T: $sub turns a binary that exits 1 or dies of a signal into a block with the reason"
      else
        bad "$T: $sub turns a binary that exits 1 or dies of a signal into a block with the reason (status $status)"
      fi
      printf '{}' | "$PERSONAL" --run "$shell" "$K/1.0.0/hooks/launch.sh" "$host" "$sub" "$K/1.0.0" >"$OUT" 2>"$ERR"
      status=$?
      pass_ok=yes
      [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = fine ] && [ ! -s "$ERR" ] || pass_ok=no
      printf '{}' | "$PERSONAL" --run "$shell" "$K/1.0.2/hooks/launch.sh" "$host" "$sub" "$K/1.0.2" >"$OUT" 2>"$ERR"
      status=$?
      [ "$status" -eq 2 ] && [ "$(cat "$OUT")" = verdict ] && [ "$(cat "$ERR")" = reason ] || pass_ok=no
      if [ "$pass_ok" = yes ]; then
        ok "$T: $sub passes the binary's 0 and 2 through with its output untouched"
      else
        bad "$T: $sub passes the binary's 0 and 2 through with its output untouched (status $status)"
      fi
    done
    printf '{}' | AGENT_GUARD_INFRA_FAILURE_MODE=open \
      "$PERSONAL" --run "$shell" "$K/1.0.1/hooks/launch.sh" "$host" hook-pre-tool "$K/1.0.1" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 1 ] && [ "$(cat "$OUT")" = partial ] && [ ! -s "$ERR" ]; then
      ok "$T: an explicit open passes a crashed binary's status through as before"
    else
      bad "$T: an explicit open passes a crashed binary's status through as before (status $status)"
    fi
    printf '{}' | AGENT_GUARD_INFRA_FAILURE_MODE=closed \
      "$PERSONAL" --run "$shell" "$K/1.0.1/hooks/launch.sh" "$host" hook-post-tool "$K/1.0.1" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 2 ] && grep -Fq 'blocking because AGENT_GUARD_INFRA_FAILURE_MODE=closed' "$ERR" \
       && grep -Fq 'the tool output was not checked and could not be withheld' "$ERR"; then
      ok "$T: closed mode blocks a crashed PostToolUse binary and says the output was not withheld"
    else
      bad "$T: closed mode blocks a crashed PostToolUse binary and says the output was not withheld (status $status)"
    fi
    stop_ok=yes
    for stop_mode in '' closed; do
      printf '{}' | AGENT_GUARD_INFRA_FAILURE_MODE="$stop_mode" \
        "$PERSONAL" --run "$shell" "$K/1.0.1/hooks/launch.sh" "$host" hook-stop "$K/1.0.1" >"$OUT" 2>"$ERR"
      [ "$?" -eq 1 ] && [ ! -s "$ERR" ] || stop_ok=no
    done
    if [ "$stop_ok" = yes ]; then
      ok "$T: hook-stop still hands a crashed binary's status to the host"
    else
      bad "$T: hook-stop still hands a crashed binary's status to the host"
    fi

    # A TERM that reaches the launcher goes on to the binary, and the launcher
    # collects it before it leaves: nothing keeps running.
    G="$CASE/term-$shell-$host"
    rm -rf "$G"
    mkdir -p "$G"
    fake_version "$G" 2.0.0 2.0.0 complete "$term_body"
    printf '{}' >"$CASE/term-input"
    "$PERSONAL" --run "$shell" "$G/2.0.0/hooks/launch.sh" "$host" hook-pre-tool "$G/2.0.0" \
      <"$CASE/term-input" >"$OUT" 2>"$ERR" &
    launcher_pid=$!
    tries=0
    while [ ! -s "$G/2.0.0/bin/agent-guard.pid" ] && [ "$tries" -lt 100 ]; do
      sleep 0.1
      tries=$((tries + 1))
    done
    child_pid=$(cat "$G/2.0.0/bin/agent-guard.pid" 2>/dev/null)
    kill -TERM "$launcher_pid" 2>/dev/null
    wait "$launcher_pid"
    status=$?
    if [ -n "$child_pid" ] && [ "$child_pid" != "$launcher_pid" ] && [ "$status" -eq 2 ] \
       && [ -s "$G/2.0.0/bin/agent-guard.term" ] && ! kill -0 "$child_pid" 2>/dev/null \
       && grep -Fq 'before it finished its check' "$ERR"; then
      ok "$T: a TERM sent to the launcher reaches the binary and leaves nothing running"
    else
      bad "$T: a TERM sent to the launcher reaches the binary and leaves nothing running (status $status, child ${child_pid:-none})"
      [ -z "$child_pid" ] || kill -KILL "$child_pid" 2>/dev/null
    fi

    # 14. Invalid arguments never reach a binary and get the policy.
    for args in "gemini hook-pre-tool" ":empty: hook-pre-tool" "$host scan-staged" \
      "$host hook-Pre-tool" "$host hook-pre-tool;id" "$host hook-pre/../tool"; do
      a_host=${args%% *}
      a_sub=${args#* }
      [ "$a_host" = :empty: ] && a_host=
      printf '{"session_id":"invalid"}' \
        | AGENT_GUARD_WARNING_DIR="$W-invalid" \
          "$PERSONAL" --run "$shell" "$L" "$a_host" "$a_sub" "$C/3.0.9" >"$OUT" 2>"$ERR"
      status=$?
      if [ "$status" -eq 0 ] && [ ! -s "$OUT" ] \
         && grep -Fq 'unsupported host or hook subcommand; continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' "$ERR"; then
        ok "$T: invalid arguments '$args' get the open policy without executing"
      else
        bad "$T: invalid arguments '$args' get the open policy without executing (status $status)"
      fi
    done
    printf '{}' | AGENT_GUARD_INFRA_FAILURE_MODE=closed \
      "$PERSONAL" --run "$shell" "$L" "$host" scan-staged "$C/3.0.9" >"$OUT" 2>"$ERR"
    status=$?
    if [ "$status" -eq 2 ] && [ ! -s "$OUT" ] \
       && grep -Fq 'unsupported host or hook subcommand; blocking because AGENT_GUARD_INFRA_FAILURE_MODE=closed' "$ERR"; then
      ok "$T: an invalid subcommand is blocked with a reason in closed mode"
    else
      bad "$T: an invalid subcommand is blocked with a reason in closed mode (status $status)"
    fi
    for argc in 2 4; do
      if [ "$argc" -eq 2 ]; then
        printf '{}' | "$PERSONAL" --run "$shell" "$L" "$host" hook-pre-tool >"$OUT" 2>"$ERR"
      else
        printf '{}' | "$PERSONAL" --run "$shell" "$L" "$host" hook-pre-tool "$C/3.0.9" extra >"$OUT" 2>"$ERR"
      fi
      status=$?
      if [ "$status" -eq 0 ] && [ ! -s "$OUT" ] && grep -Fq 'unsupported host or hook subcommand' "$ERR"; then
        ok "$T: $argc arguments are refused without executing"
      else
        bad "$T: $argc arguments are refused without executing (status $status)"
      fi
    done
  done

  # 15. The marker key includes the host: one session warns once per host.
  : >"$ERR"
  for host in claude codex claude codex; do
    printf '{"session_id":"per-host"}' \
      | AGENT_GUARD_WARNING_DIR="$CASE/warn-$shell-per-host" \
        "$PERSONAL" --run "$shell" "$LAUNCHER" "$host" hook-stop "$CASE/missing/0.0.0" >"$OUT" 2>>"$ERR"
  done
  if [ "$(count 'no installed binary was found' "$ERR")" -eq 2 ] \
     && [ "$(count 'agent-guard: CLAUDE_PLUGIN_ROOT env not set' "$ERR")" -eq 1 ] \
     && [ "$(count 'agent-guard: PLUGIN_ROOT env not set' "$ERR")" -eq 1 ]; then
    ok "$shell: the open warning is once per host and names each host's root variable"
  else
    bad "$shell: the open warning is once per host and names each host's root variable"
  fi

  # 16. The default warning dir is the CLI's warning_root, created private,
  # and the marker keeps the manifest-<host>-<cksum>-<mode> name.
  TD="$CASE/tmpdir-$shell"
  mkdir -p "$TD"
  printf '{"session_id":"default-dir"}' \
    | env -u AGENT_GUARD_WARNING_DIR TMPDIR="$TD" \
      "$PERSONAL" --run "$shell" "$LAUNCHER" claude hook-stop "$CASE/missing/0.0.0" >"$OUT" 2>"$ERR"
  sh "$ROOT/tests/helpers/extract-functions.sh" "$GUARD" "$CASE" warning_root >/dev/null 2>&1
  cli_root=$(env -u AGENT_GUARD_WARNING_DIR TMPDIR="$TD" \
    "$shell" -c '. "$0"; warning_root' "$CASE/warning_root.sh" 2>/dev/null)
  marker_sum=$(printf %s default-dir | cksum)
  if [ -n "$cli_root" ] && [ "$cli_root" = "$TD/agent-guard-warnings-$(id -u)" ] \
     && [ -f "$cli_root/manifest-claude-$marker_sum-open" ] \
     && case $(ls -ld "$cli_root") in drwx------*) true ;; *) false ;; esac; then
    ok "$shell: the default warning dir matches the CLI warning_root and is private"
  else
    bad "$shell: the default warning dir matches the CLI warning_root and is private (cli: $cli_root)"
    ls -la "$TD" | sed 's/^/  tmpdir: /'
  fi
done

# The manifest command answers by itself when no launcher exists anywhere. It
# follows the same defaults, and an unrecognised value is read as unset. It
# reads no settings file, so open, from the environment or the file the shim
# writes, leaves each event at its default.
for host in claude codex; do
  case "$host" in
    claude) manifest="$ROOT/plugins/agent-guard/hooks/hooks.json"; root_var=CLAUDE_PLUGIN_ROOT ;;
    *) manifest="$ROOT/plugins/agent-guard/hooks.json"; root_var=PLUGIN_ROOT ;;
  esac
  for event in $(jq -r '.hooks | keys[]' "$manifest"); do
    command=$(jq -r --arg e "$event" '.hooks[$e][0].hooks[0].command' "$manifest")
    case "$event" in
      Stop|SessionStart) want=0; why='continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' ;;
      *) want=2; why='blocking because AGENT_GUARD_INFRA_FAILURE_MODE=unset' ;;
    esac
    line_ok=yes
    for value in '' sometimes; do
      printf '{}' | env "$root_var=$CASE/no-plugin/0.0.0" AGENT_GUARD_INFRA_FAILURE_MODE="$value" \
        "$PERSONAL" --run sh -c "$command" >"$OUT" 2>"$ERR"
      status=$?
      [ "$status" -eq "$want" ] && [ ! -s "$OUT" ] && grep -Fq "$why" "$ERR" || line_ok=no
      [ "$want" -eq 0 ] || ! grep -Fq '=open' "$ERR" || line_ok=no
    done
    printf '{}' | env "$root_var=$CASE/no-plugin/0.0.0" AGENT_GUARD_INFRA_FAILURE_MODE=open \
      "$PERSONAL" --run sh -c "$command" >"$OUT" 2>"$ERR"
    [ "$?" -eq "$want" ] && grep -Fq "$why" "$ERR" || line_ok=no
    printf '{}' | env "$root_var=$CASE/no-plugin/0.0.0" AGENT_GUARD_INFRA_FAILURE_MODE=closed \
      "$PERSONAL" --run sh -c "$command" >"$OUT" 2>"$ERR"
    [ "$?" -eq 2 ] && grep -Fq 'blocking because AGENT_GUARD_INFRA_FAILURE_MODE=closed' "$ERR" || line_ok=no
    if [ "$line_ok" = yes ]; then
      ok "$host $event: the manifest command's own fallback has the event's default (status $want unset)"
    else
      bad "$host $event: the manifest command's own fallback has the event's default (want $want unset)"
    fi
  done
done

# 16b. bin/lib: a fallback root whose binary names lib files on the line after
# VERSION is complete only when each of them is a readable regular file in a
# plain bin/lib directory whose last line names the binary's release; a release
# from before bin/lib names none (3.0.9 above). The host-selected root runs its
# binary, which checks its own lib.
fake_lib() { # VERSION-DIR STATE
  fl_bin="$1/bin/agent-guard"
  { sed -n '1,2p' "$fl_bin"; printf '%s\n' "AG_LIB_FILES='data-a.sh core.sh'"; sed '1,2d' "$fl_bin"; } >"$fl_bin.new" \
    && mv "$fl_bin.new" "$fl_bin" && chmod +x "$fl_bin"
  mkdir -p "$1/bin/lib"
  printf 'AG_LIB_VERSION=%s\n' "${1##*/}" >"$1/bin/lib/data-a.sh"
  printf 'x=1\nAG_LIB_VERSION=%s\n' "${1##*/}" >"$1/bin/lib/core.sh"
  case "$2" in
    release) printf 'x=1\nAG_LIB_VERSION=0.0.1\n' >"$1/bin/lib/core.sh" ;;
    first-release) printf 'AG_LIB_VERSION=0.0.1\n' >"$1/bin/lib/data-a.sh" ;;
    empty) : >"$1/bin/lib/core.sh" ;;
    missing) rm "$1/bin/lib/core.sh" ;;
    symlink) rm "$1/bin/lib/core.sh" && ln -s data-a.sh "$1/bin/lib/core.sh" ;;
    directory) mv "$1/bin/lib" "$1/bin/lib-real" && ln -s lib-real "$1/bin/lib" ;;
    glob) sed "s/^AG_LIB_FILES=.*/AG_LIB_FILES='data-a.sh *'/" "$fl_bin" >"$fl_bin.new" \
      && mv "$fl_bin.new" "$fl_bin" && chmod +x "$fl_bin" && : >"$1/bin/lib/x" ;;
  esac
}
for state in complete missing symlink directory glob release first-release empty; do
  LC="$CASE/lib-cache-$state"
  mkdir -p "$LC"
  fake_version "$LC" 6.0.0
  fake_lib "$LC/6.0.0" complete
  fake_version "$LC" 7.0.0
  fake_lib "$LC/7.0.0" "$state"
  printf '{}' | "$PERSONAL" --run sh "$LC/6.0.0/hooks/launch.sh" claude hook-stop "$LC/0.0.1" >"$OUT" 2>"$ERR"
  status=$?
  case "$state" in complete) want=selected-7.0.0 ;; *) want=selected-6.0.0 ;; esac
  if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "$want host=claude argc=1 args=hook-stop" ]; then
    ok "bin/lib $state: a deleted root recovers $want"
  else
    bad "bin/lib $state: a deleted root recovers $want (status $status)"
  fi
  printf '{}' | AGENT_GUARD_INFRA_FAILURE_MODE=closed "$PERSONAL" --run sh "$LC/7.0.0/hooks/launch.sh" claude hook-pre-tool "$LC/7.0.0" >"$OUT" 2>"$ERR"
  status=$?
  if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "selected-7.0.0 host=claude argc=1 args=hook-pre-tool" ]; then
    ok "bin/lib $state: the host-selected root runs its own binary"
  else
    bad "bin/lib $state: the host-selected root runs its own binary (status $status)"
  fi
done

# 18. AGENT_GUARD_HOOK_TIMING=on: one metadata record per call in the state
# directory; off (unset or any other value) writes nothing and changes nothing.
. "$(dirname -- "$0")/helpers/hook-launcher-timing.sh"
for shell in $shells; do
  TC="$CASE/timing-cache-$shell-unique-root-word"
  make_cache "$TC"
  fake_version "$TC" 3.0.9 3.0.9 complete "$timing_body"
  TL="$TC/3.0.9/hooks/launch.sh"
  payload='{"session_id":"timing-session-word","tool_name":"Bash","tool_input":{"command":"echo timing-command-word","file_path":"/timing/path/word"},"prompt":"timing-prompt-word"}'

  # Off by default, and for values other than on: no state directory appears.
  for value in unset '' 1 ON yes; do
    S="$CASE/timing-off-$shell-$value"
    if [ "$value" = unset ]; then
      printf '%s' "$payload" | timed env -u AGENT_GUARD_HOOK_TIMING XDG_STATE_HOME="$S" \
        "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
    else
      printf '%s' "$payload" | timed env AGENT_GUARD_HOOK_TIMING="$value" XDG_STATE_HOME="$S" \
        "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
    fi
    status=$?
    if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -s "$ERR" ] && [ ! -e "$S" ]; then
      ok "$shell: timing $value is off and writes nothing"
    else
      bad "$shell: timing $value is off and writes nothing (status $status)"
    fi
  done

  # Off, the launcher runs none of the commands timing uses, for a hook that
  # stays its parent and one handed over with exec. Each shim on PATH logs its
  # name and runs the real command; on is the control that the shims are used.
  SH="$CASE/timing-shims-$shell"
  mkdir -p "$SH"
  for n in date perl ls find wc chmod mv rm rmdir mkdir; do
    real=$(command -v "$n") || continue
    printf '#!/bin/sh\necho %s >>"$SHIM_LOG"\nexec %s "$@"\n' "$n" "$real" >"$SH/$n"
    chmod 755 "$SH/$n"
  done
  shims_ok=yes
  for sub in hook-pre-tool hook-stop; do
    rm -f "$CASE/timing-shims.log"
    printf '{}' | timed env -u AGENT_GUARD_HOOK_TIMING SHIM_LOG="$CASE/timing-shims.log" PATH="$SH:$PATH" \
      XDG_STATE_HOME="$CASE/timing-shim-state-$shell" "$PERSONAL" --run "$shell" "$TL" claude "$sub" "$TC/3.0.9"
    [ "$?" -eq 0 ] && [ ! -e "$CASE/timing-shims.log" ] || shims_ok="no ($sub: $(tr '\n' ' ' <"$CASE/timing-shims.log" 2>/dev/null))"
  done
  rm -f "$CASE/timing-shims.log"
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on SHIM_LOG="$CASE/timing-shims.log" PATH="$SH:$PATH" \
    XDG_STATE_HOME="$CASE/timing-shim-state-$shell" "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  if [ "$shims_ok" = yes ] && grep -qx mkdir "$CASE/timing-shims.log" 2>/dev/null; then
    ok "$shell: timing off runs no extra command"
  else
    bad "$shell: timing off runs no extra command ($shims_ok)"
  fi

  S="$CASE/timing-on-$shell"
  G="$S/agent-guard"
  F="$G/hook-timing-$TDAY.log"
  # A text hook that passes: stdin reaches the binary and one record is written
  # in a new private directory and day file, after its W line.
  printf '%s' "$payload" | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  status=$?
  if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -s "$ERR" ] \
     && [ "$(lines_of "$F")" -eq 2 ] && timing_w "$F" "$FAKE_NOW" "$FAKE_NOW" \
     && timing_last "$F" claude hook-pre-tool shell 0 \
     && case $(ls -ld "$G") in drwx------*) true ;; *) false ;; esac \
     && case $(ls -l "$F") in -rw-------*) true ;; *) false ;; esac; then
    ok "$shell: timing on writes one private record for a passing hook"
  else
    bad "$shell: timing on writes one private record for a passing hook (status $status)"
    sed 's/^/  record: /' "$F" 2>/dev/null
  fi

  # A hook handed over with exec is not timed and still replaces the
  # launcher: Stop by default, and a text hook under the open policy.
  # shellcheck disable=SC2016 # expanded by the fake binary, not here
  fake_version "$TC" 3.0.11 3.0.11 complete 'cat >/dev/null; echo "$$"; exit 7'
  before=$(lines_of "$F")
  exec_ok=yes
  for hv in hook-stop: hook-pre-tool:open; do
    rm -f "$CASE/timing-exec.pid"
    printf '{}' | timed env P="$CASE/timing-exec.pid" AGENT_GUARD_HOOK_TIMING=on \
      AGENT_GUARD_INFRA_FAILURE_MODE="${hv#*:}" XDG_STATE_HOME="$S" \
      "$PERSONAL" --run "$shell" -c 'echo "$$" >"$P"; exec "$0" "$@"' "$shell" "$TL" codex "${hv%%:*}" "$TC/3.0.11"
    [ "$?" -eq 7 ] && [ "$(cat "$OUT")" = "$(cat "$CASE/timing-exec.pid" 2>/dev/null)" ] || exec_ok=no
  done
  if [ "$exec_ok" = yes ] && [ "$(lines_of "$F")" -eq "$before" ]; then
    ok "$shell: timing on leaves a hook handed over with exec untimed and unchanged"
  else
    bad "$shell: timing on leaves a hook handed over with exec untimed and unchanged"
  fi

  # A text hook that blocks records the 2 the host sees.
  printf '{}' | timed env FAKE_STATUS=7 AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
    "$PERSONAL" --run "$shell" "$TL" codex hook-user-prompt "$TC/3.0.9"
  status=$?
  if [ "$status" -eq 2 ] && grep -Fq 'the hook ended with status 7 before it finished its check' "$ERR" \
     && timing_last "$F" codex hook-user-prompt shell 2; then
    ok "$shell: timing on keeps the block on an unfinished check and records 2"
  else
    bad "$shell: timing on keeps the block on an unfinished check and records 2 (status $status)"
  fi

  # The wall time is measured, not a constant: on the real clock, in a
  # directory of its own (a run across midnight writes two day files).
  SW="$CASE/timing-wall-$shell"
  printf '{}' | timed env -u FAKE_NOW FAKE_SLEEP=1 AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SW" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  wall=$(cat "$SW"/agent-guard/hook-timing-*.log 2>/dev/null | tail -n 1 | cut -f 7)
  case "$wall" in ""|*[!0-9]*) wall=0 ;; esac
  if [ "$have_ms" -eq 0 ]; then
    ok "$shell: timing on records wall milliseconds # SKIP no millisecond clock"
  elif [ "$wall" -ge 900 ] && [ "$wall" -lt 10000 ]; then
    ok "$shell: timing on records wall milliseconds"
  else
    bad "$shell: timing on records wall milliseconds (got $wall)"
  fi

  # No binary ran: path none, with the infrastructure policy's status. A
  # call this shell does not stay to see end, a malformed call, and a name
  # that is not a hook read no clock and write nothing.
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" AGENT_GUARD_WARNING_DIR="$CASE/timing-warn-$shell" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$CASE/missing/0.0.0"
  first=$?
  first_ok=no
  timing_last "$F" claude hook-pre-tool none 2 && first_ok=yes
  before=$(lines_of "$F")
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" AGENT_GUARD_WARNING_DIR="$CASE/timing-warn-$shell" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-stop "$CASE/missing/0.0.0"
  s1=$?
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
    "$PERSONAL" --run "$shell" "$TL" claude 'hook-pre-tool;echo' "$TC/3.0.9"
  s2=$?
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" AGENT_GUARD_WARNING_DIR="$CASE/timing-warn-$shell" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-timing-example-word "$CASE/missing/0.0.0"
  s3=$?
  if [ "$first" -eq 2 ] && [ "$first_ok" = yes ] && [ "$s1" -eq 0 ] && [ "$s2" -eq 0 ] \
     && [ "$s3" -eq 0 ] && [ ! -s "$OUT" ] && [ "$(lines_of "$F")" -eq "$before" ]; then
    ok "$shell: timing on records path none for a blocking hook and nothing for untimed calls"
  else
    bad "$shell: timing on records path none for a blocking hook and nothing for untimed calls (statuses $first $s1 $s2 $s3)"
  fi

  # Nothing from the payload, command line or plugin root is written.
  if grep -Fq timing- "$F" || grep -Fq unique-root-word "$F" || grep -Fq "$CASE" "$F" \
     || grep -Fq session "$F" || grep -Fq '{' "$F" || grep -Fq example "$F" || [ "$(lines_of "$F")" -ne 4 ]; then
    bad "$shell: timing records hold no input text, path or session"
    sed 's/^/  record: /' "$F"
  else
    ok "$shell: timing records hold no input text, path or session"
  fi

  # A timing file that is not private (mode 0644, or a second hard link) is
  # never written; the hook result is unchanged.
  cp "$F" "$CASE/timing-keep-$shell"
  chmod 644 "$F"
  before=$(lines_of "$F")
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  open_status=$?
  open_lines=$(lines_of "$F")
  chmod 600 "$F"
  ln "$F" "$CASE/timing-link-$shell"
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  link_status=$?
  if [ "$open_status" -eq 0 ] && [ "$link_status" -eq 0 ] && [ "$open_lines" -eq "$before" ] \
     && [ "$(lines_of "$F")" -eq "$before" ]; then
    ok "$shell: timing never writes a file that is open to others or hard-linked"
  else
    bad "$shell: timing never writes a file that is open to others or hard-linked ($before $open_lines $(lines_of "$F"))"
  fi
  rm -f "$CASE/timing-link-$shell"

  # The day cap: below 16776192 bytes a record appends; from there the day
  # ends with one X line and the time and takes nothing more, for either
  # host. GNU ls scales its size column by LS_BLOCK_SIZE, so the size is read
  # in bytes.
  timing_fill "$F" 16776191 "$FAKE_NOW" "$FAKE_NOW"
  printf '{}' | timed env LS_BLOCK_SIZE=1K AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  s1=$?
  below=no
  timing_last "$F" claude hook-pre-tool shell 0 && below=yes
  printf '{}' | timed env LS_BLOCK_SIZE=human-readable AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  s2=$?
  capped=$(wc -c <"$F" | tr -d ' ')
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
    "$PERSONAL" --run "$shell" "$TL" codex hook-pre-tool "$TC/3.0.9"
  s3=$?
  if [ "$s1" -eq 0 ] && [ "$s2" -eq 0 ] && [ "$s3" -eq 0 ] && [ "$below" = yes ] \
     && [ "$(tail -n 1 "$F")" = "$(printf 'X\t%s' "$FAKE_NOW")" ] \
     && [ "$(tail -n 2 "$F" | grep -c '^X')" -eq 1 ] \
     && [ "$(wc -c <"$F" | tr -d ' ')" -eq "$capped" ] && [ "$capped" -le 16777216 ]; then
    ok "$shell: a timing day file takes records below 16 MiB, then ends with one X line"
  else
    bad "$shell: a timing day file takes records below 16 MiB, then ends with one X line ($s1 $s2 $s3 $below $capped)"
  fi

  # One writer at a time: while another writer holds a fresh lock this one
  # drops its record after its wait, and a lock older than a minute (left by
  # a killed writer) is broken, as is a second lock a killed breaker left.
  # Earlier versions left directories of the same names.
  rm -f "$F"
  : >"$G/hook-timing.lock"
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  held_status=$?
  held=$(lines_of "$F")
  : >"$G/hook-timing.break"
  broken=yes
  for left in files directories; do
    [ "$left" = files ] || mkdir "$G/hook-timing.lock" "$G/hook-timing.break"
    touch -t 200001010000 "$G/hook-timing.lock" "$G/hook-timing.break"
    rm -f "$F"
    printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
      "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
    [ "$(lines_of "$F")" -eq 2 ] && timing_last "$F" claude hook-pre-tool shell 0 \
      && [ ! -e "$G/hook-timing.lock" ] && [ ! -e "$G/hook-timing.break" ] || broken="no ($left)"
    rm -rf "$G/hook-timing.lock" "$G/hook-timing.break"
  done
  if [ "$held_status" -eq 0 ] && [ "$held" -eq 0 ] && [ "$broken" = yes ]; then
    ok "$shell: timing writers take turns and break a lock left over a minute"
  else
    bad "$shell: timing writers take turns and break a lock left over a minute (held $held, broken $broken)"
  fi

  # A shell that opens a FIFO waits for a reader. One with a lock's name
  # counts as a taken lock, and the writer still ends.
  rm -f "$F" "$CASE/fifo-status"
  mkfifo "$G/hook-timing.lock" "$G/hook-timing.break"
  (
    printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
      "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
    echo "$?" >"$CASE/fifo-status"
  ) &
  tries=0
  until [ -s "$CASE/fifo-status" ] || [ "$tries" -ge 300 ]; do
    sleep 0.1
    tries=$((tries + 1))
  done
  fifo_status=$(cat "$CASE/fifo-status" 2>/dev/null) || fifo_status=hung
  # Lets a stuck writer go.
  : <>"$G/hook-timing.lock"
  wait "$!"
  if [ "$fifo_status" = 0 ] && [ "$(lines_of "$F")" -eq 0 ]; then
    ok "$shell: a timing writer ends when a FIFO has the lock's name"
  else
    bad "$shell: a timing writer ends when a FIFO has the lock's name ($fifo_status)"
  fi
  rm -f "$G/hook-timing.lock" "$G/hook-timing.break"

  # When a day starts, day files older than the 13 days before it go and
  # the W line keeps the start of the oldest day that remains. Files from
  # earlier versions, a directory and a symlink with a day name stay.
  S7="$CASE/timing-age-$shell"
  G7="$S7/agent-guard"
  mkdir -p "$G7"
  chmod 700 "$G7"
  d13=$((FAKE_NOW - 13 * 86400))
  timing_fill "$G7/hook-timing-2026-11-22.log" 4096 $((d13 - 86400)) $((d13 - 86400))
  timing_fill "$G7/hook-timing-2026-11-23.log" 4096 "$d13" "$d13"
  timing_fill "$G7/hook-timing-2026-12-05.log" 4096 $((FAKE_NOW - 86400)) "$d13"
  printf 'old\n' >"$G7/hook-timing.log"
  printf 'old\n' >"$G7/hook-timing.log.1"
  mkdir "$G7/hook-timing-2026-01-01.log"
  : >"$S7/elsewhere"
  ln -s "$S7/elsewhere" "$G7/hook-timing-2026-01-02.log"
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S7" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  status=$?
  if [ "$status" -eq 0 ] && [ ! -e "$G7/hook-timing-2026-11-22.log" ] \
     && [ -f "$G7/hook-timing-2026-11-23.log" ] && [ -f "$G7/hook-timing-2026-12-05.log" ] \
     && [ -f "$G7/hook-timing.log" ] && [ -f "$G7/hook-timing.log.1" ] \
     && [ -d "$G7/hook-timing-2026-01-01.log" ] && [ -L "$G7/hook-timing-2026-01-02.log" ] \
     && [ -f "$S7/elsewhere" ] && timing_w "$G7/hook-timing-$TDAY.log" "$FAKE_NOW" "$d13" \
     && timing_last "$G7/hook-timing-$TDAY.log" claude hook-pre-tool shell 0; then
    ok "$shell: a new timing day removes day files older than 13 days and records the kept start"
  else
    bad "$shell: a new timing day removes day files older than 13 days and records the kept start (status $status)"
    ls -A "$G7" | sed 's/^/  left: /'
  fi

  # With nothing removed the W line carries the newest earlier day's time.
  S8="$CASE/timing-carry-$shell"
  mkdir -p "$S8/agent-guard"
  chmod 700 "$S8/agent-guard"
  timing_fill "$S8/agent-guard/hook-timing-2026-12-04.log" 4096 $((FAKE_NOW - 2 * 86400)) 1794000000
  timing_fill "$S8/agent-guard/hook-timing-2026-12-05.log" 4096 $((FAKE_NOW - 86400)) 1795000000
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S8" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  status=$?
  if [ "$status" -eq 0 ] && [ -f "$S8/agent-guard/hook-timing-2026-12-04.log" ] \
     && [ -f "$S8/agent-guard/hook-timing-2026-12-05.log" ] \
     && timing_w "$S8/agent-guard/hook-timing-$TDAY.log" "$FAKE_NOW" 1795000000; then
    ok "$shell: a new timing day with nothing removed carries the kept time"
  else
    bad "$shell: a new timing day with nothing removed carries the kept time (status $status)"
  fi

  # Over 48 MiB in earlier days, the oldest go until they fit: four full
  # days lose one. The W line then holds the oldest remaining day's start.
  S9="$CASE/timing-size-$shell"
  G9="$S9/agent-guard"
  mkdir -p "$G9"
  chmod 700 "$G9"
  for n in 2 3 4 5; do
    timing_fill "$G9/hook-timing-2026-12-0$n.log" 16777216 $((FAKE_NOW - (6 - n) * 86400)) 1795000000
  done
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S9" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  status=$?
  if [ "$status" -eq 0 ] && [ ! -e "$G9/hook-timing-2026-12-02.log" ] \
     && [ -f "$G9/hook-timing-2026-12-03.log" ] && [ -f "$G9/hook-timing-2026-12-04.log" ] \
     && [ -f "$G9/hook-timing-2026-12-05.log" ] \
     && timing_w "$G9/hook-timing-$TDAY.log" "$FAKE_NOW" $((FAKE_NOW - 3 * 86400)); then
    ok "$shell: a new timing day removes the oldest days past 48 MiB"
  else
    bad "$shell: a new timing day removes the oldest days past 48 MiB (status $status)"
    ls -A "$G9" | sed 's/^/  left: /'
  fi

  # A remaining day whose W line cannot be read leaves only this day's
  # start as the kept time.
  S10="$CASE/timing-badw-$shell"
  mkdir -p "$S10/agent-guard"
  chmod 700 "$S10/agent-guard"
  timing_fill "$S10/agent-guard/hook-timing-2026-11-01.log" 4096 1 1
  printf 'not a W line\n' >"$S10/agent-guard/hook-timing-2026-12-01.log"
  chmod 600 "$S10/agent-guard/hook-timing-2026-12-01.log"
  printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S10" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  status=$?
  if [ "$status" -eq 0 ] && [ ! -e "$S10/agent-guard/hook-timing-2026-11-01.log" ] \
     && timing_w "$S10/agent-guard/hook-timing-$TDAY.log" "$FAKE_NOW" "$FAKE_NOW"; then
    ok "$shell: a new timing day keeps only its own start when no W line can be read"
  else
    bad "$shell: a new timing day keeps only its own start when no W line can be read (status $status)"
  fi

  # An ACL can open a 0700 directory or 0600 file to others: nothing is
  # written there.
  S3="$CASE/timing-acl-$shell"
  mkdir -p "$S3/dir/agent-guard" "$S3/file/agent-guard"
  chmod 700 "$S3/dir/agent-guard" "$S3/file/agent-guard"
  (umask 077; : >"$S3/file/agent-guard/hook-timing-$TDAY.log")
  acl=no
  if chmod +a 'everyone allow read' "$S3/dir/agent-guard" 2>/dev/null \
     && chmod +a 'everyone allow read' "$S3/file/agent-guard/hook-timing-$TDAY.log" 2>/dev/null; then
    acl=yes
  elif command -v setfacl >/dev/null 2>&1 && setfacl -m o::r,u:nobody:r "$S3/dir/agent-guard" 2>/dev/null \
     && setfacl -m u:nobody:r "$S3/file/agent-guard/hook-timing-$TDAY.log" 2>/dev/null; then
    acl=yes
  fi
  if [ "$acl" = yes ]; then
    acl_ok=yes
    for place in "$S3/dir" "$S3/file"; do
      printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$place" \
        "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
      [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got={}" ] || acl_ok=no
    done
    if [ "$acl_ok" = yes ] && [ -z "$(ls -A "$S3/dir/agent-guard")" ] \
       && [ ! -s "$S3/file/agent-guard/hook-timing-$TDAY.log" ]; then
      ok "$shell: timing writes nothing where an ACL opens the directory or file"
    else
      bad "$shell: timing writes nothing where an ACL opens the directory or file"
    fi
  else
    ok "$shell: timing writes nothing where an ACL opens the directory or file # SKIP no ACL tool"
  fi

  # Without a millisecond clock the record keeps every field and the
  # duration is -.
  NC="$CASE/no-clock-path-$shell"
  mkdir -p "$NC"
  for utility in sh dash bash ls mkdir mv rm rmdir chmod wc cat sleep; do
    utility_path=$(command -v "$utility" 2>/dev/null) || continue
    ln -s "$utility_path" "$NC/$utility"
  done
  real_date=$(command -v date)
  printf '#!/bin/sh\ncase "$*" in *%%N*) printf "%%sN\\n" "$(%s +%%s)" ;; *) exec %s "$@" ;; esac\n' \
    "$real_date" "$real_date" >"$NC/date"
  chmod +x "$NC/date"
  S4="$CASE/timing-no-clock-$shell"
  printf '{}' | timed env PATH="$NC" AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S4" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  status=$?
  if [ "$status" -eq 0 ] && ! PATH="$NC" command -v perl >/dev/null 2>&1 \
     && awk -F '\t' 'END { exit !(NR == 2 && NF == 8 && $1 == "2" && $2 ~ /^[0-9]+$/ && $4 == "hook-pre-tool" && $7 == "-" && $8 == "-") }' \
       "$S4/agent-guard/hook-timing-$TDAY.log"; then
    ok "$shell: timing without a millisecond clock records the duration as -"
  else
    bad "$shell: timing without a millisecond clock records the duration as - (status $status)"
  fi
  printf '#!/bin/sh\nexit 1\n' >"$NC/date"
  printf '{}' | timed env PATH="$NC" AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S4" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
  status=$?
  if [ "$status" -eq 0 ] && [ "$(lines_of "$S4/agent-guard/hook-timing-$TDAY.log")" -eq 2 ]; then
    ok "$shell: timing without any clock writes no record"
  else
    bad "$shell: timing without any clock writes no record (status $status)"
  fi

  # The verdict does not wait for the record: with a state directory that
  # stalls (its first ls takes two seconds), a block ends before its record
  # is written, and the record still lands.
  SL="$CASE/slow-ls-$shell"
  mkdir -p "$SL"
  printf '#!/bin/sh\n[ -e "%s/slept" ] || { : >"%s/slept"; sleep 2; }\nexec %s "$@"\n' "$SL" "$SL" "$(command -v ls)" >"$SL/ls"
  chmod +x "$SL/ls"
  S6="$CASE/timing-slow-$shell"
  printf '{}' | FAKE_STATUS=2 PATH="$SL:$PATH" AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S6" \
    "$PERSONAL" --run "$shell" "$TL" claude hook-user-prompt "$TC/3.0.9" >"$OUT" 2>"$ERR"
  status=$?
  early=$(lines_of "$S6/agent-guard/hook-timing-$TDAY.log")
  tries=0
  while [ "$(lines_of "$S6/agent-guard/hook-timing-$TDAY.log")" -lt 2 ] && [ "$tries" -lt 100 ]; do
    sleep 0.1
    tries=$((tries + 1))
  done
  if [ "$status" -eq 2 ] && [ "$early" -eq 0 ] \
     && timing_last "$S6/agent-guard/hook-timing-$TDAY.log" claude hook-user-prompt shell 2; then
    ok "$shell: a stalled timing write does not hold up the verdict"
  else
    bad "$shell: a stalled timing write does not hold up the verdict (status $status, early $early)"
  fi

  # Hooks that start a day together lose no record and write one W line, also
  # while a writer of an earlier version holds the lock as a directory (it
  # goes at the first wait) and where mkdir succeeds for several callers at
  # once, as the one in uutils coreutils does.
  LX="$CASE/lax-lock-$shell"
  mkdir -p "$LX"
  printf '#!/bin/sh\n%s "$@" 2>/dev/null && exit 0\nfor d; do :; done\n[ -d "$d" ]\n' "$(command -v mkdir)" >"$LX/mkdir"
  printf '#!/bin/sh\nrmdir "%s" 2>/dev/null\nexec %s "$@"\n' "$G/hook-timing.lock" "$(command -v sleep)" >"$LX/sleep"
  chmod +x "$LX/mkdir" "$LX/sleep"
  mkdir "$G/hook-timing.lock"
  rm -f "$F"
  # The pipe stays open until every launcher and its writer (which inherit
  # fd 9) has exited.
  (
    i=0
    while [ "$i" -lt 20 ]; do
      printf '{}' | PATH="$LX:$PATH" AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S" \
        "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9" 9>&1 >/dev/null 2>&1 &
      i=$((i + 1))
    done
    wait
  ) | cat >/dev/null
  records=$(grep -c '^2' "$F" 2>/dev/null) || records=0
  starts=$(grep -c '^W' "$F" 2>/dev/null) || starts=0
  if [ "$records" -eq 20 ] && [ "$starts" -eq 1 ] && timing_w "$F" "$FAKE_NOW" "$FAKE_NOW" \
     && [ ! -e "$G/hook-timing.lock" ]; then
    ok "$shell: timing keeps every record of hooks that start a day together"
  else
    bad "$shell: timing keeps every record of hooks that start a day together ($records of 20, $starts W)"
  fi

  # Unsafe places are skipped and the hook result is unchanged: a symlinked
  # log, a symlinked state directory, and a directory open to others.
  S2="$CASE/timing-unsafe-$shell"
  mkdir -p "$S2/agent-guard" "$S2/elsewhere"
  chmod 700 "$S2/agent-guard"
  : >"$S2/target"
  ln -s "$S2/target" "$S2/agent-guard/hook-timing-$TDAY.log"
  ln -s "$S2/elsewhere" "$S2/linked"
  mkdir -p "$S2/open/agent-guard"
  chmod 755 "$S2/open/agent-guard"
  unsafe_ok=yes
  for place in "$S2" "$S2/linked" "$S2/open"; do
    printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$place" \
      "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got={}" ] && [ ! -s "$ERR" ] || unsafe_ok=no
  done
  if [ "$unsafe_ok" = yes ] && [ ! -s "$S2/target" ] && [ -z "$(ls -A "$S2/elsewhere")" ] \
     && [ -z "$(ls -A "$S2/open/agent-guard")" ]; then
    ok "$shell: timing skips a symlinked log or directory and an open directory"
  else
    bad "$shell: timing skips a symlinked log or directory and an open directory"
  fi

  # A state path with a . or .. component is refused before anything is
  # created, as the CLI's plain_absolute_path refuses it.
  S5="$CASE/timing-dots-$shell"
  mkdir -p "$S5"
  dots_ok=yes
  for place in "$S5/missing/../state" "$S5/./state" "$S5//state"; do
    printf '{}' | timed env AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$place" \
      "$PERSONAL" --run "$shell" "$TL" claude hook-pre-tool "$TC/3.0.9"
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got={}" ] || dots_ok=no
  done
  if [ "$dots_ok" = yes ] && [ -z "$(ls -A "$S5")" ]; then
    ok "$shell: timing creates nothing under a state path with a . or .. component"
  else
    bad "$shell: timing creates nothing under a state path with a . or .. component"
    ls -AR "$S5" | sed 's/^/  created: /'
  fi
done
. "$(dirname -- "$0")/helpers/hook-launcher-native.sh"
for shell in $shells; do
  NC="$CASE/native-cache-$shell"
  make_cache "$NC"
  fake_version "$NC" 3.0.9 3.0.9 complete "$native_bin"
  NL="$NC/3.0.9/hooks/launch.sh"
  NX="$NC/3.0.9/libexec"
  mkdir -p "$NX"
  printf '%s\n' "$native_core" >"$NX/agent-guard-hook"
  chmod 755 "$NX/agent-guard-hook"
  (cd "$NX" && sha256sum agent-guard-hook >agent-guard-hook.sha256)
  NT="$CASE/native-tmp-$shell"
  mkdir -p "$NT"
  CL="$CASE/native-core-$shell.log"
  payload='{"session_id":"native-session-word","tool_name":"Read","tool_input":{"file_path":"/native/path/word"}}'
  # native MODE VALUE HOST SUB [ENV...]: one launcher call. VALUE unset runs
  # it without AGENT_GUARD_NATIVE_HOOKS.
  native() {
    na_mode=$1 na_value=$2 na_host=$3 na_sub=$4
    shift 4
    rm -f "$CL" "$CL.trace-name" "$CL.trace-mode"
    if [ "$na_value" = unset ]; then
      set -- -u AGENT_GUARD_NATIVE_HOOKS TMPDIR="$NT" CORE_LOG="$CL" CORE_MODE="$na_mode" "$@"
    else
      set -- TMPDIR="$NT" CORE_LOG="$CL" CORE_MODE="$na_mode" AGENT_GUARD_NATIVE_HOOKS="$na_value" "$@"
    fi
    printf '%s' "$payload" | timed env "$@" \
      "$PERSONAL" --run "$shell" "$NL" "$na_host" "$na_sub" "$NC/3.0.9"
  }
  no_leftover() { [ -z "$(ls -A "$NT")" ]; }

  # The first half of section 19 runs in tests/hook-launcher-native.sh.

  # AGENT_GUARD_NATIVE_HOOKS=ab: a timed call whose start millisecond is even
  # runs the core, an odd one skips it as a deferral would. Each record is
  # format 3 with the arm and the core's answer, read from a private trace
  # file that only the core is given and that is gone when the call ends.
  SA="$CASE/native-ab-$shell"
  ab_bad=
  # ab_case LABEL MS MODE PATH STATUS ARM REASON [ENV...]
  ab_case() {
    ac_label=$1 ac_ms=$2 ac_mode=$3 ac_path=$4 ac_status=$5 ac_arm=$6 ac_reason=$7
    shift 7
    native "$ac_mode" ab claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SA" \
      PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS="$ac_ms" "$@"
    ac_got=$?
    ac_err=0
    case $ac_mode:$ac_path:$ac_status in
      crash:*) ac_out= ac_err=1 ;;
      *:native:0) ac_out= ;;
      *:native:2) ac_out='{"decision":"block"}' ;;
      *) ac_out="got=$payload" ;;
    esac
    # The core inherits neither the writer's fd 6 nor its fd 7.
    case $ac_arm in
      n) [ "$(cat "$CL" 2>/dev/null)" = "$NC/3.0.9 claude hook-pre-tool|$payload" ] ;;
      *) [ ! -e "$CL" ] ;;
    esac || { ab_bad="$ab_bad ($ac_label: core)"; return 0; }
    [ "$ac_got" -eq "$ac_status" ] && [ "$(cat "$OUT")" = "$ac_out" ] && [ "$(grep -c '' "$ERR")" -eq "$ac_err" ] && no_leftover \
      && timing_last3 "$(timing_newest "$SA")" claude hook-pre-tool "$ac_path" "$ac_status" Read "$ac_arm" "$ac_reason" \
      || ab_bad="$ab_bad ($ac_label)"
  }
  ab_case 'even allow' 000 allow native 0 n allow
  case $(cat "$CL.trace-name" 2>/dev/null) in
    "$NT"/agent-guard-trace.*) ;;
    *) ab_bad="$ab_bad (trace path)" ;;
  esac
  case $(cat "$CL.trace-mode" 2>/dev/null) in
    -rw-------*) ;;
    *) ab_bad="$ab_bad (trace mode)" ;;
  esac
  ab_case 'odd allow' 001 allow shell 0 s -
  ab_case 'even defer' 002 defer shell 0 n 'defer test-reason'
  ab_case 'odd defer' 997 defer shell 0 s -
  ab_case 'even block' 998 block native 2 n -
  ab_case 'crash' 004 crash native 2 n -
  ab_case 'filter' 006 defer shell 0 n 'efer canimeoutx-1' CORE_TRACE='Defer: Scan_Timeout!\tx-1\n'
  ab_case 'helper lines' 008 allow native 0 n 'helper defer scan-finding' CORE_TRACE='helper\nhelper\ndefer scan-finding\nallow\n'
  ab_case 'helper allow' 018 allow native 0 n 'helper allow' CORE_TRACE='helper\nallow\n'
  ab_case 'helper alone' 020 allow native 0 n helper CORE_TRACE='helper\n'
  # A tab never reaches the record, whether it comes first or after helper.
  ab_case 'tab' 022 allow native 0 n 'helper deferab' CORE_TRACE='helper\n\tdefer\ta\tb\t\n'
  awk -F '\t' '$1 == "3" && NF != 10 { b = 1 } END { exit b }' "$(timing_newest "$SA")" \
    || ab_bad="$ab_bad (a record without 10 fields)"
  ab_case 'second line' 010 allow native 0 n allow CORE_TRACE='allow\ndefer late\n'
  ab_case '128 bytes' 012 allow native 0 n "$(printf '%0128d' 0)" CORE_TRACE="$(printf '%0140d' 0)\n"
  # The build of the core stays behind its word and a helper line.
  ab_case 'core build' 024 allow native 0 n 'helper rewrite core-0123456789ab' \
    CORE_TRACE='helper\nrewrite core-0123456789ab\n'
  # A trace the user set is left alone: the core writes there, and the record
  # has no reason.
  : >"$CASE/native-user-trace-$shell"
  ab_case 'user trace' 014 allow native 0 n - AGENT_GUARD_NATIVE_TRACE="$CASE/native-user-trace-$shell"
  [ "$(cat "$CL.trace-name" 2>/dev/null)" = "$CASE/native-user-trace-$shell" ] \
    && [ "$(cat "$CASE/native-user-trace-$shell")" = allow ] || ab_bad="$ab_bad (user trace kept)"
  # A call the core is not offered picks no arm.
  native allow ab codex hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SA" PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS=016
  [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] \
    && timing_last3 "$(timing_newest "$SA")" codex hook-pre-tool shell 0 - - - || ab_bad="$ab_bad (not offered)"
  # The records hold no payload text.
  ! grep -q 'native-session-word\|/native/path/word' "$(timing_newest "$SA")" || ab_bad="$ab_bad (payload text)"
  if [ -z "$ab_bad" ]; then
    ok "$shell: ab picks the arm from the start millisecond and records it with the core's filtered answer"
  else
    bad "$shell: ab picks the arm from the start millisecond and records it with the core's filtered answer:$ab_bad"
    sed 's/^/  record: /' "$(timing_newest "$SA")" 2>/dev/null
  fi

  # Under ab a PreToolUse Bash call is offered to the core as a Read is: arm n
  # runs the core first and its answer stands, and arm s skips it, so the
  # binary answers and the record has no reason.
  SB="$CASE/native-ab-bash-$shell"
  bash_bad=
  payload_keep=$payload
  payload='{"session_id":"s","tool_name":"Bash","tool_input":{"command":"ls"}}'
  # bash_case LABEL MS MODE PATH STATUS ARM REASON
  bash_case() {
    bc_label=$1 bc_ms=$2 bc_mode=$3 bc_path=$4 bc_status=$5 bc_arm=$6 bc_reason=$7
    native "$bc_mode" ab claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SB" \
      PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS="$bc_ms"
    bc_got=$?
    case $bc_path:$bc_status in
      native:0) bc_out= ;;
      native:2) bc_out='{"decision":"block"}' ;;
      *) bc_out="got=$payload" ;;
    esac
    case $bc_arm in
      n) [ "$(cat "$CL" 2>/dev/null)" = "$NC/3.0.9 claude hook-pre-tool|$payload" ] ;;
      *) [ ! -e "$CL" ] ;;
    esac && [ "$bc_got" -eq "$bc_status" ] && [ "$(cat "$OUT")" = "$bc_out" ] && [ ! -s "$ERR" ] && no_leftover \
      && timing_last3 "$(timing_newest "$SB")" claude hook-pre-tool "$bc_path" "$bc_status" Bash "$bc_arm" "$bc_reason" \
      || bash_bad="$bash_bad ($bc_label)"
  }
  bash_case 'n allow' 000 allow native 0 n allow
  bash_case 'n defer' 002 defer shell 0 n 'defer test-reason'
  bash_case 'n block' 004 block native 2 n -
  bash_case 's allow' 001 allow shell 0 s -
  bash_case 's defer' 003 defer shell 0 s -
  # The default offers it on an odd millisecond too, and with no usable core
  # the call picks no arm.
  native allow unset claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SB-default" \
    PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS=001
  [ "$?" -eq 0 ] && [ ! -s "$OUT" ] && [ -s "$CL" ] && no_leftover \
    && timing_last "$(timing_newest "$SB-default")" claude hook-pre-tool native 0 Bash \
    || bash_bad="$bash_bad (default)"
  for ms in 000 001; do
    native defer ab claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SB" PATH="$CK:$PATH" \
      FAKE_NOW=1796558400 FAKE_MS="$ms" FAKE_UNAME='Linux x86_64'
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] && no_leftover \
      && timing_last3 "$(timing_newest "$SB")" claude hook-pre-tool shell 0 - - - || bash_bad="$bash_bad (no core $ms)"
  done
  # Untimed, ab still offers Bash to the core.
  native defer ab claude hook-pre-tool
  [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ -s "$CL" ] && [ ! -e "$CL.trace-name" ] \
    && no_leftover || bash_bad="$bash_bad (untimed)"
  # On the real clock a core that takes a second counts in arm n's duration;
  # arm s does not run it.
  if [ "$have_ms" -eq 1 ]; then
    bs_n= bs_s= bs_i=0
    while [ "$bs_i" -lt 16 ] && { [ -z "$bs_n" ] || [ -z "$bs_s" ]; }; do
      bs_i=$((bs_i + 1))
      native slow ab claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SB-real" FAKE_NOW=
      bs_rec=$(tail -n 1 "$(timing_newest "$SB-real")" 2>/dev/null)
      case $(printf '%s\n' "$bs_rec" | cut -f 9,10) in
        "n	defer test-reason") bs_n=$(printf '%s\n' "$bs_rec" | cut -f 7) ;;
        "s	-") bs_s=$(printf '%s\n' "$bs_rec" | cut -f 7) ;;
      esac
    done
    [ -n "$bs_n" ] && [ -n "$bs_s" ] && [ "$bs_n" -ge 1000 ] && [ "$bs_s" -lt 1000 ] \
      || bash_bad="$bash_bad (real clock: n=${bs_n:-none} s=${bs_s:-none} ms in $bs_i calls)"
  fi
  # The output of a search the core gave exclusions goes to the core on an odd
  # millisecond too, for the check only it makes; another call's does not.
  SW="$CASE/native-warnings-$shell"
  mkdir -p "$SW/own" "$SW/tmp/agent-guard-warnings-1"
  for where in "AGENT_GUARD_WARNING_DIR=$SW/own" "TMPDIR=$SW/tmp"; do
    : >"$SW/own/search-toolu_1"
    : >"$SW/tmp/agent-guard-warnings-1/search-toolu_1"
    for id in toolu_1:n:native toolu_2:s:shell; do
      payload='{"tool_name":"Bash","tool_use_id":"'${id%%:*}'","tool_input":{"command":"ls"},"tool_response":{"stdout":"a"}}'
      native allow ab claude hook-post-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SB" \
        PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS=001 "$where"
      bc_rest=${id#*:}
      tail -n 1 "$(timing_newest "$SB")" | cut -f 5,9 | grep -qx "${bc_rest#*:}	${bc_rest%%:*}" \
        || bash_bad="$bash_bad (search output ${where%%=*} $id)"
    done
  done
  payload=$payload_keep
  if [ -z "$bash_bad" ]; then
    ok "$shell: ab offers PreToolUse Bash to the core on arm n alone, whose answer stands"
  else
    bad "$shell: ab offers PreToolUse Bash to the core on arm n alone, whose answer stands:$bash_bad"
    sed 's/^/  record: /' "$(timing_newest "$SB")" 2>/dev/null
  fi

  # On the real clock both arms occur (40 calls all on one arm: 2^-39).
  SR="$CASE/native-ab-real-$shell"
  ab_n=0 ab_s=0 ab_i=0
  while [ "$ab_i" -lt 40 ] && { [ "$ab_n" -eq 0 ] || [ "$ab_s" -eq 0 ]; }; do
    ab_i=$((ab_i + 1))
    native allow ab claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SR" FAKE_NOW=
    case $(tail -n 1 "$(timing_newest "$SR")" 2>/dev/null | cut -f 9) in
      n) ab_n=$((ab_n + 1)) ;;
      s) ab_s=$((ab_s + 1)) ;;
    esac
  done
  if [ "$ab_n" -gt 0 ] && [ "$ab_s" -gt 0 ] && no_leftover; then
    ok "$shell: ab runs both arms on the real clock ($ab_n n, $ab_s s in $ab_i calls)"
  else
    bad "$shell: ab runs both arms on the real clock ($ab_n n, $ab_s s in $ab_i calls)"
  fi

  # Untimed, ab is on: an odd millisecond still runs the core, no trace is
  # made, and nothing is recorded. Timed, on keeps format 2 and no trace.
  ab_off=
  native allow ab claude hook-pre-tool XDG_STATE_HOME="$CASE/native-ab-off-$shell" PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS=001
  [ "$?" -eq 0 ] && [ ! -s "$OUT" ] && [ -s "$CL" ] && [ ! -e "$CL.trace-name" ] && no_leftover \
    && [ ! -e "$CASE/native-ab-off-$shell" ] || ab_off="$ab_off (ab untimed)"
  native defer ab claude hook-pre-tool XDG_STATE_HOME="$CASE/native-ab-off-$shell" PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS=001
  [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ -s "$CL" ] && no_leftover \
    || ab_off="$ab_off (ab untimed defer)"
  SO="$CASE/native-on-timed-$shell"
  native allow on claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SO" PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS=001
  [ "$?" -eq 0 ] && [ ! -s "$OUT" ] && [ ! -e "$CL.trace-name" ] && no_leftover \
    && timing_last "$(timing_newest "$SO")" claude hook-pre-tool native 0 Read || ab_off="$ab_off (on timed)"
  if [ -z "$ab_off" ]; then
    ok "$shell: untimed ab is on, and on keeps its record and makes no trace"
  else
    bad "$shell: untimed ab is on, and on keeps its record and makes no trace:$ab_off"
  fi

  native block on claude hook-pre-tool
  status=$?
  if [ "$status" -eq 2 ] && [ "$(cat "$OUT")" = '{"decision":"block"}' ] && no_leftover; then
    ok "$shell: a native block is the answer"
  else
    bad "$shell: a native block is the answer (status $status)"
  fi

  native defer on claude hook-pre-tool
  status=$?
  if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -s "$ERR" ] \
      && [ "$(cat "$CL")" = "$NC/3.0.9 claude hook-pre-tool|$payload" ] && no_leftover; then
    ok "$shell: a native deferral runs the binary on an unread copy of the input"
  else
    bad "$shell: a native deferral runs the binary on an unread copy of the input (status $status)"
  fi

  # A core that gives no answer blocks, and the binary does not check the
  # call. The copy waits 1 second instead of core_wait, and the shipped limit
  # is the control that a slow answer within it stands.
  NL_KEEP=$NL
  NL="$NC/3.0.9/hooks/launch-short.sh"
  sed -e 's/^core_wait=.*/core_wait=1/' -e "s/^after_core=.*/after_core='1 1'/" \
    -e "s/) limit='[0-9]* [0-9]*' ;;/) limit='1 15' ;;/" "$NL_KEEP" >"$NL"
  chmod 755 "$NL"
  late_text='the check did not finish within 1 seconds;'
  for c in crash:'ended with status 139 and gave no answer' panic:'ended with status 101 and gave no answer' \
      hang:"$late_text" stubborn:"$late_text" spin:"$late_text"; do
    mode=${c%%:*}
    for sub in hook-pre-tool hook-user-prompt; do
      native "$mode" on claude "$sub"
      status=$?
      if [ "$status" -eq 2 ] && [ ! -s "$OUT" ] && grep -Fq "${c#*:}" "$ERR" \
          && [ "$(cat "$CL")" = "$NC/3.0.9 claude $sub|$payload" ] && no_leftover; then
        ok "$shell: $sub: a native $mode blocks and does not run the binary"
      else
        bad "$shell: $sub: a native $mode blocks and does not run the binary (status $status)"
      fi
    done
    # The binary is asked for a whole mask, not a check, and has the time
    # for it also when the core does not end on TERM.
    case $mode in crash|panic) word=failed ;; *) word=late ;; esac
    native "$mode" on claude hook-post-tool
    status=$?
    if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload|hook-post-tool $word" ] && no_leftover; then
      ok "$shell: hook-post-tool: a native $mode asks the binary to mask the output whole"
    else
      bad "$shell: hook-post-tool: a native $mode asks the binary to mask the output whole (status $status)"
    fi
  done
  # Whatever the core's trace says by then, the record says the limit ended it.
  late_records=
  for c in late-defer:hook-pre-tool late-defer:hook-user-prompt late-defer:hook-post-tool stubborn:hook-post-tool; do
    SL="$CASE/native-late-$shell-${c%:*}-${c#*:}"
    native "${c%:*}" ab claude "${c#*:}" AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SL" \
      PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS=000
    record=$(tail -n 1 "$(timing_newest "$SL")" 2>/dev/null | cut -f 9,10)
    [ "$record" = "n	stopped 143" ] || late_records="$late_records ($c: $record)"
  done
  # The file of a tool output's core goes up to three seconds after the answer.
  for i in 1 2 3 4 5; do no_leftover || sleep 1; done
  if [ -z "$late_records" ] && no_leftover; then
    ok "$shell: a core past its time is recorded as stopped, and its trace file is removed"
  else
    bad "$shell: a core past its time is recorded as stopped, and its trace file is removed:$late_records"
  fi
  # What such a core starts after TERM ends with it.
  rm -f "$CL.pids"
  native restart on claude hook-post-tool
  status=$?
  for i in 1 2 3 4 5; do
    left=
    for pid in $(cat "$CL.pids"); do ! kill -0 "$pid" 2>/dev/null || left="$left $pid"; done
    [ -n "$left" ] || break
    sleep 1
  done
  if [ "$status" -eq 0 ] && [ "$(wc -l <"$CL.pids")" -ge 2 ] && [ -z "$left" ]; then
    ok "$shell: a core past its time ends with every process it started"
  else
    bad "$shell: a core past its time ends with every process it started (status $status, left:$left)"
  fi
  # The binary the core left the call to has its own limit.
  native defer on claude hook-pre-tool BIN_SLEEP=20
  status=$?
  if [ "$status" -eq 2 ] && [ ! -s "$OUT" ] && grep -Fq "$late_text" "$ERR" && no_leftover; then
    ok "$shell: a binary that runs past its time after a deferral blocks"
  else
    bad "$shell: a binary that runs past its time after a deferral blocks (status $status)"
  fi
  NL=$NL_KEEP
  native slow-allow on claude hook-pre-tool
  status=$?
  if [ "$status" -eq 0 ] && [ ! -s "$OUT" ] && [ ! -s "$ERR" ] && no_leftover; then
    ok "$shell: a core that takes 4 seconds still answers"
  else
    bad "$shell: a core that takes 4 seconds still answers (status $status)"
  fi

  # A prompt from either host is offered too, with the host and hook as
  # arguments, unless a personal settings file is there (the shim writes
  # one for a setting the file takes, here the default policy).
  prompt_ok=yes
  for h in claude codex; do
    native allow on "$h" hook-user-prompt
    [ "$?" -eq 0 ] && [ ! -s "$OUT" ] && [ "$(cat "$CL")" = "$NC/3.0.9 $h hook-user-prompt|$payload" ] \
      && no_leftover && [ ! -e "$HOME/.config/agent-guard/settings" ] || prompt_ok="no ($h)"
    native allow on "$h" hook-user-prompt AGENT_GUARD_INFRA_FAILURE_MODE=closed
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] \
      && [ -f "$HOME/.config/agent-guard/settings" ] || prompt_ok="no ($h settings)"
  done
  if [ "$prompt_ok" = yes ]; then
    ok "$shell: the native core is offered a prompt from either host, but not beside a settings file"
  else
    bad "$shell: the native core is offered a prompt from either host, but not beside a settings file: $prompt_ok"
  fi

  # A Claude PostToolUse call too, but not Codex's or a failed tool's.
  post_ok=yes
  native allow on claude hook-post-tool
  [ "$?" -eq 0 ] && [ ! -s "$OUT" ] && [ "$(cat "$CL")" = "$NC/3.0.9 claude hook-post-tool|$payload" ] \
    && no_leftover || post_ok="no (claude)"
  native allow on claude hook-post-tool AGENT_GUARD_INFRA_FAILURE_MODE=closed
  [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] \
    && [ -f "$HOME/.config/agent-guard/settings" ] || post_ok="no (claude settings)"
  for k in codex:hook-post-tool claude:hook-post-tool-failure; do
    native allow on "${k%%:*}" "${k#*:}"
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] || post_ok="no ($k)"
  done
  if [ "$post_ok" = yes ]; then
    ok "$shell: the native core is offered a Claude PostToolUse call alone, but not beside a settings file"
  else
    bad "$shell: the native core is offered a Claude PostToolUse call alone, but not beside a settings file: $post_ok"
  fi

  # The core is not offered the call: another host or hook, the open policy,
  # or a core that does not match its checksum.
  skip_ok=yes
  for c in codex:hook-pre-tool:closed claude:hook-post-tool:closed codex:hook-post-tool:closed \
      claude:hook-pre-tool:open codex:hook-user-prompt:open; do
    IFS=: read -r h k m <<EOF
$c
EOF
    native allow on "$h" "$k" AGENT_GUARD_INFRA_FAILURE_MODE="$m"
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] || skip_ok="no ($c)"
  done
  cp "$NX/agent-guard-hook.sha256" "$CASE/native-pin"
  printf '%064d  agent-guard-hook\n' 0 >"$NX/agent-guard-hook.sha256"
  native allow on claude hook-pre-tool
  [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] || skip_ok="no (checksum)"
  cp "$CASE/native-pin" "$NX/agent-guard-hook.sha256"
  if [ "$skip_ok" = yes ]; then
    ok "$shell: the native core is offered only a matching Claude tool call or prompt that blocks"
  else
    bad "$shell: the native core is offered only a matching Claude tool call or prompt that blocks: $skip_ok"
  fi

  # A core that cannot start here (another architecture's file) is a failed
  # core: the binary runs on the same input.
  cp "$NX/agent-guard-hook" "$CASE/native-core"
  printf 'not an executable format\n' >"$NX/agent-guard-hook"
  (cd "$NX" && sha256sum agent-guard-hook >agent-guard-hook.sha256)
  native allow on claude hook-pre-tool
  status=$?
  cp "$CASE/native-core" "$NX/agent-guard-hook"
  cp "$CASE/native-pin" "$NX/agent-guard-hook.sha256"
  if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] && no_leftover; then
    ok "$shell: a core that cannot start runs the binary on the same input"
  else
    bad "$shell: a core that cannot start runs the binary on the same input (status $status)"
  fi

  # An input file that cannot be removed is reported, and the binary answers
  # from the same input without the core.
  NR="$CASE/native-rm-$shell"
  mkdir -p "$NR"
  printf '#!/bin/sh\nexit 1\n' >"$NR/rm"
  chmod 755 "$NR/rm"
  native allow on claude hook-pre-tool PATH="$NR:$PATH"
  status=$?
  if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] \
      && grep -q 'could not be removed from' "$ERR"; then
    ok "$shell: an input file that cannot be removed is reported and the binary answers"
  else
    bad "$shell: an input file that cannot be removed is reported and the binary answers (status $status)"
  fi
  for left in "$NT"/agent-guard-run.*; do
    [ ! -e "$left/input" ] || /bin/rm -f "$left/input"
    [ ! -d "$left" ] || rmdir "$left"
  done

  # A stop while the host still holds stdin open ends the copy: the call
  # blocks at once with the stop message and no input file is left.
  # With an rm that fails, the input left on disk is reported as well.
  for ns_path in "$PATH" "$NR:$PATH"; do
  NF="$CASE/native-fifo-$shell"
  rm -f "$NF"
  mkfifo "$NF"
  ns_start=$(date +%s)
  env TMPDIR="$NT" CORE_LOG="$CL" CORE_MODE=allow AGENT_GUARD_NATIVE_HOOKS=on PATH="$ns_path" \
    "$PERSONAL" --run "$shell" "$NL" claude hook-pre-tool "$NC/3.0.9" <"$NF" >"$OUT" 2>"$ERR" &
  ns_pid=$!
  # The writer holds stdin open for 5 seconds; a launcher that waits for EOF
  # takes that long.
  { printf '%s' "$payload"; exec sleep 5; } >"$NF" &
  ns_writer=$!
  sleep 1
  kill -TERM "$ns_pid"
  wait "$ns_pid"
  status=$?
  ns_took=$(( $(date +%s) - ns_start ))
  kill "$ns_writer" 2>/dev/null
  wait "$ns_writer" 2>/dev/null
  rm -f "$NF"
  ns_ok=yes
  if [ "$ns_path" = "$PATH" ]; then
    ns_label="a stop while stdin is still open ends the copy and blocks"
    no_leftover && ! grep -q 'could not be removed' "$ERR" || ns_ok=no
  else
    ns_label="a stop that leaves the input on disk reports it"
    grep -q 'could not be removed from' "$ERR" || ns_ok=no
    for left in "$NT"/agent-guard-run.*; do
      [ ! -e "$left/input" ] || /bin/rm -f "$left/input"
      [ ! -d "$left" ] || rmdir "$left"
    done
  fi
  if [ "$status" -eq 2 ] && [ "$ns_took" -lt 4 ] && [ ! -e "$CL" ] && [ "$ns_ok" = yes ] \
      && grep -q 'stopped before it finished' "$ERR"; then
    ok "$shell: $ns_label"
  else
    bad "$shell: $ns_label (status $status, $ns_took s)"
  fi
  done

  # An input file that cannot be created leaves stdin unread for the binary.
  NM="$CASE/native-create-$shell"
  mkdir -p "$NM"
  printf '#!/bin/sh\nd=$(%s "$@") || exit 1\nchmod 500 "$d"\nprintf "%%s\\n" "$d"\n' "$(command -v mktemp)" >"$NM/mktemp"
  chmod 755 "$NM/mktemp"
  native allow on claude hook-pre-tool PATH="$NM:$PATH"
  status=$?
  if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] && no_leftover; then
    ok "$shell: an input file that cannot be created leaves the call to the binary"
  else
    bad "$shell: an input file that cannot be created leaves the call to the binary (status $status)"
  fi

  # A saved input that cannot be opened again blocks with a message and no
  # leftover, in every shell (dash would otherwise exit on the failed exec).
  NO="$CASE/native-open-$shell"
  mkdir -p "$NO"
  printf '#!/bin/sh\n%s "$@"\nchmod 000 "$TMPDIR"/agent-guard-run.*/input\n' "$(command -v cat)" >"$NO/cat"
  chmod 755 "$NO/cat"
  native allow on claude hook-pre-tool PATH="$NO:$PATH"
  status=$?
  if [ "$status" -eq 2 ] && [ ! -s "$OUT" ] && [ ! -e "$CL" ] && no_leftover \
      && grep -q 'could not be saved for the native check' "$ERR"; then
    ok "$shell: a saved input that cannot be reopened blocks with a message"
  else
    bad "$shell: a saved input that cannot be reopened blocks with a message (status $status)"
  fi

  # Without a working sha256sum, shasum checks the core.
  if command -v shasum >/dev/null 2>&1; then
    NH="$CASE/native-shasum-$shell"
    mkdir -p "$NH"
    printf '#!/bin/sh\nexit 127\n' >"$NH/sha256sum"
    chmod 755 "$NH/sha256sum"
    native allow on claude hook-pre-tool PATH="$NH:$PATH"
    status=$?
    if [ "$status" -eq 0 ] && [ ! -s "$OUT" ] && [ -s "$CL" ] && no_leftover; then
      ok "$shell: shasum checks the core when sha256sum cannot"
    else
      bad "$shell: shasum checks the core when sha256sum cannot (status $status)"
    fi
  fi

  # A PATH without cat, which the binary does not need, leaves the call to it.
  NP="$CASE/native-nocat-$shell"
  mkdir -p "$NP"
  for n in sh "$shell" uname sha256sum shasum mktemp rm rmdir sleep; do
    real=$(command -v "$n") && ln -sf "$real" "$NP/$n"
  done
  native allow on claude hook-pre-tool PATH="$NP"
  status=$?
  if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] && no_leftover; then
    ok "$shell: a PATH without cat leaves the call to the binary"
  else
    bad "$shell: a PATH without cat leaves the call to the binary (status $status)"
  fi

  # A run directory that cannot be made leaves the input unread for the binary.
  native allow on claude hook-pre-tool TMPDIR="$CASE/native-missing-$shell"
  status=$?
  if [ "$status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ]; then
    ok "$shell: no run directory leaves the call and its input to the binary"
  else
    bad "$shell: no run directory leaves the call and its input to the binary (status $status)"
  fi
done

# 17. A truncated launcher (interrupted copy) fails to parse instead of
# running a prefix of the policy or reaching a binary.
T="$CASE/truncated"
make_cache "$T"
lines=$(wc -l <"$LAUNCHER")
head -n "$((lines - 3))" "$LAUNCHER" >"$T/3.0.9/hooks/launch.sh"
printf '{}' | "$PERSONAL" --run sh "$T/3.0.9/hooks/launch.sh" claude hook-stop "$T/3.0.9" >"$OUT" 2>"$ERR"
status=$?
if [ "$status" -ne 0 ] && [ ! -s "$OUT" ]; then
  ok "a truncated launcher fails to parse and executes nothing"
else
  bad "a truncated launcher fails to parse and executes nothing (status $status)"
fi

printf 'passed: %s\nfailed: %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
