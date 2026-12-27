#!/usr/bin/env sh
# The first half of section 19 of tests/hook-launcher.sh (the native core
# hand-over): off, unset and on, skipped tools, the allow answer and the tool a
# timing record names. It runs in partition 3 so that neither Linux job that
# runs a half passes eight minutes; the shared setup is in tests/helpers/.
set -u

. "$(dirname -- "$0")/helpers/hook-launcher-setup.sh"
. "$(dirname -- "$0")/helpers/hook-launcher-timing.sh"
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

  off_ok=yes
  for value in off 1 ON yes AB 'ab ' OFF; do
    native allow "$value" claude hook-pre-tool
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] || off_ok="no ($value)"
  done
  if [ "$off_ok" = yes ]; then
    ok "$shell: native hooks off leaves the call to the binary"
  else
    bad "$shell: native hooks off leaves the call to the binary: $off_ok"
  fi

  # Unset and empty are on: the core's allow is the answer.
  default_ok=yes
  payload_keep=$payload
  for payload in "$payload_keep" '{"tool_name":"Bash","tool_input":{"command":"ls"}}'; do
    for value in unset '' on; do
      native allow "$value" claude hook-pre-tool
      [ "$?" -eq 0 ] && [ ! -s "$OUT" ] && [ ! -s "$ERR" ] \
        && [ "$(cat "$CL")" = "$NC/3.0.9 claude hook-pre-tool|$payload" ] && no_leftover || default_ok="no (${value:-empty}: $payload)"
    done
    # Codex has no core for a tool call.
    native allow unset codex hook-pre-tool
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] || default_ok="no (codex: $payload)"
    native allow off claude hook-pre-tool
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] || default_ok="no (off: $payload)"
  done
  payload=$payload_keep
  if [ "$default_ok" = yes ]; then
    ok "$shell: native hooks unset, empty and on offer Claude's Read and Bash to the core; off and Codex do not"
  else
    bad "$shell: native hooks unset, empty and on offer Claude's Read and Bash to the core; off and Codex do not: $default_ok"
  fi

  # Off, the launcher runs none of the commands the native path uses; the
  # default is the control that the shims are used.
  NS="$CASE/native-shims-$shell"
  mkdir -p "$NS"
  for n in uname sha256sum mktemp cat grep rm sleep; do
    real=$(command -v "$n") || continue
    printf '#!/bin/sh\necho %s >>"$SHIM_LOG"\nexec %s "$@"\n' "$n" "$real" >"$NS/$n"
    chmod 755 "$NS/$n"
  done
  # shim_log VALUE [ENV...]: one deferred call through the shims; sets
  # shim_status and shim_ran, the commands it ran on one line.
  shim_log() {
    rm -f "$CASE/native-shims.log"
    sl_value=$1
    shift
    native defer "$sl_value" claude hook-pre-tool SHIM_LOG="$CASE/native-shims.log" PATH="$NS:$PATH" "$@"
    shim_status=$?
    shim_ran=$(tr '\n' ' ' 2>/dev/null <"$CASE/native-shims.log")
  }
  shim_log off
  off_status=$shim_status off_log=$shim_ran
  shim_log unset
  if [ "$off_status" -eq 0 ] && [ -z "$off_log" ] \
      && grep -qx uname "$CASE/native-shims.log" \
      && grep -qx sha256sum "$CASE/native-shims.log" \
      && grep -qx mktemp "$CASE/native-shims.log" \
      && grep -qx grep "$CASE/native-shims.log"; then
    ok "$shell: native hooks off runs no extra command"
  else
    bad "$shell: native hooks off runs no extra command (off: $off_log)"
  fi

  # By default the binary answers, with no extra command, when the core is
  # missing; before the input is saved on another platform or with a core
  # that does not match its pin. Each case runs on as well.
  absent_ok=yes
  for value in unset on; do
    mv "$NX/agent-guard-hook" "$CASE/native-core-away"
    shim_log "$value"
    mv "$CASE/native-core-away" "$NX/agent-guard-hook"
    [ "$shim_status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] \
      && [ -z "$shim_ran" ] || absent_ok="no ($value: missing core: $shim_ran)"
    for platform in 'Linux x86_64' 'Linux aarch64' 'Darwin x86_64' ''; do
      shim_log "$value" FAKE_UNAME="$platform"
      [ "$shim_status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] \
        && [ "$shim_ran" = 'uname ' ] && no_leftover || absent_ok="no ($value: '$platform': $shim_ran)"
    done
    cp "$NX/agent-guard-hook.sha256" "$CASE/native-pin"
    printf '%064d  agent-guard-hook\n' 0 >"$NX/agent-guard-hook.sha256"
    shim_log "$value"
    cp "$CASE/native-pin" "$NX/agent-guard-hook.sha256"
    [ "$shim_status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] \
      && [ "$shim_ran" = 'uname sha256sum ' ] && no_leftover || absent_ok="no ($value: pin: $shim_ran)"
  done
  if [ "$absent_ok" = yes ]; then
    ok "$shell: a missing core, another platform or a pin mismatch leaves the call to the binary"
  else
    bad "$shell: a missing core, another platform or a pin mismatch leaves the call to the binary: $absent_ok"
  fi

  # The core answers a PreToolUse call only for Read, Write, Edit and Bash
  # (parse_call in native/hook-core/src/main.rs); every other tool gets the
  # binary on the saved input without the core, also on the real host's
  # compact JSON with the name's quotes escaped inside a string. Whatever
  # could name one of the four still starts it: an exact
  # "Read" anywhere, a \u00 escape, or a grep that fails. The core here
  # allows, so a call it was offered has no output.
  skip_bad=
  # skip_case LABEL RAN PAYLOAD [ENV...]: RAN is core or binary.
  skip_case() {
    sc_label=$1 sc_ran=$2 sc_keep=$payload
    payload=$3
    shift 3
    native allow unset claude hook-pre-tool "$@"
    sc_status=$?
    case $sc_ran in
      core) [ "$sc_status" -eq 0 ] && [ ! -s "$OUT" ] && [ "$(cat "$CL")" = "$NC/3.0.9 claude hook-pre-tool|$payload" ] ;;
      *) [ "$sc_status" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] ;;
    esac && [ ! -s "$ERR" ] && no_leftover || skip_bad="$skip_bad ($sc_label)"
    payload=$sc_keep
  }
  skip_case 'names in text' binary '{"session_id":"s","tool_name":"Grep","tool_input":{"pattern":"\"Read\" \"tool_name\":\"Bash\"","path":"Read a"}}'
  skip_case 'spaced Bash' core '{"tool_name" : "Bash","tool_input":{}}'
  for tool in BashOutput Grep Glob Agent Task WebFetch MultiEdit NotebookEdit mcp__notes__read read Readme; do
    skip_case "$tool" binary "{\"tool_name\":\"$tool\",\"tool_input\":{\"path\":\"Write.md\",\"pattern\":\"Edit Read\"}}"
  done
  skip_case 'no name' binary '{"tool_input":{}}'
  skip_case 'not JSON' binary 'Read Write Edit'
  for tool in Read Write Edit; do
    skip_case "$tool" core "{\"tool_name\":\"$tool\",\"tool_input\":{}}"
    skip_case "spaced $tool" core "{\"tool_name\" : \"$tool\",\"tool_input\":{}}"
  done
  # The escape is built here: an editor that reads JSON escapes would turn a
  # written one into its letter.
  ue=$(printf '%s%s' '\' u)
  skip_case 'escaped name' core "{\"tool_name\":\"R${ue}0065ad\",\"tool_input\":{}}"
  skip_case 'escaped upper' core "{\"tool_name\":\"${ue}0052ead\",\"tool_input\":{}}"
  skip_case 'later name' core '{"tool_name":"Grep","tool_input":{},"tool_name":"Write"}'
  skip_case 'exact value' core '{"tool_name":"Grep","tool_input":{"pattern":"Edit"}}'
  skip_case 'control escape' core '{"tool_name":"Grep","tool_input":{"pattern":"a \u001b"}}'
  NG="$CASE/native-grep-$shell"
  mkdir -p "$NG"
  printf '#!/bin/sh\nexit 2\n' >"$NG/grep"
  chmod 755 "$NG/grep"
  skip_case 'grep fails' core '{"tool_name":"Grep","tool_input":{"pattern":"ls"}}' PATH="$NG:$PATH"
  printf '#!/bin/sh\nexit 127\n' >"$NG/grep"
  skip_case 'grep missing' core '{"tool_name":"Grep","tool_input":{"pattern":"ls"}}' PATH="$NG:$PATH"
  # After the tool ran the core is offered every tool's output.
  payload_keep=$payload
  payload='{"tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":"a"}}'
  native allow unset claude hook-post-tool
  [ "$?" -eq 0 ] && [ ! -s "$OUT" ] && [ "$(cat "$CL")" = "$NC/3.0.9 claude hook-post-tool|$payload" ] \
    && no_leftover || skip_bad="$skip_bad (PostToolUse Bash)"
  # A skipped call is timed as the binary's, with its tool. Under ab a
  # Glob call still picks no arm, on either millisecond.
  SK="$CASE/native-skip-$shell"
  payload='{"tool_name":"Glob","tool_input":{"pattern":"Bash"}}'
  native allow on claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SK"
  [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] && no_leftover \
    && timing_last "$(timing_newest "$SK")" claude hook-pre-tool shell 0 Glob || skip_bad="$skip_bad (timed)"
  for ms in 000 001; do
    native allow ab claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$SK-ab" \
      PATH="$CK:$PATH" FAKE_NOW=1796558400 FAKE_MS="$ms"
    [ "$?" -eq 0 ] && [ "$(cat "$OUT")" = "got=$payload" ] && [ ! -e "$CL" ] && [ ! -e "$CL.trace-name" ] \
      && no_leftover && timing_last3 "$(timing_newest "$SK-ab")" claude hook-pre-tool shell 0 Glob - - \
      || skip_bad="$skip_bad (ab $ms)"
  done
  payload=$payload_keep
  if [ -z "$skip_bad" ]; then
    ok "$shell: a PreToolUse call the core never answers skips it, and one it may answer does not"
  else
    bad "$shell: a PreToolUse call the core never answers skips it, and one it may answer does not:$skip_bad"
  fi

  # The core's allow is the answer: the binary does not run, the core read
  # the whole input with the root, host and hook, and no input file is left.
  S="$CASE/native-state-$shell"
  native allow on claude hook-pre-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S"
  status=$?
  if [ "$status" -eq 0 ] && [ ! -s "$OUT" ] && [ ! -s "$ERR" ] \
      && [ "$(cat "$CL")" = "$NC/3.0.9 claude hook-pre-tool|$payload" ] && no_leftover \
      && timing_last "$(timing_newest "$S")" claude hook-pre-tool native 0 Read; then
    ok "$shell: a native allow answers without the binary and leaves no input file"
  else
    bad "$shell: a native allow answers without the binary and leaves no input file (status $status)"
  fi

  # The timing record names the tool of a call offered to the core, whether
  # the core or the binary answered, from the first 4096 bytes of the input
  # alone; a name it cannot read whole and plain is -. Neither the core nor
  # the binary inherits the writer's reader (fd 6): both stand-ins report one.
  # PostToolUse, since PreToolUse offers the core only a call that may name
  # a tool it answers.
  # tool_case EXPECTED MODE PAYLOAD
  tool_case() {
    tc_keep=$payload
    payload=$3
    native "$2" on claude hook-post-tool AGENT_GUARD_HOOK_TIMING=on XDG_STATE_HOME="$S"
    tc_status=$?
    tc_core=$(cat "$CL" 2>/dev/null)
    payload=$tc_keep
    case $2 in
      allow) tc_path=native; [ ! -s "$OUT" ] || return 1 ;;
      *) tc_path=shell; [ "$(cat "$OUT")" = "got=$3" ] || return 1 ;;
    esac
    [ "$tc_status" -eq 0 ] && [ "$tc_core" = "$NC/3.0.9 claude hook-post-tool|$3" ] \
      && timing_last "$(timing_newest "$S")" claude hook-post-tool "$tc_path" 0 "$1"
  }
  name64=$(printf '%064d' 0)
  pad=$(printf '%04070d' 0)
  tool_bad=
  tool_case Read defer "$payload" || tool_bad=" (deferred call)"
  tool_case mcp__server-a__tool.b allow '{"tool_name":"mcp__server-a__tool.b","tool_input":{}}' || tool_bad="$tool_bad (mcp name)"
  tool_case "$name64" allow "{\"tool_name\":\"$name64\"}" || tool_bad="$tool_bad (64 bytes)"
  tool_case Outer defer '{"tool_name":"Outer","tool_input":{"tool_name":"Inner"}}' || tool_bad="$tool_bad (first name)"
  tool_case Read allow '{"cwd":"a\"tool_name\":\"Quoted\"","tool_name":"Read"}' || tool_bad="$tool_bad (escaped lookalike)"
  tool_case - allow "{\"tool_name\":\"${name64}0\"}" || tool_bad="$tool_bad (65 bytes)"
  tool_case - allow '{"tool_name":"two words"}' || tool_bad="$tool_bad (space)"
  tool_case - defer '{"tool_name":"tab\tname"}' || tool_bad="$tool_bad (escape)"
  tool_case - allow '{"tool_name":""}' || tool_bad="$tool_bad (empty)"
  tool_case - allow '{"tool_name": "Read"}' || tool_bad="$tool_bad (spaced JSON)"
  tool_case - defer '{"tool_input":{}}' || tool_bad="$tool_bad (no name)"
  tool_case - allow "{\"cwd\":\"$pad\",\"tool_name\":\"Read\"}" || tool_bad="$tool_bad (name cut at 4096 bytes)"
  tool_case - defer "{\"cwd\":\"$pad$pad\",\"tool_name\":\"Read\"}" || tool_bad="$tool_bad (name past 4096 bytes)"
  fd_control=$(printf '{}' | CORE_LOG="$CASE/fd-control.log" "$shell" "$NX/agent-guard-hook" 6</dev/null 7</dev/null; cat "$CASE/fd-control.log")
  bin_control=$(printf '{}' | "$shell" "$NC/3.0.9/bin/agent-guard" 6</dev/null 7</dev/null)
  rm -f "$CASE/fd-control.log"
  case "$fd_control:$bin_control" in
    fd6-open*fd7-open*:fd6-open*fd7-open*) ;;
    *) tool_bad="$tool_bad (the stand-ins do not report an open fd 6)" ;;
  esac
  if [ -z "$tool_bad" ]; then
    ok "$shell: the timing record names the tool of a call offered to the core, and only a plain whole name"
  else
    bad "$shell: the timing record names the tool of a call offered to the core, and only a plain whole name:$tool_bad"
    sed 's/^/  record: /' "$(timing_newest "$S")" 2>/dev/null
  fi

  # The program of 4.0 gets the same input. Its answer goes to the log alone,
  # and the launcher does not wait for it.
  CS="$CASE/native-compare-$shell"
  mkdir -p "$NX/Darwin arm64"
  cat >"$NX/Darwin arm64/agent-guard" <<'EOF'
#!/bin/sh
cat >"$CORE_LOG.compared"
if [ -z "${AGENT_GUARD_COMPARE:-}" ]; then
  mkdir -p "$XDG_STATE_HOME/agent-guard"
  echo note >"$XDG_STATE_HOME/agent-guard/note"
fi
echo '{"not":"for the host"}'
case "${NEW_MODE:-}" in
  pass) exit 0 ;;
  crash) exit 7 ;;
  hang) exec sleep 60 ;;
  other) echo 'agent-guard: blocked; reason=not_a_code; retry=no' >&2; exit 2 ;;
  loud) echo 'agent-guard: blocked; reason=unreadable; retry=no' >&2
    # 20 MB, which a shell would take minutes to look through.
    dd if=/dev/zero bs=1048576 count=20 2>/dev/null | tr '\0' x >&2
    exit 2 ;;
esac
sleep 2
echo 'agent-guard: blocked; reason=protected_file; retry=no' >&2
exit 2
EOF
  chmod 755 "$NX/Darwin arm64/agent-guard"
  CA="$CS/agent-guard-compare/answers.log"
  compare_call() { # compare_call MODE NEW SUB [STATE]
    # The host reads both pipes to their end. Not through "native", which waits
    # for what the launcher leaves behind.
    (
      {
        printf '%s' "$payload" | env TMPDIR="$NT" CORE_LOG="$CL" CORE_MODE="$1" \
          XDG_STATE_HOME="${4:-$CS}" NEW_MODE="$2" \
          "$PERSONAL" --run "$shell" "$NL" claude "$3" "$NC/3.0.9" 2>&1 >&3 3>&-
        echo "$?" >"$CASE/compare-status"
      } 2>/dev/null | cat >"$ERR"
    ) 3>&1 | cat >"$OUT"
  }
  # Waits for the shells of the launcher to end.
  compare_ends() {
    cc_tries=0
    while case $(ps -A -ww -o args=) in *"$NL"*) ;; *) false ;; esac; do
      cc_tries=$((cc_tries + 1))
      [ "$cc_tries" -lt 200 ] || return 1
      sleep 0.1
    done
  }
  compare_bad=
  # compare_case MODE NEW STATUS SUB LINE
  compare_case() {
    rm -rf "$CS"
    # Without the folder it is a first call, which is not compared.
    mkdir -p "$CS/agent-guard"
    compare_call "$1" "$2" "$4"
    case "$2" in slow|hang) [ ! -e "$CA" ] || compare_bad="$compare_bad ($1 $2: the host waited)" ;; esac
    cc_tries=0
    until [ -s "$CA" ] || [ "$cc_tries" -ge 200 ]; do
      cc_tries=$((cc_tries + 1))
      sleep 0.1
    done
    [ "$(cat "$CASE/compare-status")" -eq "$3" ] && ! grep -q 'for the host' "$OUT" && [ ! -s "$ERR" ] \
      && { [ "$1" = orphan ] || { no_leftover && compare_ends; }; } \
      && [ "$(cat "$CL.compared")" = "$payload" ] \
      && [ "$(cut -f 2-6 "$CA" | tr '\t' '|')" = "claude|$4|$5" ] \
      || compare_bad="$compare_bad ($1 $2 $4)"
    [ "$(cd "$CS" && find . ! -type d)" = ./agent-guard-compare/answers.log ] \
      || compare_bad="$compare_bad ($1 $2: not only the log)"
  }
  compare_case allow slow 0 hook-pre-tool 'Read|0|protected_file'
  compare_case block pass 2 hook-pre-tool 'Read|2|pass'
  compare_case defer pass 0 hook-pre-tool 'Read|0|pass'
  compare_case allow crash 0 hook-post-tool 'Read|0|status 7'
  compare_case allow other 0 hook-pre-tool 'Read|0|unknown'
  compare_case allow loud 0 hook-pre-tool 'Read|0|unreadable'
  compare_case allow hang 0 hook-user-prompt 'Read|0|status 137'
  compare_case orphan pass 137 hook-pre-tool 'Read|-|pass'
  if [ -z "$compare_bad" ]; then
    ok "$shell: the answers of the 4.0 program are logged beside the launcher's and change nothing"
  else
    bad "$shell: the answers of the 4.0 program are logged beside the launcher's and change nothing:$compare_bad"
  fi

  compare_bad=
  for place in linked-log linked-folder open-folder relative fifo; do
    rm -rf "$CS"
    mkdir -p "$CS/agent-guard" "$CS/other"
    chmod 700 "$CS/other"
    cc_state=$CS
    [ "$place" = linked-folder ] || (umask 077; mkdir "$CS/agent-guard-compare")
    case "$place" in
      linked-log) : >"$CS/other/file"; ln -s ../other/file "$CA" ;;
      fifo) mkfifo "$CA" ;;
      linked-folder) ln -s other "$CS/agent-guard-compare" ;;
      open-folder) chmod 777 "$CS/agent-guard-compare" ;;
      relative) cc_state=${CS##*/} ;;
    esac
    (cd "$CASE" && compare_call allow pass hook-pre-tool "$cc_state")
    [ "$(cat "$CASE/compare-status")" -eq 0 ] && compare_ends && [ ! -s "$CA" ] \
      || compare_bad="$compare_bad ($place)"
  done
  rm -rf "$NX/Darwin arm64"
  if [ -z "$compare_bad" ]; then
    ok "$shell: the comparison writes only to its own file in a private folder"
  else
    bad "$shell: the comparison writes only to its own file in a private folder:$compare_bad"
  fi
done

printf 'passed: %s\nfailed: %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
