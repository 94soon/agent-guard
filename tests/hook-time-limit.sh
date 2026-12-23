#!/usr/bin/env sh
# The prompt and tool output hooks end by themselves within the host's time
# limit, whichever part of the check is slow, and leave no process and no file
# behind. A check that ends in time answers as the binary alone does. The
# launcher under test is the shipped one with its limits cut to one second.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
PLUGIN="$ROOT/plugins/agent-guard"
CASE=$(mktemp -d /tmp/aghl.XXXXXX) || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'rm -rf "$CASE"' 0
trap 'exit 1' HUP INT TERM
mkdir "$CASE/home" "$CASE/tmp" "$CASE/bin"
export HOME="$CASE/home" TMPDIR="$CASE/tmp" XDG_STATE_HOME="$CASE/state" AG_TEST_HOME_ROOT="$CASE"
export AGENT_GUARD_RELEASE_CHECK=off AGENT_GUARD_LOG_MODE=off AGENT_GUARD_TEST_PIDS="$CASE/pids"
unset AGENT_GUARD_INFRA_FAILURE_MODE AGENT_GUARD_OUTPUT_REDACT AGENT_GUARD_PII_HOOK_MODE AGENT_GUARD_HOOK_HOST \
  AGENT_GUARD_NATIVE_HOOKS AGENT_GUARD_HOOK_TIMING
PERSONAL="$ROOT/tests/helpers/agent-guard-personal"
MOCK="$ROOT/tests/fixtures/mock-gitleaks"
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() {
  fail=$((fail + 1))
  printf 'not ok - %s (status %s, %s s)\n' "$1" "$status" "$took"
  sed 's/^/  stdout: /' "$CASE/out"
  sed 's/^/  stderr: /' "$CASE/err"
}
check() { # check LABEL COMMAND...
  label=$1
  shift
  if "$@"; then ok "$label"; else bad "$label"; fi
}
status=- took=-
: >"$CASE/out"
: >"$CASE/err"

# Each shipped limit leaves the answer at least three seconds of the host's.
limit_of() { sed -n "s/^  $1) limit=\([0-9]*\) ;;\$/\1/p" "$PLUGIN/hooks/launch.sh"; }
leaves_time() {
  for manifest in "$PLUGIN/hooks.json" "$PLUGIN/hooks/hooks.json"; do
    host_limit=$(jq -r --arg e "$2" '.hooks[$e][0].hooks[0].timeout' "$manifest")
    [ "$(($(limit_of "$1") + 3))" -le "$host_limit" ] || return 1
  done
}
check "the prompt limit is within the host's" leaves_time hook-user-prompt UserPromptSubmit
check "the tool output limit is within the host's" leaves_time hook-post-tool PostToolUse

cp -R "$PLUGIN" "$CASE/plugin"
rm -rf "$CASE/plugin/libexec"
sed 's/^\(  hook-[a-z-]*) limit=\)[0-9]* ;;$/\11 ;;/' "$PLUGIN/hooks/launch.sh" >"$CASE/plugin/hooks/launch.sh"
# A scanner, and a native core, that take 30 seconds.
cat >"$CASE/bin/slow" <<EOF
#!/bin/sh
case \$1 in version) exec "$MOCK" "\$@" ;; esac
echo "\$\$" >>"\$AGENT_GUARD_TEST_PIDS"
sleep 30 &
echo "\$!" >>"\$AGENT_GUARD_TEST_PIDS"
wait
exit 3
EOF
cat >"$CASE/bin/uname" <<'EOF'
#!/bin/sh
echo Darwin arm64
EOF
chmod 755 "$CASE/bin/slow" "$CASE/bin/uname"

SECRET=AGENT_GUARD_TEST_SECRET
post() { # post TOOL_RESPONSE
  jq -nc --argjson r "$1" --arg d "$CASE" '{session_id:"s",hook_event_name:"PostToolUse",tool_name:"Bash",
    tool_input:{command:"ls"},cwd:$d,tool_response:$r}' >"$CASE/in"
}
prompt() {
  jq -nc --arg p "$1" --arg d "$CASE" '{session_id:"s",hook_event_name:"UserPromptSubmit",cwd:$d,prompt:$p}' >"$CASE/in"
}
hook() { # hook SCANNER HOST SUBCOMMAND [ENV...]
  scanner=$1 host=$2 sub=$3
  shift 3
  : >"$CASE/pids"
  start=$(date +%s)
  env ${scanner:+"AGENT_GUARD_GITLEAKS_BIN=$scanner"} "$@" "$PERSONAL" --run "$shell" "$CASE/plugin/hooks/launch.sh" \
    "$host" "$sub" "$CASE/plugin" <"$CASE/in" >"$CASE/out" 2>"$CASE/err"
  status=$?
  took=$(($(date +%s) - start))
}
ended_early() { [ -s "$CASE/pids" ] && [ "$took" -lt 15 ]; }
nothing_left() {
  tries=0
  while [ "$tries" -lt 20 ]; do
    left=$(ls -A "$CASE/tmp" | grep '^agent-guard-run')
    while read -r pid; do
      ! kill -0 "$pid" 2>/dev/null || left="$left $pid"
    done <"$CASE/pids"
    [ -n "$left" ] || return 0
    tries=$((tries + 1))
    sleep 0.1
  done
  return 1
}
RESPONSE='{"stdout":"some plain words","stderr":"","interrupted":false,"isImage":false}'
MASKED='{"stdout":"[REDACTED]","stderr":"","interrupted":false,"isImage":false}'
claude_masked() {
  [ "$status" -eq 0 ] && ended_early \
    && [ "$(jq -c .hookSpecificOutput.updatedToolOutput "$CASE/out")" = "$MASKED" ] \
    && grep -q 'masked the whole Bash output because its check did not finish within the hook time limit' "$CASE/err"
}
codex_masked() {
  [ "$status" -eq 0 ] && ended_early && jq -e '.decision == "block"
    and (.reason | contains("did not finish within the hook time limit"))
    and (.hookSpecificOutput.additionalContext | contains("[REDACTED]") and (contains("plain") | not))' "$CASE/out" >/dev/null
}
prompt_blocked() {
  [ "$status" -eq 2 ] && ended_early && [ ! -s "$CASE/out" ] \
    && grep -q 'the check did not finish within 1 seconds; blocking because' "$CASE/err"
}
output_blocked() {
  [ "$status" -eq 2 ] && ended_early && [ ! -s "$CASE/out" ] \
    && grep -q 'did not finish within 1 seconds; the tool output was not checked and could not be withheld; blocking' "$CASE/err"
}
same_as_binary() {
  env AGENT_GUARD_GITLEAKS_BIN="$MOCK" AGENT_GUARD_HOOK_HOST="$host" \
    "$PERSONAL" --run "$CASE/plugin/bin/agent-guard" "$sub" <"$CASE/in" >"$CASE/out2" 2>"$CASE/err2"
  [ "$status" -eq "$?" ] && cmp -s "$CASE/out" "$CASE/out2" && cmp -s "$CASE/err" "$CASE/err2"
}

shells=sh
for name in dash bash; do command -v "$name" >/dev/null 2>&1 && shells="$shells $name"; done
for shell in $shells; do
  post "$RESPONSE"
  hook "$CASE/bin/slow" claude hook-post-tool
  check "$shell: a slow scan of a Claude tool output ends in a whole mask" claude_masked
  check "$shell: and leaves nothing behind" nothing_left
  hook "$CASE/bin/slow" codex hook-post-tool
  check "$shell: a slow scan of a Codex tool output ends in a whole mask" codex_masked
  check "$shell: and leaves nothing behind" nothing_left
  prompt 'some plain words'
  for host in claude codex; do
    hook "$CASE/bin/slow" "$host" hook-user-prompt
    check "$shell: a slow scan of a $host prompt ends in a block" prompt_blocked
    check "$shell: and leaves nothing behind" nothing_left
  done

  mkdir "$CASE/plugin/libexec"
  cp "$CASE/bin/slow" "$CASE/plugin/libexec/agent-guard-hook"
  (cd "$CASE/plugin/libexec" && { sha256sum agent-guard-hook || shasum -a 256 agent-guard-hook; } 2>/dev/null >agent-guard-hook.sha256)
  post "$RESPONSE"
  # A personal settings file, as the scanner's would be, leaves the core out.
  hook '' claude hook-post-tool PATH="$CASE/bin:$PATH"
  check "$shell: a slow native core ends in a whole mask" claude_masked
  check "$shell: and leaves nothing behind" nothing_left
  rm -rf "$CASE/plugin/libexec"

  mv "$CASE/plugin/bin/agent-guard" "$CASE/agent-guard"
  { sed -n '1,/^AG_LIB_FILES=/p' "$CASE/agent-guard"; echo '[ "${2:-}" != late ] || exit 9'; sed 1d "$CASE/bin/slow"; } \
    >"$CASE/plugin/bin/agent-guard"
  chmod 755 "$CASE/plugin/bin/agent-guard"
  hook "$MOCK" claude hook-post-tool
  check "$shell: a binary that cannot mask the output either ends in a block" output_blocked
  check "$shell: and leaves nothing behind" nothing_left
  mv "$CASE/agent-guard" "$CASE/plugin/bin/agent-guard"
done

# In time: the launcher adds nothing to the binary's own answer.
shell=sh
for host in claude codex; do
  for text in 'some plain words' "key $SECRET here"; do
    post "$(jq -nc --arg t "$text" '{stdout:$t,stderr:"",interrupted:false,isImage:false}')"
    hook "$MOCK" "$host" hook-post-tool
    check "$host: a tool output checked in time is answered as the binary answers it: $text" same_as_binary
    check "$host: and leaves nothing behind" nothing_left
    prompt "$text"
    hook "$MOCK" "$host" hook-user-prompt
    check "$host: a prompt checked in time is answered as the binary answers it: $text" same_as_binary
  done
done

printf '# pass=%s fail=%s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
