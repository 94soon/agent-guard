#!/usr/bin/env sh
# The prompt and tool output hooks end by themselves within the host's time
# limit, whichever part of the check is slow, and leave no process and no file
# behind. A check that ends in time answers as the binary alone does. The
# A tool output is masked whole even when it cannot be saved or is very large.
# The launcher under test is the shipped one with its limit moved to the moment
# the slow command has started.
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

# The check and the answer after it end two seconds before the host's limit.
limit_of() { sed -n "s/^  $1) limit='\([0-9]*\) \([0-9]*\)' ;;\$/\1 + \2/p" "$PLUGIN/hooks/launch.sh"; }
leaves_time() {
  limits=$(limit_of "$1")
  [ -n "$limits" ] || return 1
  for manifest in "$PLUGIN/hooks.json" "$PLUGIN/hooks/hooks.json"; do
    host_limit=$(jq -r --arg e "$2" '.hooks[$e][0].hooks[0].timeout' "$manifest")
    [ "$(($limits + 2))" -le "$host_limit" ] || return 1
  done
}
check "the prompt limit is within the host's" leaves_time hook-user-prompt UserPromptSubmit
check "the tool output limit is within the host's" leaves_time hook-post-tool PostToolUse
# A PreToolUse call may take the core's wait and three seconds to end it, then the
# binary's two numbers.
limit_of() { sed -n "s/^core_wait=\([0-9]*\)\$/\1 + 3 + /p; s/^after_core='\([0-9]*\) \([0-9]*\)'\$/\1 + \2/p" "$PLUGIN/hooks/launch.sh" | tr -d '\n'; }
check "the PreToolUse limits are within the host's" leaves_time hook-pre-tool PreToolUse

cp -R "$PLUGIN" "$CASE/plugin"
rm -rf "$CASE/plugin/libexec"
launcher="$CASE/plugin/hooks/launch.sh"
limits() { sed "s/^\(  hook-[a-z-]*) limit='\)[^']*/\1$1/" "$PLUGIN/hooks/launch.sh" >"$launcher"; }
limits 'started 15'
mkdir "$CASE/timer"
cat >"$CASE/timer/sleep" <<EOF
#!/bin/sh
[ "\$1" = started ] || exec $(command -v sleep) "\$@"
n=0
while [ ! -s "\$AGENT_GUARD_TEST_PIDS" ] && [ "\$n" -lt 100 ]; do $(command -v sleep) 0.1; n=\$((n + 1)); done
exec $(command -v sleep) 0.3
EOF
chmod 755 "$CASE/timer/sleep"
PATH="$CASE/timer:$PATH"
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
# Takes 30 seconds the first time only, before the binary reads its input.
mkdir "$CASE/start"
cat >"$CASE/start/mktemp" <<EOF
#!/bin/sh
[ ! -e "$CASE/started" ] || exec $(command -v mktemp) "\$@"
: >"$CASE/started"
exec "$CASE/bin/slow"
EOF
# Checks the first text it is given at once, and takes 30 seconds for the next.
cat >"$CASE/bin/slow-next" <<EOF
#!/bin/sh
case \$1 in version) exec "$MOCK" "\$@" ;; esac
[ ! -e "$CASE/scanned" ] || exec "$CASE/bin/slow" "\$@"
: >"$CASE/scanned"
exec "$MOCK" "\$@"
EOF
# Removes a hook's private directory a second late, once it has answered.
mkdir "$CASE/late-rm"
cat >"$CASE/late-rm/rm" <<EOF
#!/bin/sh
case "\$*" in *"-rf "*agent-guard-run*) $(command -v sleep) 1 ;; esac
exec $(command -v rm) "\$@"
EOF
chmod 755 "$CASE/bin/slow" "$CASE/bin/slow-next" "$CASE/bin/uname" "$CASE/start/mktemp" "$CASE/late-rm/rm"
# Every command on PATH but ps.
mkdir "$CASE/nops"
(
  IFS=:
  for dir in $PATH; do [ ! -d "$dir" ] || ln -s "$dir"/* "$CASE/nops/" 2>/dev/null; done
)
rm -f "$CASE/nops/ps"

SECRET=AGENT_GUARD_TEST_SECRET
post() { # post TOOL_RESPONSE
  jq -nc --argjson r "$1" --arg d "$CASE" '{session_id:"s",hook_event_name:"PostToolUse",tool_name:"Bash",
    tool_input:{command:"ls"},cwd:$d,tool_response:$r}' >"$CASE/in"
}
post_in_repo() { # post_in_repo TOOL TOOL_RESPONSE: a call that wrote a file with a secret
  jq -nc --arg t "$1" --argjson r "$2" --arg d "$CASE/repo" '{session_id:"s",hook_event_name:"PostToolUse",tool_name:$t,
    tool_input:{file_path:($d + "/new.txt"),content:"x"},cwd:$d,tool_response:$r}' >"$CASE/in"
}
prompt() {
  jq -nc --arg p "$1" --arg d "$CASE" '{session_id:"s",hook_event_name:"UserPromptSubmit",cwd:$d,prompt:$p}' >"$CASE/in"
}
hook() { # hook SCANNER HOST SUBCOMMAND [ENV...]
  scanner=$1 host=$2 sub=$3
  shift 3
  : >"$CASE/pids"
  start=$(date +%s)
  env ${scanner:+"AGENT_GUARD_GITLEAKS_BIN=$scanner"} "$@" "$PERSONAL" --run "$shell" "$launcher" \
    "$host" "$sub" "$CASE/plugin" <"$CASE/in" >"$CASE/out" 2>"$CASE/err"
  status=$?
  took=$(($(date +%s) - start))
}
# As hook, with no file able to grow past $blocks, as on a full disk. A block is
# 512 bytes or 1 KiB. The answer goes through a pipe, which has no such limit.
hook_full() {
  : >"$CASE/pids"
  { run_full "$@" 2>&3 | cat >"$CASE/out"; } 3>&1 | cat >"$CASE/err"
  status=$(cat "$CASE/status") took=-
}
hook_full_answer() { # and the answer goes to a file
  run_full "$@" 2>&1 >"$CASE/out" | cat >"$CASE/err"
  status=$(cat "$CASE/status") took=-
}
run_full() { # run_full SCANNER HOST SUBCOMMAND [ENV...]
  scanner=$1 host=$2 sub=$3
  shift 3
  (
    trap '' XFSZ
    ulimit -f "$blocks"
    exec env ${scanner:+"AGENT_GUARD_GITLEAKS_BIN=$scanner"} "$@" "$PERSONAL" --run "$shell" \
      "$launcher" "$host" "$sub" "$CASE/plugin" <"$CASE/in"
  )
  echo "$?" >"$CASE/status"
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
  echo "left: $left" >>"$CASE/err"
  rm -rf "$CASE/tmp"/agent-guard-run*
  return 1
}
RESPONSE='{"stdout":"some plain words","stderr":"","interrupted":false,"isImage":false}'
MASKED='{"stdout":"[REDACTED]","stderr":"","interrupted":false,"isImage":false}'
claude_masked() { # claude_masked [STATUS]
  [ "$status" -eq "${1:-0}" ] && ended_early \
    && [ "$(jq -c .hookSpecificOutput.updatedToolOutput "$CASE/out")" = "$MASKED" ] \
    && grep -q 'masked the whole Bash output because its check did not finish within the hook time limit' "$CASE/err"
}
codex_masked() {
  [ "$status" -eq 0 ] && ended_early && jq -e '.decision == "block"
    and (.reason | contains("did not finish within the hook time limit"))
    and (.hookSpecificOutput.additionalContext | contains("[REDACTED]") and (contains("plain") | not))' "$CASE/out" >/dev/null
}
# The check and the answer after it may take two and six seconds.
answered_large() {
  [ "$status" -eq 0 ] && [ "$took" -le 9 ] && jq -e "$1" "$CASE/out" >/dev/null \
    && grep -q 'its check did not finish within the hook time limit' "$CASE/err"
}
# A Bash call may have changed files, whose check has not run by then.
files_unchecked() { [ "$status" -eq 2 ] && grep -q 'files this tool call may have changed were not fully checked for secrets' "$CASE/err"; }
masked_unchecked() { claude_masked 2 && files_unchecked; }
found_blocked() { [ "$status" -eq 2 ] && ended_early && grep -q 'changed files contain secret-like values' "$CASE/err"; }
file_masked() {
  jq -e '.hookSpecificOutput.updatedToolOutput | .type == "create" and .content == "[REDACTED]"' "$CASE/out" >/dev/null
}
found_masked() { found_blocked && file_masked; }
found_silent() { found_blocked && [ ! -s "$CASE/out" ]; }
write_masked() { ended_early && files_unchecked && file_masked; }
write_silent() { ended_early && files_unchecked && [ ! -s "$CASE/out" ]; }
write_passed() {
  [ "$status" -eq 0 ] && file_masked \
    && grep -q 'not fully checked for secrets.*continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' "$CASE/err"
}
one_answer() { [ "$status" -eq 2 ] && [ "$(jq -s length "$CASE/out")" = 1 ]; }
mcp_masked() {
  ended_early && files_unchecked \
    && [ "$(jq -c .hookSpecificOutput.updatedToolOutput "$CASE/out")" = '[{"type":"text","text":"[REDACTED]"}]' ]
}
masked_unsaved() {
  files_unchecked && jq -e '.hookSpecificOutput.updatedToolOutput
    | .stdout == "[REDACTED]" and .interrupted == false and .isImage == false' "$CASE/out" >/dev/null
}
masked_unread() {
  masked_unsaved && grep -q 'masked the whole Bash output because the hook input could not be read, so no secret was necessarily found' "$CASE/err"
}
unread_blocked() {
  [ "$status" -eq 2 ] && grep -q 'the hook input could not be .*locking because' "$CASE/err"
}
# Hooks whose input cannot be read give the answer of a failed check; $1 names
# what answers.
unread_inputs() {
  for how in signal error; do
    post "$RESPONSE"
    hook '' claude hook-post-tool PATH="$CASE/unread-$how:$CASE/bin:$PATH"
    check "$shell: $1: a tool output of an input that could not be read ($how) is masked whole" masked_unread
    prompt 'some plain words'
    hook '' claude hook-user-prompt PATH="$CASE/unread-$how:$CASE/bin:$PATH"
    check "$shell: $1: a prompt that could not be read ($how) is blocked" unread_blocked
    jq -nc --arg d "$CASE" '{hook_event_name:"PreToolUse",tool_name:"Bash",tool_input:{command:"ls"},cwd:$d}' >"$CASE/in"
    hook '' claude hook-pre-tool PATH="$CASE/unread-$how:$CASE/bin:$PATH"
    check "$shell: $1: a tool call that could not be read ($how) is blocked" unread_blocked
  done
  : >"$CASE/in"
  hook '' claude hook-pre-tool PATH="$CASE/scan:$CASE/bin:$PATH"
  check "$shell: $1: control: an empty input passes" sh -c '[ "$1" -eq 0 ] && [ ! -s "$2" ]' _ "$status" "$CASE/out"
}
# The original output is gone, and the shape is the tool's own.
masked_part() { masked_unread && ! grep -q 'plain words' "$CASE/out"; }
blocked_part() {
  [ "$status" -eq 2 ] && grep -q 'the hook input could not be read' "$CASE/err" && ! grep -q 'plain words' "$CASE/out"
}
direct() { # direct HOST [ENV...]: the hook without the launcher
  host=$1
  shift
  env AGENT_GUARD_HOOK_HOST="$host" "$@" "$PERSONAL" --run "$shell" "$CASE/plugin/bin/agent-guard" \
    hook-post-tool <"$CASE/in" >"$CASE/out" 2>"$CASE/err"
  status=$?
}
# A tool output whose input was read only in part; $1 names what answers.
part_inputs() {
  post '{"stdout":"some plain words","stderr":"","interrupted":false,"isImage":false}'
  for how in signal error; do
    hook '' claude hook-post-tool PATH="$CASE/part-$how:$CASE/bin:$PATH"
    check "$shell: $1: a Claude tool output read in part ($how) is masked whole" masked_part
    hook '' codex hook-post-tool PATH="$CASE/part-$how:$CASE/bin:$PATH"
    check "$shell: $1: a Codex tool output read in part ($how) is blocked" blocked_part
  done
}
masked_failed() {
  masked_unsaved && grep -q 'masked the whole Bash output because its native check ended without an answer, so no secret was necessarily found' "$CASE/err"
}
whole_answer() {
  [ "$status" -eq 2 ] && jq -e '.hookSpecificOutput.updatedToolOutput.lines
    | length == 1500 and all(. == "[REDACTED]")' "$CASE/out" >/dev/null
}
unwritten() { [ "$status" -eq 2 ] && grep -q 'blocking because' "$CASE/err"; }
prompt_blocked() {
  [ "$status" -eq 2 ] && ended_early && [ ! -s "$CASE/out" ] \
    && grep -q 'the check did not finish within [a-z]* seconds; blocking because' "$CASE/err"
}
output_blocked() {
  [ "$status" -eq 2 ] && ended_early && [ ! -s "$CASE/out" ] \
    && grep -q 'did not finish within [a-z]* seconds; the tool output was not checked and could not be withheld; blocking' "$CASE/err"
}
same_as_binary() {
  env AGENT_GUARD_GITLEAKS_BIN="$MOCK" AGENT_GUARD_HOOK_HOST="$host" \
    "$PERSONAL" --run "$CASE/plugin/bin/agent-guard" "$sub" <"$CASE/in" >"$CASE/out2" 2>"$CASE/err2"
  [ "$status" -eq "$?" ] && cmp -s "$CASE/out" "$CASE/out2" && cmp -s "$CASE/err" "$CASE/err2"
}

# 6 KB, and 19 KB once it is masked whole.
LONG=$(jq -nc '{stdout:"a",stderr:"",interrupted:false,isImage:false,lines:[range(1500) | "a"]}')

# sh, and the other of dash and bash.
if [ -n "$(sh -c 'echo "${BASH_VERSION:-}"')" ]; then other=dash; else other=bash; fi
command -v "$other" >/dev/null 2>&1 || other=
# The reader of the hook input: cat with no argument, or tee.
for how in signal error; do
  mkdir "$CASE/unread-$how"
  [ "$how" = signal ] && ends='kill -SEGV "$$"' || ends='exit 1'
  printf '#!/bin/sh\n[ "$#" -ne 0 ] || %s\nexec %s "$@"\n' "$ends" "$(command -v cat)" >"$CASE/unread-$how/cat"
  printf '#!/bin/sh\n%s\n' "$ends" >"$CASE/unread-$how/tee"
  chmod 755 "$CASE/unread-$how/cat" "$CASE/unread-$how/tee"
done
# cat that gives a part of the input and takes the rest, and tee that takes all
# of it and gives nothing.
for how in signal error; do
  mkdir "$CASE/part-$how"
  [ "$how" = signal ] && ends='kill -SEGV "$$"' || ends='exit 1'
  printf '#!/bin/sh\n[ "$#" -eq 0 ] || exec %s "$@"\nin=$(%s)\nprintf %%.180s "$in"\n%s\n' \
    "$(command -v cat)" "$(command -v cat)" "$ends" >"$CASE/part-$how/cat"
  chmod 755 "$CASE/part-$how/cat"
done
# A scanner on PATH: one named in the settings would leave the core out.
mkdir "$CASE/scan"
cp "$MOCK" "$CASE/scan/gitleaks"
mkdir "$CASE/lost"
printf '#!/bin/sh\ncat >/dev/null\nexit 1\n' >"$CASE/lost/tee"
# As jq 1.6, which gives status 0 for an empty input.
cat >"$CASE/lost/jq" <<EOF
#!/bin/sh
if [ "\$*" = '-e type == "object"' ]; then
  in=\$(cat)
  [ -n "\$in" ] || exit 0
  printf '%s' "\$in" | $(command -v jq) "\$@"
  exit
fi
exec $(command -v jq) "\$@"
EOF
chmod 755 "$CASE/lost/tee" "$CASE/lost/jq"
for shell in sh $other; do
  unread_inputs 'without a native core'
  part_inputs 'without a native core'
  for how in signal error; do
    direct claude PATH="$CASE/part-$how:$CASE/bin:$PATH"
    check "$shell: the hook alone: a Claude tool output read in part ($how) is masked whole" masked_part
    direct codex PATH="$CASE/part-$how:$CASE/bin:$PATH"
    check "$shell: the hook alone: a Codex tool output read in part ($how) is blocked" blocked_part
  done
  printf '{"tool_name":"Bash"' >"$CASE/in"
  hook '' claude hook-post-tool PATH="$CASE/bin:$PATH"
  check "$shell: control: a malformed input that was read is refused as one" \
    sh -c '[ "$1" -eq 2 ] && grep -q "hook input was not a JSON object" "$2"' _ "$status" "$CASE/err"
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
  check "$shell: a slow native core ends in a whole mask and a block" masked_unchecked
  check "$shell: and leaves nothing behind" nothing_left
  printf '#!/bin/sh\nkill -SEGV "$$"\n' >"$CASE/plugin/libexec/agent-guard-hook"
  (cd "$CASE/plugin/libexec" && { sha256sum agent-guard-hook || shasum -a 256 agent-guard-hook; } 2>/dev/null >agent-guard-hook.sha256)
  hook '' claude hook-post-tool PATH="$CASE/bin:$PATH"
  check "$shell: a native core that crashes ends in a whole mask and a block" masked_failed
  check "$shell: and leaves nothing behind" nothing_left
  unread_inputs 'with a native core'
  printf '#!/bin/sh\nexit 3\n' >"$CASE/plugin/libexec/agent-guard-hook"
  (cd "$CASE/plugin/libexec" && { sha256sum agent-guard-hook || shasum -a 256 agent-guard-hook; } 2>/dev/null >agent-guard-hook.sha256)
  part_inputs 'after the native core left the call'
  hook '' claude hook-post-tool PATH="$CASE/lost:$CASE/bin:$PATH"
  check "$shell: a tool output that was read and not saved is replaced and blocked" \
    sh -c '[ "$1" -eq 2 ] && [ "$(jq -r .hookSpecificOutput.updatedToolOutput "$2")" = "[REDACTED]" ]' _ "$status" "$CASE/out"
  post "$LONG"
  blocks=2
  hook_full '' claude hook-post-tool PATH="$CASE/bin:$PATH"
  check "$shell: a tool output that cannot be saved for the native core is masked whole" masked_unsaved
  check "$shell: and leaves nothing behind" nothing_left
  rm -rf "$CASE/plugin/libexec"

  # Without a scanner the output is withheld at once, with status 2.
  blocks=16
  hook_full "$CASE/none" claude hook-post-tool
  check "$shell: an answer longer than any file can be is whole" whole_answer
  hook_full_answer "$CASE/bin/slow" claude hook-post-tool
  check "$shell: an answer that cannot be written ends in a block" unwritten
  post "$RESPONSE"
  for host in claude codex; do
    hook "$CASE/bin/slow" "$host" hook-post-tool TMPDIR="$CASE/none"
    check "$shell: a slow scan of a $host tool output without a temporary directory ends in a whole mask" "${host}_masked"
  done
  hook "$CASE/bin/slow" claude hook-post-tool PATH="$CASE/nops"
  check "$shell: a slow scan without ps ends in a whole mask" claude_masked
  check "$shell: and leaves nothing behind" nothing_left
  rm -f "$CASE/started"
  hook "$MOCK" claude hook-post-tool PATH="$CASE/start:$PATH"
  check "$shell: a check that is slow to start ends in a whole mask and a block" masked_unchecked
  check "$shell: and leaves nothing behind" nothing_left

  mv "$CASE/plugin/bin/agent-guard" "$CASE/agent-guard"
  { sed -n '1,/^AG_LIB_FILES=/p' "$CASE/agent-guard"; echo '[ "${2:-}" != late ] || exit 9'; sed 1d "$CASE/bin/slow"; } \
    >"$CASE/plugin/bin/agent-guard"
  chmod 755 "$CASE/plugin/bin/agent-guard"
  hook "$MOCK" claude hook-post-tool
  check "$shell: a binary that cannot mask the output either ends in a block" output_blocked
  check "$shell: and leaves nothing behind" nothing_left
  mv "$CASE/agent-guard" "$CASE/plugin/bin/agent-guard"
done

# The check of the files a tool wrote decides the status at the limit too.
shell=sh
git init -q "$CASE/repo"
printf 'key %s here\n' "$SECRET" >"$CASE/repo/new.txt"
CREATED='{"type":"create","filePath":"new.txt","content":"x","structuredPatch":[],"originalFile":null}'
post_in_repo Write "$CREATED"
for answer in masked silent; do
  if [ "$answer" = masked ]; then redact=mask; else redact=off; fi
  rm -f "$CASE/scanned"
  hook "$CASE/bin/slow-next" claude hook-post-tool AGENT_GUARD_OUTPUT_REDACT="$redact"
  check "a secret found in a written file blocks at the limit, output masking $redact" "found_$answer"
  check "and leaves nothing behind" nothing_left
  hook "$CASE/bin/slow" claude hook-post-tool AGENT_GUARD_OUTPUT_REDACT="$redact"
  check "a written file not checked by the limit blocks, output masking $redact" "write_$answer"
  check "and leaves nothing behind" nothing_left
done
rm -f "$CASE/scanned"
hook "$CASE/bin/slow-next" codex hook-post-tool
check "codex: a secret found in a written file blocks at the limit" found_silent
hook "$CASE/bin/slow" codex hook-post-tool
check "codex: a written file not checked by the limit blocks" write_silent
env AGENT_GUARD_HOOK_HOST=claude AGENT_GUARD_INFRA_FAILURE_MODE=open "$PERSONAL" --run \
  "$CASE/plugin/bin/agent-guard" hook-post-tool late <"$CASE/in" >"$CASE/out" 2>"$CASE/err"
status=$?
check "a written file not checked by the limit follows the open policy" write_passed

# With a policy pack the limit holds under the open policy too: a secret that
# one part of the check found blocks while a later part is still running, and a
# check that is only slow warns.
packs="$HOME/.config/agent-guard/policies"
mkdir -p "$packs"
chmod 700 "$HOME" "$HOME/.config" "$HOME/.config/agent-guard" "$packs"
printf '%s\n' '{"id":"t","version":1,"rules":[{"id":"w","events":["PreToolUse"],"when":{"tool_name":"^WebFetch$"},"effect":"warn","message":"w"}]}' \
  >"$packs/t.json"
chmod 600 "$packs/t.json"
git init -q "$CASE/parts"
mkdir "$CASE/files"
for dir in parts files; do
  printf 'key %s here\n' "$SECRET" >"$CASE/$dir/a.txt"
  echo plain >"$CASE/$dir/b.txt"
done
git -C "$CASE/parts" add a.txt
open_warned() {
  [ "$status" -eq 0 ] && ended_early \
    && grep -q 'not fully checked for secrets.*continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open' "$CASE/err"
}
found_answered() { if [ "$host" = claude ]; then found_blocked && [ -s "$CASE/out" ]; else found_silent; fi; }
for host in claude codex; do
  jq -nc --argjson r "$RESPONSE" --arg d "$CASE/parts" '{session_id:"s",hook_event_name:"PostToolUse",tool_name:"Bash",
    tool_input:{command:"ls"},cwd:$d,tool_response:$r}' >"$CASE/in"
  rm -f "$CASE/scanned"
  hook "$CASE/bin/slow-next" "$host" hook-post-tool AGENT_GUARD_INFRA_FAILURE_MODE=open
  check "$host: a secret in tracked changes blocks under open while untracked files are scanned" found_answered
  check "and leaves nothing behind" nothing_left
  # The open policy warns once per session, so this call has its own record.
  hook "$CASE/bin/slow" "$host" hook-post-tool AGENT_GUARD_INFRA_FAILURE_MODE=open AGENT_GUARD_WARNING_DIR="$CASE/warn-$host"
  check "$host: a check of changed files that is only slow warns under open" open_warned
  check "and leaves nothing behind" nothing_left
  jq -nc --arg d "$CASE/files" '{session_id:"s",hook_event_name:"PostToolUse",tool_name:"apply_patch",cwd:$d,
    tool_input:{command:"*** Begin Patch\n*** Add File: a.txt\n+x\n*** Add File: b.txt\n+x\n*** End Patch\n"},
    tool_response:"done"}' >"$CASE/in"
  rm -f "$CASE/scanned"
  hook "$CASE/bin/slow-next" "$host" hook-post-tool AGENT_GUARD_INFRA_FAILURE_MODE=open
  check "$host: a secret in one written file blocks under open while the next is scanned" found_answered
  check "and leaves nothing behind" nothing_left
done
rm -f "$packs/t.json"

# A stop that comes after the answer adds no second one.
post "$RESPONSE"
: >"$CASE/pids"
: >"$CASE/out"
env AGENT_GUARD_GITLEAKS_BIN="$CASE/bin/slow" PATH="$CASE/late-rm:$PATH" "$PERSONAL" --run sh "$launcher" \
  claude hook-post-tool "$CASE/plugin" <"$CASE/in" >"$CASE/out" 2>"$CASE/err" &
pid=$!
tries=0
while [ ! -s "$CASE/out" ] && [ "$tries" -lt 150 ]; do sleep 0.1; tries=$((tries + 1)); done
kill -TERM "$pid"
wait "$pid"
status=$? took=-
check "a stop after the answer at the limit adds no second answer" one_answer
check "and leaves nothing behind" nothing_left

# Over 1 MiB the answer has the shape of the tool.
post_in_repo mcp__files__write '[]'
jq -c '.tool_response = [range(20) | {type:"text",text:("x" * 65536)}]' "$CASE/in" >"$CASE/in2"
mv "$CASE/in2" "$CASE/in"
hook "$CASE/bin/slow" claude hook-post-tool
check "a large MCP output keeps the shape of a block list at the limit" mcp_masked
check "and leaves nothing behind" nothing_left

# The host can still write its input to the end after the limit.
limits '1 6'
post "$RESPONSE"
mkfifo "$CASE/fifo"
(
  trap '' PIPE
  { cat "$CASE/in" && sleep 3 && head -c 300000 /dev/zero; } >"$CASE/fifo" 2>/dev/null
  echo "$?" >"$CASE/written"
) &
"$PERSONAL" --run sh "$launcher" claude hook-post-tool "$CASE/plugin" <"$CASE/fifo" >"$CASE/out" 2>"$CASE/err"
status=$? took=-
wait
check "input written after the limit is read" [ "$(cat "$CASE/written")" = 0 ]

# The answer at the limit takes no longer for a large output.
limits '2 6'
head -c 50331648 /dev/zero | tr '\0' 'x' | jq -Rc --arg d "$CASE" '{session_id:"s",hook_event_name:"PostToolUse",
  tool_name:"Read",tool_input:{file_path:"x"},cwd:$d,tool_response:{type:"text",file:{content:.}}}' >"$CASE/in"
hook "$MOCK" claude hook-post-tool
check "a large Claude tool output is answered in time" answered_large \
  '.hookSpecificOutput.updatedToolOutput | .type == "text" and .file.content == "[REDACTED]"'
hook "$MOCK" codex hook-post-tool
check "a large Codex tool output is answered in time" answered_large \
  '.decision == "block" and (.hookSpecificOutput.additionalContext | contains("[REDACTED]") and (contains("xxxx") | not))'
check "and leaves nothing behind" nothing_left

# In time, with the shipped limits: the launcher adds nothing to the binary's
# own answer.
launcher="$PLUGIN/hooks/launch.sh"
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
