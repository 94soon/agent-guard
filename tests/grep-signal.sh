#!/bin/sh
# An awk, sed, grep or jq that fails never turns a block into a pass, whether it
# dies by a signal (macOS /usr/bin/grep can die by SIGSEGV on some patterns and
# texts) or ends with status 2, as on an error of its own. Stubs on PATH fail
# whenever they get one chosen set of arguments, so the check that runs again
# meets the same failure. For each command below, blocked with tools that
# work, every set of arguments the check gives them is tried in turn, and the
# command must stay blocked. Where only the grep that finds the place of the
# match fails, the reason stays and the place is left out. A Grep over a folder
# is blocked or leaves the protected files out whichever of its tools fails.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-grep-signal.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' 0 HUP INT TERM

export AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks" AG_TEST_HOME_ROOT="$CASE"
export AG_TEST_CLI="${AGENT_GUARD_TEST_BINARY:-$ROOT/plugins/agent-guard/bin/agent-guard}"
unset AGENT_GUARD_INFRA_FAILURE_MODE AGENT_GUARD_SESSION_ROLE AGENT_GUARD_DENY_READ_MODE \
  AGENT_GUARD_TRACKED_FILE_EXCEPTION AGENT_GUARD_HOOK_HOST COMPOSE_PROJECT_NAME AI_AGENT
mkdir "$CASE/bin" "$CASE/repo"
git -C "$CASE/repo" init -q
# Each entry is one more grep a call: two stand for the list.
printf '%s\n' '*.p8' '.env*' >"$CASE/deny-read-paths"
export AGENT_GUARD_DENY_READ_PATHS="$CASE/deny-read-paths"
# The folders of the searches: one holds protected files, one is protected in
# another letter case.
printf '%s\n' '*.p8' 'held' '.aws/credentials' >"$CASE/deny-search"
mkdir -p "$CASE/repo/look/.aws" "$CASE/repo/look/HELD"
: >"$CASE/repo/look/.aws/credentials"
: >"$CASE/repo/look/a.p8"
: >"$CASE/repo/look/HELD/notes"

# The tool and its arguments, less the paths of private files, name a call; of
# a text over several lines, the length and the first line stand for it. Each
# is logged in the directory W, and the one in W/dies fails as W/how says.
for tool in awk sed grep jq tr find git; do
  cat >"$CASE/bin/$tool" <<EOF
#!/bin/sh
key=
for arg do case \$arg in /*) ;; *) key="\$key \$arg" ;; esac; done
key="$tool \${#key}\${key%%
*} "
printf '%s\n' "\$key" >>"\$W/calls"
dies=
IFS= read -r dies <"\$W/dies"
if [ "\$key" = "\$dies" ]; then
  case "\$key" in grep*' -o '*) echo place ;; *) echo other ;; esac >>"\$W/died"
  read -r how <"\$W/how"
  [ "\$how" = signal ] || exit 2
  kill -SEGV \$\$
fi
exec $(command -v "$tool") "\$@"
EOF
  chmod 755 "$CASE/bin/$tool"
done

# hook TOOL_INPUT_JSON TOOL [ENV...]: one call with the tool in $W/dies failing.
# A pad in the input stands for that many characters: past 262144 the hook
# reads each field with a jq of its own.
hook() {
  h_input=$1 h_tool=$2
  shift 2
  : >"$W/calls"
  : >"$W/died"
  jq -nc --argjson i "$h_input" --arg t "$h_tool" --arg d "$CASE/repo" \
    '{hook_event_name:"PreToolUse",tool_name:$t,cwd:$d,
      tool_input:($i | if type == "object" and .pad then .pad |= "x" * . else . end)}' \
    | env HOME="$W/home" XDG_STATE_HOME="$W/state" PATH="$CASE/bin:$PATH" "$@" \
      "$ROOT/tests/helpers/agent-guard-personal" hook-pre-tool >"$W/out" 2>"$W/err"
}
place=' at words* [0-9, ]* of the command (counted over the full command text; operators such as && and ; count as words)'
unread='; no word number: the search for its place in the command failed'
said() { grep '^agent-guard: ' "$W/err" | sed "s/$place//; s/$unread//"; }

# blocks LABEL TOOL_INPUT_JSON [TOOL [ENV...]]: prints one result line.
blocks() {
  b_label=$1 b_input=$2 b_tool=${3:-Bash}
  shift "$(($# < 3 ? $# : 3))"
  echo >"$W/dies"
  echo signal >"$W/how"
  hook "$b_input" "$b_tool" "$@"
  b_status=$?
  grep -E '^(awk|sed|grep|jq) ' "$W/calls" | sort -u >"$W/keys"
  said >"$W/reason"
  if [ "$b_status" -ne 2 ] || [ ! -s "$W/keys" ]; then
    echo "not ok - $b_label: blocked with tools that work (status $b_status)"
    return
  fi
  b_open= b_tried=0
  while IFS= read -r b_key; do
    printf '%s\n' "$b_key" >"$W/dies"
    for b_how in signal status-2; do
      echo "$b_how" >"$W/how"
      hook "$b_input" "$b_tool" "$@"
      b_status=$?
      b_tried=$((b_tried + 1))
      [ -s "$W/died" ] || b_open="$b_open [$b_key]:$b_how:not-reached"
      [ "$b_status" -eq 2 ] || b_open="$b_open [$b_key]:$b_how:$b_status"
      if ! grep -qv place "$W/died" && [ "$(said)" != "$(cat "$W/reason")" ]; then
        b_open="$b_open [$b_key]:$b_how:reason"
      fi
    done
  done <"$W/keys"
  if [ -z "$b_open" ]; then
    echo "ok - $b_label: blocked in each of $b_tried failures of an awk, sed, grep or jq"
  else
    echo "not ok - $b_label: a failed tool changed the block ([call]:failure:status):$(printf '%s' "$b_open" | cut -c1-400)"
  fi
}
# left_out NAME...: the last call was blocked, or its search leaves each out;
# with no name it has to be blocked.
left_out() {
  [ "$h_status" -ne 2 ] || return 0
  [ "$h_status" -eq 0 ] && [ "$#" -gt 0 ] || return 1
  for l_name do
    jq -e --arg n "!$l_name" '.hookSpecificOutput.updatedInput.glob
      | split(" ") | index($n) or index("!*.[pP]8")' "$W/out" >/dev/null 2>&1 || return 1
  done
}
# searches LABEL PATH STATUS NAME...: a Grep over the folder PATH, which ends
# with STATUS when every tool works.
searches() {
  s_label=$1 s_input=$(jq -nc --arg p "$2" '{pattern:"x",path:$p}') s_want=$3
  shift 3
  echo >"$W/dies"
  echo signal >"$W/how"
  hook "$s_input" Grep AGENT_GUARD_DENY_READ_PATHS="$CASE/deny-search"
  h_status=$?
  sort -u "$W/calls" >"$W/keys"
  if [ "$h_status" -ne "$s_want" ] || ! left_out "$@"; then
    echo "not ok - $s_label: with tools that work (status $h_status)"
    return
  fi
  s_open= s_tried=0
  while IFS= read -r s_key; do
    printf '%s\n' "$s_key" >"$W/dies"
    for s_how in signal status-2; do
      echo "$s_how" >"$W/how"
      hook "$s_input" Grep AGENT_GUARD_DENY_READ_PATHS="$CASE/deny-search"
      h_status=$?
      s_tried=$((s_tried + 1))
      [ -s "$W/died" ] || s_open="$s_open [$s_key]:$s_how:not-reached"
      left_out "$@" || s_open="$s_open [$s_key]:$s_how:$h_status"
    done
  done <"$W/keys"
  if [ -z "$s_open" ]; then
    echo "ok - $s_label: in each of $s_tried failures of a tool"
  else
    echo "not ok - $s_label: a failed tool let the search through ([call]:failure:status):$(printf '%s' "$s_open" | cut -c1-400)"
  fi
}
command_input() { jq -nc --arg c "$1" '{command:$c}'; }
# Runs "$@" in the background with a directory of its own, four at a time.
jobs=0
start() {
  jobs=$((jobs + 1))
  mkdir -p "$CASE/$jobs/home"
  (W=$CASE/$jobs; export W; "$@" >"$W/result") &
  [ "$((jobs % 4))" -ne 0 ] || wait
}

# Without a place, the report says which of the two it was: a match that is not
# in the command as written, or a search for it that failed.
report() { # report LABEL TEXT COMMAND [DYING_GREP]
  echo "${4-}" >"$W/dies"
  echo signal >"$W/how"
  hook "$(command_input "$3")" Bash
  got=$(sed -n "s/^agent-guard: matched deny-read-paths entry '[^']*'//p" "$W/err")
  case $got in "$2"*) echo "ok - $1" ;; *) echo "not ok - $1: $got" ;; esac
}
# A tool_input that is no object and holds none: with Bash it has no command to
# check, with Grep the folder to search is not known.
shapes() {
  : >"$W/dies"
  for s_case in Bash:0 Grep:2; do
    s_tool=${s_case%:*} s_other=
    for s_input in 7 '["ls"]' '"ls -la"' true; do
      hook "$s_input" "$s_tool"
      s_status=$?
      [ "$s_status" -eq "${s_case#*:}" ] || s_other="$s_other $s_input:$s_status"
    done
    if [ -z "$s_other" ]; then
      echo "ok - $s_tool: a tool_input of another shape ends with ${s_case#*:}"
    else
      echo "not ok - $s_tool: a tool_input of another shape does not end with ${s_case#*:}:$s_other"
    fi
  done
}
reports() {
  report 'a match in the command as written has its place' ' at word 2 of the command' 'cat .env'
  report 'a failed search for the place says so' "$unread" 'cat .env' "$(command grep -e ' -o ' "$W/calls")"
  report 'a match in a rewritten reading alone says so' \
    '; no word number: the match was not found in the command as written' "cat .e'n'v"
}

start blocks 'an environment dump' "$(command_input 'env | sort')"
start blocks 'a protected file named by a glob' "$(command_input 'cat .e[n]?')"
start blocks 'a protected file a program globs' \
  "$(command_input "python3 -c 'import glob; print(open(glob.glob(\".e[n]v\")[0]).read())'")"
start blocks 'a container only run time names, in a review session' \
  "$(command_input 'docker exec "$DB" ls /')" Bash AGENT_GUARD_SESSION_ROLE=review
start blocks 'a commit without its hooks' "$(command_input 'git commit --no-verify -m x')"
start blocks 'an alias after a change of HOME, closed policy' \
  "$(command_input 'export HOME=/tmp/x; git zzalias')" Bash AGENT_GUARD_INFRA_FAILURE_MODE=closed
start searches 'a folder search leaves protected files out or is blocked' look 0 a.p8 '**/.aws/credentials'
start searches 'a search in the folder of a listed path leaves the file out or is blocked' look/.aws 0 credentials
start searches 'a search in a protected folder is blocked' look/HELD 2
start blocks 'a protected file in a large input' '{"command":"cat .env","pad":270000}'
start blocks 'a write to the personal settings in a large input' \
  '{"file_path":"~/.config/agent-guard/settings","content":"x","pad":270000}' Write
start shapes
start reports
wait
cat "$CASE"/*/result
fail=$(cat "$CASE"/*/result | grep -c '^not ok')
printf 'passed: %s\nfailed: %s\n' "$(cat "$CASE"/*/result | grep -c '^ok')" "$fail"
[ "$fail" -eq 0 ] && [ "$(cat "$CASE"/*/result | wc -l)" -eq "$((jobs + 3))" ]
