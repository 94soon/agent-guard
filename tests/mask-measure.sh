#!/bin/sh
# AGENT_GUARD_MASK_MEASURE (94S-3721): with the setting on in the personal
# settings file, each checked tool output adds fixed words, range names and
# counts to masking.jsonl, from a process the hook does not wait for. The
# record never holds anything of the output, and the setting never changes
# what the hook answers. Every claim about something absent has a control that
# shows the check sees it when it is there.
# AG_TEST_RUST_CORE=PATH also runs the outputs through that redaction core.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CLI=${AGENT_GUARD_TEST_BIN:-"$ROOT/plugins/agent-guard/bin/agent-guard"}
PLUGIN=$(CDPATH= cd -- "$(dirname -- "$CLI")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/ag-measure.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'rm -rf "$CASE"' 0
trap 'exit 1' HUP INT TERM
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() {
  fail=$((fail + 1))
  printf 'not ok - %s\n' "$1"
  sed 's/^/  stderr: /' "$CASE/err" 2>/dev/null
  sed 's/^/  record: /' "$LOG" 2>/dev/null
}
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

H="$CASE/home"
STATE="$CASE/state/agent-guard"
LOG="$STATE/masking.jsonl"
SETTINGS="$H/.config/agent-guard/settings"
W="$CASE/work"
mkdir -p "$H/.config/agent-guard/policies" "$W"
chmod 700 "$H" "$H/.config" "$H/.config/agent-guard" "$H/.config/agent-guard/policies"
settings() { printf '%s\n' "AGENT_GUARD_GITLEAKS_BIN=$ROOT/tests/fixtures/mock-gitleaks" "$@" >"$SETTINGS"; chmod 600 "$SETTINGS"; }
ON=AGENT_GUARD_MASK_MEASURE=on

# post JSON [VAR=VALUE...]: one PostToolUse call. The background writer keeps
# descriptor 9 open, so the read at the end of the pipe waits for it.
post() {
  post_json=$1
  shift
  {
    printf '%s' "$post_json" | (cd "$W" && env -i PATH="$PATH" HOME="$H" TMPDIR="$CASE" XDG_STATE_HOME="$CASE/state" \
      AGENT_GUARD_RELEASE_CHECK=off AGENT_GUARD_WARNING_DIR="$CASE/warn" "$@" \
      "$CLI" hook-post-tool) 9>&1 >"$CASE/out" 2>"$CASE/err"
    echo "$?" >"$CASE/status"
  } | cat >/dev/null
}
# Outputs go through stdin: Linux takes at most 128 KiB in one argument.
event() { printf '%s' "$2" | jq -c --arg t "$1" --arg d "$W" '{hook_event_name: "PostToolUse", session_id: "measure", cwd: $d, tool_name: $t, tool_input: {}, tool_response: .}'; }
bash_out() { printf '%s' "$1" | jq -Rsc '{stdout: ., stderr: "", interrupted: false, isImage: false}'; }
read_out() { jq -nc --arg p "$1" --arg c "$2" '{type: "text", file: {filePath: $p, content: $c, numLines: 1, startLine: 1, totalLines: 1}}'; }
rows() { [ -f "$LOG" ] && jq -c "$1" "$LOG"; }
answer() { cat "$CASE/status" "$CASE/out" "$CASE/err"; }

# Two cases of the detector's own suites: code whose key name finds a plain
# word, and a quoted value. The checksum fails the suite when either row goes
# or changes, since the checks below are written for these two.
WORD_ROWS="$ROOT/tests/fixtures/key-name-masking.json"
KEY_LINE=$(jq -r '.pairs[] | select(.label == "declared variable") | .mask' "$WORD_ROWS")
WORD_VALUE=$(jq -r '.pairs[] | select(.label == "declared variable") | (.masked | split("[REDACTED]") | map(length)) as [$before, $after]
  | .mask | .[$before:length - $after]' "$WORD_ROWS")
QUOTED_LINE=$(jq -r '.[2].input' "$ROOT/tests/fixtures/assignment-leftmost.json")
check 'the two rows read from tests/fixtures are the ones these checks are for' \
  '[ -n "$WORD_VALUE" ] && [ "$(printf "%s\n" "$KEY_LINE" "$QUOTED_LINE" | cksum)" = "2245091457 105" ]'

# Made-up values. Each stands in the output of one case below.
RANDOM_VALUE=zq81Kd0vXw37Rt5m
GIT_VALUE=AGENT_GUARD_TEST_SECRET
CODE="$KEY_LINE
const garden = plant('$WORD_VALUE');
function $WORD_VALUE() {
  return '$WORD_VALUE';
}"
ENVS="API_TOKEN=$RANDOM_VALUE
REGION=tokyo
LEVEL=debug"
MAIL="write to jane.roe@example.com or call 010-4821-7733 today, then wait for the answer"

# --- Off: no file, whatever the environment says -------------------------------
settings
post "$(event Bash "$(bash_out "$ENVS")")" "$ON"
check 'off: a masked output leaves no record, and the environment cannot turn it on' \
  'grep -Fq "[REDACTED]" "$CASE/out" && [ ! -e "$LOG" ]'
settings AGENT_GUARD_MASK_MEASURE=off
post "$(event Bash "$(bash_out "$ENVS")")"
check 'off: so does the value off' '[ ! -e "$LOG" ]'

# The detector notes its records in the file its variable AG_MASK_TAGS names. A
# value of that name from a repository's settings must not choose the file.
printf 'API_TOKEN=%s\n' "$RANDOM_VALUE" >"$W/note"
detect() { (cd "$W" && env -i PATH="$PATH" HOME="$H" TMPDIR="$CASE" XDG_STATE_HOME="$CASE/state" AG_MASK_TAGS="$CASE/chosen" "$1" exec -- cat note) >"$CASE/out" 2>"$CASE/err"; }
detect "$CLI"
check 'off: the environment cannot name a file for found values' \
  'grep -Fq "[REDACTED]" "$CASE/out" && [ ! -e "$CASE/chosen" ]'
cp -R "$PLUGIN" "$CASE/unset"
sed '/^AG_MASK_TAGS=/d' "$PLUGIN/bin/lib/masking.sh" >"$CASE/unset/bin/lib/masking.sh"
detect "$CASE/unset/bin/agent-guard"
check 'control: without its empty start the detector writes there' '[ -s "$CASE/chosen" ]'
rm "$W/note" "$CASE/chosen"

# --- On: one line per output and per value -------------------------------------
settings "$ON"
post "$(event Bash "$(bash_out "$ENVS")")"
check 'on (control): the same output leaves a record, for the owner only' \
  '[ "$(rows .record | tr "\n" " ")" = "\"output\" \"value\" " ] && [ "$(ls -l "$LOG" | cut -c1-10)" = -rw------- ]'
check 'the record format: these fields and nothing else' \
  '[ "$(rows "del(.time)")" = "{\"schema\":1,\"record\":\"output\",\"host\":\"claude\",\"tool\":\"Bash\",\"text\":\"env\",\"masked\":\"values\",\"why\":null}
{\"schema\":1,\"record\":\"value\",\"host\":\"claude\",\"tool\":\"Bash\",\"text\":\"env\",\"family\":\"key-name\",\"length\":\"16-31\",\"classes\":\"lower+upper+digit\",\"look\":\"random\",\"places\":1,\"without_key\":0}" ] \
   && rows .time | grep -Eqx "[0-9]{10}"'

# values TOOL RESPONSE [VAR...]: the value rows of one output, without the
# fields that repeat.
values() {
  rm -f "$LOG"
  values_json=$(event "$1" "$2")
  shift 2
  post "$values_json" "$@"
  rows 'select(.record == "value") | [.text, .family, .length, .classes, .look, .places, .without_key]'
}
got=$(values Read "$(read_out "$W/garden.ts" "$CODE")")
check 'a word found by its key name counts every place, and those no key name stands before' \
  '[ "$got" = "[\"source\",\"key-name\",\"8-15\",\"lower\",\"word\",4,3]" ]'
got=$(values Bash "$(bash_out "$QUOTED_LINE")")
check 'a quoted value has its key name before it' \
  '[ "$got" = "[\"env\",\"key-name\",\"8-15\",\"lower+upper+digit+space\",\"phrase\",1,0]" ]'
got=$(values Bash "$(bash_out "id $GIT_VALUE and again $GIT_VALUE")")
check 'a gitleaks finding' '[ "$got" = "[\"prose\",\"gitleaks\",\"16-31\",\"upper+symbol\",\"identifier\",2,2]" ]'
# By default the key-name rule leaves a value that is itself a name alone.
got=$(values Bash "$(bash_out "password=$GIT_VALUE")" AGENT_GUARD_KEY_NAME_REDACT=on)
check 'a value two families find names both' '[ "$got" = "[\"env\",\"gitleaks+key-name\",\"16-31\",\"upper+symbol\",\"identifier\",1,0]" ]'
got=$(values Bash "$(bash_out "Authorization: Bearer $RANDOM_VALUE")")
check 'a known token shape' '[ "$got" = "[\"env\",\"token-shape\",\"16-31\",\"lower+upper+digit\",\"random\",1,1]" ]'
settings "$ON" AGENT_GUARD_DENY_READ_MODE=mask
printf 'NICKNAME=%s\n' "$RANDOM_VALUE" >"$W/.env"
got=$(values Bash "$(bash_out "user $RANDOM_VALUE")")
rm "$W/.env"
check 'an exact known value' '[ "$got" = "[\"unknown\",\"known-value\",\"16-31\",\"lower+upper+digit\",\"random\",1,1]" ]'
settings "$ON" AGENT_GUARD_PII_HOOK_MODE=mask
got=$(values WebFetch "$(jq -nc --arg r "$MAIL" '{result: $r}')")
check 'PII' '[ "$got" = "[\"prose\",\"pii\",\"8-15\",\"digit+symbol\",\"number\",1,1]
[\"prose\",\"pii\",\"16-31\",\"lower+symbol\",\"other\",1,1]" ]'
settings "$ON"
printf '%s\n' '{"id":"m","version":1,"rules":[{"id":"c","events":["PostToolUse"],"when":{"tool_name":"."},"effect":"mask","match":"CUST-[0-9]{6}"}]}' \
  >"$H/.config/agent-guard/policies/p.json"
chmod 600 "$H/.config/agent-guard/policies/p.json"
got=$(values Bash "$(bash_out "paid CUST-482177, secret=$WORD_VALUE, late CUST-482177")")
rm "$H/.config/agent-guard/policies/p.json"
check 'a policy pack match, beside a value found by its key name' '[ "$got" = "[\"unknown\",\"key-name\",\"8-15\",\"lower\",\"word\",1,0]
[\"unknown\",\"policy-pack\",\"8-15\",\"upper+digit+symbol\",\"random\",2,2]" ]'

# --- Outputs without a value of their own --------------------------------------
output_row() {
  rm -f "$LOG"
  post "$(event "$1" "$2")"
  rows 'select(.record == "output") | [.record, .tool, .text, .masked, .why]'
}
check 'a clean output is counted' \
  '[ "$(output_row Grep "$(bash_out "src/a.ts:3:let a")")" = "[\"output\",\"Grep\",\"search\",\"none\",null]" ]'
check 'an MCP tool is mcp' \
  '[ "$(output_row mcp__garden__plant "$(bash_out "ok")" | jq -r ".[1]")" = mcp ]'
check 'a tool the host does not ship is other' \
  '[ "$(output_row MarigoldTool "$(bash_out "ok")" | jq -r ".[1]")" = other ]'
BIG=$(awk 'BEGIN { for (i = 0; i < 9000; i++) print "2026-01-02 10:00:00 INFO plain line " i }')
check 'an output masked whole says why, and names no value' \
  '[ "$(output_row Bash "$(bash_out "$BIG")")" = "[\"output\",\"Bash\",\"log\",\"whole\",\"size\"]" ]'

MARKS=$(printf '\356\200\2000\356\200\201] [\356\200\2007\356\200\201] [\356\200\200')
got=$(values Bash "$(bash_out "[$MARKS $ENVS")")
check 'text that looks like the numbered markers does not lose the record' \
  '[ "$got" = "[\"env\",\"key-name\",\"16-31\",\"lower+upper+digit\",\"random\",2,1]" ]'
rm -f "$LOG"
post "$(event Bash "$(bash_out "$ENVS")")" AGENT_GUARD_HOOK_HOST=marigold
check 'a host other than claude and codex is not written down' \
  '[ "$(rows .host | sort -u)" = "\"claude\"" ]'
post "$(event Bash "$(bash_out "$ENVS")")" AGENT_GUARD_HOOK_HOST=codex
check 'control: codex is' 'rows .host | grep -Fxq "\"codex\""'
NUL=$(jq -nc '{stdout: "a\u0000b", stderr: ""}')
check 'an output with a NUL character is other' \
  '[ "$(output_row Bash "$NUL")" = "[\"output\",\"Bash\",\"unknown\",\"other\",null]" ]'

# --- Kinds of text ---------------------------------------------------------------
kind() { output_row Bash "$(bash_out "$1")" | jq -r '.[2]'; }
check 'kind: diff' '[ "$(kind "diff --git a/x b/x
@@ -1 +1 @@
-a
+b")" = diff ]'
JSON='{
  "a": 1,
  "b": [2]
}'
check 'kind: JSON' '[ "$(kind "$JSON")" = json ]'
check 'kind: log, though a time looks like a path and a line number' '[ "$(kind "10:00:01 started the server
10:00:02 stopped the server")" = log ]'
check 'kind: search results' '[ "$(kind "src/a.ts:10:let a
src/b.ts:7:let b")" = search ]'
check 'kind: source' '[ "$(kind "$CODE")" = source ]'
check 'kind: prose' '[ "$(kind "The garden is open every day of the week.
Bring a coat when it rains in the evening.")" = prose ]'

# --- Nothing of the output is in the record --------------------------------------
rm -f "$LOG"
settings "$ON" AGENT_GUARD_PII_HOOK_MODE=mask
post "$(event Read "$(read_out "$W/garden.ts" "$CODE
$ENVS
$MAIL id $GIT_VALUE")")"
post "$(event mcp__garden__plant "$(bash_out "$ENVS")")"
# leaked FILE: whether it holds a word of four letters or more of the outputs,
# the paths or the tool, or the length or a digest of a value.
fixed='bash env host key-name other output places prose read record schema source text time tool unknown value values word'
printf '%s\n' "$CODE" "$ENVS" "$MAIL" "$W/garden.ts" garden plant "$GIT_VALUE" | tr -cs 'A-Za-z0-9_@.' '\n' \
  | awk -v fixed="$fixed" 'BEGIN { n = split(fixed, f, " "); for (i = 1; i <= n; i++) skip[f[i]] = 1 } length($0) >= 4 && !(tolower($0) in skip)' >"$CASE/words"
for value in "$RANDOM_VALUE" "$WORD_VALUE" "$GIT_VALUE"; do
  printf '%s' "$value" | shasum -a 256 | cut -c1-12
done >>"$CASE/words"
leaked() { grep -Fiq -f "$CASE/words" "$1"; }
check 'no word of the outputs, no path, no tool name and no digest is in the record' \
  '[ "$(rows "select(.record == \"value\")" | wc -l)" -ge 5 ] && [ -s "$CASE/words" ] && ! leaked "$LOG"'
check 'every field is a known name, and every string a fixed word or a range' \
  'jq -es "all(.[]; (keys - [\"classes\",\"family\",\"host\",\"length\",\"look\",\"masked\",\"places\",\"record\",\"schema\",\"text\",\"time\",\"tool\",\"why\",\"without_key\"]) == []
     and all(.[] | strings; test(\"^[A-Za-z0-9+-]{1,40}$\")))" "$LOG" >/dev/null'
missed=
while IFS= read -r word; do
  { cat "$LOG"; printf '{"family":"%s"}\n' "$word"; } >"$CASE/planted"
  leaked "$CASE/planted" || missed="$missed $word"
done <"$CASE/words"
check 'control: a record that holds any one of them is refused' '[ -z "$missed" ]'

# --- The answer is the same with the setting on and off --------------------------
printf '%s\n' "$(event Read "$(read_out "$W/garden.ts" "$CODE")")" "$(event Bash "$(bash_out "$ENVS
$MAIL id $GIT_VALUE")")" "$(event Bash "$(bash_out plain)")" "$(event Bash "$(bash_out "$BIG")")" \
  "$(event Bash "$(jq -nc '{stdout: "a\u0000b", stderr: ""}')")" >"$CASE/events"
same=yes
for host in claude codex; do
  while IFS= read -r json; do
    settings
    post "$json" AGENT_GUARD_HOOK_HOST="$host" AGENT_GUARD_LOG_MODE=off
    off=$(answer)
    settings "$ON"
    post "$json" AGENT_GUARD_HOOK_HOST="$host" AGENT_GUARD_LOG_MODE=off
    [ "$off" = "$(answer)" ] || same="no ($host)"
  done <"$CASE/events"
done
check 'the same bytes and exit status with the setting on and off' '[ "$same" = yes ]'
settings "$ON" AGENT_GUARD_OUTPUT_REDACT=off
post "$(sed -n 2p "$CASE/events")" AGENT_GUARD_HOOK_HOST=claude
on=$(answer)
settings "$ON"
post "$(sed -n 2p "$CASE/events")" AGENT_GUARD_HOOK_HOST=claude
check 'control: a setting that changes the answer is seen' '[ "$on" != "$(answer)" ]'

# --- A record that cannot be written ----------------------------------------------
settings "$ON"
MASKED=$(event Bash "$(bash_out "$ENVS")")
rm -f "$LOG"
post "$MASKED"
want=$(answer)
rm -f "$LOG"; mkdir "$LOG"
post "$MASKED"
check 'a directory in the place of the file changes nothing' '[ "$(answer)" = "$want" ] && [ -d "$LOG" ]'
rmdir "$LOG"; : >"$CASE/elsewhere"; ln -s "$CASE/elsewhere" "$LOG"
post "$MASKED"
check 'nor does a link, which is not followed' '[ "$(answer)" = "$want" ] && [ ! -s "$CASE/elsewhere" ]'
rm "$LOG"
cp -R "$PLUGIN" "$CASE/plugin"
SAVED=$CLI
CLI="$CASE/plugin/bin/agent-guard"
rm "$CASE/plugin/scripts/mask-measure.sh"
post "$MASKED"
check 'nor does a missing script' '[ "$(answer)" = "$want" ] && [ ! -e "$LOG" ]'
# A writer that hangs in a process of its own, with a time limit of a second.
# Only the hook's own descriptors are waited for here, as a host reads them
# through the launcher.
{
  cat "$PLUGIN/scripts/mask-measure.sh"
  printf 'MASK_MEASURE_SECONDS=1\nmask_measure_record() { sh -c '\''echo "$PPID $$" >"$1"; sleep 300; :'\'' _ "%s"; }\n' "$CASE/writer"
} >"$CASE/plugin/scripts/mask-measure.sh"
got=$(printf '%s' "$MASKED" | env -i PATH="$PATH" HOME="$H" TMPDIR="$CASE" XDG_STATE_HOME="$CASE/state" \
  AGENT_GUARD_RELEASE_CHECK=off CLAUDE_PLUGIN_ROOT="$CASE/plugin" \
  sh "$CASE/plugin/hooks/launch.sh" claude hook-post-tool "$CASE/plugin" 2>&1)
# The shell that writes, the process it waits for and that one's own child.
# Processes that have ended but were not reaped do not count.
running() {
  ps -A -o pid= -o ppid= -o stat= | awk -v pids="$(cat "$CASE/writer")" '
    BEGIN { split(pids, p, " ") }
    $3 !~ /^Z/ && ($1 == p[1] || $1 == p[2] || $2 == p[2]) { n++ } END { print n + 0 }'
}
i=0
while [ ! -s "$CASE/writer" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
started=$(running)
check 'a writer that hangs does not hold the hook or its output' \
  '[ -s "$CASE/writer" ] && case $got in *"[REDACTED]"*) ;; *) false ;; esac'
i=0
while [ "$(running)" -gt 0 ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i + 1)); done
check "a writer past its time limit ends with every process below it ($started before)" \
  '[ -s "$CASE/writer" ] && [ "$(running)" -eq 0 ]'
CLI=$SAVED

# A state directory that cannot be used, against the same directory with the
# setting off: the hook may say that its log is unavailable, in both.
broken() { # LABEL
  settings
  post "$MASKED"
  off=$(answer)
  settings "$ON"
  post "$MASKED"
  check "a state directory that is $1 changes nothing" \
    '[ "$(answer)" = "$off" ] && grep -Fq "[REDACTED]" "$CASE/out" && [ ! -s "$CASE/moved/masking.jsonl" ]'
}
rm -f "$LOG"
chmod 500 "$STATE"
broken 'without write permission'
chmod 700 "$STATE"
rm -f "$CASE/moved/masking.jsonl"
mv "$STATE" "$CASE/moved"
ln -s "$CASE/moved" "$STATE"
broken 'a link'
rm "$STATE"
: >"$STATE"
broken 'a file'
rm "$STATE"
mv "$CASE/moved" "$STATE"

# --- Rotation, and hooks that write at once -----------------------------------------
awk 'BEGIN { for (i = 0; i < 170000; i++) print "{\"schema\":1,\"filler\":\"01234567890123456789012345678901234567890123456789012345678901234567890123\"}" }' >"$LOG"
chmod 600 "$LOG"
post "$MASKED"
check 'a file past 16 MiB moves to .1' \
  '[ "$(rows .record | wc -l | tr -d " ")" = 2 ] && [ "$(wc -c <"$LOG.1")" -gt 16777216 ]'
rm -f "$LOG" "$LOG.1"
# Forty values an output, so that each writer appends several times.
MANY=$(awk 'BEGIN { srand(7); for (i = 0; i < 40; i++) { v = ""; for (k = 0; k < 20; k++) v = v substr("abcdefghjkmnpqrstvwxyz23456789", int(rand() * 30) + 1, 1); print "API_TOKEN_" i "=" v } }')
MANY=$(event Bash "$(bash_out "$MANY")")
{
  i=0
  while [ "$i" -lt 8 ]; do
    (printf '%s' "$MANY" | env -i PATH="$PATH" HOME="$H" TMPDIR="$CASE" XDG_STATE_HOME="$CASE/state" \
      AGENT_GUARD_RELEASE_CHECK=off "$CLI" hook-post-tool 9>&1 >/dev/null 2>&1) &
    i=$((i + 1))
  done
  wait
} | cat >/dev/null
check 'eight hooks at once: every line is whole and none is lost' \
  '[ "$(jq -c .record "$LOG" | sort | uniq -c | tr -s " " | tr "\n" ";")" = " 8 \"output\"; 320 \"value\";" ]'

# --- Both redactors --------------------------------------------------------------------
cat >"$CASE/core" <<'EOF'
#!/bin/sh
echo ran >>"${0%/*}/core-ran"
exec jq -c '.secrets as $s | .response | walk(if type == "string" then reduce $s[] as $x (.;
  ($x | if type == "string" then {literal: ., replacement: "[REDACTED]"} else . end) as $x
  | split($x.literal) | join($x.replacement)) else . end)'
EOF
chmod 755 "$CASE/core"
both() { # CORE
  rm -f "$LOG"
  settings "$ON" "AGENT_GUARD_RUST_CORE_BIN=$1"
  while IFS= read -r json; do post "$json"; done <"$CASE/events"
  rows 'del(.time)'
}
jq_rows=$(both /nonexistent)
for core in "$CASE/core" ${AG_TEST_RUST_CORE:+"$AG_TEST_RUST_CORE"}; do
  core_rows=$(both "$core")
  check "the redaction core and jq give the same record (${core##*/})" \
    '[ -n "$jq_rows" ] && [ "$core_rows" = "$jq_rows" ]'
done
check 'control: the core ran' '[ -s "$CASE/core-ran" ]'

# --- The summary ---------------------------------------------------------------------------
summary() { env -i PATH="$PATH" HOME="$H" TMPDIR="$CASE" XDG_STATE_HOME="$CASE/state" AGENT_GUARD_RELEASE_CHECK=off "$CLI" logs masking >"$CASE/sum" 2>"$CASE/err"; }
rm -f "$LOG"
summary
check 'summary: without a record it says how to turn it on' 'grep -q "^No records. AGENT_GUARD_MASK_MEASURE=on" "$CASE/sum"'
# One line in the earlier file, one cut short, and counts that differ in every
# column, so a swapped column shows.
out_line='{"schema":1,"record":"output","time":1767225600,"host":"claude","tool":"Bash","text":"source"'
value_line='{"schema":1,"record":"value","time":1767225600,"host":"claude","tool":"Bash","text":"source"'
printf '%s\n' "$out_line,\"masked\":\"none\",\"why\":null}" >"$LOG.1"
printf '%s\n' "$out_line,\"masked\":\"values\",\"why\":null}" "$out_line,\"masked\":\"none\",\"why\":null}" \
  "$out_line,\"masked\":\"whole\",\"why\":\"size\"}" \
  "$value_line,\"family\":\"key-name\",\"length\":\"8-15\",\"classes\":\"lower\",\"look\":\"word\",\"places\":12,\"without_key\":9}" \
  "$value_line,\"family\":\"gitleaks\",\"length\":\"16-31\",\"classes\":\"lower+digit\",\"look\":\"random\",\"places\":1,\"without_key\":0}" \
  '{"schema":1,"record":"val' >"$LOG"
chmod 600 "$LOG" "$LOG.1"
summary
row_is() { grep -Fxq -- "$1" "$CASE/sum"; }
check 'summary: outputs, rates, families, shapes and places, from both files' \
  'row_is "Checked outputs: 4, 2026-01-01T00:00:00Z to 2026-01-01T00:00:00Z" &&
   row_is "| source | 4 | 1 | 25% | 1 | 25% | 2 | 13 |" && row_is "| Bash | 4 | 1 | 25% | 1 | 25% | 2 | 13 |" &&
   row_is "| key-name | 1 | 12 | 9 | 75% |" && row_is "| gitleaks | 1 | 1 | 0 | 0% |" &&
   row_is "| source | word | 1 | 12 | 9 | 75% |" && row_is "| word | lower | 8-15 | 1 | 12 | 9 | 75% |" &&
   row_is "| 10-49 | 1 | 1 |" && row_is "| 1 | 1 | 0 |" && row_is "| size | 1 |"'

# --- The key names are the detector's -----------------------------------------------------
in_sync() { # NAME FILE
  sync_text=$(sed -n "s/^      $1 = \"\(.*\)\"\$/\1/p" "$2")
  [ -n "$sync_text" ] && grep -Fq "\"$sync_text\" as \$$1" "$PLUGIN/scripts/mask-measure.sh"
}
check 'the key names are the ones secretish_env_values reads' \
  'in_sync core "$PLUGIN/bin/lib/masking.sh" && in_sync qualifier "$PLUGIN/bin/lib/masking.sh"'
sed 's/^      core = "password|/&passcode|/' "$PLUGIN/bin/lib/masking.sh" >"$CASE/masking.sh"
check 'control: a word added to the detector alone is seen' '! in_sync core "$CASE/masking.sh"'

printf '\npass: %s\nfail: %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
