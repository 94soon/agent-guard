#!/bin/sh
# Independent output contracts for a response-wide literal replacement plan.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
SOURCE=${AGENT_GUARD_UNIT_SOURCE:-"$ROOT/plugins/agent-guard/bin/agent-guard"}
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-redaction-plan.XXXXXX")
trap 'rm -rf "$CASE"' 0
sh "$ROOT/tests/helpers/extract-functions.sh" "$SOURCE" "$CASE" \
  select_rust_redactor redact_tool_response_json
sed -n "/^JQ_SHAPE_SAFE_WALK='/,/^'$/p" "$SOURCE" >"$CASE/walk.sh"
. "$CASE/walk.sh"
. "$CASE/select_rust_redactor.sh"
. "$CASE/redact_tool_response_json.sh"
count=0
check() {
  redact_tool_response_json "$2" "$3" >"$CASE/actual"
  printf '%s' "$4" | jq -cS . >"$CASE/expected"
  jq -cS . <"$CASE/actual" >"$CASE/normalized"
  cmp "$CASE/expected" "$CASE/normalized" || { printf 'not ok - %s\n' "$1"; exit 1; }
  count=$((count + 1))
  printf 'ok - %s\n' "$1"
}
check 'longest literal first across nested leaves' \
  '{"outer":["abcd-long abcd",{"tail":"abcd-long"}],"n":7,"empty":""}' \
  '["abcd","abcd-long"]' \
  '{"outer":["[REDACTED] [REDACTED]",{"tail":"[REDACTED]"}],"n":7,"empty":""}'
check 'contextual replacement precedes ordinary replacement' \
  '["abcd more","abcde","abcd\nnext","abcd,abcd;abcd\tabcd"]' \
  '["abcd",{"literal":"abcd","replacement":"context","contextual":true}]' \
  '["context more","[REDACTED]e","context\nnext","context,context;context\tcontext"]'
check 'keys and protocol discriminators preserve shape' \
  '{"text":"text","type":"text","nested":{"type":"abcd"},"abcd":"abcd"}' \
  '["text","abcd"]' \
  '{"text":"[REDACTED]","type":"text","nested":{"type":"[REDACTED]"},"abcd":"[REDACTED]"}'
check 'equal length replacement order remains stable' \
  '["aaaa bbbb",{"s":"aaaa"}]' \
  '[{"literal":"aaaa","replacement":"bbbb"},{"literal":"bbbb","replacement":"done"}]' \
  '["bbbb done",{"s":"bbbb"}]'
check 'equal length contextual order remains stable across leaves' \
  '["aaaa bbbb",{"s":"aaaa"}]' \
  '[{"literal":"aaaa","replacement":"bbbb","contextual":true},{"literal":"bbbb","replacement":"done","contextual":true}]' \
  '["bbbb done",{"s":"bbbb"}]'
check 'empty literal does not insert replacements' '["",null,false,"clean"]' '[""]' '["",null,false,"clean"]'
# #599: the Code Mode and git words Claude Code checks stay only at the paths
# its output schemas give them (REPL's stoppedBy and neverRan, Skill's status,
# gitDiff.status, provenance[].authority, gitOperation.*.kind and .action) and
# only as an allowed value. The same words elsewhere, such as in REPL's free
# `result`, are data and are masked when detected.
host_words='{"stoppedBy":"user","neverRan":"other","status":"inline",
  "gitDiff":{"status":"added"},"provenance":[{"authority":"peer-agent"}],
  "gitOperation":{"pr":{"action":"closed"},"commit":{"kind":"committed"}},
  "result":{"status":"closed","kind":"committed","action":"draft",
    "stoppedBy":"user","authority":"peer-agent","type":"user",
    "gitDiff":{"status":"added"}}}'
host_kept='{"stoppedBy":"user","neverRan":"other","status":"inline",
  "gitDiff":{"status":"added"},"provenance":[{"authority":"peer-agent"}],
  "gitOperation":{"pr":{"action":"closed"},"commit":{"kind":"committed"}},
  "result":{"status":"[REDACTED]","kind":"[REDACTED]","action":"[REDACTED]",
    "stoppedBy":"[REDACTED]","authority":"[REDACTED]","type":"[REDACTED]",
    "gitDiff":{"status":"[REDACTED]"}}}'
check 'host enum words are kept only at their schema paths' \
  "$host_words" '["user","other","inline","added","peer-agent","closed","committed","draft"]' \
  "$host_kept"
check 'a word outside its field enum is masked at a host path' \
  '{"stoppedBy":"closed","neverRan":"user","status":"added","gitDiff":{"status":"inline"}}' \
  '["closed","user","added","inline"]' \
  '{"stoppedBy":"[REDACTED]","neverRan":"[REDACTED]","status":"[REDACTED]","gitDiff":{"status":"[REDACTED]"}}'
specs=$(jq -nc '[range(257) | "literal-" + tostring]')
check 'the whole-response walk keeps host words only at their schema paths' \
  "$host_words" "$specs" "$host_kept"
specs=$(jq -nc '[range(257) | "literal-" + tostring]')
check 'record budget preserves conservative shape' \
  '{"type":"text","text":"clean","empty":"","n":7}' "$specs" \
  '{"type":"text","text":"[REDACTED]","empty":"","n":7}'
response=$(jq -nc '[range(500) | {type:"text",text:"abcd-long abcd"}]')
expected=$(jq -nc '[range(500) | {type:"text",text:"[REDACTED] [REDACTED]"}]')
check 'one plan applies to every leaf' "$response" '["abcd","abcd-long"]' "$expected"
# A bounded literal (a name made of letters and joiners) is replaced where no
# identifier character touches it. The words are joined here so this file
# holds no credential-shaped line.
L="runtime-$(printf '%s%s' tok en)"
W=$(printf '%s%s' sec ret)
L3="werft-$L"
bounded=$(jq -nc --arg l "$L" '[{literal: $l, replacement: "[REDACTED]", bounded: true}]')
check 'a bounded literal is replaced only where no name character touches it' \
  "$(jq -nc --arg l "$L" --arg w "$W" '[
    "a \($l) b", "\($l)-\($w)", "feat/\($l)-9a", "x.\($l).y", "\($l).",
    "\"\($l)\"", "%3A\($l)%40", "\\n\($l)", "\($l)\($l)", "\($l) \($l)",
    "${X:-\($l)}"]')" \
  "$bounded" \
  "$(jq -nc --arg l "$L" --arg w "$W" '[
    "a [REDACTED] b", "\($l)-\($w)", "feat/\($l)-9a", "x.\($l).y", "[REDACTED].",
    "\"[REDACTED]\"", "%3A[REDACTED]%40", "\\n[REDACTED]", "\($l)\($l)",
    "[REDACTED] [REDACTED]", "${X:-[REDACTED]}"]')"
check 'a shell default without a colon ends a name' \
  "$(jq -nc --arg l "$L" '["${X-\($l)}", "\($l) ${_a1-\($l)}",
    "FOO-\($l)", "{FOO-\($l)}", "$FOO-\($l)", "${1-\($l)}", "my-\($l)"]')" \
  "$bounded" \
  "$(jq -nc --arg l "$L" '["${X-[REDACTED]}", "[REDACTED] ${_a1-[REDACTED]}",
    "FOO-\($l)", "{FOO-\($l)}", "$FOO-\($l)", "${1-\($l)}", "my-\($l)"]')"
check 'a variable name that holds the value does not hide its default' \
  "$(jq -nc --arg w "$W" '["${\($w)_pw-\($w)}", "${\($w)-\($w)}",
    "${a_\($w)_\($w)-\($w)}", "${\($w)} FOO-\($w)"]')" \
  "$(jq -nc --arg w "$W" '[{literal: $w, replacement: "[REDACTED]", bounded: true}]')" \
  "$(jq -nc --arg w "$W" '["${\($w)_pw-[REDACTED]}", "${\($w)-[REDACTED]}",
    "${a_\($w)_\($w)-[REDACTED]}", "${[REDACTED]} FOO-\($w)"]')"
check 'a value attached to a short option stands alone' \
  "$(jq -nc --arg l "$L" '["-p\($l)", "x -p\($l) -p\($l)", "x\n-p\($l)", "x\t-p\($l)",
    "x-p\($l)", "--p\($l)", "x -pp\($l)", "x -1\($l)"]')" \
  "$bounded" \
  "$(jq -nc --arg l "$L" '["-p[REDACTED]", "x -p[REDACTED] -p[REDACTED]", "x\n-p[REDACTED]", "x\t-p[REDACTED]",
    "x-p\($l)", "--p\($l)", "x -pp\($l)", "x -1\($l)"]')"
check 'a plain literal beside a bounded one replaces everywhere' \
  "$(jq -nc --arg l "$L" --arg w "$W" '["\($l)-\($w)"]')" \
  "$(jq -nc --arg l "$L" '[$l, {literal: $l, replacement: "[REDACTED]", bounded: true}]')" \
  "$(jq -nc --arg w "$W" '["[REDACTED]-\($w)"]')"
check 'a longer bounded literal is replaced before the shorter one it contains' \
  "$(jq -nc --arg a "$L3" '[$a, "\($a)-x"]')" \
  "$(jq -nc --arg l "$L" --arg a "$L3" '[{literal: $l, replacement: "[REDACTED]", bounded: true},
    {literal: $a, replacement: "[REDACTED]", bounded: true}]')" \
  "$(jq -nc --arg a "$L3" '["[REDACTED]", "\($a)-x"]')"
check 'a non-ASCII neighbour does not touch a bounded literal' \
  "$(jq -nc --arg l "$L" '["é \($l)", "é\($l)"]')" "$bounded" \
  '["é [REDACTED]", "é[REDACTED]"]'
# The whole-leaf fallbacks (jq, then the awk parser when jq cannot) follow the
# same paths.
sh "$ROOT/tests/helpers/extract-functions.sh" "$SOURCE" "$CASE" \
  mktemp_file redact_nonempty_response_strings redact_response_values_awk_current
. "$CASE/mktemp_file.sh"
. "$CASE/redact_nonempty_response_strings.sh"
. "$CASE/redact_response_values_awk_current.sh"
printf '%s' "$host_kept" | jq -cS . >"$CASE/expected"
redact_nonempty_response_strings "$host_words" | jq -cS . >"$CASE/normalized"
cmp "$CASE/expected" "$CASE/normalized"
count=$((count + 1))
printf 'ok - %s\n' 'jq whole-leaf walk keeps host words only at their schema paths'
whole_leaf_response=$(printf '%s' "$host_words" | jq -c .)
redact_response_values_awk_current | jq -cS . >"$CASE/normalized"
cmp "$CASE/expected" "$CASE/normalized"
count=$((count + 1))
printf 'ok - %s\n' 'awk whole-leaf parser keeps host words only at their schema paths'
printf 'passed: %s\n' "$count"
