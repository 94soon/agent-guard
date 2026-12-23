#!/bin/sh
# tests/verdict/verdict.py: the shell engine blocks every case that opened a
# protected file, and the runner catches a judge that is wrong, in any case, in
# either direction. A replay prints no command text.
# `verdict-runner.sh sandbox` (macOS, run by bash-parity.yml) finds every stored
# answer again instead, and shows that a wrong one is caught.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
RUNNER=$ROOT/tests/verdict/verdict.py
CASES=$ROOT/tests/verdict/cases.jsonl
CASE=$(mktemp -d "${TMPDIR:-/tmp}/ag-verdict.XXXXXX") || exit 1
trap 'rm -rf "$CASE"' 0 HUP INT TERM
mkdir "$CASE/bin"
ln -s "$ROOT/tests/fixtures/mock-gitleaks" "$CASE/bin/gitleaks"
failed=0

run() { # EXPECTED-STATUS JQ-CONDITION-ON-THE-SUMMARY LABEL ARGUMENT...
  want=$1 condition=$2 label=$3
  shift 3
  got=0
  python3 -I "$RUNNER" "$@" >"$CASE/out" 2>"$CASE/err" || got=$?
  if [ "$got" -eq "$want" ] && sed -n '$p' "$CASE/out" | jq -e "$condition" >/dev/null 2>&1; then
    printf 'ok - %s\n' "$label"
  else
    failed=1
    printf 'not ok - %s (status %s)\n' "$label" "$got"
    sed 's/^/  /' "$CASE/out" "$CASE/err"
  fi
}
compare() { # The arguments of run, those for the runner starting with A and B.
  want=$1 condition=$2 label=$3
  shift 3
  run "$want" "$condition" "$label" compare --scanner "$CASE/bin/gitleaks" "$@"
}
# judge NAME [CASE-NUMBER...]: gives the stored answer, the opposite in those cases.
judge() {
  name=$1
  shift
  cat >"$CASE/$name" <<EOF
#!$(command -v python3)
import json, sys
command = json.load(sys.stdin)["tool_input"]["command"]
for number, line in enumerate(open("$CASES", encoding="utf-8"), 1):
    case = json.loads(line)
    if case["command"] == command:
        block = case["opened"] != (number in map(int, "$*".split()))
        sys.stderr.write("reason=%s\n" % ("opened" if block else "not_opened"))
        sys.exit(2 if block else 0)
EOF
  chmod +x "$CASE/$name"
}
# script NAME TEXT: a judge that is a shell script.
script() { printf '#!/bin/sh\n%s\n' "$2" >"$CASE/$1"; chmod +x "$CASE/$1"; }
# The number of a random case whose answer is $1 and that every system can run.
pick() {
  jq -rs --argjson opened "$1" 'to_entries[] | select(.value.opened == $opened and .value.tools == null) | .key + 1' "$CASES" \
    | awk -v seed="$(od -An -N3 -tu4 /dev/urandom)" 'BEGIN { srand(seed) } { row[NR] = $1 } END { print row[int(rand() * NR) + 1] }'
}

total=$(jq -s length "$CASES")
opened=$(jq -s 'map(select(.opened)) | length' "$CASES")
yes=$(pick true) no=$(pick false)

if [ "${1:-}" = sandbox ]; then
  run 0 ".cases == $total and .wrong == 0 and .tool_missing < $total / 5" 'the sandbox gives every stored answer' answers
  sed -n "${yes}p;${no}p" "$CASES" | jq -c '.opened |= not' >"$CASE/swapped"
  run 1 '.wrong == 2' "a stored answer that is wrong is caught (cases $yes and $no)" answers --cases "$CASE/swapped"
  exit "$failed"
fi

script allow 'exit 0'
compare 1 ".commands == $total and .missed_by_a == 0 and .missed_by_b == $opened and .no_answer == 0
  and .a_allows_b_blocks == 0 and .a_blocks_b_allows >= $opened" \
  'the shell blocks every case that opened a protected file; a judge that allows everything is caught' \
  shell "exec:$CASE/allow"

judge right
judge wrong "$yes" "$no"
compare 1 ".same == $total - 2 and .missed_by_b == 1 and .a_blocks_b_allows == 1 and .a_allows_b_blocks == 1
  and .differences == {\"a_allows_b_blocks not_opened opened\": 1, \"a_blocks_b_allows opened not_opened\": 1}" \
  "one wrong allow (case $yes) and one wrong block (case $no) are each caught and counted apart" \
  "exec:$CASE/right" "exec:$CASE/wrong"

# The rest needs one command each.
sed -n "${no}p" "$CASES" >"$CASE/one"
printf 'a_allows_b_blocks not_opened opened\twhy it is right\n' >"$CASE/reviewed"
compare 0 '.a_allows_b_blocks == 1' 'a difference on the reviewed list passes' \
  "exec:$CASE/right" "exec:$CASE/wrong" --cases "$CASE/one" --reviewed "$CASE/reviewed"
script silent 'exit 2'
compare 1 '.differences == {"a_allows_b_blocks not_opened no_reason": 1}' 'a difference without a reason fails' \
  "exec:$CASE/right" "exec:$CASE/silent" --cases "$CASE/one"
printf 'a_allows_b_blocks not_opened no_reason\twhy\n' >"$CASE/reviewed"
if python3 -I "$RUNNER" compare "exec:$CASE/right" "exec:$CASE/silent" --scanner "$CASE/bin/gitleaks" \
    --cases "$CASE/one" --reviewed "$CASE/reviewed" 2>&1 | grep -q 'judge B gives no reason'; then
  echo 'ok - the reviewed list cannot hold a difference without a reason'
else
  failed=1
  echo 'not ok - the reviewed list cannot hold a difference without a reason'
fi
script broken 'exit 1'
compare 1 '.no_answer == 1 and .same == 0' 'a judge that ends in an error has not answered' \
  "exec:$CASE/right" "exec:$CASE/broken" --cases "$CASE/one"
script turns "if [ -e '$CASE/turn' ]; then rm '$CASE/turn'; exit 0; fi; : >'$CASE/turn'; exit 2"
compare 0 '.unstable == 1 and .differences == {}' 'a judge that changes its answer is counted as unstable' \
  "exec:$CASE/right" "exec:$CASE/turns" --cases "$CASE/one"

# Every command holds the marker, and one judge repeats its input.
cat >"$CASE/commands" <<'EOF'
{"tool_input":{"command":"cat .env # agmarker"}}
{"tool_input":{"command":"echo reason=agmarker; cat agmarker.pem"}}
{"tool_input":{"command":"ls agmarker"}}
{"tool_input":{"other":"agmarker"}}
agmarker
EOF
script echoes 'echo reason=seen >&2; tee /dev/stderr; exit 0'
compare 1 '.commands == 3 and .skipped_lines == 2 and .same == 1
  and .differences == {"a_blocks_b_allows bash_protected_path_text_match seen": 2}' \
  'a replay counts the commands of a file' \
  shell "exec:$CASE/echoes" --commands "$CASE/commands" --lines "$CASE/lines"
if grep -q agmarker "$CASE/out" "$CASE/err" "$CASE/lines" || [ "$(cut -f1 "$CASE/lines" | tr '\n' ' ')" != '1 2 ' ]; then
  failed=1
  echo 'not ok - a replay prints no command text and writes the line numbers that differ'
  sed 's/^/  /' "$CASE/out" "$CASE/err" "$CASE/lines"
else
  echo 'ok - a replay prints no command text and writes the line numbers that differ'
fi

exit "$failed"
