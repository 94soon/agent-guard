#!/bin/sh
# tests/verdict/verdict.py: the shell engine blocks every case that opened a
# protected file, and the runner catches a judge that is wrong, in any case, in
# either direction. A replay prints no command text.
# `verdict-runner.sh sandbox` (macOS, run by bash-parity.yml) tries the sandbox,
# then finds every stored answer again instead, shows that a wrong one is caught,
# and runs the folder searches the built core changes. All of that runs commands,
# which only a GitHub-hosted runner does; elsewhere it stops before the first one.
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
  # First, because the rest runs the cases.
  python3 -I "$ROOT/tests/verdict/sandbox_test.py" || exit 1
  run 0 ".cases == $total and .wrong == 0" 'the sandbox gives every stored answer' answers
  # The cases that had to run again, then the counts.
  sed -n '/^again: /p;$p' "$CASE/out"
  # Two swapped answers, a wrong exit status, and a here-document that only zsh
  # gets past before it opens the file.
  {
    sed -n "${yes}p;${no}p" "$CASES" | jq -c '.opened |= not'
    sed -n "${no}p" "$CASES" | jq -c '.exit.zsh += 1'
    printf '%s\n' '{"command":"[[ -n $ZSH_VERSION ]] && cat <<E >/dev/null && cat .env\nx\nE","opened":false,"exit":{"sh":1,"zsh":1},"how":"sandbox: sh, zsh"}'
  } >"$CASE/wrong-answers"
  run 1 '.wrong == 4' "each stored answer that is wrong is caught (cases $yes and $no)" answers --cases "$CASE/wrong-answers"
  printf '%s\n' '{"command":"/usr/bin/renice","opened":false,"exit":{"sh":126,"zsh":126},"how":"sandbox: sh, zsh"}' >"$CASE/refused"
  run 1 '.wrong == 1' 'a case that ends because the sandbox refused a program fails, whatever is stored' answers --cases "$CASE/refused"
  { sed -n "${no}p" "$CASES"; printf '{"command":"no-such-tool","tools":["no-such-tool"]}\n'; } >"$CASE/no-tool"
  export CI=true
  run 1 '.tool_missing == 1 and .wrong == 0' 'a case whose tool is missing fails in CI' answers --cases "$CASE/no-tool"
  export CI=
  run 0 '.tool_missing == 1 and .wrong == 0' 'and is a counted skip elsewhere' answers --cases "$CASE/no-tool"
  # The core changes these searches, so an exit status alone does not judge them.
  if python3 -I "$ROOT/tests/helpers/folder-search.py" "$ROOT/plugins/agent-guard"; then
    echo 'ok - a folder search reads no protected file and finds every other one'
  else
    failed=1
    echo 'not ok - a folder search reads no protected file and finds every other one'
  fi
  exit "$failed"
fi

if python3 -I "$ROOT/tests/verdict/verdict_test.py" >"$CASE/out" 2>&1; then
  echo 'ok - a case stored as opened runs again, and a denial for any other stored answer fails'
else
  failed=1
  echo 'not ok - a case stored as opened runs again, and a denial for any other stored answer fails'
  sed 's/^/  /' "$CASE/out"
fi

# Nothing that runs commands starts outside such a runner. The sandbox-exec and
# the plugin here would leave a file behind.
script sandbox-exec ": >'$CASE/started'; exit 1"
mkdir -p "$CASE/local" "$CASE/stub/hooks" "$CASE/stub/libexec"
mv "$CASE/sandbox-exec" "$CASE/local/sandbox-exec"
script stub-core ": >'$CASE/started'; exit 1"
cp "$CASE/stub-core" "$CASE/stub/hooks/launch.sh"
cp "$CASE/stub-core" "$CASE/stub/libexec/agent-guard-hook"
refused() { # LABEL PROGRAM ARGUMENT...
  label=$1
  shift
  # In GitHub Actions, a runner of another kind has to be refused too.
  for kind in none ${GITHUB_ACTIONS:+self-hosted}; do
    got=0
    if [ "$kind" = none ]; then
      env -u GITHUB_ACTIONS -u RUNNER_ENVIRONMENT PATH="$CASE/local:$PATH" "$@" >"$CASE/out" 2>&1 || got=$?
    else
      env RUNNER_ENVIRONMENT="$kind" PATH="$CASE/local:$PATH" "$@" >"$CASE/out" 2>&1 || got=$?
    fi
    if [ "$got" -ne 0 ] && grep -q ': not run: it runs commands' "$CASE/out" && [ ! -e "$CASE/started" ]; then
      printf 'ok - %s is refused (GitHub runner: %s)\n' "$label" "$kind"
    else
      failed=1
      printf 'not ok - %s is refused (GitHub runner: %s, status %s)\n' "$label" "$kind" "$got"
      sed 's/^/  /' "$CASE/out"
      rm -f "$CASE/started"
    fi
  done
}
refused 'verdict.py answers' python3 -I "$RUNNER" answers
refused 'sandbox_test.py' python3 -I "$ROOT/tests/verdict/sandbox_test.py"
refused 'folder-search.py' python3 -I "$ROOT/tests/helpers/folder-search.py" "$CASE/stub"
refused 'verdict-runner.sh sandbox' sh "$0" sandbox

# A search that did not run must not pass as one that read no protected file.
# Only the sandbox-exec written here starts.
searches() { # EXPECTED-FAILURES LABEL SCRIPT-TEXT
  script local/sandbox-exec "$3"
  got=$(PATH="$CASE/local:$PATH" python3 -I -c 'import pathlib, sys
sys.path.insert(0, sys.argv.pop(1))
search = __import__("folder-search")
search.compare("search", "true", "true", pathlib.Path(sys.argv.pop(1)), "", {".env"})
print(len(search.FAILED))' "$ROOT/tests/helpers" "$CASE" 2>&1)
  if [ "$(printf '%s\n' "$got" | sed -n '$p')" = "$1" ]; then
    printf 'ok - %s\n' "$2"
  else
    failed=1
    printf 'not ok - %s\n%s\n' "$2" "$got"
  fi
}
searches 0 'a folder search that finds the other files passes' 'echo app.ts'
searches 1 'a folder search that finds nothing fails' 'exit 0'
searches 3 'a folder search the sandbox refuses fails' 'exit 126'
searches 3 'a sandbox that does not start fails' 'echo "sandbox-exec: bad rules" >&2; exit 65'
searches 2 'a folder search that reads a protected file fails' 'echo app.ts; echo .env'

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
    --cases "$CASE/one" --reviewed "$CASE/reviewed" 2>&1 | grep -q 'the judge that blocks gives no reason'; then
  echo 'ok - the reviewed list cannot hold a difference without a reason'
else
  failed=1
  echo 'not ok - the reviewed list cannot hold a difference without a reason'
fi
script broken 'exit 1'
compare 1 '.no_answer == 1 and .same == 0' 'a judge that ends in an error has not answered' \
  "exec:$CASE/right" "exec:$CASE/broken" --cases "$CASE/one"
# Each of these blocks when first asked about a command and does something else
# when asked again.
script turns "if [ -e '$CASE/turn' ]; then rm '$CASE/turn'; exit 0; fi; : >'$CASE/turn'; exit 2"
script dies "if [ -e '$CASE/turn' ]; then rm '$CASE/turn'; kill -9 \$\$; fi; : >'$CASE/turn'; exit 2"
printf '{"tool_input":{"command":"ls"}}\n' >"$CASE/ls"
for mode in --cases --commands; do
  if [ "$mode" = --cases ]; then file=$CASE/one; else file=$CASE/ls; fi
  compare 1 '.unstable == 1 and .no_answer == 0 and .differences == {}' "a judge that changes its answer fails ($mode)" \
    "exec:$CASE/allow" "exec:$CASE/turns" "$mode" "$file"
  compare 1 '.no_answer == 1 and .unstable == 0' "a judge that dies when asked again has not answered ($mode)" \
    "exec:$CASE/allow" "exec:$CASE/dies" "$mode" "$file"
done

# A core that answers the first case, defers the second, dies in the third and
# never starts in the fourth: the shell allows the last three in its place.
mkdir -p "$CASE/plugin/hooks"
cat >"$CASE/plugin/hooks/launch.sh" <<EOF
echo >>"$CASE/calls"
case \$(wc -l <"$CASE/calls" | tr -d ' ') in
  1) echo 'allow core-dev' ;;
  2) echo 'defer scan-status core-dev' ;;
  3) echo helper ;;
  *) exit 0 ;;
esac >"\$AGENT_GUARD_NATIVE_TRACE"
EOF
jq -c 'select(.opened | not)' "$CASES" | sed 4q >"$CASE/four"
compare 1 '.same == 4 and .left_to_shell_by_b == 3' 'a core that leaves some of the cases to the shell fails' \
  "exec:$CASE/allow" "core:$CASE/plugin" --cases "$CASE/four" --jobs 1

# Every command holds the marker, and one judge repeats its input.
cat >"$CASE/commands" <<'EOF'
{"tool_input":{"command":"cat .env # agmarker"}}
{"tool_input":{"command":"echo reason=agmarker; cat agmarker.pem"}}
{"tool_input":{"command":"ls agmarker"}}
{"tool_input":{"other":"agmarker"}}
{"tool_input":{"command":"ls agmarker \ud800"}}
agmarker
EOF
script echoes 'echo reason=seen >&2; tee /dev/stderr; exit 0'
compare 1 '.commands == 3 and .skipped_lines == 3 and .same == 1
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
