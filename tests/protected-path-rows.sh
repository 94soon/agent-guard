#!/usr/bin/env sh
# Synthetic hook inputs only: none of the command strings below are executed.
# Table-driven PreToolUse verdicts for protected paths: the Bash path-text gate
# (fixture corpora and accepted false positives) and the Grep and Glob fields.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
TESTTMP=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-path-rows.XXXXXX") || exit 1
trap 'rm -rf "$TESTTMP"' EXIT HUP INT TERM
OUT="$TESTTMP/out"
ERR="$TESTTMP/err"
export AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
unset AI_AGENT AGENT_GUARD_HOOK_TIMING
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks"
# A looser setting reaches agent-facing commands only from the personal
# settings file; the shim writes each call's settings under this HOME.
export HOME="$TESTTMP/home" AG_TEST_HOME_ROOT="$TESTTMP"
mkdir -p "$HOME"
AG_CLI="$ROOT/tests/helpers/agent-guard-personal"

pass=0
fail=0

ok() {
  pass=$((pass + 1))
  printf 'ok - %s\n' "$*"
}

not_ok() {
  fail=$((fail + 1))
  printf 'not ok - %s\n' "$*"
}

expect_json_status() {
  expected=$1
  name=$2
  printf '%s' "$3" | "$AG_CLI" "$4" >"$OUT" 2>"$ERR"
  status=$?
  if [ "$status" -eq "$expected" ]; then
    ok "$name"
  else
    not_ok "$name (expected $expected, got $status)"
    sed 's/^/  stdout: /' "$OUT"
    sed 's/^/  stderr: /' "$ERR"
  fi
}

# A star that stands for one entry character must come with a pinned letter,
# and a jq filter's field names are not file operands. Each case runs through
# both hosts' native event shapes.
star_stand_in_cases="$TESTTMP/bash-star-stand-in.cases"
star_stand_in_dir="$TESTTMP/bash-star-stand-in"
mkdir -p "$star_stand_in_dir"
: >"$star_stand_in_cases"
for star_stand_in_fixtures in "$ROOT/tests/fixtures/bash-star-stand-in.json" \
  "$ROOT/tests/fixtures/bash-jq-field-names.json"; do
  if jq -e 'type == "array" and length > 0' "$star_stand_in_fixtures" >/dev/null \
    && jq -c '.[]' "$star_stand_in_fixtures" >>"$star_stand_in_cases"; then
    ok "${star_stand_in_fixtures##*/} fixture corpus is valid and non-empty"
  else
    not_ok "${star_stand_in_fixtures##*/} fixture corpus is valid and non-empty"
  fi
done
while IFS= read -r star_stand_in_fixture; do
  star_stand_in_expected=$(printf '%s' "$star_stand_in_fixture" | jq -r '.expected_status')
  star_stand_in_name=$(printf '%s' "$star_stand_in_fixture" \
    | jq -r '.classification + ": " + .description')
  for star_stand_in_host in claude codex; do
    case "$star_stand_in_host" in
      codex) star_stand_in_shape='{tool_name:"Bash",tool_input:{command:$c,workdir:$d}}' ;;
      *) star_stand_in_shape='{tool_name:"Bash",tool_input:{command:$c},cwd:$d}' ;;
    esac
    printf '%s' "$star_stand_in_fixture" \
      | jq -c --arg d "$star_stand_in_dir" ".command as \$c | $star_stand_in_shape" \
      | AGENT_GUARD_HOOK_HOST=$star_stand_in_host "$AG_CLI" hook-pre-tool \
        >"$OUT" 2>"$ERR"
    star_stand_in_status=$?
    if [ "$star_stand_in_status" -eq "$star_stand_in_expected" ] \
      && { [ "$star_stand_in_expected" -eq 0 ] \
        || grep -Fq 'reason=bash_protected_path_text_match' "$ERR"; }; then
      ok "[$star_stand_in_host] $star_stand_in_name"
    else
      not_ok "[$star_stand_in_host] $star_stand_in_name (expected $star_stand_in_expected, got $star_stand_in_status)"
      sed 's/^/  stderr: /' "$ERR"
    fi
  done
done <"$star_stand_in_cases"

expect_json_status 2 "Grep on explicit sensitive path is blocked" \
  '{"tool_name":"Grep","tool_input":{"pattern":"API_KEY","path":".env"}}' \
  hook-pre-tool

expect_json_status 2 "broad Grep content search for secrets is blocked" \
  '{"tool_name":"Grep","tool_input":{"pattern":"API_KEY","path":".","output_mode":"content"}}' \
  hook-pre-tool

expect_json_status 0 "broad Grep files-only search for secrets is allowed" \
  '{"tool_name":"Grep","tool_input":{"pattern":"API_KEY","path":".","output_mode":"files_with_matches"}}' \
  hook-pre-tool

expect_json_status 0 "broad Grep content search for benign text is allowed" \
  '{"tool_name":"Grep","tool_input":{"pattern":"TODO","path":".","output_mode":"content"}}' \
  hook-pre-tool

# #187: a Grep content pattern is a regex, not a read target; only path-shaped
# fields (path, glob) and unknown fields go through the deny-path gate.
expect_json_status 0 "#187 Grep pattern that looks like a deny-listed name is allowed" \
  '{"tool_name":"Grep","tool_input":{"pattern":".key","path":"."}}' \
  hook-pre-tool

expect_json_status 0 "#187 Grep pattern ending in a deny-listed extension is allowed" \
  '{"tool_name":"Grep","tool_input":{"pattern":"foo.key"}}' \
  hook-pre-tool

expect_json_status 0 "#187 Grep pattern naming a deny-listed basename is allowed" \
  '{"tool_name":"Grep","tool_input":{"pattern":".env","path":".","output_mode":"files_with_matches"}}' \
  hook-pre-tool

expect_json_status 0 "#187 Grep pattern naming a deny-listed key file is allowed" \
  '{"tool_name":"Grep","tool_input":{"pattern":"id_rsa","path":"."}}' \
  hook-pre-tool

expect_json_status 2 "#187 Grep path on a deny-listed file still blocks with a benign pattern" \
  '{"tool_name":"Grep","tool_input":{"pattern":"TODO","path":".env"}}' \
  hook-pre-tool

expect_json_status 2 "#187 Grep glob selecting deny-listed files still blocks" \
  '{"tool_name":"Grep","tool_input":{"pattern":"TODO","path":".","glob":"*.pem"}}' \
  hook-pre-tool

expect_json_status 2 "#187 Grep unknown string field naming a deny-listed path still blocks" \
  '{"tool_name":"Grep","tool_input":{"pattern":"TODO","path":".","extra":"id_rsa"}}' \
  hook-pre-tool

expect_json_status 2 "#187 Glob pattern is a path glob and still blocks" \
  '{"tool_name":"Glob","tool_input":{"pattern":"*.pem","path":"."}}' \
  hook-pre-tool

expect_json_status 2 "#187 Glob pattern naming dotenv files still blocks" \
  '{"tool_name":"Glob","tool_input":{"pattern":".env*"}}' \
  hook-pre-tool

expect_json_status 2 "#187 Grep with a JSON-encoded tool_input still blocks on path" \
  '{"tool_name":"Grep","tool_input":"{\"pattern\":\"TODO\",\"path\":\".env\"}"}' \
  hook-pre-tool

expect_json_status 0 "#187 Grep with a JSON-encoded tool_input still exempts pattern" \
  '{"tool_name":"Grep","tool_input":"{\"pattern\":\".key\",\"path\":\".\"}"}' \
  hook-pre-tool

# The exemption covers a content regex only: an option-shaped pattern could make
# ripgrep read patterns FROM a file on a host that passes it positionally, and a
# non-string pattern is not a regex. Both stay under the every-leaf gate.
expect_json_status 2 "#187 Grep option-shaped pattern naming a deny-listed file still blocks" \
  '{"tool_name":"Grep","tool_input":{"pattern":"--file=.env","path":"."}}' \
  hook-pre-tool

expect_json_status 2 "#187 Grep short-option pattern naming a deny-listed file still blocks" \
  '{"tool_name":"Grep","tool_input":{"pattern":"-f.env","path":"."}}' \
  hook-pre-tool

expect_json_status 2 "#187 Grep object-valued pattern naming a deny-listed path still blocks" \
  '{"tool_name":"Grep","tool_input":{"pattern":{"path":".env"}}}' \
  hook-pre-tool

expect_json_status 2 "#187 Grep array-valued pattern naming a deny-listed path still blocks" \
  '{"tool_name":"Grep","tool_input":{"pattern":[".env"]}}' \
  hook-pre-tool

expect_json_status 2 "#187 Grep secret-shaped pattern in broad content mode still blocks" \
  '{"tool_name":"Grep","tool_input":{"pattern":"private.key","path":".","output_mode":"content"}}' \
  hook-pre-tool

# Bash provides one opaque command string, so source operands that look like
# protected paths stay blocked; only the search pattern of a plain grep/rg and
# a new openssl output path are left out. These policy-only fixtures verify both
# the actionable diagnosis and the supported structured/script alternatives;
# none of the embedded commands is executed. The ground-truth script runs them.
ambiguous_bash_fixtures="$ROOT/tests/fixtures/ambiguous-bash-protected-path.json"
ambiguous_bash_cases="$TESTTMP/ambiguous-bash-protected-path.cases"
if jq -e 'type == "array" and length > 0' "$ambiguous_bash_fixtures" >/dev/null \
  && jq -c '.[]' "$ambiguous_bash_fixtures" >"$ambiguous_bash_cases"; then
  ok "ambiguous Bash protected-path fixture corpus is valid and non-empty"
else
  not_ok "ambiguous Bash protected-path fixture corpus is valid and non-empty"
fi
while IFS= read -r ambiguous_bash_fixture; do
  ambiguous_bash_description=$(printf '%s' "$ambiguous_bash_fixture" \
    | jq -r '.classification + ": " + .description')
  expect_json_status "$(printf '%s' "$ambiguous_bash_fixture" | jq -r '.expected_status')" \
    "$ambiguous_bash_description" \
    "$(printf '%s' "$ambiguous_bash_fixture" | jq -c '.event')" \
    hook-pre-tool

  ambiguous_bash_reason=$(printf '%s' "$ambiguous_bash_fixture" \
    | jq -r '.expected_reason // empty')
  if [ -n "$ambiguous_bash_reason" ]; then
    if grep -Fq "reason=$ambiguous_bash_reason" "$ERR"; then
      ok "$ambiguous_bash_description emits a stable reason"
    else
      not_ok "$ambiguous_bash_description emits a stable reason"
      sed 's/^/  stderr: /' "$ERR"
    fi
  elif grep -Fq 'reason=bash_protected_path_text_match' "$ERR"; then
    not_ok "$ambiguous_bash_description does not emit the Bash path-text reason"
    sed 's/^/  stderr: /' "$ERR"
  else
    ok "$ambiguous_bash_description does not emit the Bash path-text reason"
  fi
done <"$ambiguous_bash_cases"

# Issue #426: a named template under a directory (`<name>.env.example`) is the
# same template for a Bash read on both hosts, directly and after a static
# `./` cd. A runtime sibling in the same command keeps the block.
for env_example_host in claude codex; do
  for env_example_case in \
    "0|cat infra/test-ops.env.example" \
    "0|sed -n 1,80p infra/test-ops.env.example" \
    "0|cd ./infra && cat test-ops.env.example" \
    "2|cat infra/test-ops.env.example infra/test-ops.env"; do
    env_example_expected=${env_example_case%%|*}
    env_example_command=${env_example_case#*|}
    jq -nc --arg c "$env_example_command" '{tool_name:"Bash",tool_input:{command:$c}}' \
      | AGENT_GUARD_HOOK_HOST=$env_example_host \
          "$AG_CLI" hook-pre-tool >"$OUT" 2>"$ERR"
    env_example_status=$?
    if [ "$env_example_status" -eq "$env_example_expected" ]; then
      ok "Bash $env_example_command exits $env_example_expected ($env_example_host)"
    else
      not_ok "Bash $env_example_command exits $env_example_expected ($env_example_host, got $env_example_status)"
      sed 's/^/  stderr: /' "$ERR"
    fi
  done
done

# #99 asked for the deny-read globs to stop matching words that are not read
# operands: `echo foo.key` and `jq -r .key data.json` block as if a private key
# had been opened, and nothing is read in either case.
#
# A command-position narrowing was written for this and is deliberately NOT
# here. Every revision of it leaked a real read, eight times over, because the
# gate is a text test and the shell is not: newline and `&` start another
# command, `|` hands the dropped word to `xargs cat`, a path- or quote-qualified
# name resolves to a different program than the one compared, an external
# binary resolves through PATH at execution time, and — the one that ended it —
# an exported Bash function named `echo` or `printf` beats the builtin, so even
# a builtin name does not identify what will run. A gate that cannot name the
# program cannot safely drop its operands, so it drops none: the #99 false
# positive stays, and the read stays blocked.
#
# One deliberate exception: bash_neutralize_jq_field_names drops field names
# from the filter of a plain `jq` (also `command jq` or a jq under a fixed
# system directory such as /usr/bin) in a fully literal command (its fixture is
# tests/fixtures/bash-jq-field-names.json). It does not drop an operand; every
# other word, the jq file operands included, is still checked, and any
# redefinition of jq in the command text keeps the old block. What it cannot
# see is a jq function or PATH shim left by an earlier command. The owner
# accepted that residual (2026-10-27): earlier-command state already gets past
# this text gate without jq, for example a path assembled from variables set in
# a previous call.
#
# The exts are composed at runtime because a literal in this file would trip the
# gate under test.
NONPATH_KEY=$(printf 'k%s' 'ey')
NONPATH_PEM=$(printf 'p%s' 'em')

# The accepted cost of the decision above: a word that merely ends in a listed
# extension still blocks, whatever command it sits under. Pinned so that any
# future narrowing has to change these lines on purpose.
for nonpath_case in \
  "echo foo.$NONPATH_KEY" \
  "echo see also foo.$NONPATH_PEM" \
  "echo see also foo.env" \
  "printf '%s' foo.$NONPATH_KEY" \
  "yq -r .$NONPATH_KEY data.yaml" \
  "./jq .$NONPATH_KEY"; do
  expect_json_status 2 "#99 Bash '$nonpath_case' keeps the accepted false positive" \
    "$(jq -nc --arg c "$nonpath_case" \
      '{tool_name:"Bash",tool_input:{command:$c}}')" \
    hook-pre-tool
done

# Every case below reads the file for real (verified with `bash -c` against a
# fixture directory) and was ALLOWED by some revision of the narrowing. They all
# block trivially now that nothing is stripped; they stay as the standing
# counter-examples any re-attempt has to answer. Bare `jq .env` left this list
# with the jq exception above: it reads the file only through a jq function or
# shim defined before the command, the residual named there.
nonpath_newline_env=$(printf 'echo hi\ncat .env')
nonpath_newline_ssh=$(printf 'echo one\necho two\ncat .ssh/id_rsa')
nonpath_newline_sec=$(printf 'printf x\ncat secrets.json')
for nonpath_case in \
  "cat .env" \
  "cat foo.$NONPATH_PEM" \
  "jq . .env" \
  "jq -r .name .env" \
  "jq -f prog.jq .env" \
  "cat .env | jq .$NONPATH_KEY" \
  "echo \$(cat .env)" \
  "echo x > .env" \
  "echo x >.env" \
  "$nonpath_newline_env" \
  "$nonpath_newline_ssh" \
  "$nonpath_newline_sec" \
  "echo a & cat .env" \
  "echo a&cat .ssh/id_rsa" \
  "echo a & cat .netrc" \
  "echo a & cat .git-credentials" \
  "echo a & head -c 100 secrets.json" \
  "echo .env | xargs cat" \
  "printf %s .env | xargs cat" \
  "echo .ssh/id_rsa | xargs cat" \
  "echo .env | xargs -I{} cat {}" \
  "command echo .env | xargs cat" \
  "sudo echo .env | xargs cat" \
  "FOO=1 echo .env | xargs cat" \
  "./echo .env" \
  "/tmp/printf .env" \
  "./jq .env" \
  "bin/echo .env" \
  "/usr/bin/echo .env" \
  "'echo foo' .env" \
  "\"echo foo\" .env" \
  "'echo' .env" \
  "\"echo\" .env" \
  "yq .env" \
  "yq -r .env" \
  "gojq . .env" \
  "jaq . .env"; do
  expect_json_status 2 \
    "#99 Bash a read target still blocks: '$(printf '%s' "$nonpath_case" | tr '\n' '~')'" \
    "$(jq -nc --arg c "$nonpath_case" \
      '{tool_name:"Bash",tool_input:{command:$c}}')" \
    hook-pre-tool
done

printf '%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
