#!/usr/bin/env sh
# Synthetic text only. A value that only names something (an environment
# variable, a Secret or a branch) stays readable in tool output, and a value
# that is a credential stays masked. Every input is assembled at run time from
# pieces, so this file holds no credential-shaped literal. Each row runs on
# both hosts: Claude PostToolUse rewrites updatedToolOutput, Codex
# PostToolUse blocks and returns the same sanitized text in additionalContext.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
GUARD=${AGENT_GUARD_TEST_BINARY:-$ROOT/plugins/agent-guard/bin/agent-guard}
CASE_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-token-name.XXXXXX") || exit 1
trap 'rm -rf "$CASE_ROOT"' EXIT HUP INT TERM
mkdir "$CASE_ROOT/home"
export HOME="$CASE_ROOT/home" AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
export AGENT_GUARD_PII_HOOK_MODE=off AGENT_GUARD_PROMPT_GUARD_MODE=block
export AGENT_GUARD_INFRA_FAILURE_MODE=open
export AGENT_GUARD_WARNING_DIR="$CASE_ROOT/warnings"
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks"
export AG_TEST_CLI="$GUARD" AG_TEST_HOME_ROOT="$CASE_ROOT"
GUARD="$ROOT/tests/helpers/agent-guard-personal"
export AGENT_GUARD_GITLEAKS_CONFIG="$ROOT/plugins/agent-guard/config/gitleaks.toml"
unset AGENT_GUARD_OUTPUT_REDACT AGENT_GUARD_KEY_NAME_REDACT AI_AGENT

failed=0
checked=0
ok() { checked=$((checked + 1)); printf 'ok - token name %s: %s\n' "$checked" "$1"; }
fail() {
  checked=$((checked + 1))
  failed=$((failed + 1))
  printf 'not ok - token name %s: %s\n' "$checked" "$1"
}

# Pieces. Key and value words are joined here and nowhere else.
rand_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
up() { printf '%s' "$1" | tr a-z A-Z; }
M='[REDACTED]'
sw=$(printf '%s%s' sec ret)
tw=$(printf '%s%s' tok en)
SW=$(up "$sw")
TW=$(up "$tw")
Tw="$(printf '%s' "$tw" | cut -c1 | tr a-z A-Z)$(printf '%s' "$tw" | cut -c2-)"
# Keys.
K_SK="${sw}Key"
K_SK_SET="runtime${Tw}.${K_SK}"
K_ENV_SK="RUNTIME_${TW}_${SW}_KEY"
K_UPPER_SK="${SW}_KEY"
# Values: the shapes the exemptions and the controls are about.
ENV_NAME="RUNTIME_${TW}"
ENV_LONG="${ENV_NAME}_${SW}_NAME"
ENV_DIGIT="S3_ACCESS_KEY"
BAD_DIGIT_TAIL="RUNTIME_${TW}3X"
BAD_LOWER="RUNTIME_${tw}"
BAD_SINGLE=$(printf '%s%s' REPL ACE)
UPPER20="Q7$(rand_hex 9 | tr a-f A-F)"
MIXED20="q7$(rand_hex 9)"
[ "${#UPPER20}" -eq 20 ] && [ "${#MIXED20}" -eq 20 ] \
  || { fail "generated values have the wrong length"; exit 1; }

# $1 host, $2 label, $3 text, $4 expected stdout (empty: left untouched).
post_case() {
  jq -nc --arg t "$3" \
    '{session_id:"token-name",hook_event_name:"PostToolUse",tool_name:"Bash",
      tool_input:{command:"git diff"},
      tool_response:{stdout:$t,stderr:"",interrupted:false}}' \
    | AGENT_GUARD_HOOK_HOST=$1 "$GUARD" hook-post-tool >"$CASE_ROOT/out" 2>"$CASE_ROOT/err"
  status=$?
  if [ "$status" -ne 0 ]; then
    fail "$1 post-tool $2: exit $status"
  elif [ -z "$4" ]; then
    if [ -s "$CASE_ROOT/out" ]; then fail "$1 post-tool $2: expected the output untouched"
    else ok "$1 post-tool $2 is left untouched"; fi
  else
    if [ "$1" = claude ]; then
      jq -e --arg m "$4" '.hookSpecificOutput.updatedToolOutput.stdout == $m' \
        "$CASE_ROOT/out" >/dev/null 2>&1
    else
      jq -e --arg m "$4" \
        '.decision == "block"
         and ((.hookSpecificOutput.additionalContext
               | sub("^Agent Guard sanitized tool output:\n"; "")
               | fromjson | .stdout) == $m)' \
        "$CASE_ROOT/out" >/dev/null 2>&1
    fi
    if [ $? -eq 0 ]; then ok "$1 post-tool $2 is masked"
    else fail "$1 post-tool $2: masked text differs"; fi
  fi
}
# $1 host, $2 label, $3 text, $4 expected exit status.
prompt_case() {
  jq -nc --arg p "$3" '{session_id:"token-name",hook_event_name:"UserPromptSubmit",prompt:$p}' \
    | AGENT_GUARD_HOOK_HOST=$1 "$GUARD" hook-user-prompt >"$CASE_ROOT/out" 2>"$CASE_ROOT/err"
  status=$?
  if [ "$status" -eq "$4" ]; then ok "$1 prompt $2 exits $4"
  else fail "$1 prompt $2: expected $4 got $status"; fi
}
# $1 label, $2 text, $3 expected stdout (empty: untouched), on both hosts.
row() {
  post_case claude "$1" "$2" "$3"
  post_case codex "$1" "$2" "$3"
}

# Fix A: an environment variable name is a name, not a value.
nl='
'
row "key fields hold environment variable names" \
  "  ${K_SK}: ${ENV_NAME}${nl}- name: ${ENV_NAME}${nl}  value: ${ENV_LONG}" ""
row "helm --set sets an environment variable name" \
  "--set ${K_SK_SET}=${ENV_NAME}" ""
row "quoted environment assignment holds an environment variable name" \
  "${K_ENV_SK}=\"${ENV_NAME}\"" ""
row "capital field holds a name with a digit" "${K_UPPER_SK}: ${ENV_DIGIT}" ""
prompt_case claude "key field with an environment variable name" "  ${K_SK}: ${ENV_NAME}" 0
prompt_case codex "key field with an environment variable name" "  ${K_SK}: ${ENV_NAME}" 0

# Controls: values that look close to a name stay masked.
row "single capital word" "${sw}: ${BAD_SINGLE}" "${sw}: ${M}"
row "random capitals and digits" "${tw}: ${UPPER20}" "${tw}: ${M}"
row "name with a digit then a capital" "${K_UPPER_SK}: ${BAD_DIGIT_TAIL}" "${K_UPPER_SK}: ${M}"
row "name with a lowercase word" "${K_UPPER_SK}: ${BAD_LOWER}" "${K_UPPER_SK}: ${M}"
row "random lowercase and digits" "  ${K_SK}: ${MIXED20}${nl}x-${MIXED20}-y" "  ${K_SK}: ${M}${nl}x-${M}-y"
for host in claude codex; do
  AGENT_GUARD_KEY_NAME_REDACT=on
  export AGENT_GUARD_KEY_NAME_REDACT
  post_case "$host" "environment variable names with the key-name setting on" \
    "  ${K_SK}: ${ENV_NAME}${nl}- name: ${ENV_LONG}" "  ${K_SK}: ${M}${nl}- name: ${M}_${SW}_NAME"
  unset AGENT_GUARD_KEY_NAME_REDACT
done
prompt_case claude "key field with a kebab-case name" "  ${K_SK}: runtime-${tw}" 2

printf '1..%s\n' "$checked"
[ "$failed" -eq 0 ]
