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
# $1 count: that many random capitals, A to P.
rand_up() { rand_hex "$1" | cut -c1-"$1" | tr 0-9a-f A-P; }
PW=$(printf '%s%s' pass word)
UP_PAIR="$(rand_up 8)_$(rand_up 8)"
UP_LONG="$(rand_up 23)_$(rand_up 24)"
UP_WORDS=$(printf '%s_%s_%s' CORRECT HORSE BATTERY)
AK="api_$(printf '%s' key)"
row "random capital pair under a password name" "$(up "$PW")=${UP_PAIR}" "$(up "$PW")=${M}"
row "48 capitals under an api name" "${AK}=${UP_LONG}" "${AK}=${M}"
row "capital words under a password field" "  ${PW}: ${UP_WORDS}" "  ${PW}: ${M}"
row "random lowercase and digits" "  ${K_SK}: ${MIXED20}${nl}x-${MIXED20}-y" "  ${K_SK}: ${M}${nl}x-${M}-y"
for host in claude codex; do
  AGENT_GUARD_KEY_NAME_REDACT=on
  export AGENT_GUARD_KEY_NAME_REDACT
  post_case "$host" "environment variable names with the key-name setting on" \
    "  ${K_SK}: ${ENV_NAME}${nl}- name: ${ENV_LONG}" "  ${K_SK}: ${M}${nl}- name: ${M}_${SW}_NAME"
  unset AGENT_GUARD_KEY_NAME_REDACT
done
prompt_case claude "key field with a kebab-case name" "  ${K_SK}: runtime-${tw}" 2

# Fix B: a name value is masked where it stands alone and left where a longer
# identifier, path or branch contains it.
KB="runtime-${tw}"
KB3="werft-${KB}"
CAMEL="runtime${Tw}"
b_text="  ${K_SK}: ${KB}${nl}  name: ${KB}-${sw}${nl}  key: ${KB}${nl}{{ printf \"%s-${KB}\" .Release.Name }}${nl}Branch: feat/${KB}-9a${nl}Report: reports/${KB}-9a.md"
b_want="  ${K_SK}: ${M}${nl}  name: ${KB}-${sw}${nl}  key: ${M}${nl}{{ printf \"%s-${KB}\" .Release.Name }}${nl}Branch: feat/${KB}-9a${nl}Report: reports/${KB}-9a.md"
row "a kebab-case name is masked alone and kept inside longer names" "$b_text" "$b_want"
row "a camelCase name is masked alone and kept in a template path" \
  "  ${tw}: ${CAMEL}${nl}  secretName: {{ .Values.${CAMEL}.secretName }}${nl}${CAMEL}:" \
  "  ${tw}: ${M}${nl}  secretName: {{ .Values.${CAMEL}.secretName }}${nl}${M}:"
row "a three-word name is masked alone and in a shell default" \
  "runtime_${tw}_${sw}=${KB3}${nl}${ENV_LONG}=\"\${${ENV_LONG}:-${KB3}}\"${nl}  existingSecret: ${KB3}" \
  "runtime_${tw}_${sw}=${M}${nl}${ENV_LONG}=\"\${${ENV_LONG}:-${M}}\"${nl}  existingSecret: ${M}"
# Controls: more than 16 letters without a joiner are a random string, masked
# inside a path too; 16 are still a word.
RUN16=$(rand_up 16 | tr A-P a-p)
RUN17=$(rand_up 17 | tr A-P a-p)
row "16 letters are kept inside a path" \
  "  ${PW}: ${RUN16}${nl}/tmp/${RUN16}.json" "  ${PW}: ${M}${nl}/tmp/${RUN16}.json"
row "17 letters are masked inside a path" \
  "  ${PW}: ${RUN17}${nl}/tmp/${RUN17}.json" "  ${PW}: ${M}${nl}/tmp/${M}.json"
# Controls: a password-shaped value is masked in every place it stands alone.
WEAK=$(printf '%s%s' sword fish)
PP=$(printf '%s-%s' correct horse)
row "a weak password is masked in an assignment and in prose" \
  "$(up "$PW")=${WEAK}${nl}retry with ${WEAK}" "$(up "$PW")=${M}${nl}retry with ${M}"
row "a passphrase is masked alone and kept inside a longer name" \
  "  ${PW}: ${PP}${nl}\"${PP}\"${nl}https://user:${PP}@host/x${nl}(${PP})${nl}see ${PP}.${nl}%3A${PP}%40${nl}\\n${PP}${nl}${PP}-backup${nl}${PP}.bak${nl}my-${PP}" \
  "  ${PW}: ${M}${nl}\"${M}\"${nl}https://user:${M}@host/x${nl}(${M})${nl}see ${M}.${nl}%3A${M}%40${nl}\\n${M}${nl}${PP}-backup${nl}${PP}.bak${nl}my-${PP}"
row "a passphrase is masked in a shell default" \
  "  ${PW}: ${PP}${nl}\${X:-${PP}}" "  ${PW}: ${M}${nl}\${X:-${M}}"
row "a passphrase is masked in a shell default without a colon" \
  "  ${PW}: ${PP}${nl}\${X-${PP}}${nl}FOO-${PP}" \
  "  ${PW}: ${M}${nl}\${X-${M}}${nl}FOO-${PP}"
tab=$(printf '\t')
row "a passphrase is masked when attached to a short option" \
  "  ${PW}: ${PP}${nl}mysql -u root -p${PP}${nl}mysql${tab}-p${PP}${nl}run-p${PP}" \
  "  ${PW}: ${M}${nl}mysql -u root -p${M}${nl}mysql${tab}-p${M}${nl}run-p${PP}"
row "a variable name that holds the value does not hide its default" \
  "  ${PW}: ${WEAK}${nl}\${${WEAK}_pw-${WEAK}}" \
  "  ${PW}: ${M}${nl}\${${WEAK}_pw-${M}}"
SHA_PLAIN=$(rand_hex 20)
row "a commit id in an assignment is masked where it is repeated" \
  "api_${tw}=${SHA_PLAIN}${nl}see ${SHA_PLAIN}" "api_${tw}=${M}${nl}see ${M}"
for host in claude codex; do
  AGENT_GUARD_KEY_NAME_REDACT=on
  export AGENT_GUARD_KEY_NAME_REDACT
  post_case "$host" "names with the key-name setting on" \
    "  ${K_SK}: ${KB}${nl}  name: ${KB}-${sw}" "  ${K_SK}: ${M}${nl}  name: ${M}-${sw}"
  unset AGENT_GUARD_KEY_NAME_REDACT
done
printf '%s\n' "$b_text" >"$CASE_ROOT/exec-in"
if [ "$("$GUARD" exec -- cat "$CASE_ROOT/exec-in" 2>/dev/null)" = "$b_want" ]; then
  ok "exec masks names like the hook does"
else
  fail "exec output differs from the hook's"
fi

# Fix C: a commit id after a conventional branch name is not a key value.
BRANCH="feat/runtime-${tw}-9a"
LAST="runtime-${tw}-9a"
SHA40=$(rand_hex 20)
SHA64=$(rand_hex 32)
SHA39=$(printf '%s' "$SHA40" | cut -c1-39)
SHA40_UP=$(printf '%s' "$SHA40" | tr a-f A-F)
sed -n "/^JQ_REF_NAMED_COMMIT='/,/;'\$/p" "$AG_TEST_CLI" >"$CASE_ROOT/ref-named.sh"
# shellcheck source=/dev/null
. "$CASE_ROOT/ref-named.sh" || { fail "JQ_REF_NAMED_COMMIT is not in the CLI"; exit 1; }
# $1 label, $2 scanned text, $3 Match, $4 Secret, $5 RuleID (empty: no Match
# field), $6 kept or dropped.
c_unit() {
  jq -nc --arg m "$3" --arg s "$4" --arg r "$5" \
    '[{RuleID:$r,Secret:$s} + (if $m == "" then {} else {Match:$m} end)]' \
    >"$CASE_ROOT/report"
  printf '%s' "$2" >"$CASE_ROOT/strings"
  got=$(jq -r --rawfile s "$CASE_ROOT/strings" \
    "$JQ_REF_NAMED_COMMIT"'.[] | select(ref_named_commit($s) | not) | .Secret' \
    "$CASE_ROOT/report")
  case "$6:$got" in
    kept:"$4"|dropped:) ok "finding for $1 is $6" ;;
    *) fail "finding for $1 should be $6" ;;
  esac
}
GAK=generic-api-key
c_unit "a branch name and a colon" "${BRANCH}: ${SHA40}" "${LAST}: ${SHA40}" "$SHA40" $GAK dropped
c_unit "the same match at a line start" "${BRANCH}: ${SHA40}${nl}${LAST}: ${SHA40}" \
  "${LAST}: ${SHA40}" "$SHA40" $GAK kept
c_unit "a remote branch and an arrow" "origin/${BRANCH} => ${SHA40}" "${LAST} => ${SHA40}" \
  "$SHA40" $GAK dropped
c_unit "a URL path" "GET /oauth/${LAST}: ${SHA40}" "${LAST}: ${SHA40}" "$SHA40" $GAK kept
NS="${AK}=${SHA40}"
c_unit "a namespaced key assignment" "fix/${NS}" "$NS" "$SHA40" $GAK kept
c_unit "a branch name, an id and a message in parentheses" "${BRANCH}: ${SHA40} (msg)" \
  "${LAST}: ${SHA40} " "$SHA40" $GAK dropped
c_unit "a branch name, an id and a period" "${BRANCH}: ${SHA40}." "${LAST}: ${SHA40}." \
  "$SHA40" $GAK dropped
c_unit "a namespaced key assignment and a semicolon" "fix/${NS};" "${NS};" "$SHA40" $GAK kept
c_unit "a namespaced key assignment and a space" "ci/github_${tw}=${SHA40} " \
  "github_${tw}=${SHA40} " "$SHA40" $GAK kept
c_unit "a colon with no space" "${BRANCH}:${SHA40}" "${LAST}:${SHA40}" "$SHA40" $GAK kept
c_unit "another rule" "${BRANCH}: ${SHA40}" "${LAST}: ${SHA40}" "$SHA40" other-rule kept
c_unit "a 39 character id" "${BRANCH}: ${SHA39}" "${LAST}: ${SHA39}" "$SHA39" $GAK kept
c_unit "an uppercase id" "${BRANCH}: ${SHA40_UP}" "${LAST}: ${SHA40_UP}" "$SHA40_UP" $GAK kept
c_unit "a 64 character id under refs/heads" "refs/heads/fix/${LAST}: ${SHA64}" \
  "${LAST}: ${SHA64}" "$SHA64" $GAK dropped
c_unit "a finding without a match" "${BRANCH}: ${SHA40}" "" "$SHA40" $GAK kept
c_unit "a slug match at the very start of the text" "${LAST}: ${SHA40}" "${LAST}: ${SHA40}" \
  "$SHA40" $GAK kept

# End to end with the real scanner. The id is spread over all 16 digits so its
# entropy stays above the rule's floor.
GITLEAKS=${AGENT_GUARD_TEST_REAL_GITLEAKS-$(command -v gitleaks 2>/dev/null || true)}
if [ -z "$GITLEAKS" ]; then
  ok "skipped (no real gitleaks)"
else
  SHA_E2E=$(printf '%s%s' 0123456789abcdef fedcba9876543210)$(rand_hex 4)
  export AGENT_GUARD_GITLEAKS_BIN=$GITLEAKS
  row "a commit id after a branch name and a colon" \
    "${BRANCH}: ${SHA_E2E}${nl}Head: ${SHA_E2E}" ""
  row "a commit id followed by a message" "${BRANCH}: ${SHA_E2E} (msg)" ""
  row "a commit id after a remote branch" "origin/${BRANCH} => ${SHA_E2E}" ""
  row "an assignment keeps the id masked everywhere" \
    "${BRANCH}: ${SHA_E2E}${nl}runtime_${tw}_head=${SHA_E2E}${nl}Head: ${SHA_E2E}" \
    "${BRANCH}: ${M}${nl}runtime_${tw}_head=${M}${nl}Head: ${M}"
  row "a URL path keeps the id masked" "GET /oauth/${tw}: ${SHA_E2E}" "GET /oauth/${tw}: ${M}"
  export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks"
fi

printf '1..%s\n' "$checked"
[ "$failed" -eq 0 ]
