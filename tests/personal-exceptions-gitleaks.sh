#!/usr/bin/env sh
set -u

# Personal secret exceptions against the real scanner and the shipped config:
# the judgment reads the rule and value of each finding from gitleaks' own
# JSON report. A fixed UUID after an apiKey name, the case that asked for the
# exceptions, passes in the one file pattern and repository a personal pack
# names, by value and by value_sha256, and leaves one audit record. Another
# UUID beside it, one behind a gitleaks:allow comment, a repository
# .gitleaksignore, a GitHub token beside it, a pack that tries to allow the
# GitHub token rule, and the same file written in a gitignored path with one
# more UUID keep their findings. The output check lets the UUID under a `key`
# name in node inspect output through, in PostToolUse and PostToolUseFailure,
# for one work tree and tool, and keeps every other name, shape, value and
# finding. tests/personal-exceptions.sh covers the rest with a mock scanner.

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
GUARD="$ROOT/plugins/agent-guard/bin/agent-guard"
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-personal-exceptions-gitleaks.XXXXXX") || exit 1
[ -n "$CASE" ] || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'rm -rf "$CASE"' EXIT INT TERM
GITLEAKS=${AGENT_GUARD_TEST_REAL_GITLEAKS-$(command -v gitleaks 2>/dev/null || true)}
if [ -z "$GITLEAKS" ]; then
  printf 'skip - real gitleaks is not installed\n'
  exit 0
fi
export HOME="$CASE/home" AGENT_GUARD_RELEASE_CHECK=off
export AGENT_GUARD_PII_HOOK_MODE=off AGENT_GUARD_INFRA_FAILURE_MODE=closed AGENT_GUARD_WARNING_DIR="$CASE/warnings"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
unset AGENT_GUARD_GITLEAKS_BIN AGENT_GUARD_GITLEAKS_CONFIG AGENT_GUARD_LOG_MODE AGENT_GUARD_GITLEAKS_HELPER \
  AI_AGENT XDG_STATE_HOME XDG_CONFIG_HOME
PATH="$(dirname "$GITLEAKS"):$PATH"
pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
not_ok() {
  fail=$((fail + 1))
  printf 'not ok - %s\n' "$1"
  cut -c1-200 "$CASE/err" | sed 's/^/  stderr: /'
}
check() { if eval "$2"; then ok "$1"; else not_ok "$1"; fi; }

# Fixed, not random, and built from pieces so this file holds no finding.
U1=$(printf '%s-%s-%s-%s-%s' 3f2a9c1e 7b4d 4e8a 9c21 5d7e0b6a4f13)
U2=$(printf '%s-%s-%s-%s-%s' 8c41d07b 2e9f 4a63 b815 0f6c9d2e7a54)
GH=$(printf '%s_%s%s%s' ghp Xk7mQ2vR9tLw4ZpB 8nYc3HdJ6sFgK1aE 5uWr)
K=api; K="${K}Key"
SUM=$(printf '%s' "$U1" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -c1-64)

W="$CASE/werft"
mkdir -p "$W/src" "$W/local" "$HOME/.config/agent-guard/policies"
chmod 700 "$HOME" "$HOME/.config" "$HOME/.config/agent-guard" "$HOME/.config/agent-guard/policies"
git -C "$W" init -q && git -C "$W" remote add origin https://github.com/example-org/werft.git || exit 1
printf 'local/\n' >"$W/.gitignore"
AUDIT="$HOME/.local/state/agent-guard/policy-audit.jsonl"
pack() {
  jq -nc --argjson f "$1" '{id: "werft", version: 1, rules: [{id: "uuid", events: ["PreToolUse", "PostToolUse"],
    effect: "allow", check: "secret",
    scope: {repository: {remote: "github.com/example-org/werft"}, path: "*.test.ts", finding: $f}}]}' \
    >"$HOME/.config/agent-guard/policies/werft.json"
  chmod 600 "$HOME/.config/agent-guard/policies/werft.json"
}
lines() { if [ -f "$AUDIT" ]; then wc -l <"$AUDIT" | tr -d ' '; else echo 0; fi; }
hook() {
  hook_event=$1 hook_json=$2
  shift 2
  (cd "$W" && printf '%s' "$hook_json" | env "$@" "$GUARD" "hook-$hook_event") >"$CASE/out" 2>"$CASE/err"
  status=$?
}
write() {
  jq -nc --arg p "$W/$1" --arg c "$2" --arg d "$W" '{tool_name: "Write", tool_input: {file_path: $p, content: $c}, cwd: $d, session_id: "pe-gitleaks"}'
}
code() { printf 'const client = { %s: "%s" };\n' "$K" "$1"; }
found() { [ "$status" -eq 2 ] && grep -Fq 'contains secret-like values' "$CASE/err"; }

hook pre-tool "$(write src/client.test.ts "$(code "$U1")")"
check 'ground truth: with no pack the UUID after an apiKey name is a finding' 'found'
pack "$(jq -nc --arg v "$U1" '{rule: "generic-api-key", value: $v}')"
before=$(lines)
hook pre-tool "$(write src/client.test.ts "$(code "$U1")")"
check 'control: the pack lets that UUID through in the file pattern and repository it names, with one audit record' \
  '[ "$status" -eq 0 ] && [ "$(lines)" -eq $((before + 1)) ] && tail -n 1 "$AUDIT" | jq -e ".decision == \"allow\" and .finding_rule == \"generic-api-key\"" >/dev/null'
check 'the audit record holds neither the value nor the path' '! grep -Fq "$U1" "$AUDIT" && ! grep -Fq "$W" "$AUDIT"'
hook pre-tool "$(write src/client.ts "$(code "$U1")")"
check 'another file keeps the finding' 'found'
hook pre-tool "$(write src/client.test.ts "$(code "$U1")$(code "$U2")")"
check 'another UUID beside it keeps the finding' 'found'
hook pre-tool "$(write src/client.test.ts "$(code "$U1")$(code "$U2") // gitleaks:allow")"
check 'a gitleaks:allow comment allows nothing' 'found'
printf '%s\n' ":generic-api-key:1" ":generic-api-key:2" "src/client.test.ts:generic-api-key:2" >"$W/.gitleaksignore"
hook pre-tool "$(write src/client.test.ts "$(code "$U1")$(code "$U2")")"
check 'a repository .gitleaksignore allows nothing' 'found'
rm -f "$W/.gitleaksignore"
hook pre-tool "$(write src/client.test.ts "$(code "$U1")const token = \"$GH\";")"
check 'a GitHub token beside it keeps the finding' 'found'
pack "$(jq -nc --arg v "$GH" '{rule: "github-pat", value: $v}')"
hook pre-tool "$(write src/client.test.ts "const token = \"$GH\";")"
check 'a pack that tries to allow the GitHub token rule cannot be used' \
  '[ "$status" -eq 2 ] && grep -Fq "is not a valid policy pack" "$CASE/err"'
pack "$(jq -nc --arg s "$SUM" '{rule: "generic-api-key", value_sha256: $s}')"
hook pre-tool "$(write src/client.test.ts "$(code "$U1")")"
check 'control: value_sha256 lets the UUID through' '[ "$status" -eq 0 ]'
hook pre-tool "$(write src/client.test.ts "$(code "$U2")")"
check 'value_sha256: another UUID keeps the finding' 'found'
post() {
  jq -nc --arg p "$W/$1" --arg d "$W" '{tool_name: "Write", tool_input: {file_path: $p, content: "-"},
    tool_response: {filePath: $p, success: true}, cwd: $d, session_id: "pe-gitleaks"}'
}
code "$U1" >"$W/local/notes.test.ts"
hook post-tool "$(post local/notes.test.ts)"
check 'control: PostToolUse lets the written gitignored file through' '[ "$status" -eq 0 ]'
{ code "$U1"; code "$U2"; } >"$W/local/notes.test.ts"
hook post-tool "$(post local/notes.test.ts)"
check 'PostToolUse: one more UUID in the written file is still reported' \
  '[ "$status" -eq 2 ] && grep -Fq "the file this tool call wrote contains secret-like values" "$CASE/err"'

# --- Tool output: the node inspect line a failed test prints ---------------------------
# An output exception lets the finding of one key through in one work tree and
# for one tool, in PostToolUse masking and in the PostToolUseFailure warning.
NK=ke; NK="${NK}y"
HX=$(printf '%s%s' Xk7mQ2vR9tLw4ZpB 8nYc3HdJ6sFgK1aE)
HK=HEROKU_API_; HK="${HK}KEY"
UP=$(printf '%s' "$U1" | tr a-f A-F)
EMPTY={}
OTHER="$CASE/other"
mkdir -p "$OTHER" && git -C "$OTHER" init -q
inspect() { printf "  %s: '%s',\n" "$1" "$2"; }
post_event() {
  jq -nc --arg o "$1" --arg d "$W" '{tool_name: "Bash", tool_input: {command: "npm test"},
    tool_response: {stdout: $o, stderr: "", interrupted: false}, cwd: $d, session_id: "pe-gitleaks"}'
}
fail_event() {
  jq -nc --arg o "$1" --arg d "$W" '{tool_name: "Bash", tool_input: {command: "npm test"}, error: $o, cwd: $d, session_id: "pe-gitleaks"}'
}
shape() { jq -nc --arg k "$1" '{rule: "generic-api-key", key: $k, value_shape: "uuid"}'; }
opack() {
  jq -nc --argjson f "$1" --arg root "$W" --argjson more "${2:-$EMPTY}" '{id: "werft", version: 1, rules: [({id: "out",
    events: ["PostToolUse", "PostToolUseFailure"], effect: "allow", check: "output",
    scope: {repository: {root: $root}, tools: ["Bash"], finding: $f}} * $more)]}' \
    >"$HOME/.config/agent-guard/policies/werft.json"
  chmod 600 "$HOME/.config/agent-guard/policies/werft.json"
}
through() { [ "$status" -eq 0 ] && [ ! -s "$CASE/out" ]; }
hidden() { [ "$status" -eq 0 ] && grep -Fq updatedToolOutput "$CASE/out" && ! grep -Fq "$1" "$CASE/out"; }
warned() { grep -Fq 'NOT masked' "$CASE/out"; }
quiet() { [ "$status" -eq 0 ] && [ ! -s "$CASE/out" ] && ! grep -Fq 'secret-like' "$CASE/err"; }
# stays DESCRIPTION OUTPUT VALUE [JQ-FILTER]: PostToolUse hides VALUE and
# PostToolUseFailure warns, for the event as the filter changes it.
stays() {
  hook post-tool "$(post_event "$2" | jq -c "${4:-.}")"
  if hidden "$3"; then
    hook post-tool-failure "$(fail_event "$2" | jq -c "${4:-.}")"
    if warned; then ok "$1"; else not_ok "$1 (the failed call raised no warning)"; fi
  else
    not_ok "$1"
  fi
}
LINE=$(inspect "$NK" "$U1")

rm -f "$HOME/.config/agent-guard/policies/werft.json"
stays 'ground truth: with no pack the UUID after a key name in node inspect output is masked, and a failed call warns' "$LINE" "$U1"
opack "$(shape "$NK")"
before=$(lines)
hook post-tool "$(post_event "$LINE")"
check 'control: the exception lets that line through unmasked, with one audit record' \
  'through && [ "$(lines)" -eq $((before + 1)) ] && tail -n 1 "$AUDIT" | jq -e ".check == \"output\" and .decision == \"allow\"
    and .event == \"PostToolUse\" and .tool == \"Bash\" and .finding_rule == \"generic-api-key\"" >/dev/null'
check 'the audit record holds neither the value, the path nor the key name' \
  '! grep -Fq "$U1" "$AUDIT" && ! grep -Fq "$W" "$AUDIT" && ! grep -Fq "\"$NK\"" "$AUDIT"'
before=$(lines)
hook post-tool-failure "$(fail_event "$LINE")"
check 'control: the same output of a failed call raises no warning, with one audit record' \
  'quiet && [ "$(lines)" -eq $((before + 1)) ] && tail -n 1 "$AUDIT" | jq -e ".event == \"PostToolUseFailure\"" >/dev/null'
hook post-tool "$(post_event "$LINE" | jq -c --arg d "$W/src" '.cwd = $d')"
check 'control: a directory inside the work tree takes the exception' 'through'
hook post-tool "$(post_event "$LINE")" AGENT_GUARD_HOOK_HOST=codex
check 'control: the Codex PostToolUse hook lets the line through' 'through'
hook post-tool "$(post_event "$(jq -nc --arg k "$NK" --arg u "$U1" '{($k): $u, label: "x"}')")"
check 'control: a compact JSON pair under the key is let through, its quotes stripped from the name' 'through'

for name in token "$K" "obj.$NK" "foo_$NK"; do
  stays "another name ($name) keeps the finding" "$(inspect "$name" "$U1")" "$U1"
done
stays 'an upper-case UUID under the key keeps the finding' "$(inspect "$NK" "$UP")" "$UP"
stays 'a longer value under the key keeps the finding' "$(inspect "$NK" "${U1}-0a")" "${U1}-0a"
stays 'a high-entropy value that is no UUID keeps the finding' "$(inspect "$NK" "$HX")" "$HX"
stays 'a heroku word on the line keeps the finding' "heroku $LINE" "$U1"
stays 'a provider rule on the same value keeps the finding' "$HK=$U1" "$U1"
stays 'a covered value that another finding also names is masked' "$LINE$(inspect "$K" "$U1")" "$U1"
stays 'another work tree keeps the finding' "$LINE" "$U1" ".cwd = \"$OTHER\""
stays 'a directory outside any work tree keeps the finding' "$LINE" "$U1" ".cwd = \"$CASE\""
stays 'an event with no cwd keeps the finding' "$LINE" "$U1" 'del(.cwd)'
stays 'another tool keeps the finding' "$LINE" "$U1" '.tool_name = "Read"'

MIXED="$LINE$(inspect "$K" "$U2")const token = \"$GH\";"
hook post-tool "$(post_event "$MIXED")"
check 'one more finding is masked and the covered value stays readable beside it' \
  'hidden "$U2" && ! grep -Fq "$GH" "$CASE/out" && grep -Fq "$U1" "$CASE/out"'
hook post-tool-failure "$(fail_event "$MIXED")"
check 'one more finding makes the failed call warn' 'warned'
hook post-tool "$(post_event "$MIXED")" AGENT_GUARD_HOOK_HOST=codex
check 'Codex: one more finding is masked and the covered value stays readable' \
  'jq -e ".decision == \"block\"" "$CASE/out" >/dev/null && ! grep -Fq "$U2" "$CASE/out" && grep -Fq "$U1" "$CASE/out"'

hook pre-tool "$(jq -nc --arg c "echo \"$LINE\"" --arg d "$W" '{tool_name: "Bash", tool_input: {command: $c}, cwd: $d, session_id: "pe-gitleaks"}')"
check 'the same value in a Bash command is still blocked' '[ "$status" -eq 2 ]'
hook user-prompt "$(jq -nc --arg p "$LINE" --arg d "$W" '{prompt: $p, cwd: $d, session_id: "pe-gitleaks"}')"
check 'the same value in a prompt is still blocked' '[ "$status" -eq 2 ]'

opack "$(shape "$NK")" '{"expires":"2020-01-01"}'
before=$(lines)
hook post-tool "$(post_event "$LINE")"
check 'an expired exception keeps the mask, says so and records it' \
  'hidden "$U1" && grep -Fq "personal exception werft/out expired on 2020-01-01" "$CASE/err" && tail -n 1 "$AUDIT" | jq -e ".check == \"output\" and .decision == \"expired\"" >/dev/null'
opack "$(shape "$NK")"
hook post-tool "$(post_event "$LINE")" AGENT_GUARD_LOG_MODE=off
check 'with logging off the use cannot be recorded, so the mask stays' 'hidden "$U1"'
hook post-tool-failure "$(fail_event "$LINE")" AGENT_GUARD_LOG_MODE=off
check 'with logging off a failed call warns' 'warned'

opack "$(jq -nc --arg v "$U1" '{rule: "generic-api-key", value: $v}')"
hook post-tool "$(post_event "$LINE$(inspect "$NK" "$U2")")"
check 'value: only the named value is let through' 'hidden "$U2" && grep -Fq "$U1" "$CASE/out"'
opack "$(jq -nc --arg s "$SUM" '{rule: "generic-api-key", value_sha256: $s}')"
hook post-tool "$(post_event "$LINE")"
check 'control: value_sha256 lets the value through' 'through'
hook post-tool "$(post_event "$(inspect "$NK" "$U2")")"
check 'value_sha256: another value is masked' 'hidden "$U2"'
SHA=$(printf '%s%s%s' 0123456789abcdef fedcba9876543210 7c1d9e3a)
hook post-tool "$(post_event "feat/runtime-$(printf '%s%s' tok en)-9a: $SHA")"
check 'with an exception in place, a commit id after a branch name stays readable' 'through'

printf '1..%s\n' "$((pass + fail))"
[ "$fail" -eq 0 ]
