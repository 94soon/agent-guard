#!/usr/bin/env sh
set -u

# `http://api:<port>/<path>` reads to generic-api-key as the key name `api` and
# a value made of the port and path. Such an address passes the Write and Bash
# PreToolUse checks, the PostToolUse masking, scan-path and scan-staged; the
# same port and path without the scheme, anything a secret can ride on beside
# them, and a secret elsewhere in the same text stay found.
# tests/secret-probes.sh covers the single-value shapes on both hosts.

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
GUARD="$ROOT/plugins/agent-guard/bin/agent-guard"
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-plain-address.XXXXXX") || exit 1
[ -n "$CASE" ] || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'rm -rf "$CASE"' EXIT INT TERM
mkdir "$CASE/home" "$CASE/tree"
# A host that passes the variable empty means "no real gitleaks".
GITLEAKS=${AGENT_GUARD_TEST_REAL_GITLEAKS-$(command -v gitleaks 2>/dev/null || true)}
if [ -z "$GITLEAKS" ]; then
  printf 'skip - real gitleaks is not installed\n'
  exit 0
fi
export HOME="$CASE/home" AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
export AGENT_GUARD_GITLEAKS_CONFIG="$ROOT/plugins/agent-guard/config/gitleaks.toml"
export AGENT_GUARD_PII_HOOK_MODE=off AGENT_GUARD_INFRA_FAILURE_MODE=closed
export AGENT_GUARD_WARNING_DIR="$CASE/warnings"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
unset AGENT_GUARD_GITLEAKS_BIN AGENT_GUARD_OUTPUT_REDACT AI_AGENT
PATH="$(dirname "$GITLEAKS"):$PATH"
git init -q "$CASE/repo" || exit 1
pass=0 fail=0

ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
not_ok() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; }

# $1 characters, $2 length: drawn at run time, so this file holds no value.
draw() {
  printf "%.$2s" "$(head -c 4096 /dev/urandom | LC_ALL=C tr -dc "$1")"
}
# No vowels, so a path segment rarely spells a gitleaks stopword.
word() { draw 'bcdfghjklmnpqrstvwxz' "$1"; }
# The digits keep the generic rule's "a value has a digit" test certain.
KEY=$(draw 'A-Za-z' 14)$(draw '0-9' 2)$(draw 'A-Za-z0-9' 16)
# Redrawn until the port and path clear the rule's 3.5 entropy floor, under
# which the address is no finding and every row here says nothing.
P=''
until printf '8080/%s' "$P" | awk '{
  for (i = 1; i <= length($0); i++) seen[substr($0, i, 1)]++
  for (c in seen) { p = seen[c] / length($0); bits -= p * log(p) / log(2) }
  exit bits < 3.7 }'; do
  P="$(word 10)/$(word 10)"
done
A="http://api:8080/$P"

pre() { # $1 tool, $2 tool_input filter; the text is $text
  jq -nc --arg c "$text" --arg d "$CASE/repo" --arg t "$1" \
    '{session_id:"plain",hook_event_name:"PreToolUse",tool_name:$t,cwd:$d,tool_input:'"$2"'}' |
    (cd "$CASE/repo" && "$GUARD" hook-pre-tool) >/dev/null 2>&1
}

# Prints pass, found, or error for entry $1 over $text.
verdict() {
  case $1 in
    write) pre Write '{file_path:($d + "/notes.txt"), content:$c}' ;;
    bash) pre Bash '{command:("echo " + ($c | @sh))}' ;;
    output)
      out=$(jq -nc --arg c "$text" --arg d "$CASE/repo" \
        '{session_id:"plain",hook_event_name:"PostToolUse",tool_name:"Bash",cwd:$d,
          tool_input:{command:"cat notes.txt"},
          tool_response:{stdout:$c,stderr:"",interrupted:false}}' |
        (cd "$CASE/repo" && "$GUARD" hook-post-tool) 2>/dev/null) || { echo error; return; }
      case $out in
        '') echo pass ;;
        *"$KEY"*) echo error ;;
        *updatedToolOutput*) echo found ;;
        *) echo error ;;
      esac
      return
      ;;
    scan-path)
      printf '%s\n' "$text" >"$CASE/tree/notes.txt"
      "$GUARD" scan-path "$CASE/tree" >/dev/null 2>&1
      ;;
    scan-staged)
      printf '%s\n' "$text" >"$CASE/repo/notes.txt"
      git -C "$CASE/repo" add notes.txt || { echo error; return; }
      (cd "$CASE/repo" && "$GUARD" scan-staged) >/dev/null 2>&1
      ;;
  esac
  case $1:$? in
    *:0) echo pass ;;
    write:2 | bash:2 | scan-path:1 | scan-staged:1) echo found ;;
    *) echo error ;;
  esac
}

expect() { # $1 pass or found, $2 label, $3 text
  text=$3 wrong=''
  for entry in write bash output scan-path scan-staged; do
    got=$(verdict "$entry")
    [ "$got" = "$1" ] || wrong="$wrong $entry=$got"
  done
  if [ -z "$wrong" ]; then ok "$1: $2"; else not_ok "$1: $2:$wrong"; fi
}

expect pass 'a plain address' "see $A now"
expect pass 'a quoted https address with a trailing slash' "{\"url\":\"https://my-api.svc:8443/v1/$P/\"}"

expect found 'the same value without a scheme' "api:8080/$P"
expect found 'an api= value' "api=8080/$P"
expect found 'a blank between the scheme and the host' "http:// api:8080/$P"
expect found 'a user before the host' "http://admin@api:8080/$P"
expect found 'a password before the host' "http://admin:$(word 12)@api:8080/$P"
expect found 'a token in the query' "$A?token=$KEY"
expect found 'a token in the fragment' "$A#access_token=$KEY"
expect found 'a long token in the path' "http://api:8080/v1/$KEY"
expect found 'a key before the address' "api_key=$KEY $A"
expect found 'a key after the address' "$A api_key=$KEY"
expect found 'a key on another line' "$A
api_key=$KEY"
for sep in , ';' '&' '"'; do
  expect found "a key after the address and $sep" "$A${sep}token=$KEY"
done
# The address ends at a path keyword here, so the key is that keyword's value.
expect found 'a key named by the last path segment' "http://api:8/key = $KEY"

printf '# %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
