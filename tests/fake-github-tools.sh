#!/bin/sh
# tests/helpers/fake-gh and fake-curl: rule matching, a missing rule failing
# loudly with exit 97, and the call log.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-fake-tools.XXXXXX")
trap 'rm -rf "$CASE"' EXIT INT TERM
fail() { printf 'fake-github-tools: %s\n' "$*" >&2; exit 1; }

mkdir "$CASE/rules"
export FAKE_RESPONSES="$CASE/rules" FAKE_CALL_LOG="$CASE/calls"
printf '{"n":1}\n' >"$CASE/rules/one.json"
printf 'payload\n' >"$CASE/rules/archive"
printf 'match api *runs*\nbody one.json\n' >"$CASE/rules/1.rule"
printf 'match pr merge *\nstatus 3\n' >"$CASE/rules/2.rule"
printf 'match *releases/latest\nstatus 404\n' >"$CASE/rules/3.rule"
printf 'match *-o * https://example.invalid/a.tgz\nbody archive\n' >"$CASE/rules/4.rule"
printf 'match https://example.invalid/down\nexit 7\n' >"$CASE/rules/5.rule"
printf 'match *example.invalid/latest\nredirect https://example.invalid/tag/v1\n' >"$CASE/rules/6.rule"

GH="$ROOT/tests/helpers/fake-gh"
CURL="$ROOT/tests/helpers/fake-curl"

[ "$("$GH" api repos/x/actions/runs)" = '{"n":1}' ] || fail 'gh answers a matching rule with its body'
[ "$("$GH" api repos/x/actions/runs --jq .n)" = 1 ] || fail 'gh applies --jq to the body'
status=0; "$GH" pr merge 5 --squash || status=$?
[ "$status" -eq 3 ] || fail 'gh exits with the rule status'

status=0; "$GH" issue list 2>"$CASE/err" || status=$?
[ "$status" -eq 97 ] || fail 'gh without a matching rule exits 97'
grep -Fq 'no rule for: issue list' "$CASE/err" || fail 'gh names the arguments it had no rule for'
status=0; FAKE_RESPONSES="$CASE/none" "$GH" api x 2>/dev/null || status=$?
[ "$status" -eq 97 ] || fail 'gh without a rule directory exits 97'

[ "$(grep -c . "$CASE/calls")" -eq 5 ] || fail 'every call is logged, matched or not'
grep -Fxq 'pr merge 5 --squash' "$CASE/calls" || fail 'the log holds the arguments on one line'

: >"$CASE/calls"
"$CURL" -fsSL -o "$CASE/got" https://example.invalid/a.tgz
[ "$(cat "$CASE/got")" = payload ] || fail 'curl -o writes the body to the file'
[ "$("$CURL" -s -w '%{http_code}' -o "$CASE/got2" https://example.invalid/a.tgz)" = 200 ] || fail 'curl -w prints the status'
status=0; "$CURL" -fsSL https://x.invalid/releases/latest || status=$?
[ "$status" -eq 22 ] || fail 'curl -f exits 22 on a 4xx status'
[ "$("$CURL" -s -w '%{http_code}' https://x.invalid/releases/latest)" = 404 ] || fail 'curl without -f reports the 4xx status'
status=0; "$CURL" https://example.invalid/down || status=$?
[ "$status" -eq 7 ] || fail 'curl exits with the exit line of the rule'
[ "$("$CURL" -fsSI -o /dev/null -w '%{redirect_url}' https://example.invalid/latest)" = https://example.invalid/tag/v1 ] \
  || fail 'curl -w prints the redirect of the rule'
status=0; "$CURL" https://example.invalid/other 2>"$CASE/err" || status=$?
[ "$status" -eq 97 ] || fail 'curl without a matching rule exits 97'
grep -Fq 'no rule for: https://example.invalid/other' "$CASE/err" || fail 'curl names the arguments it had no rule for'
[ "$(grep -c . "$CASE/calls")" -eq 7 ] || fail 'curl logs every call'

printf 'ok - fake gh and curl: matching, exit 97 without a rule, call log\n'
