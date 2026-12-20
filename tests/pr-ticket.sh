#!/usr/bin/env sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
script="$ROOT/.github/scripts/pr-ticket.sh"
pass=0
fail() { printf 'not ok - %s\n' "$1"; exit 1; }

# expect STATUS AUTHOR HEAD_REF BODY
expect() {
  status=0
  out=$(PR_AUTHOR=$2 PR_HEAD_REF=$3 PR_BODY=$4 sh "$script" 2>&1) || status=$?
  [ "$status" = "$1" ] || fail "[$2 $3] [$4] exited $status: $out"
  pass=$((pass + 1))
}

for body in 'Fixes 94S-123' 'Refs 94s-7' 'Part of 94S-1' \
  'https://linear.app/94soon/issue/94S-3159/some-title' 'text
Fixes 94S-9 more'; do
  expect 0 someone feature "$body"
done
for body in '' '94S-' 'ABC94S-12' '94S-x' 'see 94S 12' 'x94S-12'; do
  expect 1 someone feature "$body"
done
# The error says how to fix it.
out=$(PR_AUTHOR=someone PR_HEAD_REF=feature PR_BODY='' sh "$script" 2>&1 || true)
case "$out" in '::error::'*'Fixes 94S-123'*'Refs 94S-123'*'maintainer'*) ;; *) fail "error message: $out" ;; esac

expect 0 'dependabot[bot]' dependabot/npm/x ''
expect 0 'github-actions[bot]' release/v3.22.3 ''
expect 0 app/github-actions release/v3.22.3 ''
expect 1 'github-actions[bot]' feature ''
expect 1 app/github-actions feature ''
expect 1 someone release/v1 ''
# A ticket-looking body never makes a different author exempt.
expect 1 'dependabot[bot]x' feature ''

# Manual run: exactly one open PR whose head is the dispatched SHA.
pr='{"number":1,"author":{"login":"someone"},"headRefName":"b","headRefOid":"abc","body":"Fixes 94S-5"}'
dispatch() {
  status=0
  out=$(printf '%s' "$2" | DISPATCH_SHA=$1 sh "$script" 2>&1) || status=$?
  [ "$status" = "$3" ] || fail "dispatch [$2] exited $status: $out"
  pass=$((pass + 1))
}
dispatch abc "[$pr]" 0
dispatch abc '[]' 1
dispatch abc "[$pr,$pr]" 1
dispatch def "[$pr]" 1
dispatch abc '[{"number":1,"author":{"login":"someone"},"headRefName":"b","headRefOid":"abc","body":""}]' 1
dispatch abc '[{"number":1,"author":{"login":"github-actions[bot]"},"headRefName":"release/v1.2.3","headRefOid":"abc","body":""}]' 0

# The release PR gets its check by dispatch, and only in prepare mode: the
# list also drives the post-merge dispatch on main, where there is no PR.
grep -Fq 'gh workflow run pr-ticket.yml --ref "$RELEASE_BRANCH"' "$ROOT/.github/workflows/release.yml" || fail 'release.yml does not dispatch pr-ticket.yml'
if grep -Fq pr-ticket "$ROOT/.github/release-checks.tsv"; then fail 'release-checks.tsv lists pr-ticket.yml'; fi

printf 'ok - PR ticket check (%s cases)\n' "$pass"
