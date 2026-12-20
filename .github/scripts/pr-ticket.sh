#!/usr/bin/env sh
# Every pull request names a Linear ticket (94S-<number>) in its body.
#
#   PR_AUTHOR=... PR_HEAD_REF=... PR_BODY=... sh .github/scripts/pr-ticket.sh
#   DISPATCH_SHA=... sh .github/scripts/pr-ticket.sh < gh-pr-list.json
#
# The second form is a manual run on a branch: stdin is `gh pr list --head
# BRANCH --state open --json number,author,headRefName,headRefOid,body`. It
# needs exactly one PR whose head is DISPATCH_SHA, so the result belongs to the
# commit that was judged.
# Exemptions use the author and head branch GitHub reports, never the body.
set -eu
export LC_ALL=C

if [ -n "${DISPATCH_SHA-}" ]; then
  list=$(cat)
  [ "$(printf '%s' "$list" | jq length)" = 1 ] \
    || { echo "::error::Expected exactly one open PR for this branch, found $(printf '%s' "$list" | jq length)."; exit 1; }
  [ "$(printf '%s' "$list" | jq -r '.[0].headRefOid')" = "$DISPATCH_SHA" ] \
    || { echo "::error::The PR head is not $DISPATCH_SHA; the branch moved after this run was dispatched."; exit 1; }
  PR_AUTHOR=$(printf '%s' "$list" | jq -r '.[0].author.login')
  PR_HEAD_REF=$(printf '%s' "$list" | jq -r '.[0].headRefName')
  PR_BODY=$(printf '%s' "$list" | jq -r '.[0].body')
fi

case "$PR_AUTHOR" in
  dependabot[[]bot]) echo "Dependabot PR: no ticket needed."; exit 0 ;;
  github-actions[[]bot] | app/github-actions)
    case "$PR_HEAD_REF" in release/v*) echo "Release workflow PR: no ticket needed."; exit 0 ;; esac ;;
esac

# No letter or digit right before 94S, and a digit after the dash.
if printf '%s\n' "$PR_BODY" | grep -Eiq '(^|[^[:alnum:]])94S-[0-9]'; then
  echo "PR body names a 94S ticket."
  exit 0
fi
echo "::error::The PR body needs a Linear ticket number such as 94S-123. Add 'Fixes 94S-123' (closes the ticket on merge) or 'Refs 94S-123' / 'Part of 94S-123' (links it without closing). Outside contributors: a maintainer creates the ticket and edits this PR body; the check re-runs when the body changes."
exit 1
