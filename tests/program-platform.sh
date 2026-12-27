#!/bin/sh
# program-platform.sh PROGRAM: a built agent-guard-hook-PLATFORM runs on this
# computer, finds a token, masks it and passes a clean text. Needs
# secret-filter-fake on PATH. native-platforms.yml runs it for each platform.
set -eu
program=${1:?program required}
FAKE_SEED=${FAKE_SEED:-$(secret-filter-fake seed)}
export FAKE_SEED
value=$(secret-filter-fake value github-pat)
[ "$(echo 'plain words' | "$program" secrets find input)" = clean ] || { echo 'not ok - a clean text passes' >&2; exit 1; }
echo 'ok - a clean text passes'
status=0
found=$(echo "token $value" | "$program" secrets find input) || status=$?
[ "$status" -eq 1 ] && printf '%s\n' "$found" | grep -q '^:github-pat:1 ' \
  || { echo "not ok - a token is found (status $status)" >&2; exit 1; }
echo 'ok - a token is found'
masked=$(printf '"token %s"\n' "$value" | "$program" secrets mask json)
case $masked in
  *"$value"* | '') echo 'not ok - a token is masked' >&2; exit 1 ;;
esac
echo 'ok - a token is masked'
