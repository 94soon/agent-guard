#!/bin/sh
# Translate the build status to the Bash differential's built output.
set -eu
case $2 in
  0) echo 'built=true'; exit 0 ;;
  3) ;;
  *) exit "$2" ;;
esac

case $1 in
  push) exit 3 ;; # The push filter only selects the core and its pinned CLI.
  pull_request)
    # Compare the PR merge result with its base parent. An unavailable diff
    # cannot justify skipping the differential.
    git diff --quiet HEAD^1 HEAD -- native/hook-core \
      plugins/agent-guard/bin/agent-guard plugins/agent-guard/bin/lib || exit 3 ;;
esac

echo '::warning::bin/agent-guard or bin/lib changed since the native hook core was reviewed; no core built, so no Bash differential for this SHA' >&2
echo 'built=false'
