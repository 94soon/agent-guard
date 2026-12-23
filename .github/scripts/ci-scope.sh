#!/usr/bin/env sh
# CI coverage for one event.
#
#   sh .github/scripts/ci-scope.sh EVENT HEAD_REF [ORDINARY] < changed-paths
#
# Pull requests run Linux, plus four macOS legs when they change a file whose
# behaviour differs there (mac_paths below), and a pull request other than
# release/* that changes only documentation skips the suites. A release pull
# request skips
# them too: release verification dispatches this workflow at the same SHA,
# with the same Linux check names and the macOS legs, and only that run counts
# for the release, so the PR run would test the same tree twice. A push of an
# ordinary PR merge (ORDINARY=true from reuse-tested-tree.sh) runs every suite
# on Linux only. Other pushes and manual runs run everything.
# Changed paths are read only for the pull requests that can use them; an
# unreadable list never skips a suite.
set -eu
export LC_ALL=C

scope=full
docs_skip=false
release_pr=false
if [ "$1" = pull_request ]; then
  scope=subset
  case "$2" in
    release/*) release_pr=true ;;
    *) docs_skip=true ;;
  esac
elif [ "$1" = push ] && [ "${3-}" = true ]; then
  scope=main
fi

# Each macOS entry supplies every matrix field. A pull request gets only the
# core (partition 1) and scanner (partition 4) legs: all the others take over
# 30 minutes at the job's four-runner cap (75 to 90 minutes at two, measured
# 2026-12-07..13), while these reach the CLI, host adapters, Git and the
# scanner. Partition 4 runs as its three parts, as on Linux: whole, it took
# 18 minutes on macOS, over the 15 a heavy job may take.
core='{"os":"macos-latest","bundle":"core","timeout_minutes":25,"suite":"Core, host adapters and Git","shards":"1"}'
scanner='{"os":"macos-latest","bundle":"scanner","timeout_minutes":25,"suite":"CLI, scanner and output (part 1)","shards":"4","part":"1"},{"os":"macos-latest","bundle":"scanner-cache","timeout_minutes":25,"suite":"CLI, scanner and output (part 2)","shards":"4","part":"2"},{"os":"macos-latest","bundle":"scanner-failure","timeout_minutes":25,"suite":"CLI, scanner and output (part 3)","shards":"4","part":"3"}'
mac_paths='install\.sh|bootstrap\.sh|plugins/agent-guard/hooks/launch\.sh|native/gitleaks-helper/internal/local/[^/]*_darwin\.go|scripts/build-[^/]*\.sh|scripts/install-native-test-tools\.sh|tests/fixtures/fork-crash\.c|\.github/scripts/ci-scope\.sh|\.github/workflows/ci\.yml'

tests=true
pr_macos=
# The real-gitleaks rule suites (a step of the Linux Codex navigation job) run
# on a pull request only when it changes a file heavy-scope.sh lists for them.
gitleaks_rules=true
if [ "$release_pr" = true ]; then
  tests=false
elif [ "$docs_skip" = true ]; then
  changed=$(cat)
  gitleaks_rules=$(printf '%s\n' "$changed" | sh "$(dirname -- "$0")/heavy-scope.sh" gitleaks-rules pull_request)
  gitleaks_rules=${gitleaks_rules#run=}
  # A path git still quotes starts with a quote and never matches.
  if [ -n "$changed" ] && ! printf '%s\n' "$changed" \
      | grep -Ev '^(docs/[^"]+|README([.][a-z]+)?[.]md|CONTRIBUTING[.]md|AGENTS[.]md)$' > /dev/null; then
    tests=false
  fi
  if [ -z "$changed" ] || printf '%s\n' "$changed" | grep -Eq "^(\"|($mac_paths)$)"; then
    pr_macos="$core,$scanner"
  fi
fi

suites='{"bundle":"core","suite":"Core, host adapters and Git","shards":"1 6"},{"os":"ubuntu-latest","bundle":"core-partition-3","suite":"Core, host adapters and Git (partition 3)","shards":"3","timeout_minutes":25},{"bundle":"commands","suite":"Command policies","shards":"2 7 8 9"},{"bundle":"navigation-claude","suite":"Shell navigation (Claude)","shards":"5","navigation_host":"claude"},{"bundle":"navigation-codex","suite":"Shell navigation (Codex)","shards":"5","navigation_host":"codex"},{"bundle":"scanner","suite":"CLI, scanner and output (part 1)","shards":"4","part":"1"},{"os":"ubuntu-latest","bundle":"scanner-cache","suite":"CLI, scanner and output (part 2)","shards":"4","part":"2","timeout_minutes":25},{"os":"ubuntu-latest","bundle":"scanner-failure","suite":"CLI, scanner and output (part 3)","shards":"4","part":"3","timeout_minutes":25}'
# macOS runs each partition on a runner of its own: side by side on one
# three-core runner two came to the job limit (#579), and the single core
# partition 1 and command partition 2 jobs then ran 21 to 25 minutes. These
# legs are a job of their own, so that its max-parallel caps the macOS
# runners alone. Longest first (measured 2026-12-07..13), so that no long leg
# starts last.
macos="$core"',{"os":"macos-latest","bundle":"core-partition-3","timeout_minutes":25,"suite":"Core, host adapters and Git (partition 3)","shards":"3"},'"$scanner"',{"os":"macos-latest","bundle":"core-partition-6","timeout_minutes":25,"suite":"Core, host adapters and Git (partition 6)","shards":"6"},{"os":"macos-latest","bundle":"commands","timeout_minutes":25,"suite":"Command policies","shards":"2"},{"os":"macos-latest","bundle":"navigation-claude","timeout_minutes":25,"suite":"Shell navigation (Claude)","shards":"5","navigation_host":"claude"},{"os":"macos-latest","bundle":"commands-partition-7","timeout_minutes":25,"suite":"Command policies (partition 7)","shards":"7"},{"os":"macos-latest","bundle":"commands-partition-8","timeout_minutes":25,"suite":"Command policies (partition 8)","shards":"8"},{"os":"macos-latest","bundle":"navigation-codex","timeout_minutes":25,"suite":"Shell navigation (Codex)","shards":"5","navigation_host":"codex"}'

# Matrix coverage and aggregate identity must come from the same decision.
case "$scope" in
  full)
    printf '%s\n' 'oses=["ubuntu-latest","macos-latest"]' 'check_prefix=Test' "include=[$suites]" "macos=[$macos]"
    ;;
  subset)
    printf '%s\n' 'oses=["ubuntu-latest"]' 'check_prefix=PR subset test' "include=[$suites]" "macos=[$pr_macos]"
    ;;
  main)
    printf '%s\n' 'oses=["ubuntu-latest"]' 'check_prefix=Main subset test' "include=[$suites]" 'macos=[]'
    ;;
esac
printf 'tests=%s\n' "$tests"
# The fork crash suites (tests/helpers/fork-sweep.sh) kill a sample of the
# forks a hook call makes on a pull request, and every one elsewhere.
[ "$scope" = subset ] && printf 'fork_sweep=sample\n' || printf 'fork_sweep=all\n'
printf 'gitleaks_rules=%s\n' "$gitleaks_rules"
