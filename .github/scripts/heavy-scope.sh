#!/usr/bin/env sh
# Whether a heavy workflow runs for this event.
#
#   sh .github/scripts/heavy-scope.sh WORKFLOW EVENT < changed-paths
#
# Prints run=true|false. These workflows start on every pull request (a
# workflow that a path filter keeps from starting leaves its required checks
# pending) and skip their jobs when this says false. Only a pull request reads
# input; every other event, an empty or unreadable list and a path git still
# C-quotes (a quote, backslash, tab or newline in the name cannot be matched
# safely) run the workflow.
#
# A file a job reads that is not listed below needs an `unlisted` line, read by
# tests/path-scope-closure.sh: workflow, path regex, reason. The first ones are
# files most merged pull requests touch, so listing them would run these long
# jobs on almost every pull request. Every other event runs every job instead:
# the push to main after the merge for native-redaction, and for all four
# their daily schedule and workflow_dispatch (native-platforms,
# bash-parity and legacy-tools have no push trigger, so a merge waits for the
# schedule or a dispatch). A behaviour change usually changes native/ as well.
#
# A `data` line (same fields) names a selected file a job reads but never runs,
# so the files it names in turn are not the job's reads.
# data: bash-parity tests/run\.sh bash_parity.py takes only its Bash hook inputs as seeds
# unlisted: native-platforms plugins/agent-guard/bin/(agent-guard|lib/.+) most pull requests change it; Linux CI covers every pull request
# unlisted: native-platforms plugins/agent-guard/config/.+ rule changes are covered by the Linux CI jobs
# unlisted: native-platforms (README(\.[a-z]+)?|CHANGELOG|PRIVACY|SECURITY|SUPPORT|THIRD_PARTY_NOTICES)\.md|LICENSE|\.gitignore|docs/.+ documents the packaging scripts copy or name
# unlisted: native-platforms tests/run\.sh most pull requests change it, and these jobs never run it
# unlisted: native-platforms tests/(fixtures/.+|verdict/cases\.jsonl) shared test data; Linux CI covers every pull request
# unlisted: native-platforms tests/(helpers/.+|selected-bash-locations\.json) shared test code; Linux CI covers every pull request
# unlisted: native-platforms githooks/pre-commit|scripts/devtools\.sh covered by the Linux CI jobs
# unlisted: bash-parity README\.md|\.gitignore names of files in temporary repositories and tool inputs
# unlisted: bash-parity LICENSE a word in a gitleaks.toml regex
# unlisted: bash-parity docs/operations\.md a document name in a setup.sh message
# unlisted: bash-parity tests/selected-bash-locations\.json|scripts/devtools\.sh devtools subcommands the jobs never run
# unlisted: native-redaction plugins/agent-guard/bin/(agent-guard|lib/.+) most pull requests change it
# unlisted: native-redaction tests/run\.sh most pull requests change it
# unlisted: native-redaction (plugins/agent-guard/\.(claude|codex)-plugin/plugin|(\.claude-plugin|\.agents/plugins)/marketplace|deployment/claude-managed-settings\.example)\.json every release pull request rewrites them
# unlisted: native-redaction README\.md|\.gitignore names of files in temporary repositories, and bump-release-version.sh:58 rewrites the root README
# unlisted: native-redaction LICENSE a word in a gitleaks.toml regex
# unlisted: legacy-tools README\.md the name of a temporary file
# unlisted: legacy-tools LICENSE a word in a gitleaks.toml regex
# unlisted: hook-instruction-count README\.md the name of a file in a temporary repository
# unlisted: hook-instruction-count scripts/build-hook-core\.sh the program is needed to run a hook, but only the shell is counted
set -eu
# Match bytes, not characters: git prints a name that is not valid UTF-8 as
# raw bytes, which a UTF-8 locale's '.' would not match.
export LC_ALL=C

self='\.github/scripts/heavy-scope\.sh'
# What builds the program (.github/actions/build-program).
program='native/hook-core/.+|native/devtools/Cargo\.toml|scripts/build-hook-core\.sh|\.github/actions/build-program/action\.yml'
case "${1:?workflow name required}" in
  native-redaction)
    paths="$program|native/.+|scripts/(devtools|install-native-test-tools|bump-release-version)\.sh|plugins/agent-guard/hooks/launch\.sh|plugins/agent-guard/hooks\.json|plugins/agent-guard/hooks/hooks\.json|plugins/agent-guard/config/(deny-read-paths|deny-bash-patterns)\.txt|plugins/agent-guard/config/gitleaks\.toml|plugins/agent-guard/bin/lib/data-[^/]+\.sh|tests/(native-[^/]+\.sh|devtools\.sh|audit-log\.sh|selected-bash-locations\.json)|tests/helpers/.+|tests/verdict/cases\.jsonl|tests/fixtures/(native-[^/]+|cli-differential\.json|marker-rules\.toml)|\.github/workflows/(native-redaction|ci)\.yml|\.github/scripts/merge-hook-core-parts\.sh|$self" ;;
  legacy-tools)
    paths="$program|plugins/agent-guard/(bin|config|hooks)/.+|tests/helpers/.+|tests/(printenv-argument-contract|policy-pack[^/]*|unit-audit-retention|post-tool-serialization-recovery)\.sh|tests/fixtures/marker-rules\.toml|\.github/workflows/legacy-tools\.yml|$self" ;;
  native-platforms)
    paths="$program|native/.+|bench/native/.+|install\.sh|bootstrap\.sh|plugins/agent-guard/hooks/launch\.sh|scripts/(build-release-tarball|install-native-test-tools|prepare-native-release)\.sh|tests/(native-[^/]+|program-platform|packaged-performance-gate|tempdir-failure|bootstrap-update|audit-log|deny-read-mask-allow)\.sh|\.github/workflows/native-platforms\.yml|\.github/scripts/merge-hook-core-parts\.sh|$self" ;;
  *) echo "unknown workflow: $1" >&2; exit 2 ;;
esac

run=true
if [ "${2:?event name required}" = pull_request ]; then
  changed=$(cat) || changed=
  if [ -n "$changed" ]; then
    run=false
    printf '%s\n' "$changed" | grep -Eq "^(\"|($paths)$)" && run=true
  fi
fi
printf 'run=%s\n' "$run"
