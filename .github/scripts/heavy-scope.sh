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
# the push to main after the merge for native-redaction and gitleaks-helper,
# and for all five their daily schedule and workflow_dispatch (native-platforms,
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
# unlisted: native-platforms tests/(helpers/.+|redaction-plan\.sh|selected-bash-locations\.json) shared test code; Linux CI covers every pull request
# unlisted: native-platforms githooks/pre-commit|scripts/devtools\.sh covered by the Linux CI jobs
# unlisted: bash-parity README\.md|\.gitignore names of files in temporary repositories and tool inputs
# unlisted: bash-parity LICENSE a word in a gitleaks.toml regex
# unlisted: bash-parity docs/operations\.md a document name in a setup.sh message
# unlisted: bash-parity tests/(redaction-plan\.sh|native-suite\.sh|selected-bash-locations\.json)|scripts/devtools\.sh devtools subcommands the jobs never run
# unlisted: native-redaction plugins/agent-guard/bin/(agent-guard|lib/.+) most pull requests change it
# unlisted: gitleaks-rules plugins/agent-guard/bin/(agent-guard|lib/.+) most pull requests change it; the rule-facing lib files are listed
# unlisted: gitleaks-rules tests/run\.sh a path in a prompt row, never run
# unlisted: gitleaks-rules LICENSE|\.gitignore a word in a gitleaks.toml regex and a scan row, and a file in a temporary repository
# unlisted: native-redaction tests/run\.sh most pull requests change it
# unlisted: gitleaks-helper tests/run\.sh most pull requests change it
# unlisted: native-redaction (plugins/agent-guard/\.(claude|codex)-plugin/plugin|(\.claude-plugin|\.agents/plugins)/marketplace|deployment/claude-managed-settings\.example)\.json every release pull request rewrites them
# unlisted: native-redaction README\.md|\.gitignore names of files in temporary repositories, and bump-release-version.sh rewrites the root README
# unlisted: native-redaction (docs/integrations|SECURITY|plugins/agent-guard/SECURITY)\.md bump-release-version.sh rewrites the version they name, which no native code reads
# unlisted: native-redaction LICENSE a word in a gitleaks.toml regex
# unlisted: legacy-tools README\.md the name of a temporary file
# unlisted: legacy-tools LICENSE a word in a gitleaks.toml regex
# unlisted: gitleaks-helper README\.md the name of a file in a temporary repository
# unlisted: hook-instruction-count README\.md the name of a file in a temporary repository
# unlisted: hook-instruction-count tests/fixtures/mock-gitleaks fallback without cc, which the runner has
# unlisted: native-platforms Cargo\.lock the name of a lockfile that a check reads apart
# unlisted: native-redaction Cargo\.lock the name of a lockfile that a check reads apart
# unlisted: native-redaction Cargo\.toml bump-release-version.sh:65 rewrites its version, and rust.yml covers what it builds
# unlisted: bash-parity Cargo\.lock the name of a lockfile that a check reads apart
set -eu
# Match bytes, not characters: git prints a name that is not valid UTF-8 as
# raw bytes, which a UTF-8 locale's '.' would not match.
export LC_ALL=C

skip='^$'
self='\.github/scripts/heavy-scope\.sh'
case "${1:?workflow name required}" in
  native-redaction)
    # native/gitleaks-helper/ belongs to gitleaks-helper.
    skip='^native/gitleaks-helper/'
    paths="native/.+|bench/native/.+|scripts/(devtools|build-hook-core|bump-release-version)\.sh|plugins/agent-guard/hooks/launch\.sh|plugins/agent-guard/hooks\.json|plugins/agent-guard/hooks/hooks\.json|plugins/agent-guard/config/(deny-read-paths|deny-bash-patterns)\.txt|plugins/agent-guard/config/gitleaks\.toml|plugins/agent-guard/bin/lib/data-[^/]+\.sh|tests/(native-[^/]+\.sh|devtools\.sh|redaction-plan\.sh|audit-log\.sh|secret-probes\.sh|selected-bash-locations\.json)|tests/helpers/.+|tests/verdict/cases\.jsonl|tests/fixtures/(native-[^/]+|cli-differential\.json|secret-probe-shapes\.tsv|masking-fixture-hashes\.json|mock-gitleaks)|\.github/workflows/(native-redaction|ci)\.yml|\.github/scripts/merge-hook-core-parts\.sh|$self" ;;
  legacy-tools)
    paths="plugins/agent-guard/(bin|config|hooks)/.+|tests/helpers/.+|tests/(unit-nul-redaction|printenv-argument-contract|policy-pack[^/]*|unit-audit-retention|post-tool-serialization-recovery|redaction-wrapped-values|key-name-masking|assignment-leftmost)\.sh|tests/fixtures/(mock-gitleaks|redaction-wrapped-values\.json|key-name-masking\.json|key-name-masking-diff\.txt|assignment-leftmost\.json)|\.github/workflows/legacy-tools\.yml|$self" ;;
  gitleaks-helper)
    paths="native/gitleaks-helper/.+|scripts/(build-gitleaks-helper|gitleaks-helper-notices)\.sh|bench/gitleaks-helper/.+|plugins/agent-guard/bin/(agent-guard|lib/.+)|plugins/agent-guard/config/(gitleaks\.toml|gitleaks-helper\.sha256)|tests/gitleaks-helper[^/]*\.sh|tests/helpers/.+|LICENSE|THIRD_PARTY_NOTICES\.md|tests/fixtures/fake-gitleaks-helper\.py|\.github/scripts/(gitleaks-helper-scope|helper-call-sites)\.sh|\.github/workflows/gitleaks-helper\.yml|$self" ;;
  gitleaks-rules)
    # Not a workflow: the ci.yml step that runs tests/real-gitleaks-rules.sh
    # (ci-scope.sh asks; tests/path-scope-closure.sh follows that step).
    paths="plugins/agent-guard/config/gitleaks\.toml|plugins/agent-guard/bin/lib/(gitleaks|prompt|masking)\.sh|tests/(real-gitleaks-rules|reference-id-allowlist|figma-file-key|redaction-doc-prose|prompt-issue-reference|prompt-route-reference|prompt-prose-reference|prefixed-uuid-key|force-with-lease-sha|write-content-object-id|search-key-path-operand|personal-exceptions-gitleaks|plain-address-allowlist|write-suggest-placeholder|gitleaks-contract|secret-probes|secret-probes-contract)\.sh|tests/fixtures/(prompt-(issue|route|prose)-reference\.txt|secret-probe-shapes\.tsv|mock-gitleaks)|tests/helpers/.+|\.github/workflows/ci\.yml|\.github/scripts/ci-scope\.sh|$self" ;;
  native-platforms)
    paths="native/.+|bench/native/.+|bench/process-count/fake-gitleaks\.c|install\.sh|bootstrap\.sh|plugins/agent-guard/hooks/launch\.sh|scripts/(build-native-artifact|build-gitleaks-helper|build-hook-core|build-release-tarball|gitleaks-helper-notices|install-native-test-tools|prepare-native-release)\.sh|tests/(native-[^/]+|gitleaks-helper[^/]*|packaged-performance-gate|tempdir-failure|bootstrap-update|audit-log|deny-read-mask-allow)\.sh|\.github/workflows/native-platforms\.yml|\.github/scripts/(merge-hook-core-parts|bash-parity-build-status)\.sh|$self" ;;
  *) echo "unknown workflow: $1" >&2; exit 2 ;;
esac

run=true
if [ "${2:?event name required}" = pull_request ]; then
  changed=$(cat) || changed=
  if [ -n "$changed" ]; then
    run=false
    printf '%s\n' "$changed" | grep -v "$skip" | grep -Eq "^(\"|($paths)$)" && run=true
  fi
fi
printf 'run=%s\n' "$run"
