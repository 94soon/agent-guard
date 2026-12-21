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
# Not listed on purpose: plugins/agent-guard/bin/agent-guard and bin/lib for
# native-redaction, and tests/run.sh for native-redaction and gitleaks-helper
# and tests/fixtures/ as a whole for gitleaks-helper. Most merged pull
# requests touch them, so listing them would run these long jobs on almost
# every pull request; the workflows run on main after the merge instead
# (push and workflow_dispatch run every job), and a behaviour change usually
# changes native/ as well.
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
    paths="native/.+|bench/native/.+|scripts/(devtools|build-hook-core|bump-release-version)\.sh|plugins/agent-guard/hooks/launch\.sh|plugins/agent-guard/hooks\.json|plugins/agent-guard/hooks/hooks\.json|plugins/agent-guard/config/(deny-read-paths|deny-bash-patterns)\.txt|plugins/agent-guard/config/gitleaks\.toml|tests/(native-[^/]+\.sh|devtools\.sh|redaction-plan\.sh|audit-log\.sh|selected-bash-locations\.json)|tests/helpers/.+|tests/fixtures/(native-[^/]+|cli-differential\.json|masking-fixture-hashes\.json|mock-gitleaks)|\.github/workflows/(native-redaction|ci)\.yml|$self" ;;
  legacy-tools)
    paths="plugins/agent-guard/(bin|config|hooks)/.+|tests/helpers/.+|tests/(unit-nul-redaction|printenv-argument-contract|policy-pack[^/]*|unit-audit-retention|post-tool-serialization-recovery|redaction-wrapped-values|key-name-masking|assignment-leftmost)\.sh|tests/fixtures/(mock-gitleaks|redaction-wrapped-values\.json|key-name-masking\.json|key-name-masking-diff\.txt|assignment-leftmost\.json)|\.github/workflows/legacy-tools\.yml|$self" ;;
  gitleaks-helper)
    paths="native/gitleaks-helper/.+|scripts/(build-gitleaks-helper|gitleaks-helper-notices)\.sh|bench/gitleaks-helper/.+|plugins/agent-guard/bin/(agent-guard|lib/.+)|plugins/agent-guard/config/(gitleaks\.toml|gitleaks-helper\.sha256)|tests/gitleaks-helper[^/]*\.sh|tests/helpers/.+|LICENSE|THIRD_PARTY_NOTICES\.md|tests/fixtures/fake-gitleaks-helper\.py|\.github/scripts/(gitleaks-helper-scope|helper-call-sites)\.sh|\.github/workflows/gitleaks-helper\.yml|$self" ;;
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
