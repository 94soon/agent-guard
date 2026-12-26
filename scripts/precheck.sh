#!/bin/sh
# The local check to run before opening a pull request.
#
#   scripts/precheck.sh [BASE]     (or: make precheck)
#
# BASE (default origin/main) bounds the changed files. HEAD must already contain
# origin/main: a branch behind it can pass checks that its merge fails. Suites
# and mutants over the time budgets are left to CI. The last line goes in the
# pull request body.
set -u
cd "$(dirname -- "$0")/.." || exit 1
base=${1:-origin/main}
began=$(date +%s)

die() {
  printf 'precheck: FAIL: %s\n' "$1" >&2
  exit 1
}
git fetch -q origin main || die 'cannot fetch origin/main'
git merge-base --is-ancestor origin/main HEAD || die 'HEAD lacks origin/main; run: git merge origin/main'
merge_base=$(git merge-base "$base" HEAD) || die "no merge base with $base"
changed=$(git -c core.quotePath=false diff --no-renames --name-only "$merge_base") || die 'cannot list the changes'
head=$(git rev-parse --short HEAD)
# Whether a budget still fits in the five minutes the whole run has.
fits() { [ $(($(date +%s) - began + $1)) -le 300 ]; }
[ -z "$(git status --porcelain)" ] || head="$head with uncommitted changes"

# Short, so that a socket path under it stays within the system limit.
work=$(mktemp -d /tmp/agpc.XXXXXX) || die 'no temporary directory'
trap 'rm -rf "$work"' 0
trap 'exit 130' HUP INT TERM
# The suites see neither the developer's settings nor the real state directory.
mkdir "$work/home" "$work/state" || die 'no temporary directory'
export HOME="$work/home" XDG_STATE_HOME="$work/state" AGENT_GUARD_LOG_MODE=off \
  AGENT_GUARD_RELEASE_CHECK=off GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
unset XDG_CONFIG_HOME AI_AGENT

failed=''
step() { # NAME COMMAND...
  name=$1
  shift
  started=$(date +%s)
  if "$@" </dev/null >"$work/log" 2>&1; then verdict=ok; else verdict='not ok' failed="$failed $name"; fi
  printf '%s - %s (%ss)\n' "$verdict" "$name" "$(($(date +%s) - started))"
  [ "$verdict" = ok ] || tail -n 40 "$work/log"
}

step repo-rules sh tests/repo-rules.sh
step test-unit make test-unit
step mutation-lint sh tests/mutation-check.sh --lint
step partition-membership sh tests/partition-membership.sh
step path-scope-closure sh tests/path-scope-closure.sh

# Changed suites (rank 0), then suites that name a changed file (rank 1).
printf '%s\n' "$changed" | while IFS= read -r path; do
  [ -n "$path" ] || continue
  case $path in
    tests/*/*) ;;
    tests/*.sh) [ ! -f "$path" ] || printf '0 %s\n' "${path#tests/}" ;;
  esac
  grep -lF -- "$path" tests/*.sh | sed 's|^tests/|1 |'
done | sort >"$work/picked"
# Left out: unit suites and the steps above already ran, mutation-check.sh is
# handled below, case-ledger.sh needs arguments and run.sh is the full suite.
awk '
  BEGIN { split("run.sh mutation-check.sh case-ledger.sh repo-rules.sh partition-membership.sh path-scope-closure.sh", list)
          for (i in list) done[list[i]] = 1 }
  NR == FNR { level[$1] = $2; budget[$1] = $3; next }
  !done[$2]++ && level[$2] != "unit" { print $1, ($2 in budget ? budget[$2] : 999999), $2 }
' tests/levels.tsv "$work/picked" | sort -k1,1n -k2,2n -k3 >"$work/suites"

total=0 ran=0 left=''
while read -r _ budget suite; do
  if [ "$budget" -le 120 ] && [ $((total + budget)) -le 300 ] && fits "$budget"; then
    total=$((total + budget)) ran=$((ran + 1))
    step "$suite" sh "tests/$suite"
  else
    left="$left $suite"
  fi
done <"$work/suites"

if sh .github/scripts/mutation-select.sh "$merge_base" HEAD >"$work/ids" 2>"$work/log"; then
  count=$(wc -l <"$work/ids" | tr -d ' ')
  if [ "$count" -eq 0 ]; then
    mutation='none selected'
  elif [ "$(head -n 1 "$work/ids")" = all ]; then
    mutation='all selected, deferred to the main push'
  else
    # The sum of the budgets of each selected mutant's tests.
    if [ "$count" -le 5 ] && cost=$(jq --rawfile ids "$work/ids" --rawfile levels tests/levels.tsv '
        ($levels | split("\n") | map(split("\t") | {key: "tests/\(.[0])", value: (.[2] | tonumber?)}) | from_entries) as $budget
        | ($ids | split("\n")) as $selected
        | [.[] | select(.id as $id | $selected | index($id)) | .tests[] | $budget[.] // 999] | add
      ' tests/mutations.json) && [ "$cost" -le 180 ] && fits "$cost"; then
      # shellcheck disable=SC2046 # one id per word
      step mutation sh tests/mutation-check.sh $(cat "$work/ids")
      mutation="$count run here"
    else
      mutation="$count selected, not run here (PR CI runs up to 30, more wait for the main push)"
    fi
  fi
else
  cat "$work/log"
  failed="$failed mutation-select" mutation='not selected'
fi

echo 'not run: tests/verdict-runner.sh sandbox, which runs commands (a GitHub-hosted macOS runner only, bash-parity.yml)'
echo 'workflows a pull request does not run (scripts/pr-dispatch.sh --wait runs them):'
if plan=$(sh scripts/pr-dispatch.sh --plan); then
  printf '%s\n' "${plan:-none}"
else
  failed="$failed pr-dispatch"
fi

result=PASS
[ -z "$failed" ] || result="FAIL (${failed# })"
left=${left# }
printf 'precheck: %s at %s in %ss; suites run: %s; left to CI: %s; mutation: %s\n' \
  "$result" "$head" "$(($(date +%s) - began))" "$ran" "${left:-none}" "$mutation"
[ -z "$failed" ]
