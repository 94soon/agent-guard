#!/bin/sh
# Runs the workflows a pull request does not run on the current branch.
#
#   scripts/pr-dispatch.sh --plan   print each selected workflow and why
#   scripts/pr-dispatch.sh --wait   dispatch them one at a time and wait
#
# The changed paths are those of origin/main...HEAD; fetch first.
set -eu
export LC_ALL=C
mode=${1-}
case $mode in
  --plan|--wait) ;;
  *) echo 'usage: pr-dispatch.sh --plan|--wait' >&2; exit 2 ;;
esac
cd "$(dirname -- "$0")/.."

if [ "$mode" = --wait ]; then
  branch=$(git rev-parse --abbrev-ref HEAD)
  case $branch in
    main|release/*|HEAD) echo "pr-dispatch: refusing to dispatch on $branch" >&2; exit 2 ;;
  esac
  sha=$(git rev-parse HEAD)
  [ "$(git rev-parse -q --verify "origin/$branch")" = "$sha" ] \
    || { echo "pr-dispatch: push $branch first; origin does not have $sha" >&2; exit 2; }
fi

changed=$(git -c core.quotePath=false diff --no-renames --name-only origin/main...HEAD)
[ -n "$changed" ] || exit 0
tab=$(printf '\t')
plan=

# select_workflow FILE REASON
select_workflow() {
  case $plan in *"$1$tab"*) return 0 ;; esac
  wf=.github/workflows/$1
  [ -f "$wf" ] || return 0
  # A required input means publishing or validating a release: never dispatched.
  if grep -q '^  workflow_dispatch:' "$wf" && ! grep -q 'required: true' "$wf"; then
    plan="$plan$1$tab$2
"
  else
    echo "pr-dispatch: not dispatchable: $1 ($2): no workflow_dispatch, or it requires inputs" >&2
  fi
}

while IFS= read -r path; do
  case $path in
    .github/workflows/*.yml) select_workflow "${path##*/}" "$path changed" ;;
    .github/scripts/*)
      for caller in $(grep -lF -- "$path" .github/workflows/*.yml); do
        select_workflow "${caller##*/}" "calls $path"
      done ;;
  esac
done <<EOF
$changed
EOF

scope=$(printf '%s\n' "$changed" | sh .github/scripts/heavy-scope.sh native-redaction pull_request)
[ "$scope" != run=true ] || select_workflow native-platforms.yml 'native-redaction paths changed'

scope=$(printf '%s\n' "$changed" | sh .github/scripts/performance-scope.sh pull_request)
case $scope in
  *packaged=true*) select_workflow performance.yml 'packaged performance paths changed' ;;
esac

while IFS= read -r path; do
  case $path in
    tests/*.sh|plugins/agent-guard/bin/*)
      ! grep -qs Darwin "$path" || select_workflow ci.yml "$path has a Darwin branch" ;;
  esac
done <<EOF
$changed
EOF

base=$(git merge-base origin/main HEAD)
selected=$(sh .github/scripts/mutation-select.sh "$base" HEAD)
[ "$selected" != all ] || select_workflow mutation-check.yml 'mutation-select picks every mutation'

if [ "$mode" = --plan ]; then
  printf '%s' "$plan"
  exit 0
fi

runs() {
  gh run list --workflow "$1" --commit "$sha" --event workflow_dispatch --limit 50 --json databaseId,conclusion,url
}

failed=0
while IFS=$tab read -r workflow reason <&3; do
  [ -n "$workflow" ] || continue
  before=$(runs "$workflow")
  passed=$(printf '%s' "$before" | jq -r 'map(select(.conclusion == "success"))[0].url // empty')
  if [ -n "$passed" ]; then
    echo "$workflow: already succeeded on $sha: $passed"
    continue
  fi
  echo "$workflow: dispatching ($reason)"
  gh workflow run "$workflow" --ref "$branch"
  tries=0
  while :; do
    after=$(runs "$workflow")
    id=$(printf '%s' "$after" | jq -r --argjson old "$before" '[.[].databaseId] - [$old[].databaseId] | max // empty')
    tries=$((tries + 1))
    { [ -z "$id" ] && [ "$tries" -lt 60 ]; } || break
    sleep 5
  done
  if [ -z "$id" ]; then
    echo "$workflow: no run appeared for $sha" >&2
    failed=1
    continue
  fi
  echo "$workflow: watching run $id"
  gh run watch "$id" --exit-status --interval 30 >/dev/null || failed=1
  view=$(gh run view "$id" --json conclusion,url,jobs)
  printf '%s' "$view" | jq -r --arg w "$workflow" \
    '"\($w): \(.conclusion) \(.url)", (.jobs[] | "  \(.conclusion) \(.name) \(.url)")'
done 3<<EOF
$plan
EOF
exit "$failed"
