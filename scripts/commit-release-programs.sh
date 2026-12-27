#!/bin/sh
# commit-release-programs.sh SOURCE_SHA: commits the programs that
# native-platforms.yml built from SOURCE_SHA on top of the checked-out release
# commit and prints the new commit. release.yml tags it vX.Y.Z beside main, so
# no branch holds a program. The marketplace entries name that tag, and the
# hooks look for the program in the plugin's libexec.
set -eu
sha=${1:?commit that the programs were built from required}
CDPATH= cd -- "$(dirname -- "$0")/.."
repo=${GITHUB_REPOSITORY:-94soon/agent-guard}
folder=plugins/agent-guard/libexec
base=$(git rev-parse --verify HEAD)
[ -z "$(git diff --cached --name-only)" ] || { echo 'the index already holds changes' >&2; exit 2; }
[ "$(git rev-parse "$base^{tree}")" = "$(git rev-parse "$sha^{tree}")" ] \
  || { echo 'the release commit and the commit of the programs differ' >&2; exit 2; }
run=$(gh api "repos/$repo/actions/workflows/native-platforms.yml/runs?head_sha=$sha&event=workflow_dispatch&per_page=100" \
  | jq --arg sha "$sha" '[.workflow_runs[] | select(.head_sha == $sha and .event == "workflow_dispatch" and .status == "completed")]
      | max_by(.id) | select(.conclusion == "success") | .id')
[ -n "$run" ] || { echo "no successful native-platforms.yml run at $sha" >&2; exit 2; }

rm -rf "$folder"
expected=
for platform in 'Darwin arm64' 'Darwin x86_64' 'Linux aarch64' 'Linux x86_64'; do
  gh run download "$run" --repo "$repo" --name "program $platform" --dir "$folder/$platform"
  chmod 755 "$folder/$platform/agent-guard"
  expected="$expected:000000 100755 A	$folder/$platform/agent-guard
"
done
git add -f "$folder"
git commit -q -m "chore(release): add the programs beside $base"
# The tag commit differs from the release commit by the programs alone.
changes=$(git -c core.quotePath=false diff-tree --no-commit-id -r --raw HEAD | sed -E 's/^(:[0-9]+ [0-9]+) [0-9a-f]+ [0-9a-f]+/\1/')
[ "$changes
" = "$expected" ] || { echo 'the tag commit changes more than the programs' >&2; exit 2; }
git rev-parse HEAD
