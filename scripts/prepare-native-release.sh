#!/bin/sh
# prepare-native-release.sh SHA OUT [RELEASE_SHA]: download the program of every
# platform that the native-platforms workflow built and ran at SHA into the new
# folder OUT, with their checksums. RELEASE_SHA is the release commit when it is
# another commit of the same tree.
set -eu
sha=${1:?release commit required}
out=${2:?new native artifact directory required}
release_sha=${3:-$sha}
repo=${GITHUB_REPOSITORY:-94soon/agent-guard}
case "$sha" in *[!0-9a-f]*|'') exit 2 ;; esac
[ "${#sha}" -eq 40 ] || exit 2
[ ! -e "$out" ] || { echo 'native release output already exists' >&2; exit 2; }
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' 0
if [ "$release_sha" != "$sha" ]; then
  [ "$(git rev-parse "$release_sha^{tree}")" = "$(git rev-parse "$sha^{tree}")" ] \
    || { echo 'native source and release trees differ' >&2; exit 2; }
fi
gh api "repos/$repo/actions/workflows/native-platforms.yml/runs?head_sha=$sha&per_page=100" > "$tmp/runs.json"
# The workflow runs only when dispatched: on the release branch at the
# candidate's head, or on main at the merge commit when release verification
# needs the exact merge commit. An earlier main push run still counts.
run=$(jq -r --arg sha "$sha" '[.workflow_runs[] | select(.head_sha == $sha and
  ((.head_branch == "main" and .event == "push") or
   (.event == "workflow_dispatch" and (.head_branch == "main" or (.head_branch | startswith("release/"))))))]
  | map(select(.status == "completed")) | sort_by(.id) | last | select(.conclusion == "success") | .id' "$tmp/runs.json")
[ -n "$run" ] && [ "$run" != null ] || { echo 'no successful native workflow for checked source SHA' >&2; exit 2; }
for platform in Darwin-arm64 Darwin-x86_64 Linux-x86_64 Linux-aarch64 Linux-armv7l Linux-armv6l Linux-i686; do
  name="agent-guard-hook-$platform"
  from="$tmp/$platform"
  gh run download "$run" --repo "$repo" --name "program-$platform" --dir "$from" \
    || { echo "no program for checked source SHA: $platform" >&2; exit 2; }
  [ "$(head -n 1 "$from/$name.build.txt")" = "$sha" ] \
    || { echo "program source does not match release SHA: $platform" >&2; exit 2; }
  [ "$(cat "$from/$name.sha256")" = "$(CDPATH= cd -- "$from" && shasum -a 256 "$name")" ] \
    || { echo "program checksum mismatch: $platform" >&2; exit 2; }
  cp "$from/$name" "$from/$name.sha256" "$out/"
  chmod 755 "$out/$name"
done
# The workflow writes these reports only for a program that was reviewed against
# this commit's CLI, so a release without that review stops here.
gh run download "$run" --repo "$repo" --name hook-differential --dir "$tmp/reports" \
  || { echo 'no hook differential for checked source SHA' >&2; exit 2; }
for report in native-hook-differential native-hook-policy-pack; do
  jq -e '.complete == true and .differences == 0 and .case_count > 0' "$tmp/reports/$report.json" >/dev/null \
    || { echo "hook differential did not pass: $report.json" >&2; exit 2; }
done
cat "$out"/*.sha256 | jq -Rn --arg sha "$release_sha" --arg source "$sha" --arg url "https://github.com/$repo/actions/runs/$run" \
  '{release_sha: $sha, source_sha: $source, native_workflow_url: $url,
    programs: ([inputs | split("  ") | {(.[1]): .[0]}] | add)}' > "$out/native-validation.json"
