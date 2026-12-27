#!/bin/sh
# prepare-release-candidate.sh X.Y.Z N: turn this tree into release candidate
# vX.Y.Z-rc.N. release-candidate.yml runs it, builds the programs into
# plugins/agent-guard/libexec and tags the result, so no branch ever holds a
# candidate.
#
# The program names X.Y.Z. The plugin manifests and the marketplace catalogs
# name X.Y.Z-rc.N, so a host keeps the candidate apart from the release X.Y.Z
# in its plugin cache.
set -eu
v=${1-}
n=${2-}
case $n in
  ''|0*|*[!0-9]*) echo "candidate number must be a positive integer (got: $n)" >&2; exit 2 ;;
esac
CDPATH= cd -- "$(dirname -- "$0")/.."
sh scripts/bump-release-version.sh "$v" candidate
new=
trap 'rm -f "$new"' EXIT
for f in plugins/agent-guard/.claude-plugin/plugin.json plugins/agent-guard/.codex-plugin/plugin.json \
  .claude-plugin/marketplace.json .agents/plugins/marketplace.json; do
  new=$(mktemp "$f.XXXXXX")
  # The catalogs name the candidate tag, the commit with its programs.
  jq --arg v "$v-rc.$n" '
    if has("plugins") then (.plugins[] | select(.name == "agent-guard")) |=
      ((if has("version") then .version = $v else . end) | .source.ref = "v" + $v)
    else .version = $v end' "$f" >"$new"
  chmod 644 "$new"
  mv -f "$new" "$f"
done
