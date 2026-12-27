#!/bin/sh
# marketplace-entry.sh vX.Y.Z: prints the entry of a release for a marketplace
# that others keep. It names the commit of the release tag, the only one that
# holds the programs.
set -eu
tag=${1:?release tag vX.Y.Z required}
cd "$(dirname -- "$0")/.."
commit=$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}") || {
  echo "there is no tag $tag here; fetch the tags first" >&2
  exit 1
}
[ -n "$(git ls-tree -r --name-only "$commit" plugins/agent-guard/libexec)" ] || {
  echo "the commit of $tag holds no program" >&2
  exit 1
}
plugin=$(git show "$commit:plugins/agent-guard/.claude-plugin/plugin.json")
git show "$commit:.claude-plugin/marketplace.json" | jq --argjson plugin "$plugin" --arg commit "$commit" '
  .plugins[] | select(.name == "agent-guard")
  | {name, description, author: $plugin.author, category: "security", source: (.source + {sha: $commit}),
     homepage: $plugin.homepage}'
