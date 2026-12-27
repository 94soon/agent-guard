#!/bin/sh
# bump-release-version.sh X.Y.Z [candidate]: write the release version into every
# tracked file that names it. release.yml runs it before opening the release PR.
# prepare-release-candidate.sh passes "candidate", which leaves the GitHub Action
# guidance naming the last release.
set -eu
v=${1:?release version X.Y.Z required}
case $v in
  *[!0-9.]* | .* | *. | *..* | *.*.*.*) v= ;;
  *.*.*) ;;
  *) v= ;;
esac
[ -n "$v" ] || { echo "release version must be X.Y.Z (got: $1)" >&2; exit 2; }
CDPATH= cd -- "$(dirname -- "$0")/.."
new=
trap 'rm -f "$new"' EXIT
# rewrite FILE COMMAND...: replace FILE with what COMMAND prints for it, by a
# rename from a new file beside it. Git records only 755 or 644, by FILE's
# executable bit.
rewrite() {
  f=$1
  shift
  new=$(mktemp "$f.XXXXXX")
  "$@" "$f" >"$new"
  if [ -x "$f" ]; then chmod 755 "$new"; else chmod 644 "$new"; fi
  mv -f "$new" "$f"
}
for f in plugins/agent-guard/.claude-plugin/plugin.json plugins/agent-guard/.codex-plugin/plugin.json; do
  rewrite "$f" jq --arg v "$v" '.version=$v'
done
# Marketplace catalogs: the agent-guard entry names the release tag, which the
# release creates on a commit beside main that adds the programs.
mp=.claude-plugin/marketplace.json
if [ -f "$mp" ]; then
  rewrite "$mp" jq --arg v "$v" '(.plugins[] | select(.name=="agent-guard")) |= (.version = $v | .source.ref = "v" + $v)'
fi
mp=.agents/plugins/marketplace.json
if [ -f "$mp" ]; then
  rewrite "$mp" jq --arg v "$v" '(.plugins[] | select(.name=="agent-guard") | .source.ref) = "v" + $v'
fi
# Keep the copy-pasteable managed Claude settings pinned to the same
# release as the plugin manifests and marketplace catalog.
managed=deployment/claude-managed-settings.example.json
if [ -f "$managed" ]; then
  rewrite "$managed" jq --arg ref "v${v}" '
    .extraKnownMarketplaces["agent-guard"].source.ref = $ref
    | (.strictKnownMarketplaces[] | select(.source == "github" and .repo == "94soon/agent-guard") | .ref) = $ref
  '
fi
# Replace any pinned semver in README install snippets (no-op if none).
rewrite README.md sed -E "s|agent-guard@[0-9]+\.[0-9]+\.[0-9]+|agent-guard@${v}|g"
# The exact version the GitHub Action guidance names. tests/repo-rules.sh holds
# the same file list and fails when one disagrees with the plugin's version.
if [ "${2-}" != candidate ]; then
  for f in docs/integrations.md SECURITY.md plugins/agent-guard/SECURITY.md; do
    rewrite "$f" sed -E "s|@v[0-9]+\.[0-9]+\.[0-9]+|@v${v}|g"
  done
fi
# The version that `agent-guard version` prints, and the crates of this tree in
# the lock file, which are the ones without a source.
rewrite Cargo.toml sed -E "s|^version = \"[0-9.]+\"$|version = \"${v}\"|"
rewrite Cargo.lock awk -v v="$v" '
  function put() { if (own) sub(/\nversion = "[0-9.]+"/, "\nversion = \"" v "\"", part); printf "%s", part }
  $0 == "[[package]]" { put(); part = ""; own = 1 }
  /^source = / { own = 0 }
  { part = part $0 "\n" }
  END { put() }'
