#!/bin/sh
# Release candidates (scripts/prepare-release-candidate.sh and
# .github/workflows/release-candidate.yml), on copies of this tree's files: the
# candidate tree differs from its source only in versions, and the workflow
# publishes nothing a user who did not ask for a candidate can receive. It
# builds no program and proves nothing about a real tag or prerelease.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-release-candidate.XXXXXX") || exit 1
trap 'rm -rf "$CASE"' EXIT HUP INT TERM
pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; }

# tree NAME: a copy of every file the bump and the candidate script read.
tree() {
  t="$CASE/$1"
  mkdir -p "$t/scripts" "$t/plugins/agent-guard" "$t/.claude-plugin" "$t/.agents/plugins" "$t/deployment"
  cp "$ROOT/scripts/bump-release-version.sh" "$ROOT/scripts/prepare-release-candidate.sh" "$t/scripts/"
  cp -R "$ROOT/plugins/agent-guard/bin" "$ROOT/plugins/agent-guard/.claude-plugin" \
    "$ROOT/plugins/agent-guard/.codex-plugin" "$t/plugins/agent-guard/"
  cp "$ROOT/.claude-plugin/marketplace.json" "$t/.claude-plugin/"
  cp "$ROOT/.agents/plugins/marketplace.json" "$t/.agents/plugins/"
  cp "$ROOT/deployment/claude-managed-settings.example.json" "$t/deployment/"
  cp "$ROOT/README.md" "$ROOT/SECURITY.md" "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$t/"
  mkdir "$t/docs"
  cp "$ROOT/docs/integrations.md" "$t/docs/"
  cp "$ROOT/plugins/agent-guard/SECURITY.md" "$t/plugins/agent-guard/"
}
listing() { (cd "$1" && find . -type f -exec cksum {} + | sort -k 3); }

tree fresh
cp -R "$CASE/fresh" "$CASE/before"
if sh "$CASE/fresh/scripts/prepare-release-candidate.sh" 98.7.6 3 >"$CASE/out" 2>&1; then
  ok "a candidate tree is prepared"
else
  bad "a candidate tree is prepared: $(cat "$CASE/out")"
fi
t="$CASE/fresh"
# cargo refuses a lock file that does not match, so both name the version.
if [ "$(diff "$CASE/before/Cargo.toml" "$t/Cargo.toml" | grep '^>')" = '> version = "98.7.6"' ] \
    && [ "$(diff "$CASE/before/Cargo.lock" "$t/Cargo.lock" | grep '^>' | sort | uniq -c | tr -s ' ')" \
      = " $(find "$ROOT/crates" -name Cargo.toml | wc -l | tr -d ' ') > version = \"98.7.6\"" ]; then
  ok "the program and its lock file name the release the candidate is for"
else
  bad "the program and its lock file name the release the candidate is for"
fi
if [ "$(jq -r .version "$t/plugins/agent-guard/.claude-plugin/plugin.json")" = 98.7.6-rc.3 ] \
    && [ "$(jq -r .version "$t/plugins/agent-guard/.codex-plugin/plugin.json")" = 98.7.6-rc.3 ] \
    && [ "$(jq -r '.plugins[] | select(.name == "agent-guard") | .version' "$t/.claude-plugin/marketplace.json")" = 98.7.6-rc.3 ] \
    && [ "$(jq -r '.plugins | length' "$t/.claude-plugin/marketplace.json")" = "$(jq -r '.plugins | length' "$ROOT/.claude-plugin/marketplace.json")" ]; then
  ok "the manifests and the catalog name the candidate, so a host caches it apart from the release"
else
  bad "the manifests and the catalog name the candidate, so a host caches it apart from the release"
fi
# Each catalog fetches the plugin from the candidate tag, the commit with the
# programs; nothing else in either entry changes.
catalogs_ok=yes
for f in .claude-plugin/marketplace.json .agents/plugins/marketplace.json; do
  [ "$(jq -c '.plugins[] | select(.name == "agent-guard") | .source | del(.ref)' "$t/$f")" \
      = "$(jq -c '.plugins[] | select(.name == "agent-guard") | .source | del(.ref)' "$ROOT/$f")" ] \
    && [ "$(jq -r '.plugins[] | select(.name == "agent-guard") | .source.ref' "$t/$f")" = v98.7.6-rc.3 ] \
    && [ "$(jq -c '.plugins[] | select(.name == "agent-guard") | del(.source, .version)' "$t/$f")" \
      = "$(jq -c '.plugins[] | select(.name == "agent-guard") | del(.source, .version)' "$ROOT/$f")" ] \
    || catalogs_ok="no ($f)"
done
if [ "$catalogs_ok" = yes ]; then
  ok "both catalogs fetch the plugin from the candidate tag"
else
  bad "both catalogs fetch the plugin from the candidate tag: $catalogs_ok"
fi
if diff -r "$CASE/before/plugins/agent-guard/bin" "$t/plugins/agent-guard/bin" >/dev/null; then
  ok "the candidate leaves the plugin's bin as it is"
else
  bad "the candidate leaves the plugin's bin as it is"
fi

# The GitHub Action guidance never names a version that only a candidate has.
if cmp -s "$t/docs/integrations.md" "$ROOT/docs/integrations.md" \
    && cmp -s "$t/SECURITY.md" "$ROOT/SECURITY.md" \
    && cmp -s "$t/plugins/agent-guard/SECURITY.md" "$ROOT/plugins/agent-guard/SECURITY.md"; then
  ok "a candidate leaves the GitHub Action guidance naming the last release"
else
  bad "a candidate leaves the GitHub Action guidance naming the last release"
fi

# A release bump alone points both catalogs at the release tag it creates.
tree release
if sh "$CASE/release/scripts/bump-release-version.sh" 98.7.6 >"$CASE/out" 2>&1 \
    && [ "$(jq -r '.plugins[] | select(.name == "agent-guard") | "\(.version) \(.source.ref)"' "$CASE/release/.claude-plugin/marketplace.json")" = "98.7.6 v98.7.6" ] \
    && [ "$(jq -r '.plugins[] | select(.name == "agent-guard") | .source.ref' "$CASE/release/.agents/plugins/marketplace.json")" = v98.7.6 ]; then
  ok "a release bump points both catalogs at the release tag"
else
  bad "a release bump points both catalogs at the release tag"
fi

# A malformed version or candidate number changes nothing.
tree input
listing "$CASE/input" >"$CASE/input.before"
input_ok=yes
for args in '98.7.6 0' '98.7.6 01' '98.7.6 x' '98.7.6 1.2' '98.7.6 -1' '98.7 1' '98.7.6-rc.1 1' 'v98.7.6 1' '98.7.6'; do
  # shellcheck disable=SC2086 # two arguments, or one
  sh "$CASE/input/scripts/prepare-release-candidate.sh" $args >"$CASE/out" 2>&1
  status=$?
  listing "$CASE/input" >"$CASE/input.after"
  [ "$status" -eq 2 ] && cmp -s "$CASE/input.before" "$CASE/input.after" || input_ok="no ($args: status $status)"
done
sh "$CASE/input/scripts/prepare-release-candidate.sh" 98.7.6 '' >"$CASE/out" 2>&1
[ "$?" -eq 2 ] && listing "$CASE/input" | cmp -s - "$CASE/input.before" || input_ok="no (empty candidate number)"
if [ "$input_ok" = yes ]; then
  ok "a malformed version or candidate number is refused before anything changes"
else
  bad "a malformed version or candidate number is refused before anything changes: $input_ok"
fi

# What the workflow may publish: one tag, pushed by name, and a prerelease
# that is not the latest release. No branch, no moving tag, no archive,
# installer or formula, and nothing for the Homebrew tap.
wf="$ROOT/.github/workflows/release-candidate.yml"
steps=$(sed -n '/^jobs:/,$p' "$wf")
if [ "$(printf '%s\n' "$steps" | grep -c 'git push')" -eq 1 ] \
    && printf '%s\n' "$steps" | grep -Fxq '          git push origin "refs/tags/$tag"' \
    && printf '%s\n' "$steps" | grep -Fxq '          tag="v$RELEASE_VERSION-rc.$CANDIDATE"' \
    && ! printf '%s\n' "$steps" | grep -Eq 'tag -f|--force|push -f|refs/heads/[^m]'; then
  ok "the candidate workflow pushes one rc tag and no branch or moving tag"
else
  bad "the candidate workflow pushes one rc tag and no branch or moving tag"
fi
if [ "$(printf '%s\n' "$steps" | grep -c 'gh release')" -eq 1 ] \
    && printf '%s\n' "$steps" | grep -Fq 'gh release create "$tag" --verify-tag --prerelease --latest=false' \
    && ! printf '%s\n' "$steps" | grep -Eq 'publish-homebrew-tap|render-homebrew-formula|HOMEBREW_|build-release-tarball|\.tar\.gz|agent-guard\.rb|bootstrap\.sh|install\.sh|gh pr |gh workflow'; then
  ok "the candidate is a prerelease that is never latest, with no archive, installer, formula or tap change"
else
  bad "the candidate is a prerelease that is never latest, with no archive, installer, formula or tap change"
fi
if [ "$(printf '%s\n' "$steps" | grep -c 'if \[ "$DRY_RUN" = true \]; then')" -eq 1 ] \
    && [ "$(printf '%s\n' "$steps" | sed -n '/if \[ "$DRY_RUN" = true \]; then/,$p' | grep -c 'git push\|gh release')" -eq 2 ] \
    && printf '%s\n' "$steps" | sed '/git tag "$tag"/q' | grep -Fq 'cargo +1.85.1 test --locked'; then
  ok "a candidate is cut after the tests, and a dry run publishes nothing"
else
  bad "a candidate is cut after the tests, and a dry run publishes nothing"
fi
# The release flow reads X.Y.Z tags alone, so a candidate tag is never the
# previous version, though its commit sits beside main as a release tag's does.
strict='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if grep -Fq -- "grep -E '$strict'" "$ROOT/.github/workflows/release.yml" \
    && [ "$(printf 'v3.17.5\nv3.17.6-rc.1\nv3.17.6-rc.12\n' | grep -Ec "$strict")" -eq 1 ]; then
  ok "the release workflow does not read a candidate tag"
else
  bad "the release workflow does not read a candidate tag"
fi
printf 'passed: %s\nfailed: %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
