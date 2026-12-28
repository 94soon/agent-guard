#!/bin/sh
# Checks the files of the plugin that a host reads: the manifests, the hook
# commands, the skills and commands, the disclosures, and the release archive.
set -u
cd "$(dirname -- "$0")/.." || exit 1
P=plugins/agent-guard
work=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-layout.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT HUP INT TERM
failures=0

# check NAME COMMAND...: the command says whether NAME holds.
check() {
  name=$1
  shift
  if "$@" >/dev/null 2>&1; then
    printf 'ok: %s\n' "$name"
  else
    printf 'not ok: %s\n' "$name" >&2
    failures=$((failures + 1))
  fi
}
json() { # FILE FILTER [JQ-OPTION...]
  file=$1 filter=$2
  shift 2
  jq -e "$@" "$filter" "$file"
}

version=$(sed -n 's/^version = "\([0-9]*\.[0-9]*\.[0-9]*\)"$/\1/p' Cargo.toml)
check 'Cargo.toml names a version X.Y.Z' [ -n "$version" ]
for host in claude codex; do
  check "the $host manifest names version $version, the owner, the license and what the hooks do" \
    json "$P/.$host-plugin/plugin.json" '
      .name == "agent-guard" and .version == $v and .license == "MIT"
      and .homepage == "https://github.com/94soon/agent-guard" and .repository == .homepage
      and .author.url == "https://github.com/JeongJaeSoon"
      and (.description | contains("no-telemetry") and contains("every enabled"))' --arg v "$version"
done
# Only the commit of a release tag holds the programs.
source='{source: "git-subdir", url: "https://github.com/94soon/agent-guard.git", path: $path, ref: "v\($v)"}'
check 'the Claude marketplace fetches the plugin from the release tag' \
  json .claude-plugin/marketplace.json \
  ".plugins[] | select(.name == \"agent-guard\") | .version == \$v and .source == $source" \
  --arg v "$version" --arg path plugins/agent-guard
check 'the Codex marketplace fetches the plugin from the release tag' \
  json .agents/plugins/marketplace.json ".plugins[] | select(.name == \"agent-guard\") | .source == $source" \
  --arg v "$version" --arg path ./plugins/agent-guard
check 'the managed settings name the release tag' \
  json deployment/claude-managed-settings.example.json \
  '.extraKnownMarketplaces["agent-guard"].source.ref == "v\($v)"' --arg v "$version"

# Codex lists a hook that has no statusMessage as "Unnamed hook".
hooks='[.hooks[][].hooks[]] | length > 0
  and all(.[]; .type == "command" and (.command | contains($root)) and (.command | length <= 600)
    and (.command | contains("set -- " + $host + " hook-"))
    and (.command | contains(" \"$r\" && . \"$r/hooks/run\";")))
  and ([.[].statusMessage] | all(.[]; startswith("agent-guard: ")) and (unique | length) == length)'
check 'each Claude hook has a name and starts hooks/run' \
  json "$P/hooks/hooks.json" "$hooks" --arg host claude --arg root 'r=${CLAUDE_PLUGIN_ROOT:-}'
check 'each Codex hook has a name and starts hooks/run' \
  json "$P/hooks.json" "$hooks" --arg host codex --arg root 'r=${PLUGIN_ROOT:-}'
check 'the Codex manifest names its hooks and skills' \
  json "$P/.codex-plugin/plugin.json" '.hooks == "./hooks.json" and .skills == "./codex-skills/"'
# A link could lead out of the folder that Codex hashes when the user trusts it.
check 'the plugin holds no link' [ -z "$(find "$P" -type l)" ]
check 'hooks/run is a shell script' sh -n "$P/hooks/run"
check 'bin/agent-guard is a program' [ -x "$P/bin/agent-guard" ]

# front FILE LINE...: the front matter of FILE. A line may end in *.
front() {
  file=$1
  shift
  number=1
  for want in --- "$@" ---; do
    line=$(sed -n "${number}p" "$file")
    case $want in
      *'*') case $line in "${want%?}"?*) ;; *) return 1 ;; esac ;;
      *) [ "$line" = "$want" ] || return 1 ;;
    esac
    number=$((number + 1))
  done
}
# Codex starts a skill of a plugin only by its full name.
codex_prompt() { grep -Fq "\$agent-guard:$2" "$1" && grep -Fxq '  allow_implicit_invocation: false' "$1"; }
for skill in setup-agent-guard setup-shell; do
  check "only the user starts the Claude skill $skill" \
    front "$P/skills/$skill/SKILL.md" "name: $skill" 'description: *' 'disable-model-invocation: true'
  check "the Codex skill $skill has its front matter" \
    front "$P/codex-skills/$skill/SKILL.md" "name: $skill" 'description: *'
  check "the Codex skill $skill leads to the Claude one" \
    grep -Fq "../../skills/$skill/SKILL.md" "$P/codex-skills/$skill/SKILL.md"
  check "only the user starts the Codex skill $skill" \
    codex_prompt "$P/codex-skills/$skill/agents/openai.yaml" "$skill"
done
one_program() {
  [ "$(grep -c '^allowed-tools:' "$1")" = 1 ] \
    && grep -Eq '^allowed-tools: Bash\("\$\{CLAUDE_PLUGIN_ROOT\}/[^"]+"[^),]*\)$' "$1"
}
# What the user types would reach the shell line of a command unquoted.
no_arguments() { ! grep -Eq '\$(ARGUMENTS|[0-9])' "$1"; }
for command in "$P"/commands/*.md; do
  check "${command##*/} may run only the plugin's program" one_program "$command"
  check "${command##*/} takes no arguments" no_arguments "$command"
done

# The plugin is installed without the rest of the repository.
for document in LICENSE PRIVACY.md SECURITY.md SUPPORT.md THIRD_PARTY_NOTICES.md; do
  check "$document is the same in the repository and in the plugin" cmp "$document" "$P/$document"
done
for event in $(jq -r '.hooks | keys[]' "$P/hooks/hooks.json" "$P/hooks.json" | sort -u); do
  check "PRIVACY.md names the hook $event" grep -Fq "\`$event\`" PRIVACY.md
done

check 'the release archive is built' scripts/build-release-tarball.sh "$version" "$work/archive.tar.gz"
tar -tzf "$work/archive.tar.gz" | sed 's|^\./||' >"$work/list"
for file in README.md install.sh hooks.json hooks/hooks.json hooks/run bin/agent-guard \
  .claude-plugin/plugin.json .codex-plugin/plugin.json LICENSE THIRD_PARTY_NOTICES.md; do
  check "the release archive holds $file" grep -Fxq "$file" "$work/list"
done

[ "$failures" -eq 0 ] || { echo "plugin layout: $failures failed" >&2; exit 1; }
echo 'plugin layout: passed'
