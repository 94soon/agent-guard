#!/bin/sh
# The hook manifests are what scripts/render-hook-manifests.sh writes, call the
# hooks for each tool, and let no call pass a check that failed.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-manifests.XXXXXX")
trap 'rm -rf "$case_dir"' EXIT INT TERM
fail() { printf 'not ok - %s\n' "$1"; exit 1; }

sh "$ROOT/scripts/render-hook-manifests.sh" --check || fail 'the manifests are not the rendered ones'

claude=plugins/agent-guard/hooks/hooks.json
codex=plugins/agent-guard/hooks.json
mkdir -p "$case_dir/scripts" "$case_dir/plugins/agent-guard/hooks" "$case_dir/examples/claude" "$case_dir/examples/codex"
cp "$ROOT/scripts/render-hook-manifests.sh" "$case_dir/scripts/"
for manifest in "$claude" "$codex" examples/claude/settings.project.json examples/codex/hooks.json; do
  sh "$case_dir/scripts/render-hook-manifests.sh" 2>/dev/null
  cmp -s "$ROOT/$manifest" "$case_dir/$manifest" || fail "$manifest: another file was rendered"
  jq 'del(.hooks.PreToolUse[0].hooks[0].timeout)' "$ROOT/$manifest" >"$case_dir/$manifest"
  if sh "$case_dir/scripts/render-hook-manifests.sh" --check 2>/dev/null; then
    fail "$manifest: a change by hand is not noticed"
  fi
done

# calls MANIFEST EVENT TOOL...: the hook of the event is called for each tool.
calls() {
  manifest=$1 event=$2
  shift 2
  for tool; do
    jq -e --arg event "$event" --arg tool "$tool" \
      '.hooks[$event] | length == 1 and (.[0].matcher as $m | $tool | test("^(?:\($m))$"))' \
      "$ROOT/$manifest" >/dev/null || fail "$manifest: no $event for $tool"
  done
}
both='Write Edit MultiEdit NotebookEdit Read NotebookRead Grep Glob Bash WebFetch WebSearch apply_patch Agent Task mcp__a__b'
agents='spawn_agent collaborationspawn_agent multi_agent_v1send_input collaborationsend_message collaborationfollowup_task'
results='PowerShell Skill Monitor LSP ListMcpResourcesTool ReadMcpResourceTool REPL Eval Poll'
# shellcheck disable=SC2086
{
  calls "$claude" PreToolUse $both
  calls "$claude" PostToolUse $both $results
  calls "$claude" PostToolUseFailure $both $results
  calls "$codex" PreToolUse Bash apply_patch Agent Task mcp__a__b $agents
  calls "$codex" PostToolUse Bash apply_patch Agent Task mcp__a__b $agents
}

# Without this, Claude Code lets the call or the prompt pass when a hook fails.
jq -e '[.hooks[] | .[].hooks[] | select(.onFailure == "block") | .command | match("hook-[a-z-]+").string]
  == ["hook-pre-tool", "hook-user-prompt"]' "$ROOT/$claude" >/dev/null || fail 'a failed hook lets a call pass'
printf 'ok - the hook manifests are rendered and call the hooks for each tool\n'
