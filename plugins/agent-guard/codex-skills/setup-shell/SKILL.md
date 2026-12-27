---
name: setup-shell
description: Install or refresh Agent Guard's shell integration. Only the user starts this skill, to put agent-guard and the agx masking command in bash and zsh or when Agent Guard says to run setup-shell again.
---

# Set Up the Agent Guard Shell Integration

Read and follow `../../skills/setup-shell/SKILL.md`, relative to this file.
Claude Code uses the same instructions.

Before you ask for approval, tell the user what the integration does for Codex:

- New bash and zsh shells find `agent-guard`, and `agx <command>` prints the
  output of that command with secrets masked.
- Automatic masking of commands such as `cat` works only inside Claude Code. It
  stays off in Codex, whatever the setup output says.
- Codex tool calls are protected by the plugin hooks, which do not need this
  integration.
