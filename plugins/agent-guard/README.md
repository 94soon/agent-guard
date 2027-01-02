# Agent Guard

Agent Guard is a local-first secret-leak guardrail for Claude Code and Codex.
In every enabled session, its hooks inspect supported tool inputs and outputs,
block common credential exposure paths before execution, mask secret-like output,
and scan changed files after mutations and before stop.

It is defense in depth, not a vault, DLP system, credential rotator, or
replacement for GitHub Secret Scanning and Push Protection.

## Setup

After installing the plugin, run the skill `doctor`:

```text
# Claude Code
/agent-guard:doctor

# Codex
$agent-guard:doctor
```

Type the whole name: `/doctor` alone is Claude Code's own check of itself. The skill
does more than the command `agent-guard doctor`: it also runs `smoke-test`, and then
two harmless probes that show whether the host starts the hooks in this session. The
[verification guide](https://github.com/94soon/agent-guard/blob/main/docs/verification.md)
has more. Agent Guard needs no other program than `git`.

For Claude Code’s optional shell-output protection, run:

```text
/agent-guard:setup-shell
```

This explicitly updates the shell rc. Restart the shell and agent session after
it succeeds.

## Coverage and limits

Claude Code supports the plugin’s matched tool inputs and outputs. Codex matches
the currently supported hook surfaces (`Bash`, `apply_patch`, MCP tools and the
calls that hand a text to another agent, such as `spawn_agent`); it does not claim
arbitrary read/search/web interception. Both
hosts require hooks to be enabled and trusted. Re-test the exact route after a
plugin update or when a tool is wrapped by orchestration.

`apply_patch` additions are scanned before execution. Structured write targets
also receive a direct post-write scan; patch envelopes do not reliably provide a
target path. Git and CI remain the backstops for repository-wide coverage.

A check that did not finish blocks a tool call or a prompt and withholds a tool's
output. It never counts as a clean result.

Everything runs on this computer, and nothing is sent anywhere. The
[privacy policy](PRIVACY.md) has the details.

## Documentation and support

- [Installation](https://github.com/94soon/agent-guard/blob/main/docs/installation.md)
- [Integrations and known limits](https://github.com/94soon/agent-guard/blob/main/docs/integrations.md)
- [Verification](https://github.com/94soon/agent-guard/blob/main/docs/verification.md)
- [Configuration](https://github.com/94soon/agent-guard/blob/main/docs/configuration.md)
- [Operations](https://github.com/94soon/agent-guard/blob/main/docs/operations.md)
- [Privacy](PRIVACY.md), [Security](SECURITY.md), [Support](SUPPORT.md), and
  [third-party notices](THIRD_PARTY_NOTICES.md)
