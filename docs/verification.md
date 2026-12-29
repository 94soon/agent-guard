# Verification

English · [한국어](verification.ko.md) · [日本語](verification.ja.md)

An installation works when the program works and the host starts it. These are two
questions, and each needs its own check:

| Check | What it shows | What it does not show |
| --- | --- | --- |
| `agent-guard doctor` | The settings and the rules can be used | That a host starts the hooks |
| `agent-guard smoke-test` | The program blocks and masks on this computer | That a host starts the hooks |
| `scan-staged`, `scan-working-tree`, `scan-path` | The named files hold no known secret value now | Anything about later calls |
| The probes below | The host starts the hooks for the tool that you used | Anything about other tools or hosts |

Repeat the probes after an update of the plugin or the host, and after you trusted
hooks again.

## Probes

Ask the agent to run both commands with its normal command tool, one at a time.
They read no real file and print no real secret.

1. Before a tool:

   ```sh
   cat agent-guard-probe.pem
   ```

   Agent Guard has to block it with `reason=protected_file`. The message
   `No such file or directory` means that the hook did not run.

2. After a tool:

   ```sh
   printf 'api_token=%s\n' "$(openssl rand -hex 20)"
   ```

   The agent has to see `[REDACTED]` in place of the random value. In Codex the screen
   still shows the value, and marks the call as blocked by the `PostToolUse` hook. Ask
   the agent what it got.

The skill `/agent-guard:doctor`, in Codex `$agent-guard:doctor`, runs these steps for
you. It is more than the command `agent-guard doctor`: it also runs the smoke test
and both probes in the live session. Type the whole name, because `/doctor` alone is
Claude Code's own check of itself.

In Claude Code's Code Mode, let the script return the output of the second command.
The result has to be masked too. In Codex, also probe a tool that wraps your
commands, such as `functions.exec`, if your sessions use one.

If a probe does not give the expected result, see
[Troubleshooting](operations.md#troubleshooting).

## Exit status

`scan-staged`, `scan-working-tree` and `scan-path` end with one of these:

| Exit status | Meaning |
| --- | --- |
| `0` | No secret value was found |
| `1` | A secret value was found. Each is named as `file:rule:line`, without the value |
| `2` | The command was written wrong |
| `3` | The check did not finish |

Only `0` is a clean result. A hook ends with `0` for a call that may go on and with
`2` for one that is blocked.

## Routine checks

```sh
agent-guard doctor
agent-guard smoke-test
agent-guard scan-working-tree
```
