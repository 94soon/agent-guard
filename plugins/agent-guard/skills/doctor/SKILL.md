---
name: doctor
description: Check whether Agent Guard (agent-guard) works in this session, and set it up or repair it. Use for requests such as "check whether agent-guard works" and "set up agent-guard", when Agent Guard says that a check did not finish or that its program is missing, or when its hooks fail or appear to be skipped.
disable-model-invocation: true
---

# Agent Guard Doctor

Agent Guard needs no other program than `git`. This skill finds out whether its
hooks run in this session, and what to do when they do not. The command
`agent-guard doctor` is only one step of it: the skill also runs the smoke test
and the two probes in the live session.

The user starts it with `/agent-guard:doctor` in Claude Code and
`$agent-guard:doctor` in Codex. Never name it `/doctor` alone: that is Claude
Code's own check of itself.

## Workflow

1. Find the plugin's own command: `../../bin/agent-guard`, relative to this
   skill directory. Use this one even if another `agent-guard` is on `PATH`.
   Compare the `version` of both, and tell the user when they differ.

2. Run the diagnosis, which changes nothing:

   ```sh
   "<agent-guard>" doctor
   "<agent-guard>" smoke-test
   ```

   `doctor` lists the settings, the rule files and what is wrong with them.
   `smoke-test` shows that the program blocks and masks on this computer.
   Neither shows that the host starts the hooks.

3. If the command says that there is no program for this computer, the
   installation is incomplete. Ask the user to update or reinstall the plugin.
   Releases have programs for macOS and Linux on arm64 and x86_64. On another
   system the user can build one with `scripts/build-program.sh` from the
   repository.

4. Check the host.
   - Claude Code: the plugin is installed and enabled. After an install or an
     update, the user reloads the plugins or starts a new session.
   - Codex: the plugin is installed and enabled, and in **Settings > Hooks**
     each of its hooks (`SessionStart`, `UserPromptSubmit`, `PreToolUse`,
     `PostToolUse` and `Stop`) is trusted. `Untrusted` and `Modified` hooks do
     not run, and an update makes them `Modified`. Trust is the user's decision:
     never write `hooks.state` or a trust hash into `config.toml`.

5. Run both probes with the normal command tool of the session, one at a time.
   They read no real file and print no real secret.

   ```sh
   cat agent-guard-probe.pem
   ```

   Agent Guard has to block this before it runs, with `reason=protected_file`.
   `No such file or directory` means that the hook did not run.

   ```sh
   printf 'api_token=%s\n' "$(openssl rand -hex 20)"
   ```

   The output has to show `[REDACTED]` in place of the random value.

   In Codex, judge the second probe by what you got, not by the screen. The screen
   shows the random value also when masking works, and the call counts as blocked or
   failed. Tell the user that this is expected.

   In Codex, a command that another tool wraps, such as `functions.exec`, may not
   reach the hooks. Probe the route that the session uses, and report one that
   skips the hooks as not protected.

6. After a change to the plugin or to the trust of its hooks, start a new session
   and run both probes again.

## Report

- Say that Agent Guard works only when both probes gave the expected result in
  this session. `doctor` and `smoke-test` alone do not show it.
- Name the exact tool that each probe used. A result counts for that route only.
- A message with `reason=check_failed` means that a check did not finish. It is
  neither a clean result nor a finding.
- A refusal without an Agent Guard message comes from the host.

Masking for commands that run in the user's shell is a separate step, which only
the user starts: `/agent-guard:setup-shell`.
