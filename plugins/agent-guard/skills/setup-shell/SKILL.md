---
name: setup-shell
description: Install or refresh Agent Guard's shell integration. Only the user starts this skill, to mask the output of commands in the shell or when Agent Guard says to run setup-shell again.
disable-model-invocation: true
---

# Set Up the Agent Guard Shell Integration

The output of a command that the user types after `!` in Claude Code goes to the
model, and no hook sees it. The shell integration masks the secrets in it. It is
separate from the hooks of the plugin.

## Workflow

1. Find the plugin's own command: `../../bin/agent-guard`, relative to this
   skill directory. Use this one even if another `agent-guard` is on `PATH`, and
   do not install a second copy.

2. Tell the user what `setup-shell` changes, and ask for approval:
   - It writes one file in `~/.agent-guard`.
   - It sets a block of three lines in the rc file of the shell, `~/.zshrc` or
     `~/.bashrc`, in place of an older one. With fish it uses both files, because
     agents copy their shell from bash or zsh.
   - It keeps a copy of each rc file that it changes, beside that file.

   Then run:

   ```sh
   "<agent-guard>" setup-shell
   ```

3. Report each file and each copy that the command names. To undo the change, the
   user puts the copy back or deletes the block. Tell the user to restart the
   shell and the programs in it, such as Claude Code.

4. If the sandbox of the host refuses the write, show the exact error and the
   exact command, and let the user run it in a terminal. Do not try another file
   and do not edit the rc file yourself.

## What it does

- `agx COMMAND` runs a command and masks the secrets in its output.
- Inside Claude Code, `cat`, `head` and `printenv` mask their output without
  `agx`. If the user does not want this, run
  `setup-shell --no-command-wrapping`. `AGENT_GUARD_COMMAND_WRAPPING=off` turns
  it off for one shell.
