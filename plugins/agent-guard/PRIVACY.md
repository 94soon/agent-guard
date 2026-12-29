# Privacy and Data Handling

Last updated: 2026-12-29

Agent Guard works on your computer. It sends nothing anywhere: there is no Agent
Guard service, account, telemetry, crash report or analytics. It keeps no text that
it looked through.

## What the plugin looks at

| Hook | What it reads | Why |
|---|---|---|
| `SessionStart` | Your Agent Guard settings and rules | Tells what has no effect or cannot be used |
| `UserPromptSubmit` | The text of the prompt | Blocks a secret value, or a protected file named with `@`, before the model gets it |
| `PreToolUse` | The name and the input of the tool: paths, commands, new content, addresses, arguments | Blocks a call that would expose a secret |
| `PostToolUse` | The output of the tool, and the environment variables of the hook. After a tool that can change files, also the changed files of the repository | Masks secret values, and finds those that were written to a file |
| `PostToolUseFailure` (Claude Code) | The error text of a failed tool, and the environment variables of the hook | Tells the agent which secret was shown and not to repeat it |
| `Stop` | The changed files of the repository | Finds secret values before the turn ends |

The values of variables whose names mean a secret, such as `API_TOKEN`, are compared
with the output. Agent Guard can name such a variable to the agent, but never shows
its value.

In a terminal, Agent Guard reads only the files and the output that you give it, and
for `agent-guard exec` also the environment variables.
With `AGENT_GUARD_DENY_READ_MODE=mask`, it also reads the `.env` files of the
repository, so that it can mask their values.

All of this stays in memory. No text is written to a temporary file. The host, such
as Claude Code or Codex, can keep the inputs and outputs of tools under its own
privacy policy.

## What is stored

Agent Guard keeps a log of its own runs in `$XDG_STATE_HOME/agent-guard`, or in
`~/.local/state/agent-guard`. Only you can read the folder. A record has

- a random number for the run, the version, the start and end time and the duration;
- the host and the event, such as `claude` and `hook-pre-tool`;
- the result, the exit status, the reason for a block, and the ids of added rules
  and exceptions that applied;
- a mark if an output was masked only because of the value of a variable.

It has no command, path, prompt, output, name or value of a variable, session id or
tool name. Records go after a week, or when there are more than 999.

A folder `notes` beside them holds what one hook has to tell a later one:

- the names that a folder search has to leave out, until the search has ended;
- which message of a background task or another agent was blocked, with its id or
  its output file, until your next prompt.

A note is deleted when it is used. One that is left over is deleted by a later run
once it is a day old.

A folder `checked-files` holds, for each folder where much is changed, one hash for
each changed file that held no secret value, so that the next check need not search
it again. The hashes are made with a random key in the same folder and tell no text,
path or value. They go after a week.

`AGENT_GUARD_LOG_MODE=off` turns the log off. The notes and the hashes stay, because
the checks need them.

## Network

The hooks and checks make no network connection. The rules are inside the program.
These commands use the network, and only when you run them:

- `bootstrap.sh` downloads a release and its checksum from GitHub.
- `agent-guard update` downloads that installer from GitHub and runs it.

`agent-guard doctor` starts `codex`, if it is installed, to ask whether Codex trusts
the hooks. Codex may connect to its own services when it starts. Set
`AGENT_GUARD_CODEX_TRUST_CHECK=off` to leave this out.

## Your choices

- Disable or uninstall the plugin to stop all hooks.
- Set `AGENT_GUARD_LOG_MODE=off` to keep no log.
- Delete `~/.local/state/agent-guard` to remove what is stored.
- If you used the first candidate of 4.0, delete `~/.local/state/agent-guard-compare`
  too. It holds the times and results of the calls that the candidate compared, and
  nothing uses it any more. If you set `XDG_STATE_HOME`, both folders are there.

Report a vulnerability as [SECURITY.md](SECURITY.md) says. For questions, see
[SUPPORT.md](SUPPORT.md).
