# Integrations and coverage

One program, `agent-guard`, makes every decision. Claude Code, Codex, Git and
GitHub Actions each call it in their own way, so a file that is protected in one
of them is protected in all. Use more than one of them for a repository that
matters.

A hook works only if the host starts it. After you install or update, run the
probes in [Verification](verification.md).

## Claude Code

| Event | What Agent Guard does |
| --- | --- |
| A prompt is sent | Blocks it if it holds a secret value or names a protected file with `@` |
| Before a tool runs | Blocks a call that opens a protected file, prints or sends a secret, or writes one. Leaves protected files out of folder searches |
| Before an agent runs `git commit` or `git push` | Looks for secret values in what the command would add, and refuses the options that skip hooks or signing |
| After a tool ran | Masks secret values in the output. After a tool that can change files, also looks for secret values in the changed files of the repository, and in the files that an edit named, wherever they are |
| After a tool failed | Tells the agent about a secret value in the output. Claude Code lets no hook mask it |
| The end of a turn | Looks for secret values in the changed files of the repository |
| The start of a session | Tells about settings that have no effect and rules that cannot be used |

### Shell integration

What you type after `!` in Claude Code is no tool call, and no hook sees its
output. The optional shell integration masks it. See
[Operations](operations.md#claude-shell-integration).

## Codex

The Codex plugin covers `Bash`, `apply_patch`, MCP tools and the calls that hand a
text to another agent (`spawn_agent`, `send_input`, `send_message` and
`followup_task`) with the same checks. The matcher of a hook can also name
`spawn_agent` as `Agent`. Codex starts a hook only after you have trusted it, and an update
of the plugin asks for your trust again. Until then `codex exec` runs without any
check and does not say so. See [Plugins](installation.md#plugins) for how to look, and
[Codex Hooks](https://learn.chatgpt.com/docs/hooks).

Masking in Codex has two limits:

- It changes what the model gets. The screen still shows the original output, and
  Codex keeps it in its session files in `CODEX_HOME` (`~/.codex`).
- The masked output reaches the model as the message of a hook, in a call that
  counts as blocked or failed, also when the command succeeded. In Code Mode the
  model does not get the exit code of that command.

The text for another agent has a limit too. With the tools of the group
`collaboration`, Codex can hand it to the hook encrypted, as it came from the model.
The check cannot read such a text.

The plugin looks at no other tool of Codex. For a hosted web search, for `write_stdin`
and for waiting in Code Mode, Codex starts no hook before the call. A tool that wraps
a command may not start one either, so probe the way your sessions work.

## Hooks without the plugin

To set up the hooks yourself, start from
[`examples/claude/settings.project.json`](https://github.com/94soon/agent-guard/blob/main/examples/claude/settings.project.json)
or
[`examples/codex/hooks.json`](https://github.com/94soon/agent-guard/blob/main/examples/codex/hooks.json)
and point each command at `plugins/agent-guard/bin/agent-guard` in your checkout.
A checkout of `main` has no program in it. Use a release tag, or build the program
with `scripts/build-program.sh`.

## Native Git hook

The hook looks for secret values in the staged changes of every commit, also of
one that you make yourself:

```sh
cd <your-project>
~/.agent-guard/install.sh git-hooks

# From an Agent Guard source checkout instead:
/absolute/path/to/agent-guard/install.sh git-hooks
```

It sets `core.hooksPath=githooks` and never overwrites another hook setup. A
`pre-commit` hook that was there before still runs. In a merge, only the lines
that neither side has already are checked. Check the result with:

```sh
git config --get core.hooksPath
test -x githooks/pre-commit
```

The hook blocks the commit when the check finds a value, does not finish, or
cannot find the program. Somebody who can change the configuration of the
repository can turn it off, so use CI as well. To remove it, see
[Removing an installation](installation.md#removing-an-installation).

## GitHub Actions

The Action looks for secret values in the checked-out files:

```yaml
name: Agent Guard

on:
  pull_request:
  push:

jobs:
  secret-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: 94soon/agent-guard@v3.23.0
        with:
          paths: "."
```

`@v3.23.0` is an exact version: it never changes, so you raise it yourself, while
`@v3` receives fixes by itself, but what it points to can change. You can also pin
a commit SHA.

| Input | Meaning |
| --- | --- |
| `paths` | The files and folders to look through, separated by spaces. The default is `.` |
| `config-path` | A gitleaks configuration in place of the built-in rules |

The Action downloads and installs nothing. The inputs `gitleaks-version`,
`gitleaks-checksum` and `require-checksum` of older releases have no effect. The job
fails on every [exit status](verification.md#exit-status) other than 0.

## Output masking coverage

| Host | Output | Masked |
| --- | --- | --- |
| Claude Code | `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash`, `PowerShell`, `apply_patch`, `Read`, `NotebookRead`, `Grep`, `Glob`, `WebFetch`, `WebSearch`, `Agent`, `Task`, `Skill`, `Monitor`, `LSP`, `ListMcpResourcesTool`, `ReadMcpResourceTool` and `mcp__*` | Yes |
| Claude Code | `REPL`, `Eval` and `Poll`, the results of Code Mode | Yes, what the script returns. The script itself gets the output of a failed call, and the part of a long output after about 30,000 characters, as it is |
| Claude Code | A failed call | No. The agent is told which variable or rule it was, not to repeat the value, and that the key has to be changed. See [anthropics/claude-code#97278](https://github.com/anthropics/claude-code/issues/97278) |
| Claude Code | Any other tool | No |
| Claude Code | A command after `!` | Only with the [shell integration](#shell-integration) |
| Claude Code | Images and PDF files | The text parts only |
| Codex | `Bash`, `exec_command`, `apply_patch`, `spawn_agent`, `send_input`, `send_message`, `followup_task`, `mcp__*` | Yes, also of a shell command that failed, but only in what the model gets. See [Codex](#codex) |
| Codex | What a command prints before it ends, if Codex shows it while the command still runs | No. The hook gets the output only at the end |
| Codex | An MCP call that failed | No. Codex starts no hook for it |
| Codex | `write_stdin`, other tools, hosted web search | No |

On an MCP server with `figma` in its name, a file key in a `fileKey` or `file_key`
field is not a secret value: it names a document that needs a login to open.

Masking has these limits:

- It cannot undo what a tool did. The file is written and the request is sent
  before the output is checked.
- The host has the last word. Claude Code can keep the original output if the
  masked one does not fit the format of the tool, so Agent Guard keeps the format.
- Only text is masked. The names of fields and the numbers in a result stay.
- A value without a known shape or a telling name, such as `APP_SEED=…`, is not
  found. It is masked all the same if a secret variable has it, with the
  [exceptions listed there](configuration.md#values-of-secret-variables), or with
  `AGENT_GUARD_DENY_READ_MODE=mask` if a `.env` file of the repository has it.

## Hook time limits

| Event | Time limit of the host | Agent Guard answers after |
| --- | --- | --- |
| Before a tool | 60 s | 40 s |
| After a tool, after a failed tool, end of a turn | 20 s | 14 s |
| A prompt | 10 s | 7 s |
| Start of a session | 5 s | 3 s |

A check normally takes some milliseconds. One that reaches its limit counts as
[not finished](configuration.md#what-a-hook-blocks): a call or a prompt is blocked
and an output is masked as a whole. The same happens when the program is missing or
ends early. Claude Code 2.1.295 and later also blocks a call or a prompt when the
hook itself cannot run.

## Limits and backstops

- Agent Guard reads the command, not the programs behind it. A script or a program
  that opens a protected file by itself is not seen before it runs.
- Changed files are found with Git. A file that Git ignores, or one outside the
  repository, is checked only when an edit tool names it.
- The check before a commit looks through every new or changed file that the line can
  record, whatever its name is. Only the paths that an allowlist in your own gitleaks
  configuration names are left out.
- If a command in front of `git add` may write files, the check looks through all new
  and changed files of the repository that Git does not ignore. It sees them as they
  are when the line starts. What the line itself writes is seen by the Git hook.
- If this check cannot finish, the line is blocked. That happens when a new file cannot
  be read, or when there is more new text than `AGENT_GUARD_SCAN_INPUT_MAX_BYTES`
  allows. The message names the reason. See
  [Troubleshooting](operations.md#troubleshooting) for what to do then.
- When another program, a script or an alias may run the commit or the push, the
  same check runs. It then looks at every file that the commit could take in.
- The check before a push covers the commits that the remote does not have yet.
- Several hooks can change one call in Claude Code, and the last answer wins. If
  another hook drops the names that a search has to leave out, the result of the
  search is withheld.
- Someone who controls the computer can turn everything off. Keep GitHub Secret
  Scanning, Push Protection and review.
