# Operations

## Managed Claude Code rollout

Merge the keys of
[`deployment/claude-managed-settings.example.json`](../deployment/claude-managed-settings.example.json)
into the settings that your organization already manages. The file is
`/Library/Application Support/ClaudeCode/managed-settings.json` on macOS and
`/etc/claude-code/managed-settings.json` on Linux and WSL.

The example names one release tag, turns the plugin on, limits where plugins may
come from and turns automatic updates off. Raise the tag in a reviewed change. Do
not install the plugin a second time for a user or a project.

Rules for the whole company go into the folder that only the administrator can
change. See [Added rules](configuration.md#added-rules). Try a new rule with
`mode = "count"` first, and read in the log how often it fits.

After a rollout, each developer starts a new session and runs the two probes in
[Verification](verification.md). In Codex, each developer has to trust the changed
hooks.

## Claude shell integration

The output of a command that you type after `!` in Claude Code goes to the model,
and no hook sees it. The shell integration masks the secret values in it. Install
it with the skill:

```text
/agent-guard:setup-shell
```

or, with a standalone installation, in a terminal:

```sh
agent-guard setup-shell
agent-guard setup-shell --no-command-wrapping
```

It writes one file in `~/.agent-guard` and three lines in `~/.zshrc` or
`~/.bashrc`, and it keeps a copy of each file that it changes. Start the shell and
the programs in it again afterwards. To undo it, delete the three lines.

- `agx COMMAND` runs a command and masks the secret values in its output.
- Inside Claude Code, `cat`, `head` and `printenv` do so without `agx`. Leave this
  out with `--no-command-wrapping`, or turn it off for one shell with
  `AGENT_GUARD_COMMAND_WRAPPING=off`.

What happens inside Claude Code depends on where the output goes:

| Output goes to | What happens |
| --- | --- |
| The conversation | Masked |
| A file, such as `cat a > b` | Not changed, so the file has the exact bytes |
| Another program, such as `cat a \| wc -c` | Masked, and a note tells if a value was replaced. Use `command cat` if the program needs the exact bytes and prints no secret |

If Agent Guard cannot tell that the output goes to a file, it masks. If the program
is missing, `agx` does not run the command, and `cat`, `head` and `printenv` run
with a warning.

### fish

fish cannot read the integration. This function does the same as `agx`:

```fish
function agx
    if type -q agent-guard
        command agent-guard exec -- $argv
        return $status
    end

    set -l _ag "$HOME/.claude/plugins/cache/agent-guard/agent-guard/current/bin/agent-guard"
    if not test -x "$_ag"
        printf 'agent-guard: plugin binary not found; rerun /agent-guard:setup-shell and use the fish executable path it prints\n' >&2
        return 127
    end
    command "$_ag" exec -- $argv
end
funcsave agx
```

## Troubleshooting

Start with `agent-guard doctor`. It names what is wrong and how to repair it.

| What you see | What it means and what to do |
| --- | --- |
| `reason=check_failed` | The check did not finish. The message says why. It is neither a clean result nor a finding. With `retry=same-call` it ran out of time, and the same call can go through once more |
| `there is no program for …` | The installation has no program for this computer. Install the plugin again from a release, or build the program with `scripts/build-program.sh` |
| `the program for … is damaged` | The file of the program is there, but it is empty or broken. Nothing was checked. Install the plugin again from a release |
| `the personal settings cannot be used` | The message names the line of `~/.config/agent-guard/settings`, or who else can change the file |
| Every call is blocked after an update to 4.0 | A policy pack or `AGENT_GUARD_PII_HOOK_MODE` is still there. See [Policy packs of older releases](configuration.md#policy-packs-of-older-releases) |
| `reason=protected_file` on a file that is not secret | Commit the file as it is, so that the [exception for committed files](configuration.md#committed-files) applies, or let the user open it |
| `reason=unreadable` | Agent Guard cannot tell what the command opens, for example because a program name comes out of a variable. Write the name out, or use the tool that the message names |
| A blocked `git commit` or `git push` whose folder is not known | Run it as its own call, as `git -C <absolute path>` with the arguments written out. Create a new repository in one call and commit in the next |
| `git finds no repository in …` | There is a `.git`, or the command names a repository, and git still finds none, so the changes were not checked. Run `git status` in that folder: git may not trust its owner, or the `.git` is broken or left over |
| `more than … bytes are new in this repository` | Name large generated files in `.gitignore`, or raise `AGENT_GUARD_SCAN_INPUT_MAX_BYTES`. If a command in front of `git add` writes files, run it as its own call and commit in the next: then only the files that you add are looked through |
| `… cannot be read` before a commit | A new or changed file cannot be opened, so it was not checked. Make it readable, or name it in `.gitignore` if it does not belong in the repository |
| The output of a search is withheld | Another hook changed the search and dropped the names to leave out. Let that hook keep the input that it gets |
| A probe prints its raw value | The host did not start the hook. Check that the plugin is on and, in Codex, that its hooks are trusted. Then start a new session |
| `codex exec` prints `Blocked` and no reason | `codex exec` does not show the message of a hook. `agent-guard logs` counts the reasons |

Do not rewrite a command until it passes. The message names a tool that does the
same work, and `retry=no` means that no other form of the call is right.
