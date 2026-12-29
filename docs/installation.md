# Installing Agent Guard

English · [한국어](installation.ko.md) · [日本語](installation.ja.md)

Agent Guard is one program. Choose how you want to use it:

| Use | Install | Update |
| --- | --- | --- |
| In Claude Code | [Plugin](#plugins) | `claude plugin update agent-guard@agent-guard` |
| In Codex | [Plugin](#plugins) | `codex plugin marketplace upgrade agent-guard` |
| In a terminal and in Git hooks | [Standalone](#standalone-installation) or [Homebrew](#homebrew) | `agent-guard update` or `brew upgrade JeongJaeSoon/tap/agent-guard` |
| In GitHub Actions | [Action](integrations.md#github-actions) | Raise the version in the workflow |

The plugins and the standalone installation do not need each other. After an
installation, run the probes in [Verification](verification.md).

## Requirements

- macOS on arm64 or x86_64, or Linux on x86_64 or arm64
- `git`

No other program is needed: `gitleaks`, `jq` and `awk` are not used any more.
Windows is not supported. On another system, such as FreeBSD, build the program
from a checkout with Rust and `scripts/build-program.sh`.

## Plugins

Replace `vX.Y.Z` with the release that you reviewed:

```sh
claude plugin marketplace add 94soon/agent-guard@vX.Y.Z --scope user
claude plugin install agent-guard@agent-guard --scope user

codex plugin marketplace add 94soon/agent-guard@vX.Y.Z
codex plugin add agent-guard@agent-guard
```

Without `@vX.Y.Z`, you get the latest release. To move from one fixed tag to
another, remove the marketplace and add it again with the new tag. Removing it also
removes the plugin.

The programs are in the release tags only. The branch `main` has none, so a plugin
from a checkout of `main` blocks calls and says that the program is missing.

Start a new session after an installation or an update. In Codex, also open
**Review hooks**, look at each hook of `agent-guard@agent-guard` and trust it. Codex
does not run a hook that you have not trusted, and an update makes this necessary
again. `agent-guard doctor` tells when hooks wait for your trust. Set
`AGENT_GUARD_CODEX_TRUST_CHECK=off` to leave this check out.

`codex exec` says nothing about hooks that wait for your trust. It runs every command
without them, also after an update. Before you use it, run `agent-guard doctor` and
look for the line `Codex trusts the hooks`.

A plugin does not put `agent-guard` on your `PATH`. Its program is
`~/.claude/plugins/cache/agent-guard/agent-guard/current/bin/agent-guard`.

## Standalone installation

```sh
curl -fsSL https://github.com/94soon/agent-guard/releases/latest/download/bootstrap.sh | sh
```

The installer compares the release with its SHA-256 before it changes anything,
installs into `~/.agent-guard`, links `agent-guard` into `~/.local/bin` and sets up
the [shell integration](operations.md#claude-shell-integration). If an update fails,
the old version stays. Make sure that `~/.local/bin` is on your `PATH`, then run:

```sh
agent-guard version
agent-guard doctor
agent-guard smoke-test
```

To install one fixed release, or into other folders:

```sh
printf 'Reviewed release version (X.Y.Z): '
IFS= read -r guard_version
curl -fsSL "https://github.com/94soon/agent-guard/releases/download/v${guard_version}/bootstrap.sh" | \
  AGENT_GUARD_VERSION="$guard_version" \
  AGENT_GUARD_HOME="$HOME/.agent-guard" \
  AGENT_GUARD_BIN_DIR="$HOME/.local/bin" sh
```

Set `AGENT_GUARD_COMMAND_WRAPPING=off` for the installer if `cat`, `head` and
`printenv` should stay as they are in Claude Code. An update keeps your choice.

## Homebrew

```sh
brew tap JeongJaeSoon/tap
brew install JeongJaeSoon/tap/agent-guard
agent-guard version
```

Homebrew owns this installation, so update it with `brew upgrade` and not with
`agent-guard update`.

<a id="before-the-next-major-version"></a>

## Moving to version 4.0

Version 4.0 is a new program in place of the shell scripts. Most users have nothing
to do besides starting a new session and, in Codex, trusting the hooks again.
`agent-guard doctor` names each old setting that is still there.

| Before | In version 4.0 | What to do |
| --- | --- | --- |
| Policy packs | [Two rule files](configuration.md#added-rules), `rules.toml` and `secrets.toml` | Calls are blocked while a pack is there. Run `agent-guard rules check` and move its rules |
| `AGENT_GUARD_PII_*`, the check for personal data | [Rules with `class = "personal"`](configuration.md#personal-data) | Calls are blocked while `AGENT_GUARD_PII_HOOK_MODE` is on. Write the rules and remove the setting |
| `gitleaks`, `jq` and their settings, `setup --install`, `checksum` | Not needed. The rules are inside the program | Remove the settings and the inputs of the Action. Uninstall `gitleaks` if nothing else uses it |
| `AGENT_GUARD_INFRA_FAILURE_MODE` | A check that does not finish always blocks | Remove the setting |
| The container guard, `AGENT_GUARD_SESSION_ROLE` | Removed | Use a [rule with `command`](configuration.md#rules-for-calls) or the permissions of the host |
| `AGENT_GUARD_KEY_NAME_REDACT`, `AGENT_GUARD_WRITE_SECRET_MODE` | Removed | Remove the settings |
| `agent-guard plugin install`, `update` and `uninstall` | Removed | Use the plugin commands of the host |
| The skill `/agent-guard:setup-agent-guard`, in Codex `$agent-guard:setup-agent-guard` | `/agent-guard:doctor`, in Codex `$agent-guard:doctor` | Use the new name. `/doctor` alone is Claude Code's own check of itself |
| The file in `AGENT_GUARD_DENY_BASH_PATTERNS` replaced the built-in patterns | It adds to the built-in checks | Keep only your own patterns in it |
| `[MASKED]` in a masked view | `[REDACTED]` | Change scripts that look for the old mark |
| The shell integration | Works on, with a new version | Run `agent-guard setup-shell` once when `doctor` says so |

To go back, install the release that you had before by its tag. It reads the log of
version 4.0. First delete `AGENT_GUARD_DENY_ANY_CASE` and
`AGENT_GUARD_DENY_GLOB_READS` from your settings, because it blocks calls when a
setting has a name that it does not know.

## Removing an installation

Remove the Git hook from each repository first. Without the program it blocks every
commit:

```sh
cd <each-repository-with-the-hook>
git config --get core.hooksPath   # prints githooks while the hook is active
git config --unset core.hooksPath
rm githooks/pre-commit
```

Git then uses `.git/hooks` again. If `githooks/` holds other hooks that you use,
keep `core.hooksPath` and delete only `githooks/pre-commit`.

Then remove the installation in the way it came: with the plugin commands of
Claude Code or Codex, or with `brew uninstall JeongJaeSoon/tap/agent-guard`. For a
standalone installation, delete the three lines between `# >>> agent-guard` and
`# <<< agent-guard` in your `~/.zshrc` or `~/.bashrc`, and look at the paths before
you delete the link and `~/.agent-guard`:

```sh
command -v agent-guard
readlink "$(command -v agent-guard)"
```

Your settings in `~/.config/agent-guard` stay until you delete them yourself.
