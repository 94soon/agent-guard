<p align="center">
  <a href="https://github.com/94soon/agent-guard/releases"><img src="docs/assets/icon.png" alt="Agent Guard icon" width="128" height="128"></a>
</p>

<h1 align="center">Agent Guard</h1>

<p align="center">
  <a href="https://github.com/94soon/agent-guard/actions/workflows/ci.yml"><img src="https://github.com/94soon/agent-guard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/94soon/agent-guard/releases/latest"><img src="https://img.shields.io/github/v/release/94soon/agent-guard" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/94soon/agent-guard" alt="MIT license"></a>
  <a href="https://pickaplugin.com/p/agent-guard"><img src="https://pickaplugin.com/badge/agent-guard.svg" alt="Editor’s pick on PickAPlugin"></a>
</p>

English · [한국어](README.ko.md) · [日本語](README.ja.md)

**A local-first guardrail that keeps AI coding agents from leaking your secrets.**

> Blocks risky `.env` reads, masks secret values in output, and checks changes before they reach Git. No account, no telemetry.

---

Agent Guard works with Claude Code, Codex, Git hooks, GitHub Actions and in a
terminal. It is one program without any service behind it, and nothing leaves your
computer.

- **Before a tool runs**, it blocks a call that opens a protected file, prints or
  sends a secret, or writes one.
- **After a tool ran**, it masks secret values in the output, before the model reads
  them. The value of a variable such as `API_TOKEN` is masked also where it stands
  alone, with [some exceptions](docs/configuration.md#values-of-secret-variables).
- **Before a commit or push**, it looks for secret values in what would go to Git.

It is one layer of protection. Keep GitHub Secret Scanning, Push Protection, review
and good handling of credentials. Agent Guard is no vault, DLP system or EDR.

**It reduces accidental leaks and does not prevent them all.** The hosts do not let a
hook mask everything:

| Host | What the model still sees |
| --- | --- |
| Claude Code | The output of a call that failed. Agent Guard then names the variable or the rule and says to change the key |
| Codex | What a command prints while it still runs, and the result of an MCP call that failed |

[Output masking coverage](docs/integrations.md#output-masking-coverage) has the whole
list, also of the values that are not found.

![Agent Guard in Claude Code: the agent's Bash `cat` and Read of a .env holding a private key are blocked, and the user's own `! cat .env` prints the key as [REDACTED] (shell integration enabled)](docs/demo.gif)

## Quick start

In Claude Code or Codex, with the release that you want in place of `vX.Y.Z`:

```sh
claude plugin marketplace add 94soon/agent-guard@vX.Y.Z --scope user
claude plugin install agent-guard@agent-guard --scope user

codex plugin marketplace add 94soon/agent-guard@vX.Y.Z
codex plugin add agent-guard@agent-guard
```

Start a new session and let the skill `doctor` check that the hooks run:

```text
# Claude Code
/agent-guard:doctor

# Codex
$agent-guard:doctor
```

Type the whole name: `/doctor` alone is Claude Code's own check of itself. The
command `agent-guard doctor` checks the settings and the rules; the skill also runs
the smoke test and two probes in the live session.

To check a repository in a terminal, use a
[standalone installation](docs/installation.md#standalone-installation):

```sh
agent-guard scan-working-tree
agent-guard scan-staged
agent-guard scan-path .
```

## Protected files in shell commands

Agent Guard reads a command and decides by what each part of it does. This is what
happens to a command that names a protected file such as `.env`:

| The command | Result |
| --- | --- |
| Opens the file or sends it out | Blocked |
| Only has the name as text, such as a search pattern or a commit message | Passes |
| Searches a folder that holds one, such as `grep -r` | Runs with the protected files left out |
| Cannot be read far enough to tell | Blocked |
| The check gives no answer | Blocked |

[Configuration](docs/configuration.md#protected-files) lists the protected files and
tells how to change the list.

## Keep secrets out of Git

A key in a commit stays in the history long after you delete the file. Three checks
stand before that:

| Who commits | What stops the leak |
| --- | --- |
| An agent in Claude Code or Codex | The plugin checks what `git commit` or `git push` would add, and blocks the command if it holds a secret value. It also refuses the options that skip Git hooks or signing |
| Anyone on this computer | The [Git hook](docs/integrations.md#native-git-hook) checks the staged changes of every commit |
| Anyone, after a push | The [GitHub Action](docs/integrations.md#github-actions) checks the files of the repository |

A check that does not finish never counts as clean. A call, a prompt or a commit is
blocked then, and an output is masked as a whole.

## Documentation

| I want to… | Guide |
| --- | --- |
| Install, update or remove Agent Guard | [Installation](docs/installation.md) |
| Move from version 3 | [Moving to version 4.0](docs/installation.md#moving-to-version-40) |
| Know what is checked in each host, and what is not | [Integrations](docs/integrations.md) |
| See whether my setup works | [Verification](docs/verification.md) |
| Change settings, or add rules for a company | [Configuration](docs/configuration.md) |
| Roll it out to a team, or solve a problem | [Operations](docs/operations.md) |

Agent Guard runs on macOS and Linux, on arm64 and x86_64, and needs only `git`.
Windows is not supported.

- [Privacy and data handling](PRIVACY.md)
- [Security policy](SECURITY.md)
- [Support](SUPPORT.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)
- [Changelog](CHANGELOG.md)
- [Known limits](docs/integrations.md#limits-and-backstops)

If Agent Guard keeps a secret out of a transcript for you, you can
[sponsor its development](https://github.com/sponsors/JeongJaeSoon).
