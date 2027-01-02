# Support

## Getting help

- Questions, bug reports and feature requests:
  [GitHub Issues](https://github.com/94soon/agent-guard/issues)
- Maintainer: [JeongJaeSoon on GitHub](https://github.com/JeongJaeSoon)
- Vulnerabilities: follow [SECURITY.md](SECURITY.md) and do not open a public issue.

Tell the version of Agent Guard, the host (Claude Code, Codex, terminal, Git hook or
GitHub Actions), the operating system, what happened, and the first line of the
message, such as `agent-guard: blocked; reason=unreadable; retry=other-tool`.

Never send secrets, prompts, transcripts, environment variables or personal data. If
a command matters, write a similar one with invented names.

You can add the log of Agent Guard. It holds no commands, paths or output
([Privacy](PRIVACY.md)):

```sh
agent-guard logs export --output agent-guard-support.jsonl
```

After an installation of the plugin alone, `agent-guard` is not on your `PATH`. Use
the path that the skill `/agent-guard:doctor`, in Codex `$agent-guard:doctor`, names.

## Supported environments

Agent Guard runs on macOS and Linux, on arm64 and x86_64, and needs only `git`.
Windows is not supported. What each host covers is in
[Integrations](https://github.com/94soon/agent-guard/blob/main/docs/integrations.md).

The latest release is supported. Older major versions get security fixes only, as
[SECURITY.md](SECURITY.md) lists.
