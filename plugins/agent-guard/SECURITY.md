# Security Policy

## Supported versions

Agent Guard ships fixes on the latest release line. Use `@v3.23.0` or `@v3` for
the GitHub Action, and the latest release for CLI and plugin installs. The exact
version never changes, so you raise it yourself; `@v3` receives fixes by itself,
but what it points to can change.

| Version | Supported |
|---|---|
| Latest release (3.x) | ✅ |
| 2.x / `@v2` | Security fixes only |
| 1.x / `@v1` | Best effort |

## Reporting a vulnerability

Please report security issues **privately** — do not open a public issue for a
sensitive report.

- Preferred: GitHub [private vulnerability reporting](https://github.com/94soon/agent-guard/security/advisories/new).
  This keeps the details private until a fix ships.

We aim to acknowledge reports within a few days and to coordinate disclosure
once a fix or mitigation is available.

## Scope

Agent Guard is one layer of protection. It is no vault, DLP system or EDR. Its
[limits](https://github.com/94soon/agent-guard/blob/main/docs/integrations.md#limits-and-backstops)
are documented: it does not see what a script opens by itself, output that no hook
of the host covers, or a value that no rule describes.

Behavior within those limits is expected and is no vulnerability. Ideas to narrow
them are welcome as issues or pull requests. A way around something that the
documents say is blocked or masked is in scope. Please report it privately.
