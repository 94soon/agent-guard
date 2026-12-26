# Agent Guard contributor rules

Agent Guard is a boundary guard, not an agent orchestrator. Keep these layers
separate:

- the portable shell CLI owns policy evaluation, scanning, redaction, exit
  codes, and dependency diagnostics;
- the native core (`native/hook-core`, macOS arm64) decides Claude's Bash calls
  by default and leaves to the CLI any call it cannot answer. The CLI decides
  Bash everywhere else, so a check that both hold changes in both;
- host adapters (Claude, Codex, Git hooks, and GitHub Actions) translate their
  native event into the CLI contract and must not duplicate policy logic;
- sub-agent and legacy Task events are inputs to the same boundary checks, not
  permission to bypass them.

Before adding code, follow this minimum-complexity ladder: reuse an existing
path, use POSIX shell or an installed system tool, use a host-native feature,
and add a new dependency only when the preceding options cannot provide the
required security guarantee. Never simplify away validation, redaction,
fail-closed behavior, or cleanup merely to reduce lines.

Every adapter change must preserve safe pass-through behavior for unknown
events, explicit infrastructure-failure policy, and the distinction between a
clean scan and a scan that could not run. Add a fixture for each supported host
and run `tests/run.sh` before declaring the change complete. A change to a
document, the `make test-unit` list or a plugin prompt also runs
`sh tests/repo-rules.sh`; CI runs it in the Lint job.

## Documentation languages

`README.md` and the unsuffixed documents in `docs/` are the canonical English
sources. A Korean or Japanese translation adds `.ko` or `.ja` before `.md`,
links to the reader's language where a translation exists, and marks
English-only links. `tests/repo-rules.sh` checks the mechanics: the
`translated-from` line and its `source-blob`, language navigation, identical
code examples, English-only canonical documents, and the set of translated
documents. Refresh `source-blob` only after reviewing the translation against
the edited source, in the same PR: the ID names the reviewed source, it is not
proof of translation quality.

In every language, preserve commands, code comments, identifiers, logs, error
messages, exit codes, security boundaries, and verification limits. Release
notes, security policies, and skill instructions stay on their existing paths;
there is no runtime locale.

Write tickets, PR titles/descriptions, and internal working notes in Korean.
