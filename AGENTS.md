# Agent Guard contributor rules

Agent Guard is a boundary guard, not an agent orchestrator. It is one Rust program
in three crates, and each knows only the ones before it:

- `crates/cmdfacts` reads a shell command and gives a tree of facts: what
  each word is, and what is known only at run time. It starts no process, and it
  knows no protected name and no secret.
- `crates/guard` decides. It asks the tree what each word does. Where shells read a
  text in different ways, or expand it once more, it has `cmdfacts` read that form
  too and judges it by the same rules. It has no knowledge of a host.
- `crates/cli` translates. It turns the events of Claude Code and Codex, the Git
  hook and the commands of a user into questions for `guard`, and the answers back.
  It decides nothing about a command or a file.

The hooks start `plugins/agent-guard/hooks/run`, which starts the program. The only
other program that a check starts is `git`.

## Before you add code

Reuse what is there. Then use the standard library, then a crate that is already a
dependency. Add a dependency only if nothing else gives the security that is
needed. Never drop a validation, a mask or a clean-up to save lines.

- What a command does with a word belongs in the tables `roles.tsv` and
  `output.tsv`, not in code. A new row needs a command that opens a file and one
  that does not in `tests/verdict/commands.jsonl`, run on macOS and Linux.
- What cannot be read is blocked with `unreadable`. It is never guessed.
- A check that did not finish is `check_failed`. It must never look like a clean
  one, on any event of any host.
- An unknown event passes. A sub-agent is judged like the main agent.
- A test makes the secret values that it needs when it runs, with
  `secret-filter-fake`. No file holds a value that looks like a secret.

Sample commands are run only by `tests/verdict/answers.py` on a GitHub runner,
never on your computer.

Run `make precheck` before a pull request. [CONTRIBUTING.md](CONTRIBUTING.md) tells
more about the tests.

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
