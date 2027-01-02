# Contributing to Agent Guard

Read [AGENTS.md](AGENTS.md) first. It names the parts of the program and the rules
for a change.

## Build and test

You need Rust 1.85.1 with `clippy` and `rustfmt`, `git`, `jq` and `zsh`.

```sh
make test           # the tests of the program
make test-scripts   # builds the program, then tests the installer and release scripts
make smoke-test     # asks the built program whether it blocks and masks
make precheck       # what to run before a pull request
```

`scripts/build-program.sh` builds the program for your computer and puts it where
the plugin looks for it, in `plugins/agent-guard/libexec`. Git ignores that folder:
only the commit of a release tag holds programs.

| Where | What it tests |
| --- | --- |
| `crates/*/src` | Each part by itself |
| `crates/cli/tests` | The hook commands of each host and the program behind them |
| `tests/verdict` | What sample commands really open on macOS and Linux, and what the program says about them |
| `tests/*.sh` | The Git hook, the installer, the release scripts, and the rules for documents |
| `tests/hook-times.py` | How long the program takes in a large repository |

## Change what is blocked or masked

1. Add a case that fails without your change for the reason that you expect.
2. Add the cases beside it that must still pass and those that must still be blocked.
3. Make the smallest change that satisfies them.

`tests/verdict/commands.jsonl` holds the sample commands. The CI jobs `What commands
open` run each of them in a sandbox and compare with the stored answers in
`macos.jsonl` and `linux.jsonl`. After you change a command, take the new answers
from the artifacts of that run and read the difference before you store them. The
script refuses to run on a computer that is no GitHub runner.

`tests/verdict/replay.jsonl` holds many more commands with the answer of the program.
A change that gives another answer to one of them fails a test, which prints the new
rows. Read each one before you store it.

The workflow `Mutants` changes the code in one place at a time and runs the tests. A
release needs that a test fails for each function that answers with a constant. After
a larger change of the rules, start the workflow with `every` to try each other change
too. It fails and names the changes that no test notices.

If you found a way around a check, do not write it into an issue or a pull request.
Report it as [SECURITY.md](SECURITY.md) says.

## Pull requests

The text of a pull request names its Linear ticket: `Fixes 94S-123` closes it on
merge, and `Refs 94S-123` only links it. An outside contributor has no ticket. A
maintainer adds one.

| Check | What it covers |
| --- | --- |
| Agent Guard | Looks for secret values in this repository with this version |
| Rust | Formatting, `clippy`, the tests and the times, on Linux and macOS |
| What commands open | The sample commands in a sandbox, on Linux and macOS |
| Installer and release scripts | `make test-scripts` |
| Lint | ShellCheck, actionlint and `tests/repo-rules.sh` |
| Plugin Layout, HOL Plugin Scanner | The files that a host reads, and the release archive |
| Native platform artifacts | The program of every platform |
| PR ticket | The ticket in the text of the pull request |
| Mutants | Only for a release: that the tests notice a change of the rules |

`.github/release-checks.tsv` lists the checks that a release needs. macOS runners
are few, so a macOS job can wait long before it starts.

A pull request to another branch than `main` runs only a secret scan and the ticket
check.

`failure-reports.yml` reads every two hours how the push, scheduled and
hand-started runs of the last seven days ended. A workflow that fails on main,
or in a release or release candidate of any branch, keeps one open issue; later
failures are comments on it. The issue closes when every job that failed has
passed in one newer run: a scheduled run if the workflow has a schedule, since a
push can do less under the same job name, else a run on main or on the branch
that failed. A failed job that this run no longer has counts as removed if the
run was scheduled or skipped nothing; otherwise close the issue by hand. A rerun
that passes ends the failures of its own run and of runs before it, not those of
a newer run. A release dry run that passes ends no failure. A run started by
hand on another branch is shown only on its run page. A run that ended at its
time limit counts as a failure, a replaced or hand-cancelled one does not. The
reports name only the check, its jobs and the run: read the run for the reason.

## Documents

Change an existing guide and do not add one. `tests/repo-rules.sh` knows the list of
documents and checks links, translations and versions. Reports and notes about a
change belong into the pull request.

How to make a release is in [docs/release.md](docs/release.md).
