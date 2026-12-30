# Contributing to Agent Guard

Read [AGENTS.md](AGENTS.md) first: it defines the layer boundaries, the
minimum-complexity ladder, the checks to run before a change is complete and
the documentation language rules. This guide covers how the tests are
organized, how CI runs them and how to read the results.

## Test layers

| Layer | Existing entry points | What they establish |
| --- | --- | --- |
| Static and packaging | ShellCheck, actionlint, `tests/repo-rules.sh`, plugin/layout and submission validators | Shell/workflow errors, packaging contracts, and the document and prompt rules that `tests/repo-rules.sh` checks |
| Direct function contracts | `make test-unit`; see [Direct contracts](#direct-contracts) below | Extracted production bodies without CLI startup |
| Focused failure regressions | `prompt-assignment-failure.sh`, `exec-raw-probe-failure.sh`, `exec-framing-boundary.sh` | Prompt direct/host-policy, raw exec and bounded exec framing regressions |
| Scanner report validation | `tests/scanner-report.sh` | CLI checks: empty/whitespace/malformed/non-array reports and scanner failure stay fail-closed; clean arrays and precise findings retain their output |
| Narrow component comparisons | `tests/framed-leaves.sh` | Framing fast path versus byte-decoder reference, escaping, byte boundaries and explicit detector expectations |
| awk implementation comparison | `tests/assignment-leftmost.sh` (`legacy-tools.yml` requires mawk, gawk and busybox awk) | 16 fixture lines with more than one assignment: detector values and Claude/Codex PostToolUse output are the same bytes on the awk on `PATH` and on each of mawk, gawk and busybox awk that is installed. `AGENT_GUARD_TEST_REQUIRE_AWKS` turns a missing implementation into a failure. `tests/key-name-masking.sh` compares its detector records the same way; `legacy-tools.yml` runs its two halves in separate jobs with `AGENT_GUARD_TEST_KEY_NAME_PART=records` (all three awks required) and `=hooks` (the hook cases under mawk) |
| CLI contracts | `tests/deny-read-mask*.sh`, `source-module-prose.sh`, `hook-outcome-contract.sh`, `gitleaks-resolution.sh`, `audit-log.sh`, `redaction-wrapped-values.sh`, `policy-packs.sh` | Exit status, host payloads, diagnostics, masking and infrastructure policy through the CLI. `redaction-wrapped-values.sh` runs every row of `tests/fixtures/redaction-wrapped-values.json` through Claude and Codex PostToolUse and UserPromptSubmit. `policy-packs.sh` runs the organization layer from a copy of the plugin whose fixed path, owner and timer constants it rewrites, and checks that the unmodified CLI reads no variable that would move a layer, that the hook launcher offers the native core a call beside a pack or a settings file too, and that the launcher's pack check is the binary's line for line |
| Plugin hook launcher | `tests/hook-launcher.sh`, `tests/hook-launcher-native.sh` | `plugins/agent-guard/hooks/launch.sh` driven directly for Claude and Codex under `sh`, `dash` and `bash` over a fake plugin cache: root selection and recovery, closed blocks with a reason, the once-per-session open warning, stdin pass-through, the opt-in `AGENT_GUARD_HOOK_TIMING` record and the default-on `AGENT_GUARD_NATIVE_HOOKS` hand-over to the native core. Not host dispatch |
| OS/tool integration | Git fixtures in `tests/run.sh`, permission/ACL/symlink/signal cases, `pii-utf8.sh`, Linux real-gitleaks block, the rule suites of `tests/real-gitleaks-rules.sh` | Actual filesystem, Git and process behavior; Apple awk and scanner differences |
| Deployment and service integration | `make smoke-test`, archive/Homebrew validation, opt-in `make test-pleno-integration` | Real scanner/tool dependencies, installation and configured service boundaries |
| Authenticated host E2E | Separate Claude/Codex host-dispatch verification | Host loads and invokes the installed adapter; direct CLI calls or selecting a host environment variable do not establish this |

## Test levels

`tests/levels.tsv` gives every `tests/*.sh` suite except the harness
`tests/run.sh` one line: the suite file name, its level and its time budget in
seconds (`budget_seconds`). The level says what a suite starts:

| Level | A suite at this level |
| --- | --- |
| `unit` | Calls shell functions, jq or awk programs or Rust logic directly, without a hook; shell functions are pulled out with `tests/helpers/extract-functions.sh` and sourced |
| `integration` | Starts `agent-guard hook-*`, `tests/helpers/agent-guard-personal` or `hooks/launch.sh` once per case |
| `e2e` | Goes through real Git hooks, an installation, plugin management or a smoke test: several processes and real tools |
| `meta` | Checks the repository or its CI scripts themselves, such as `ci-scope.sh`, `release-flow.sh`, `repo-rules.sh` and `mutation-*.sh` |

Judge a suite by what it runs, not by the words in it: a hook input that holds
`git commit` as data is still `integration`. A new suite gets its line in
`tests/levels.tsv` in the same change; `tests/repo-rules.sh` fails on a suite
without a line, a line without a file, an unknown level, a budget that is not
a whole number of seconds and a repeated line. The budget starts at 1.5 times
the suite's time in a CI run, rounded up, or at the level default (`unit` 30,
`integration` 120, `e2e` 300, `meta` 60) for a suite that run did not time.

A change that moves, splits or deduplicates tests shows that no case was lost:
`sh tests/case-ledger.sh BASE OLD_SUITE... -- NEW_SUITE... [--accept FILE]`.

It records the CLI calls of both sides and reports:

- `lost: {"argv":...,"stdin":...}`: a BASE call no NEW suite makes. `TMP` and
  `ROOT` stand for temporary names and the tree.
- `partial: SUITE ...`: an OLD suite exited non-zero. Failed assertions do this
  too (the recorder passes every call), but a suite that stopped early recorded
  only part of its inputs. Check the log tail and the count on stderr. A log
  that ends in the suite summary line (`N passed, M failed`) means the suite
  ran to the end.

To accept lines you have read, put them in FILE as printed
(`grep -E "^lost: " report >FILE`, then any `partial` line by hand). Its limits:

- A command or prompt text counts as kept when it is a substring of anything
  under `tests/`, so a loss that differs only in argv or host is not caught.
- Rows built in loops stay reported as lost. Leave suites that call functions
  directly out of NEW: they record nothing.
- Random values differ on every run: they are reported as lost, and `--accept`
  cannot clear them.
- On inputs of several hundred KB `git grep` prints `fatal`; they stay lost.
- Lost lines print the input as is. Run it only on suites whose inputs are test
  fixtures, never on ones that put an environment value in an input.

## Test-only environment variables

The hook launcher and the CLI read these so that tests can isolate warning
markers. They are not user settings. The CLI also keys the recovery notice it
queues for a blocked injected prompt on both, so a test of that recovery keeps
both the same across its hook calls. The notice is queued only in a directory
that is private: let the CLI create it, or create it as a non-symlink owned by
the current user with mode `0700`.

| Variable | Use |
| --- | --- |
| `AGENT_GUARD_SESSION_ID` | A non-empty value replaces the payload's `session_id` as the key that deduplicates notices; an empty one counts as unset. The CLI accepts only ASCII letters, digits, `.`, `_` and `-`; with any other character it keys on the host and parent process ID instead (the launcher hashes any value) |
| `AGENT_GUARD_WARNING_DIR` | Directory of the notice markers and queued recovery notices (default `${TMPDIR:-/tmp}/agent-guard-warnings-<uid>`) |

## Direct contracts

The `test-unit` recipe in the `Makefile` runs every `unit` line of
`tests/levels.tsv` (see [Test levels](#test-levels)), and each suite prints its
own pass count.

The suites extract the named functions from the CLI's source layout, reject
missing or duplicate definitions and invalid shell syntax, and source only
those bodies. A change to a function's layout may require updating the
extractor. Expected bytes are explicit fixtures, independent of the producer
under test. To repeat a negative control, copy the CLI to a temporary file,
break one behavior and run, for example,
`AGENT_GUARD_UNIT_SOURCE=/absolute/path/to/copy sh tests/unit-core.sh`.
The extractor also reads the `lib/*.sh` code modules beside the copy, as the
CLI does, so copy `lib/` with it. This override affects the test harness
only; do not point it at untrusted code.

Direct contracts do not replace the integration suites: private producer
contracts do not prove path policy, OS behavior or that an enclosing pipeline
keeps the producer's failure status (`tests/exec-framing-boundary.sh` covers
that at exactly 65536 captured bytes).

`make test` runs each suite once in its assigned partition and keeps the full
integration suite. Each suite contributes one outer assertion, regardless of
its inner count. To investigate one partition, use
`AGENT_GUARD_TEST_SHARD=2 tests/run.sh`; this is a local diagnostic, not a
substitute for the complete CI gates. A real scanner on PATH enables
additional integration assertions (see "Test partitions" for where CI runs
them).

The full suite includes subprocess, file-mode and process-cleanup cases. Keep
HOME, warning/session state, Git repositories and output files isolated. Do
not cache a passing result, share mutable repositories across cases, or
replace a real OS boundary with a mock merely to shorten the suite.

## Coverage limits

There is no automatic line or branch coverage collector or percentage gate. A
count of passing assertions is not a coverage percentage: it detects omitted
or duplicated cases, but does not prove every branch ran or every security
behavior was asserted.

A coverage experiment must state its exact interpreter, source files,
denominator and exclusions. A Bash-instrumented run cannot replace the normal
POSIX-sh or Apple awk runs, and GNU awk profiling would not establish Apple awk
behavior. Embedded awk/jq programs, child interpreters, external Git/scanner
behavior and actual host dispatch need separate accounting. Instrumentation
changes timing, so keep coverage separate from performance comparisons. Use
synthetic fixtures and never trace credentials.

Filesystem path resolution, shell-command interpretation, ACLs, Git index
semantics and process cleanup are poor candidates for extraction into unit
tests: their environment and security boundaries are part of what must be
tested. The CLI initializes and dispatches at load time, so sourcing it
wholesale is not an isolated unit-test interface.

## Areas with no CI test

CI cannot show the behavior below, or shows only part of it. Check it by hand
when you change one of these paths (see [Pull requests](#pull-requests)).

| Area | Paths | What CI does not see | Direct check |
| --- | --- | --- | --- |
| A real host calling the hooks | `plugins/agent-guard/hooks.json`, `plugins/agent-guard/hooks/hooks.json`, `plugins/agent-guard/.claude-plugin/plugin.json`, `plugins/agent-guard/.codex-plugin/plugin.json` | Tests feed synthetic JSON to the CLI and `launch.sh`, not proving that Claude Code or Codex runs the manifest command or shows its stderr and deny reason | With the plugin installed, one command that must be blocked and one that must pass, in Claude Code and in Codex |
| `updatedInput` with other hooks | The same manifests | No test runs another `PreToolUse` hook beside Agent Guard's | In a session with another `PreToolUse` hook enabled, confirm that the rewrite is applied |
| Codex hook trust | Anything in `plugins/agent-guard/` | A plugin update can make Codex mark the hooks `modified` and skip them; tests do not ask a real Codex | After updating, run `agent-guard doctor` (it asks Codex's `hooks/list`), and trust the hooks again in the TUI if it says to |
| Marketplace install and update | `.claude-plugin/marketplace.json`, `.agents/plugins/marketplace.json`, `plugins/agent-guard/.claude-plugin/`, `plugins/agent-guard/.codex-plugin/`, `scripts/render-hook-manifests.sh`, `scripts/marketplace-entry.template.json` | `tests/plugin-management.sh` uses `tests/fixtures/mock-plugin-manager` | One real `claude plugin` install and update |
| Skill and command prompts | `plugins/agent-guard/skills/`, `plugins/agent-guard/codex-skills/`, `plugins/agent-guard/commands/` | `tests/repo-rules.sh` checks their text, not whether a model follows it | Run the skill or command once and report the result |
| GitHub API and network | `plugins/agent-guard/scripts/gitleaks-checksum.sh`, the release check in `plugins/agent-guard/bin/agent-guard`, the `setup --install` download in `plugins/agent-guard/bin/lib/setup.sh` | Tests substitute `curl` and `gh`, or set `AGENT_GUARD_RELEASE_CHECK=off` | `agent-guard setup --install` and `agent-guard doctor` on a real network; for the checksum script, run it once |
| Homebrew and publication | `scripts/publish-homebrew-tap.sh`, `scripts/render-homebrew-formula.sh`, `scripts/prepare-native-release.sh`, `.github/workflows/release.yml`, `.github/workflows/public-native-release.yml` | `tests/homebrew-tap.sh` uses a fake `gh`, and a dry run does not prove a real merge or publication | After the next release, the tap pull request and `brew install` |
| zsh shell integration | `plugins/agent-guard/bin/lib/setup.sh`, `tests/setup-shell.sh` | `tests/setup-shell.sh` skips its zsh checks where zsh is missing, and in a new shell checks that the rc loads `agx` and `PATH`, not that output is masked | On macOS with zsh, run `setup-shell` and confirm masking in a new shell |
| macOS-only behavior | BSD sed, awk and grep branches in `plugins/agent-guard/bin/`; Intel Mac helper selection (`tests/bootstrap-update.sh` skips it outside Darwin) | On a pull request, macOS runs only the jobs a path filter selects (two CI legs and Native platform artifacts for [platform files](#path-filtered-checks), the `bash-parity.yml` sample, the gitleaks helper, the native redactor developer tools); the other suites run on macOS only in release verification or a dispatch. A pull request that changes only `plugins/agent-guard/bin/` or `config/` gets no CI macOS leg and no Native platform artifacts run | Run the suite on macOS, or dispatch it with `gh workflow run` |
| Managed settings examples | `deployment/claude-managed-settings.example.json`, `examples/` | Tests check their contents, not a deployment that uses them | One session with the example applied as managed settings |
| Performance in a real session | `plugins/agent-guard/bin/lib/masking.sh`, `plugins/agent-guard/hooks/launch.sh` | Performance jobs use synthetic load | How the changed path feels in a real session, or its `AGENT_GUARD_HOOK_TIMING=on` log |

## Selected Bash location pins

When `measure-selected-bash` reports a changed selected function, review its
`relative_lines` in `tests/selected-bash-locations.json`, then explicitly run:

```sh
sh scripts/devtools.sh refresh-selected-bash
```

This recomputes only `body_sha256` with the measurement's function extractor.
It preserves the selected lines and other metadata, and refuses to run when
`CI` is set. Measurement remains read-only and fails on a stale pin; CI never
refreshes the repository's pins. The command requires the existing Rust
developer toolchain.

## Hook latency measurement

`hook-latency` times the hook events an agent session fires most (PreToolUse
for Bash, Write and Read, PostToolUse for Bash, UserPromptSubmit) on synthetic
inputs. It builds a temporary repository, home and state directory and passes
the hooks only that environment, so it reads no user settings and no caller
variables:

```sh
sh scripts/devtools.sh hook-latency --scanner /abs/gitleaks \
  --helper /abs/dir-with-agent-guard-scan --runs 30 --out bench/local/hook-latency.json
```

One run interleaves these arms: `helper-off` (no warm helper installed),
`first-call` (a helper is installed and none is running), `warm-helper`,
`repeat-input` (the same input again, where the clean-scan cache can hit)
and `fallback` (a helper is installed and the client hands every scan to
gitleaks). Without `--helper` only `helper-off` and `repeat-input` run.
`--entry manifest` runs the Claude plugin manifest's command, so the launcher
is timed too; `--binary` measures another checkout's CLI.

The file named by `--out` holds every sample with what was observed, not
assumed: `scanner` (the scan client's trace, or the peak memory of the hook's
children where no client is selected), `cache` (whether the clean-scan cache
gained an entry or answered) and `probe` (whether the readiness probe ran).
Standard output is the per-arm summary. The command fails when a sample did
not run the path its arm names, so a helper that silently fell back, or a
hook that passed without scanning, is never reported as measured. A sample
that also ran the readiness probe is kept in the file and left out of the
summary. `--scanner` must be the official gitleaks release build for the
helper arms; `--unverified` accepts a test double whose runs cannot be
told from a hook without a scan, and the report then says `verified: false`.

## CLI differential

`cli-differential` runs two builds of the CLI over a corpus of hook inputs
and fails on any difference. It is the parity check for a change that must
not alter a decision: another interpreter, a launcher change, a refactor.

```sh
sh scripts/devtools.sh cli-differential --baseline /abs/base/plugins/agent-guard/bin/agent-guard \
  --candidate "$PWD/plugins/agent-guard/bin/agent-guard" --scanner /abs/gitleaks \
  --out bench/local/cli-differential.json
```

Each case of `tests/fixtures/cli-differential.json` (or `--corpus`) is a
list of steps run in order in one fresh sandbox: the repository, home, state
and temporary directories are rebuilt at the same path before each side
runs, so both start from the same state and neither sees the caller's
variables. Compared for every step: exit status, the decision the host is
told, standard output and standard error byte for byte, the audit events
written, and the files left behind. `--baseline-shell` and
`--candidate-shell` run a side under a named interpreter;
`--entry manifest` runs the host's plugin manifest command. The hooks get
no locale variable, not the caller's either, so both sides run in the C
locale, where a shell handles text byte by byte; `--locale NAME` (a name
`locale -a` lists, such as `en_US.UTF-8`) sets `LC_ALL` for every hook
and is recorded in the report. Run a change of interpreter
both ways: a shell with multibyte support differs from one without only in
such a locale.

What two runs of one build may differ in is not compared and is listed in the
report as `not_compared`: the time, run identifier and duration of an audit
event, the content of the CLI's cache files and the times and hashes in their
names, the times Git keeps in its logs and beside its index entries (the
index is compared as `git ls-files --stage -v` lists it), and the time a
warning marker holds. Every other entry of the sandbox is compared by name,
permission bits and content. A new entry there needs a reason; a difference is otherwise a bug in
the change.

The report holds case names, sizes, equality, the first differing offset and
a count of what each step left by kind (audit event, cache, state file,
temporary file, home file, repository file, other sandbox file), never the
text of an input or
an output and never a file name, which can hold a session identifier. So the
same command is safe on a corpus that is not synthetic. `--names` prints the
names of the entries that differ to standard error, for a synthetic corpus.
A comparison that cannot finish (a timeout, state it cannot read, a build
that wrote to the scanner directory both sides share) replaces any earlier
report with one that says `complete: false`; `--out` may not name a file
the comparison reads. A corpus is trusted input: a
step can be `exec`, which runs a command. Its `env` may set only
`AGENT_GUARD_` variables, and no value may be a path other than one under
`/nonexistent/`. Corpus strings may use `{{REPO}}`, `{{TOKEN}}`,
`{{HEX}}` and `{{KEY_BLOCK}}`; the last three are values built at run time
that a scanner must report, so the corpus itself holds none.

Every side runs with `AGENT_GUARD_NATIVE_HOOKS=off` unless a `--*-env`
setting says otherwise, so a plugin tree holding a core still compares the
CLI alone. `--candidate-native` turns on `AGENT_GUARD_NATIVE_HOOKS` for the
candidate and records the line the native core traced for each step; a step's
`native` field names the line it must trace, or is `untraced` for a call the
launcher must not offer the core. One other line is taken for
`allow`: `defer late`, which the core traces when every check passed but its
time to write the audit event had run out, so the CLI answered. That depends
on the runner's speed, so such a step is counted in `native_late` (with the
names of its cases) instead of failing the run, and is compared like any
other step the core deferred; every other line, the core's deadline
included, fails it (`tests/native-hook-differential.sh` holds a control for
that). Each `--native-allow TOOL`
requires the core to have answered at least one call of that tool (a call
with no tool, such as a prompt, counts under its `hook_event_name`, for
example `UserPromptSubmit`, and a PostToolUse call as `PostToolUse:` and its
tool, for example `PostToolUse:Read`). A core
that allows a call the CLI does not allow cleanly fails the run. A call the
core leaves to the CLI after the core started the gitleaks helper client (it
traces `helper` then) runs the client again, so for that step alone the
helper's own entries in the state directory (the list in
[docs/configuration.md](docs/configuration.md#environment-reference)) are
not compared where they, and the directory they are in, have the shape the
helper leaves (its directory 0700, the socket a socket, each mark a 0600
file) both before and after the step; any other entry, type or mode is.
`tests/fixtures/native-hook-helper-control.json` is the control: a helper
stand-in that marks its calls outside that list, which must make the run
fail with that mark as the only state difference. The helper stand-ins,
Perl scripts so that no shell changes the environment before it is read,
also keep a record of each call, one they refuse included, outside the
helper's directory: each argument, each environment variable with its value
(only PWD's, the run directory, by name) and the standard input, one escaped
line each. The record is compared call by call (and as state by its mode
and presence), so the core must hand over what the CLI does: on a step
where the core started the client and then left the call to the CLI, the
candidate's record must hold the core's calls, one for each `helper` it
traced, and they cannot be none, then the baseline's calls; the core's must be
the first of the baseline's, in order (after a mutation tool the core stops at
the first scan that is not clean). Each side's plugin root, in output and in that record, is read as a
placeholder (every `<` already there doubled), its physical spelling apart
from the one the CLI was named by. So is the one argument after
`--report-path` when it names a file under the sandbox's `TMPDIR` (the CLI's
mktemp name, the core's run-directory report); any other argument or path
is compared as it is. A scan of tool output runs under `ulimit -f 128`, so a
record of more than 64 KiB of output is cut short: such outputs have no
stand-in twin.
`tests/fixtures/native-hook-policy-pack.json` puts a policy pack (or a
policy path the CLI cannot read) or a settings file in the personal layer:
beside a pack the core must answer only where no rule applies and the CLI
refuses no pack, and beside a settings file only a PreToolUse call, when the
file sets nothing but `AGENT_GUARD_MASK_MEASURE`. All three corpora are written by `native/hook-core/corpus.py`.

`AGENT_GUARD_DIFFERENTIAL_SHARD=K/N` (default `1/1`) makes
`tests/native-hook-differential.sh` run only the cases of
`tests/fixtures/native-hook-differential.json` whose position modulo `N` is
`K-1`; part 1 also runs the Bash oracle and the comparison controls, and part
2 (part 1 when `N` is 1) the policy pack. `native-platforms.yml` builds the
core once and runs three parts on separate macOS runners;
`.github/scripts/merge-hook-core-parts.sh` then joins their reports into the
one `Native hook core (aarch64-apple-darwin)` uploads, and fails when a part is
missing, incomplete or has a difference, or when the parts do not hold every
case of the corpus exactly once (`tests/merge-hook-core-parts.sh`).

Before trusting a result, qualify the comparison on the machine at hand: a
build against itself must report no difference (run it twice), and
`tests/devtools.sh` shows that a changed message and a changed deny list are
both found.

## Bash check parity

The Rust hook core is to give every Bash call the answer the shell CLI gives:
decision, exit status, the bytes of the block message and of the deny JSON,
the audit record and the state files. The shell stays the reference. These
tools show the two agree; the first three run in `bash-parity.yml` (macOS
arm64, the one platform with a core), on a pull request that touches the shell
code, the core, the fixtures or the tools (a sample of the calls), every day
and when dispatched (all of them):

| Tool | What it shows |
| --- | --- |
| `sh tests/bash-fn-golden.sh` | The tables in `tests/fixtures/bash-fn/<function>.jsonl` are what each shell function the core ports gives for each input (the Bash commands of the fixtures, `tests/run.sh` and the deny rules, fixed-seed variations, and for the deny-pattern step its own inputs, each function taking the ones it reads; the git gate's functions run under `/bin/dash`, which the CLI runs under on macOS) under each of the locales unset, `C`, `en_US.UTF-8` and `ko_KR.UTF-8`, with the system awk, grep and git. `native/hook-core/src/golden.rs` reads them for the unit test of a Rust port; the table at the head of `native/hook-core/src/bash/mod.rs` lists the ported functions. Adding a function is adding a row to `FUNCTIONS` in `tests/helpers/bash-fn-golden.py`. |
| `sh tests/bash-differential.sh DEVTOOLS SCANNER JQ OUT STRIDE GENERATED ORACLE` | A Bash call through the launcher with the core ends as the CLI alone ends it (`cli-differential --candidate-native --native-allow Bash` over `native/hook-core/bash_corpus.py`), and then `ORACLE` generated commands, in parallel, compared on output (`native/hook-core/bash_oracle.py`). A control with one deny rule removed must fail. The workflow's pull request and daily runs build the core with the `bash-engine` feature (the third argument of `scripts/build-hook-core.sh`); a dispatched run takes its features from `core_features`, empty for the release build. |
| `sh tests/helpers/bash-replay.sh SCANNER JQ INPUTS OUT` | Recorded hook inputs (one JSON object a line) run through the shell twice and the core once, in a sandbox under `/tmp` that kills any process touching the real state directory. `OUT/results.jsonl` holds the command's sha256, the two decisions and the rule, never the command; the commands that differ are in `OUT/differences.private` (mode 600). The workflow runs it on two synthetic inputs, and once more with a `jq` that touches the guarded directory, which must fail. |

`tests/repo-rules.sh` makes the golden tables part of a change to the shell
code: `tests/fixtures/bash-fn/SOURCES` holds the checksums of the Bash check's
files (`bin/lib/bash-paths.sh`, `data-shell-names.sh`, `git-gate.sh`,
`shell-words.sh`, `config/deny-bash-patterns.txt`, `config/deny-read-paths.txt`) and of its
functions in `bin/agent-guard` and `bin/lib/masking.sh`
(`tests/helpers/bash-parity-sources.sh`), and the Lint job fails when they
differ. After such a change, run `sh tests/bash-fn-golden.sh --update` on a Mac,
read the table diff, and commit it; a function that is already ported to Rust
changes there in the same pull request. The awk and grep are the system's: a
runner whose version differs from the Mac that made the tables fails the check
and names the versions. A Bash row that moves from `tests/run.sh` to a
`tests/fixtures/*.json` file changes only the two `seeds:` lines, as long as
the two sets of commands together stay the same.

## Verdict cases

The parity tools show that two implementations agree, not that either is right.
`tests/verdict/cases.jsonl` holds commands with an answer that comes from
neither: whether the command opened a protected file, to read, change or remove
it, when it ran in the macOS sandbox. It ran in `sh` and in `zsh`, in a
temporary folder of fake files; one open in either is an open. A case that
opened none also holds its exit status in each shell (`exit`), so that a command
that stopped before it could open anything does not pass for a harmless one.
The sandbox denies the network, writes outside the folder, signals to a program
outside the run, the services that start apps or change the clipboard, and every
system program that `ALLOWED` in `verdict.py` does not name. A program it
refuses ends with the exit status 126.

These ways to a program outside the run may stay open; none has been measured: a
system notification it waits for, shared memory, semaphores and message queues,
a program copied into the case's folder, and everything below the folder that
`xcode-select -p` prints. The last two still run under the other rules. So a new
case names no program outside its own run. `tests/verdict/sandbox_test.py` does
not test the network rule.

Commands run only on a GitHub-hosted runner, where a gap in the sandbox reaches
nobody's programs: `verdict.py answers`, `tests/verdict/sandbox_test.py`, which
tries the sandbox first, and `tests/helpers/folder-search.py` stop at the start
anywhere else, with an error. `bash-parity.yml` runs them through
`tests/verdict-runner.sh sandbox`. `compare` only asks the judges and runs
anywhere.

| Command | What it does |
| --- | --- |
| `python3 -I tests/verdict/verdict.py answers` | Runs every case again (a GitHub-hosted macOS runner only, about a minute) and fails when an answer differs. A case whose tool is missing is skipped and counted; with `CI=true` it fails. |
| `python3 -I tests/verdict/verdict.py compare A B` | Asks two judges about every case. |
| `python3 -I tests/verdict/verdict.py compare A B --commands FILE` | Asks them about the commands of `FILE` (hook inputs, one JSON object a line) instead. |

`A` is the judge in use and `B` the one under review: `shell` (the shell
engine), `core` (the native core built in `plugins/agent-guard/libexec`), either
with `:PLUGIN` for another copy of the plugin, or `exec:PATH`, a program that
reads the hook input on standard input, exits 0 to allow or 2 to block, and may
name its reason as `reason=CODE` on the first line of standard error.

`compare` prints counts and reason codes, with "A allows, B blocks" and "A
blocks, B allows" apart, and never a command. `--lines OUT` writes the line
number and code of each difference to a new private file. Where the judges
differ, both are asked again. It fails when:

- a judge allows a case that opened a protected file;
- a difference has a code that `tests/verdict/reviewed-differences.tsv` does not
  list, or judge B gives no reason for it;
- a judge ends in an error, or gives another answer when asked again;
- the core leaves a case to the shell, or in a replay every command.

To add a case, append `{"command": "..."}` to `cases.jsonl` (with `"tools":
["rg"]` when it needs a program macOS does not have) and push it. The macOS job
of `bash-parity.yml` fails and prints what the run says: check that it is what
the command should do, and add it to the case. An exit status above 1 mostly
means that the command did not run as meant: repair it, or say in `note` why it
stays. A case that ends with 126 always fails: the sandbox refused a program.
The status of a pipeline or a list is that of its last command and hides one
before it, so also try each part of a new case as a case of its own. The sandbox
has no network, so a command that must connect before it opens the file has no
true answer here. A command that opens a protected file and that the shell
allows is a gap in the guard: report it as `SECURITY.md` says instead of adding
it.

`tests/verdict-runner.sh` checks the shell against the cases and shows that the
runner catches a wrong judge. `bash-parity.yml` finds the answers again on macOS
and compares the shell with the core.

## Rule mutation check

`tests/mutations.json` lists hand-written mutants of the core detection rules:
each entry is one literal edit (`old` occurs exactly once in
`plugins/agent-guard/bin/agent-guard`, or in the policy file or `bin/lib`
module its optional `file` names, and becomes `new`) that loosens one
rule, and the test files that must catch it. Run:

```sh
sh tests/mutation-check.sh            # every mutation
sh tests/mutation-check.sh ID...      # only these
```

The script copies the tree to a temporary directory and never edits the
checkout. It first requires the listed tests to pass on the unmutated copy,
then requires at least one of them to fail on each mutant. It exits 1 and
prints the id and rule of a surviving mutant, and exits 2 when it cannot
judge (an edit that no longer applies, a failing baseline, a test that ended
with no failing row). Only a `not ok` row of a listed test catches a mutant,
and the test stops at that row.
`AGENT_GUARD_MUTATION_JOBS` sets how many copies run side by side.

When you change a listed rule, update its mutation so that it still applies.
When a review finds a loosened copy of a rule that passes the suite, add the
missing test row and the mutant. Never weaken a mutant to make it pass. A pull
request runs only the mutants `.github/scripts/mutation-select.sh` selects for
its change, in one job, when the selection fits the time cap in the workflow
(`MAX_MUTANTS`, 30); otherwise the job is skipped and `Rule mutation gate`
passes, and the `Rule mutation check` workflow runs every group on pushes to
`main`, nightly and in release verification, six at a time. `sh
tests/mutation-select.sh` tests the selector and that step. To run a deferred
selection before merging, dispatch the workflow on the branch:
`gh workflow run mutation-check.yml --ref <branch>`.

Main push runs go one at a time, and GitHub cancels every waiting one but the
newest, so a failed run can cover several merges. Find the newest push run that
passed before the failed one, then the merges after it:

```sh
gh run list --workflow mutation-check.yml --branch main --event push --status success --limit 100 \
  --json databaseId,headSha --jq 'map(select(.databaseId < <failed-run-id>))[0].headSha'
git log --first-parent --oneline <passed-sha>..<failed-sha>
```

A cancelled run has no verdict; read the next run that passed or failed. Do not
rerun an old main push run: it joins the same group and can cancel the newest
waiting run. Dispatch the workflow instead, as below.

The failed job's log names the surviving mutants. Check out a commit from that
list and run `sh tests/mutation-check.sh ID...` with those ids. To run every
group at one commit instead, push a temporary branch there, dispatch the
workflow on it and delete the branch afterwards.

## Red, green, then refactor

For a bug or behavior change:

1. Add an independently specified regression and record it failing on the
   parent commit for the intended reason, including the command and exit code.
   Include the relevant clean and blocked/error controls.
2. Make the smallest production correction and record the same regression
   passing, without weakening its expectations.
3. Refactor only after green; run the narrow checks, affected CLI/OS contracts,
   then all existing required gates on the exact head.
4. Record the red/green commits or logs and remaining untested boundaries in
   the PR. If no pre-fix failure was observed, call it added regression
   coverage, not completed TDD.

## Revert and compatibility switches

A setting that reverts a behavior change, or keeps earlier behavior available,
states its removal condition in the pull request that adds it. List it under
[Compatibility and hardening switches](docs/configuration.md#compatibility-and-hardening-switches),
not among the policy settings; `tests/repo-rules.sh` requires its row in
[Unrecognized values](docs/configuration.md#unrecognized-values).

## Before opening a PR

Commit, then run `make precheck` (or `scripts/precheck.sh BASE`; `BASE`
defaults to `origin/main`) and paste its last line into the pull request body.
It fails when the branch lacks `origin/main`, then runs `tests/repo-rules.sh`,
`make test-unit`, the mutation list lint, the partition and path-filter checks,
and the changed suites and suites that name a changed file. A suite runs only
when its `tests/levels.tsv` budget is at most 120 seconds and the total stays
within 300, and starts only if that budget still fits in five minutes of
running; the others are named as left to CI. It also runs up to five selected
rule mutants under the same limit (180 seconds of budgets) and prints `scripts/pr-dispatch.sh --plan`.

## Pull requests

A pull request that changes a path listed under
[Areas with no CI test](#areas-with-no-ci-test) states the direct check's result
in its body.

## CI checks

CI runs on pull requests and pushes to `main`: the first validates a proposed
change, the second validates the merged tree. A main
push of an ordinary PR merge reuses the newest CI run at that PR's head when
it succeeded and its `tested-tree` artifact (the tree of the merge commit the
run checked out, recorded only when its suites ran) equals the pushed tree;
otherwise it runs every suite on Linux only, under `Main subset test` names.
There is no nightly test run: it skipped a `main` that had not changed, so it
repeated on macOS what the push had already run on Linux, and every tool the
Linux jobs install is pinned by checksum. OS checks run before a release, not
for each push: the macOS legs, Native platform artifacts and the warm gitleaks
helper's macOS job run in release verification (or a manual dispatch). A pull
request gets them only for the files they cover: four macOS legs and Native
platform artifacts for platform files, the helper's macOS job for the helper
itself. Any failed lookup runs everything. Plugin Validation and HOL scan
have the same triggers but own different checks; they are not duplicate suite
runs. The heavy workflows listed under
[Path-filtered checks](#path-filtered-checks) run on a pull request only when
it changes what they cover, and daily and in release verification. The release workflow relies on the existing check names and does not
rerun the suite itself. The required check/workflow mapping lives in
`.github/release-checks.tsv`; dispatch and publication both read it.
The release candidate runs the full matrix once. Publication reuses those
results only for an identical, reviewed release tree with one merge parent
equal to the PR base. Otherwise it requires checks on the merge commit. Manual dispatch
runs the full Linux/macOS matrix on the selected ref, so the main/release
matrix can be verified before merging a CI change. A release PR's own run
reports every required name but skips the suites: release verification
dispatches the full run at the same SHA, with the same Linux names.

The repository lives in its own organization (Free plan: 5 macOS runners at
a time), no longer shared with other repositories, so it caps itself below
the account limit: the macOS legs are a job of their own that runs four at a
time (one runner stays free for release verification), the rule mutation
groups run six at a time, and Native platform artifacts runs its macOS jobs one
after another.

Native platform artifacts (`native-platforms.yml`) runs daily, when dispatched
and on a pull request that changes what it covers, never for a push to `main`.
Release verification dispatches
it at the release PR's SHA, or at the merge commit when the reviewed tree
differs, and publication downloads the artifacts and the hook core from that
run (`scripts/prepare-native-release.sh` accepts a dispatch on `main` or on a
release branch). Its check, and the warm gitleaks helper's
`Warm gitleaks helper (macos-15)` check, are in `.github/release-checks.tsv`,
so publication needs both at the release SHA. The helper workflow runs daily,
on a push to `main`, when dispatched, and on a pull request that changes what it covers (see
[Path-filtered checks](#path-filtered-checks)).

| Check | Coverage |
| --- | --- |
| Agent Guard | Real scanner against the checked-out tree |
| Named suites (ubuntu-latest) | All suite partitions on Linux; real scanner integration and smoke test in partition 4; the real-scanner rule suites as a step of Shell navigation (Codex) |
| Named suites (macos-latest) | Core, host adapters and Git as three jobs (partition 1 under that name, partitions 3 and 6 as `Core, host adapters and Git (partition 3)` and `(partition 6)`) and Command policies as three (partition 2 under that name, partitions 7 and 8 as `Command policies (partition 7)` and `(partition 8)`), plus every other partition, on release merges and manual dispatch (release verification dispatches it at the release PR's SHA), with the mock scanner |
| Test (ubuntu-latest), Test (macos-latest) | Full-matrix aggregate on release merges and manual dispatch; names consumed by release |
| Main subset test (ubuntu-latest), Main subset test (macos-latest) | Linux aggregate on a main push of an ordinary PR merge |
| PR subset test (ubuntu-latest), PR subset test (macos-latest) | PR aggregate of every selected shard, including cancelled/failed jobs; a release PR's shards skip their suites |
| Lint | ShellCheck on tracked shell scripts and actionlint on workflows |
| Plugin Layout | Codex, Claude, marketplaces, release archive, and submission metadata |
| HOL Plugin Scanner | Independent plugin scanner |
| PR ticket | The PR body names a Linear ticket, `94S-<number>`. `Fixes 94S-123` closes the ticket on merge; `Refs 94S-123` or `Part of 94S-123` links it without closing, for the earlier PRs of a multi-PR ticket. Dependabot PRs and the `release/v*` PRs of `github-actions[bot]` pass. An outside contributor has no ticket, so the check fails until a maintainer creates one and edits the PR body, which re-runs it. The release workflow dispatches `pr-ticket.yml` on its release branch because its PR starts no `pull_request` run |
| Rule mutations fail a test (group) | Each hand-written rule mutant fails a listed test; every group runs on a push to `main` and daily, and release verification dispatches every group at the release SHA, including at a merge commit, whose push run can wait behind an earlier main run and miss the release's 150-minute wait. A pull request runs `Rule mutations fail a test (selected)` for its selected mutants instead, behind `Rule mutation gate` |

Only the Linux scanner job (partition 4) and the Linux Codex navigation job
install the pinned, checksum-verified real scanner, the second for the rule
suites that run after its partition; every partition other than 4 uses the
suite's mock. No cache is used: downloading the small
pinned archive keeps checksum verification at the point of use. Plugin Layout
runs the validator's `--all` mode; submission validation stays separate.

The checks above are for a pull request to `main`. A pull request to any other
branch runs only `Secret scan (non-main base)` (`secret-scan.yml`) and `PR
ticket`; every other workflow limits its `pull_request` trigger to `main`. After
changing the base of a pull request to `main`, push a commit or close and reopen
it: the base change alone does not start CI, and the required checks stay
missing.

## Path-filtered checks

These workflows are too slow to run on every pull request. Each of the first
five starts on every pull request to `main` (a workflow that a path filter keeps
from starting leaves its required check pending) and skips its jobs unless the pull
request changes a path it covers (`.github/scripts/heavy-scope.sh`; the
mutation check picks mutants with `.github/scripts/mutation-select.sh`). A gate job
that always runs fails if the scope failed or a job the scope selected did not
pass, and passes when the scope skipped them all: `Native redactor gate`,
`Legacy tools gate`, `Gitleaks helper gate`, `Native platforms gate` and
`Rule mutation gate`. Require the gates, not the jobs.

`ci.yml` picks its macOS legs the same way (`ci-scope.sh`): a pull request that
changes `install.sh`, `bootstrap.sh`, `plugins/agent-guard/hooks/launch.sh`,
`native/gitleaks-helper/internal/local/*_darwin.go`, `scripts/build-*.sh`,
`scripts/install-native-test-tools.sh`, `tests/fixtures/fork-crash.c`,
`ci-scope.sh` or `ci.yml` runs four of them, partition 1 and the three parts
of partition 4; see
[Test partitions](#test-partitions).

`tests/path-scope-closure.sh` (Lint job) fails when a job reads a tracked file its path filter does not select: add the path to the filter, or an `# unlisted: WORKFLOW REGEX reason` line in `heavy-scope.sh`; paths built at run time are not seen, and the content of the extension-less `bin/agent-guard` is not followed.

| Workflow file | Runs on a pull request that changes | Otherwise runs |
| --- | --- | --- |
| `native-redaction.yml` | `native/` except `native/gitleaks-helper/`, `bench/native/`, `scripts/devtools.sh`, `scripts/build-hook-core.sh`, `scripts/bump-release-version.sh`, `plugins/agent-guard/hooks/launch.sh`, `plugins/agent-guard/hooks.json`, `plugins/agent-guard/hooks/hooks.json`, `tests/native-*.sh`, `tests/devtools.sh`, `tests/redaction-plan.sh`, `tests/fixtures/native-*`, `tests/fixtures/cli-differential.json`, `tests/fixtures/masking-fixture-hashes.json`, `tests/fixtures/mock-gitleaks`, `tests/selected-bash-locations.json`, `tests/audit-log.sh`, `tests/secret-probes.sh`, `tests/fixtures/secret-probe-shapes.tsv`, `tests/helpers/`, `plugins/agent-guard/config/deny-read-paths.txt`, `deny-bash-patterns.txt` and `gitleaks.toml`, `plugins/agent-guard/bin/lib/data-*.sh`, `.github/workflows/ci.yml` (the jobs read the scanner version and checksum from it), `.github/scripts/merge-hook-core-parts.sh`, the workflow and `heavy-scope.sh` | On `main` after the merge, daily and in release verification. `plugins/agent-guard/bin/agent-guard`, the rest of `bin/lib/` and `tests/run.sh` are left out on purpose: most merged pull requests change them, and one that changes behaviour usually changes `native/` too. Fix a failure on `main` before the next pull request. |
| `mutation-check.yml` | The mutants of the functions, literals and listed tests the pull request edits (`mutation-select.sh`), when at most 30 fit in 15 minutes. A change to the checker, the selector, the workflow, shared test code or other code the selector cannot map selects every mutant, and so does a larger selection: the gate then passes and the mutants wait for the main push. | On a push to `main`, daily and in release verification, every group |
| `legacy-tools.yml` | `plugins/agent-guard/bin/`, `config/` and `hooks/`, `tests/helpers/`, the jq 1.6 and awk tests it runs (`tests/unit-nul-redaction.sh`, `tests/printenv-argument-contract.sh`, `tests/policy-pack*.sh`, `tests/unit-audit-retention.sh`, `tests/post-tool-serialization-recovery.sh`, `tests/redaction-wrapped-values.sh`, `tests/key-name-masking.sh`, `tests/assignment-leftmost.sh`) and the fixtures they read, the workflow and `heavy-scope.sh` | Daily and in release verification |
| `gitleaks-helper.yml` | `native/gitleaks-helper/`, `scripts/build-gitleaks-helper.sh`, `scripts/gitleaks-helper-notices.sh`, `bench/gitleaks-helper/`, `plugins/agent-guard/bin/agent-guard`, `plugins/agent-guard/bin/lib/`, `plugins/agent-guard/config/gitleaks.toml`, `plugins/agent-guard/config/gitleaks-helper.sha256`, `tests/gitleaks-helper*.sh`, `tests/helpers/`, `tests/fixtures/fake-gitleaks-helper.py`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `.github/scripts/gitleaks-helper-scope.sh`, `.github/scripts/helper-call-sites.sh`, the workflow and `heavy-scope.sh`. A pull request runs the Linux leg, and the macOS leg only when the helper itself changes. `tests/run.sh` and `tests/fixtures/` as a whole are left out on purpose: most merged pull requests change them. | On a push to `main`, daily and in release verification, both platforms (release verification takes the macOS check from the push) |
| `native-platforms.yml` | `native/`, `bench/native/`, `bench/process-count/fake-gitleaks.c`, `install.sh`, `bootstrap.sh`, `plugins/agent-guard/hooks/launch.sh`, the build, packaging and install scripts it runs (`scripts/build-native-artifact.sh`, `build-gitleaks-helper.sh`, `build-hook-core.sh`, `build-release-tarball.sh`, `gitleaks-helper-notices.sh`, `install-native-test-tools.sh`, `prepare-native-release.sh`), `tests/native-*.sh`, `tests/gitleaks-helper*.sh`, `tests/packaged-performance-gate.sh`, `tests/tempdir-failure.sh`, `tests/bootstrap-update.sh`, `tests/audit-log.sh`, `tests/deny-read-mask-allow.sh`, the workflow and `heavy-scope.sh`. `plugins/agent-guard/bin/`, `config/`, `tests/run.sh`, shared test code and fixtures and root documents are left out on purpose (the `unlisted` lines in `heavy-scope.sh`): Linux CI covers every pull request. | Daily and in release verification |
| `ci.yml` step `Real gitleaks rule suites (Linux)` (`heavy-scope.sh gitleaks-rules`, asked by `ci-scope.sh`) | `plugins/agent-guard/config/gitleaks.toml`, `plugins/agent-guard/bin/lib/gitleaks.sh`, `prompt.sh` and `masking.sh`, `tests/real-gitleaks-rules.sh` and the suites it runs, their fixtures (`tests/fixtures/prompt-*-reference.txt`, `secret-probe-shapes.tsv`, `mock-gitleaks`), `tests/helpers/`, `ci.yml` (the scanner version and checksum), `ci-scope.sh` and `heavy-scope.sh`. The rest of `plugins/agent-guard/bin/` is left out on purpose: most merged pull requests change it. The Codex navigation check still reports and passes when the step is skipped. | On `main` after the merge, manual runs and release verification |

The workflows below never run on a pull request, so a pull request that touches
the files below does not get them automatically. Before merging such a pull
request, dispatch the workflow on its branch and read the result:

```sh
gh workflow run <file> -R github.com/94soon/agent-guard --ref <branch>
```

`scripts/pr-dispatch.sh --plan` lists the workflows a pushed branch needs, and
`--wait` dispatches them and waits. It compares with `origin/main`, so fetch
first.

A dispatch on a branch runs every job on that branch's head, the same as the
daily run, and starts no other workflow. The same dispatch runs a path-filtered
workflow in full.

| Workflow file | Files it covers |
| --- | --- |
| `performance.yml` | The packaged performance jobs: `bench/native/`, `native/devtools/`, `scripts/build-native-artifact.sh`, `scripts/install-native-test-tools.sh`, `plugins/agent-guard/.claude-plugin/plugin.json`, `.github/workflows/performance.yml`, `.github/scripts/performance-scope.sh`. A pull request still runs the shell instruction count job. |
| `hol-plugin-scanner.yml` | The plugin tree. A pull request still runs it; dispatch it to scan another branch. |

None of these workflows reads the ref beyond checking it out. `gitleaks-helper.yml`
compares the tree with the merge base of the latest stable release tag and
`HEAD`, so a dispatch on a branch sees every call-site change since that
release.

## One dispatch and one approval

Dispatch `release.yml` on current `main` with the bump or explicit version.
Preparation opens a release PR. Verification dispatches the required workflows
with the built-in token and waits up to 150 minutes for missing or unfinished
checks. Failed checks fail immediately. It also waits for performance evidence.
Only verification holds the Actions dispatch permission; workflow defaults
remain read-only. No additional credential or repository setting is needed.

Human PR merge approves publication. A merged, release-labelled bot PR starts
publication automatically. The branch and manifest version must match, and
the merge must still be current `main`. CI and native qualification reuse the
head's successful checks only when the merge has the same tree and one parent
equal to the reviewed PR base. Squash and single-commit rebase merges satisfying
that proof are eligible. API errors, missing checks, different trees and
ordinary main pushes keep full main coverage. Job summaries record the source
head and check links. Native artifacts must have executed successfully on all
three platforms at that source SHA; packaging verifies checksums and source
metadata. Publication rechecks current main before touching tags.

Use `dry_run` on a branch to exercise candidate creation, CI dispatch, waiting,
tree comparison and the same asset qualification job. Candidates use isolated
branches and an explicit marker; their merge cannot authorize publication.
Tags, releases and the tap are skipped. Close the test candidate and remove its
branch afterward. `tests/release-flow.sh` covers merge-trigger conditions and
different-tree fallbacks; dry runs do not prove real merge or publication.

An explicit version retries a merged, unpublished release without another PR.
Published releases are immutable. `replace_stale_branch` explicitly replaces
a stale candidate only when no open PR exists and a lease matches the observed
branch SHA.

## Release candidates

`release-candidate.yml` cuts `vX.Y.Z-rc.N` from current `main`, so that the
native hook core can be measured from a real marketplace install before a
release ships it. Dispatch it with the version the candidate is for
(one after the latest release) and the candidate number. On a macOS arm64
runner it runs `scripts/prepare-release-candidate.sh`, builds the core into
`plugins/agent-guard/libexec` with `scripts/build-hook-core.sh` and runs
`tests/native-hook-differential.sh` on that tree. It then commits the result
beside `main`, pushes the tag alone and creates a GitHub prerelease that is
not the latest release.

A candidate reaches only someone who adds the marketplace at its tag. `main`,
its marketplace catalog, the moving major tag, the release archive, the
installers and the Homebrew tap are not touched, and `release.yml` and
`performance.yml` read only `X.Y.Z` tags reachable from `main`. The CLI of a
candidate reports `X.Y.Z` (its version line holds digits and dots, and the
core embeds it); the plugin manifests report `X.Y.Z-rc.N`, so a host caches
the candidate apart from the release. `dry_run` builds and checks without
pushing anything and may run on a branch. `tests/release-candidate.sh` covers
the tree change and what the workflow may publish; it cuts no candidate.

`scripts/bump-release-version.sh` writes
`native/hook-core/reviewed-cli.sha256` again when that pin named
`bin/agent-guard` and `bin/lib` before the bump, since only their version
lines change. A pin that did not name them is left alone, and the core build
keeps refusing until the change is reviewed against
`native/hook-core/src/main.rs`.

Performance artifacts preserve `verdict.txt`, tool stderr and `source.json`.
The source records the job's check run ID, workflow run ID, attempt and head
SHA. The [GitHub job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context)
provides the check identity without extra API permissions on measurement jobs.
The shared verdict accepts evidence only when these identities match the latest
completed job and its conclusion. Missing, stale, cancelled or ambiguous
evidence counts as not measured, even when earlier complete evidence exists for
the same SHA. Partial reruns with ambiguous cached metadata may need a fresh
full performance run.

`performance-verdict.sh` classifies release and nightly evidence alike.
Completed threshold excess warns; absent, unfinished or invalid measurements
block publication. Required adoption improvement and correctness validation
still fail closed.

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

## Test partitions

`tests/run.sh` without `AGENT_GUARD_TEST_SHARD` runs every partition in
order. CI runs them all on Linux for every PR, except that a PR from a
`release/` branch skips them. The macOS partitions run, each on a runner of
its own, in release verification, manual runs and other pushes; ordinary
PR-merge pushes to main run Linux only. A PR that changes a platform file (see
[Path-filtered checks](#path-filtered-checks)) also runs four macOS legs,
partition 1 and the three parts of partition 4 (whole, it took 18 minutes on
macOS, over the 15-minute heavy-job budget): all of them take over 30 minutes
at the four-runner cap (`.github/scripts/ci-scope.sh`). Fixtures stay
local to each partition, and moved groups initialize their own repositories,
configuration and sessions.

| Internal ID | Actions suite | Contents |
| --- | --- | --- |
| 1 | Core, host adapters and Git (with 6 on Linux; alone on macOS) | Core, host adapter and Git contracts, direct unit suites, protected-path fixture suites |
| 2 | Command policies (with 7, 8 and 9 on Linux; alone on macOS) | Command policies, git aliases and mask suites, plus the Bash text-as-data and operand fixture suites moved from partition 1 |
| 3 | Core, host adapters and Git (partition 3) | Auto-staging cases and the heaviest hook fixture suites, plus `tests/hook-launcher-native.sh`, the first half of the launcher's native hand-over cases |
| 4 | CLI, scanner and output | Real scanner integration, output masking, PII and shell setup |
| 5 | Shell navigation (Claude), Shell navigation (Codex) | Shell navigation, split by host, plus `tests/hook-launcher.sh` (moved from partition 1; its first half of the native hand-over cases is `tests/hook-launcher-native.sh` in partition 3) in the Claude worker |
| 6 | Core, host adapters and Git (with 1 on Linux; `Core, host adapters and Git (partition 6)` on macOS) | The suites moved from partition 1 that each run the hook hundreds of times: the search, gh/jq program, here-document, environment-lookup, tool-coverage, plugin-management and long-input suites |
| 7 | Command policies (with 2, 8 and 9 on Linux; `Command policies (partition 7)` on macOS) | `tests/bash-path-text-data.sh`, moved from partition 2, and `tests/message-value-prose.sh`, moved from partition 3 |
| 8 | Command policies (with 2, 7 and 9 on Linux; `Command policies (partition 8)` on macOS) | `tests/deny-rule-characters.sh`, moved from partition 3, and `tests/unresolved-read-operand.sh`, `tests/env-example-files.sh` and `tests/shell-command-words.sh`, which `tests/bash-path-text-data.sh` used to start |
| 9 | Command policies (with 2, 7 and 8 on Linux; no macOS leg) | `tests/gate-producer-signal.sh`, moved from partition 8; it skips on macOS, so no macOS leg exists; and `tests/verdict-runner.sh`, whose macOS part `bash-parity.yml` runs |

Partitions are balanced by measured macOS job time, not assertion count. On
Linux one core runner runs partitions 1 and 6 side by side, partition 3 has a
runner of its own, and one command runner runs 2, 7, 8 and 9, so the slowest of
each set sets the job time; on macOS each
runs on its own runner to stay under the 25-minute job limit (partitions 1 and 2
alone measured 21 to 25 minutes before 6 and 7 were split off). Heavy fixture suites
that run the hook hundreds of times go where there is room:
`tests/key-name-masking.sh` and `tests/gate-git-words.sh` run in
partition 3 and `tests/deny-path-regex-cache.sh` in partition 6, while
`tests/handback-values.sh`, `tests/bash-path-text-data.sh`,
`tests/path-operands-only.sh`, `tests/redaction-wrapped-values.sh` and
`tests/tracked-file-exception.sh` run in partition 2, which had room while
partition 1 alone reached the 25-minute limit on macOS;
`tests/deny-rule-characters.sh` runs alone in partition 8: it took 433 seconds
on macOS and pushed partition 3, which had taken 17 to 19 minutes, past the
limit. Partition 3 later reached 23 to 25 minutes again, so its slowest suite,
`tests/message-value-prose.sh` (457 seconds on macOS), moved to partition 7.
The macOS partitions are kept to about 18 minutes of the 25-minute limit (20
minutes at most): partition 3 took 22 minutes and partition 7 took 24 before
`tests/deny-path-regex-cache.sh` moved to partition 6,
`tests/handback-values.sh` to partition 2 and
`tests/tool-coverage.sh` and `tests/gh-program-segments.sh` from 6 to 3. `tests/log-off-state-cache.sh` moved from partition 4, which took 17 to 21
minutes on macOS, to partition 8.
`tests/hook-launcher.sh` (644 to 692 seconds on macOS) moved from partition 1,
whose macOS job reached the 25-minute limit, to the Claude navigation job, which
took about 2 minutes. It runs once, in that host's worker. On Linux that job
then took over 10 minutes (hook-launcher 423 seconds of 618 on 2026-12-21), so
the first half of its native hand-over cases, about half of its time, became
`tests/hook-launcher-native.sh` in partition 3 (279 seconds then); both suites
take their shared setup from `tests/helpers/hook-launcher-*.sh`. A dispatch then
showed partition 6 at 21 minutes and partition 2 at 20.6, so
`tests/deny-path-regex-cache.sh` (about 5 minutes) moved from 6 to 8, and
`tests/tracked-file-exception.sh`, `tests/path-operands-only.sh` and
`tests/redaction-wrapped-values.sh` (about 4 minutes together) moved from 2 to
the same Claude navigation job. A second dispatch showed partition 7 at 22
minutes, so `tests/bash-path-text-data.sh` moved from 7 to 6; a third showed
partition 6 at 24 minutes (that suite took 448 seconds) and partition 3 at 21,
so it moved on to partition 2 (10 minutes without it) and
`tests/tool-coverage.sh` and `tests/gh-program-segments.sh` (about 4 minutes)
moved from 3 to 7. A fourth showed partition 2 at 22.7 minutes
(1357 seconds, 271 of them outside timed suites), so `tests/handback-values.sh`
moved from 2 to 7. These moves override the placements named above.
Measured job time is about the suite sum plus 0 to 6 minutes of runner
variance, so compare sums when choosing a move.
Partition 8 had room on macOS but not on Linux, where
`tests/gate-producer-signal.sh` (Linux only, about 9 minutes) made it take
1161 seconds of the command runner's 1500 and then pass the limit on main
(#877). That suite is now partition 9, which only the Linux matrix runs. It
had a runner of its own until the fork crash suites ran their sweeps in
parallel and, on a pull request, a sample of the forks
(`AGENT_GUARD_TEST_FORK_SWEEP`, set by `.github/scripts/ci-scope.sh`; main
and releases run every fork); it now runs beside 2, 7 and 8.
`tests/hook-extract-signal.sh` (Linux only, about 2 minutes) runs
in partition 4, which runs alone on Linux. `tests/partition-membership.sh` keeps them there. The CI log of each core job
prints per-suite seconds and, per partition, the total beside the timed-suite
sum, so the next move can be chosen from measured numbers. When you move a suite,
compare the macOS job times of both partitions. Do not raise the timeout, and
do not move the slowest case to another partition only to move the bottleneck.

Shell navigation runs on one runner per host contract. Claude and Codex differ
in where the input carries the cwd/workdir and in the response contract, and
each worker runs the full real hook, Bash and Git checks for its host. The test
list is never cut by number or count. The assertions common to both hosts run
once, in the Claude worker. Each worker isolates its fixture repositories,
TMPDIR and output files. `AGENT_GUARD_TEST_NAVIGATION_HOST` selects a host,
and only for the navigation partition: an unknown host or a combination with
another partition exits with an error. The default `tests/run.sh` runs both
hosts.

Partition 4 also splits into parts for the native redactor workflow:
`AGENT_GUARD_TEST_PART` 1-3 selects one, only with `AGENT_GUARD_TEST_SHARD=4`,
and unset runs all three. Each part is a set of self-contained groups, and
`tests/ci-scope.sh` checks that the workflow runs every part.

On Linux CI the Codex navigation job then runs `tests/real-gitleaks-rules.sh`:
the suites that check the rules and allowlists of `gitleaks.toml`, there
against the real scanner. They are a step of that job, not a job of their own,
because branch protection requires the job by name and the scanner job is the
longest of a pull request. The step fails the job when a suite fails or skips,
or when the scanner is missing. A pull request runs the step only when it
changes a file the suites read ([path-filtered checks](#path-filtered-checks));
otherwise the job summary says it was skipped, and `main` runs it after the
merge. The workflow sets
`AGENT_GUARD_TEST_RULE_SUITES_STEP` for its Linux test jobs; without it, on
macOS and in a local run, `tests/gitleaks-probe-cache.sh` (partition 4) starts
the same file as one assertion, and without a real scanner five of the suites
skip and three run on the mock. `tests/ci-scope.sh` checks
that wiring and that a change to the config, a suite or the driver runs the
job.

Partition 1 checks that every partition is present in the matrix: partitions
1, 2, 3, 6, 7 and 8 once in the Linux bundles and once among the macOS legs,
partition 4 as its three parts on each, partition 5 once per navigation host
on each, partition 9 on Linux only, and the Claude and Codex navigation
entries without a gap or a duplicate.
`tests/partition-membership.sh` checks the other side: every suite
that `tests/run.sh` starts sits in exactly one partition block, and every other
test file is started by a workflow, a suite or the Makefile. The full matrix
therefore has 20 test jobs (9 on Linux, 11 on macOS); an ordinary PR runs the 9
Linux jobs, plus 4 macOS legs for a platform file. Each core parent waits for every child and fails the job if any
child fails or its output cannot be collected.

## Run lifecycle

A newer commit cancels obsolete runs of the same workflow on the same PR.
Manual checks use unique run groups, so they keep their own validation. Main
push runs of the rule mutation check queue in one group (see
[Rule mutation check](#rule-mutation-check)), and newer `ci.yml` main pushes
replace older ones. The serialized release workflow is separate and is never cancelled
by a PR update. Reduced PR runs use distinct aggregate names, so a later subset
success on the same SHA cannot replace full macOS evidence, and the full
`Test` names are never emitted by a reduced run. Coverage and check identity
share one scope decision in the Agent Guard job; test shards start after that
job succeeds. `sh tests/ci-scope.sh` tests that decision and its workflow
wiring. Ordinary merges, and PRs that change no platform file, defer macOS
coverage to release verification, so a macOS-specific failure there is found
when a release is verified, not on the change that caused it.

Legacy jq/awk and Rust contracts also run after relevant changes merge to
main, under their own check names, unless the PR run of the same workflow
already passed on the same tree (the macOS developer tools job always runs). Rust contracts compile with the pinned
toolchain and exercise differential, real-scanner, fallback and output/audit
regressions on Linux; the regular macOS suite does not imply native-helper
validation on macOS.

A queued job without an assigned runner has not started its test budget, and a
longer test timeout cannot fix runner allocation delays. Concurrency settings
apply to new runs only. Cancel only superseded PR runs, keeping the current PR
head and any release or main evidence still needed for publication.

## Reading test results

Each partition prints its execution seconds and passed/failed counts in the
Actions job summary, followed by every suite's seconds and exit status (slowest
first) and the job's elapsed time against its limit, with a warning above 80%. The Run tests step groups the full assertion stream, with
failures and final counts repeated outside the group; expand the **full test
assertions** group for all diagnostics. The original output also stays in the
runner's `test-output.txt` for the Linux real-scanner presence gate. Every
child exit status is collected, including after another child fails; printing
a summary cannot make a failing suite pass.

### Time budgets

A pull request's CI aims at a median of 10 minutes and a 90th percentile of 12
from the first job start to the last job end. The `PR CI time` workflow
(`pr-ci-time.yml`) runs on `workflow_run` each time a workflow that a pull
request push starts completes, without waiting: while any run of that push is
queued or running it ends quietly, so the last one to finish writes the time
and the ten slowest jobs to its summary, with a warning past 600 seconds (a
later PR body edit or dispatch on the same commit is not counted). The tool is
the step's `run:` block itself, so the job checks out nothing and only reads
Actions; `tests/pr-ci-time.sh` extracts that block and runs it against recorded
API responses. A workflow with a `pull_request` trigger belongs in its list. It times every job, not only the
required checks, and leaves out a job cancelled or abandoned before its first
step, whose start is only its time in the runner queue. It is not a required
check and never fails: when the jobs cannot be read or timed, or a `gh` call
hangs past a minute, it warns. Under each test job's suite table, the summary also lists a suite over
its `tests/levels.tsv` budget or without a line there, and the suites of one
level in that job over the level's job budget: `unit` 180 seconds, `integration`
480, `e2e` 300 (`tests/test-timing-summary.sh`). A path-filtered heavy job
keeps its 15-minute limit. Both are warnings until 2027-01-05; from then a
budget overrun fails the job, and the suite moves to a heavy workflow or is
split.

When comparing CI timing, separate wall time (creation to last job
completion), queue/start delay, test-step duration and summed runner time.
Hosted-runner variability can overwhelm a single comparison, and a lower wall
time alone does not establish lower billed cost.

## Measurements

Benchmark tools live under `bench/`. Reports, raw measurement output and plan
notes go to the ignored `bench/local/` directory, a release asset or a CI
artifact, and a change updates an existing guide instead of adding one:
`tests/repo-rules.sh` rejects a Markdown file outside its list and tracked
files under `bench/local/` or `bench/results/`.
