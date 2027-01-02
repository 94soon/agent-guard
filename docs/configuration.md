# Configuration

Agent Guard works without any configuration. This guide tells what it blocks and
masks, which settings change that, and how a company or a user adds rules.

Run `agent-guard doctor` to see the settings in use, without the names of files.
Run `agent-guard rules check` to see the added rules.

## What a hook blocks

A blocked call starts with one line that a program can read:

```text
agent-guard: blocked; reason=protected_file; retry=no
```

| `reason` | What happened | `retry` |
| --- | --- | --- |
| `protected_file` | The call opens a protected file, or sends it out | `no` |
| `secret_command` | The command prints or sends a secret without naming a file, such as `env` or a read from a password manager or the keychain of the system (`security`, `secret-tool`, `keyctl`) | `no` |
| `secret_value` | The text of the call, a changed file, or what a commit or push records holds a secret value | `after-fix` |
| `checks_off` | The command turns off the checks that the repository has for a commit or a push | `after-fix` |
| `unreadable` | The command cannot be read far enough to tell what it opens | `other-tool` |
| `check_failed` | The check did not finish | `no`, or `same-call` when the time ran out |
| `guard_config` | The call changes the settings or the rules of Agent Guard | `no` |
| `added_rule` | A rule of your company or your own blocks the call | `no` |

`retry` tells the agent whether to try again: `no`, `after-fix` once the named
line is changed, `other-tool` with the tool that the message names, or `same-call`
once more without a change. The lines after the first one tell what was found and
what to do. They never hold a secret value.

A check that did not finish is never treated as clean. What happens then depends
on the event:

| Event | When the check does not finish |
| --- | --- |
| Before a tool runs, and a prompt | Blocked |
| The output of a tool | The whole output is masked. The tool did run |
| The output of a failed tool, the end of a turn, the start of a session | It goes on, and a message tells that it was not checked |
| Git hook, `scan-*` commands, GitHub Action | They fail with exit status 3 |

No setting lets an unfinished check pass.

## Settings

Settings are lines of `~/.config/agent-guard/settings`:

```sh
# ~/.config/agent-guard/settings
AGENT_GUARD_PROMPT_GUARD_MODE=warn
AGENT_GUARD_LOG_MODE=off
```

Each line is `AGENT_GUARD_NAME=value`, without `export` and without quotes. Empty
lines and lines that start with `#` do not count. The file, and every file that it
names, must belong to you, must not be writable by other users and must not be
inside a Git repository. A file that cannot be used blocks calls until it is
repaired, and the message names the line.

| Setting | Values | What it does |
| --- | --- | --- |
| `AGENT_GUARD_DENY_READ_PATHS` | path | A file that replaces the list of [protected files](#protected-files) |
| `AGENT_GUARD_DENY_ANY_CASE` | `on` (default), `off` | Protects a name in any letter case, so `SERVER.PEM` counts as `server.pem` |
| `AGENT_GUARD_DENY_GLOB_READS` | `on` (default), `off` | Blocks a read such as `cat *` in a folder that holds a protected file |
| `AGENT_GUARD_TRACKED_FILE_EXCEPTION` | `on` (default), `off` | Lets an agent read [committed files](#committed-files) with a protected name |
| `AGENT_GUARD_DENY_READ_MODE` | `block` (default), `mask` | With `mask`, a blocked read shows the file [without its values](#masked-file-views) |
| `AGENT_GUARD_MASK_DENY_VALUES` | path | A file with patterns for text that no masked view shows |
| `AGENT_GUARD_KNOWN_VALUE_REDACT` | `on` (default), `off` | Masks the [values of secret variables](#values-of-secret-variables) in tool output. With `DENY_READ_MODE=mask`, also the values of the `.env` files of the repository |
| `AGENT_GUARD_DENY_BASH_PATTERNS` | path | A file with regular expressions, one a line, for commands to block in addition |
| `AGENT_GUARD_GITLEAKS_CONFIG` | path | A gitleaks configuration that replaces the built-in rules for [secret values](#secret-values) |
| `AGENT_GUARD_SCAN_INPUT_MAX_BYTES` | number | How many new bytes of a repository one check looks through. The default, 104857600, is also the smallest value |
| `AGENT_GUARD_OUTPUT_REDACT` | `on` (default), `off` | Masks secret values in tool output |
| `AGENT_GUARD_PROMPT_GUARD_MODE` | `block` (default), `warn`, `off` | What happens to a prompt that holds a secret value |
| `AGENT_GUARD_COMMAND_WRAPPING` | `on` (default), `off` | Whether the [shell integration](integrations.md#shell-integration) masks the output of `cat`, `head` and `printenv` |
| `AGENT_GUARD_CODEX_TRUST_CHECK` | `on` (default), `off` | Whether `doctor` and a new session tell that Codex does not run the hooks |
| `AGENT_GUARD_LOG_MODE` | `on` (default), `off` | Whether the [local log](#log) is written |

### Variables

The same names also work as environment variables. A host gives its hooks the
variables of the settings file in the repository, so in a hook a variable can only
make a check stricter. A looser value is ignored, and `agent-guard doctor` tells
so. The variables for `DENY_READ_PATHS`, `DENY_BASH_PATTERNS` and
`GITLEAKS_CONFIG` do not count in a hook at all.

In a command that you or a build server runs, such as `agent-guard scan-path`, a
variable counts whatever it does.

### Settings of older releases

Version 4.0 removed these settings. `agent-guard doctor` and the start of a
session name those that are still set. They do nothing:

`BIN`, `EXPERIMENTAL_REDACTOR`, `GITLEAKS_BIN`, `GITLEAKS_BIN_DIR`,
`GITLEAKS_HELPER`, `GITLEAKS_HELPER_IDLE_SECONDS`,
`GITLEAKS_HELPER_MAX_RSS_MIB`, `GITLEAKS_HELPER_TRACE`, `HOOK_TIMING`,
`INFRA_FAILURE_MODE`, `KEY_NAME_REDACT`, `MASK_MEASURE`, `NATIVE_HOOKS`,
`PII_LANGUAGE`, `PII_PROVIDER`, `PII_REDACT_URL`, `PII_SKIP`,
`PII_TIMEOUT_SECONDS`, `RELEASE_CHECK`, `RUST_CORE_BIN`, `SCAN_CACHE`,
`SESSION_ROLE` and `WRITE_SECRET_MODE`, each with `AGENT_GUARD_` before it.

`AGENT_GUARD_PII_HOOK_MODE` with a value other than `off` blocks calls until it is
removed, because it asked for a check that is gone. See
[Personal data](#personal-data).

## Protected files

These names are protected in every folder:

| Kind | Names |
| --- | --- |
| Environment files | `.env*`, `*.env`, `*.env.*`, `*.envrc`, `*.envrc.*`, `env.*`, `envrc.*`, `.flaskenv`, `.flaskenv.*`, `.dev.vars`, `.dev.vars.*`, `/proc/*/environ` |
| Keys and key stores | `*.pem`, `*.key`, `*.pfx`, `*.p12`, `*.p8`, `*.jks`, `*.keystore`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `.ssh/config`, `.ssh/id_*` |
| Cloud and cluster accounts | `.aws/credentials`, `.aws/config`, `.kube/config`, `.config/gcloud/application_default_credentials.json`, `.config/gcloud/credentials.db`, `service-account*.json`, `gcp-sa*.json`, `credentials.json`, `secrets.json`, `secrets.yaml`, `secrets.yml`, `.vault-token` |
| Terraform | `*.tfstate`, `*.tfvars`, `.terraformrc`, `terraform.rc` |
| Git, databases, containers | `.git-credentials`, `.config/gh/hosts.yml`, `.netrc`, `.pgpass`, `.my.cnf`, `.docker/config.json` |
| Package managers | `.npmrc`, `.pypirc`, `pip.conf`, `pypoetry/auth.toml`, `.bunfig.toml`, `.bundle/config`, `.gem/credentials`, `.local/share/gem/credentials`, `.cargo/credentials*`, `.composer/auth.json`, `.config/composer/auth.json`, `.m2/settings.xml`, `.gradle/gradle.properties` |

Templates such as `.env.example`, and code such as `env.ts`, are not protected.

To use another list, write one name a line into a file and set
`AGENT_GUARD_DENY_READ_PATHS`. The file replaces the list, so copy the names that
you want to keep. A file without a name blocks every call. To protect more files without repeating the list, add a
[rule with `file`](#rules-for-calls).

### Protected names in shell commands

Agent Guard reads a shell command into its parts and decides by what each part
does:

| The command | Result |
| --- | --- |
| Opens a protected file, or sends it out | Blocked |
| Only has the name as text, such as a search pattern or a commit message | Passes |
| Searches a folder that holds one, such as `grep -r` | Runs with the protected files left out |
| Cannot be read far enough to tell | Blocked |

It cannot follow what is only known when the command runs. A file name that comes
out of another program, or a script that the command starts, is not looked into.
Its output is still checked, and the secret values that a rule finds there are
masked. A value that stands alone, without a name such as `API_TOKEN`, is found only
if it has a known form, such as a GitHub token, or if it is the
[value of a secret variable](#values-of-secret-variables).

### Folder searches

Before a search over a folder runs, Agent Guard looks for protected files in it
and changes the search so that they are left out. It tells the agent which names
were left out. A folder with more than 6,000 entries takes too long to look
through, so every name in the list is left out there, templates too.

Codex accepts a changed `Grep` only together with an approval. There a search that
needs the change is blocked, and the message names a command to use.

### Committed files

A file with a protected name passes when the last commit holds it exactly as it is
now, because the repository already shows its content. This does not apply to

- names with a folder, such as `.aws/credentials`;
- links, and paths with `..`;
- a file that is not tracked, or has changed since the commit.

Set `AGENT_GUARD_TRACKED_FILE_EXCEPTION=off` to protect these files as well.

## Secret values

Agent Guard has the rules of gitleaks built in and does not start `gitleaks`. They
apply to commands, to the content that a tool writes, to tool output, to prompts
and to commits.

`AGENT_GUARD_GITLEAKS_CONFIG` names a gitleaks configuration that replaces the
built-in rules. It can extend them with `[extend] useDefault = true`. To add rules
and keep the built-in ones, use a [`secrets.toml`](#rules-for-secret-values).

### Values of secret variables

The rules find a value by its form or by the name in front of it. A password that is
printed alone has neither. So Agent Guard also takes the values of its own
environment variables, and masks them in the output of a tool or of
`agent-guard exec`, whatever stands around them. It changes nothing about what is blocked before a command runs.

A command that only shows such a variable passes, and its output is masked:
`echo "$API_TOKEN"`. In the commands and shapes that Agent Guard knows, sending the
value or writing it into a file is blocked, and so is printing the whole
environment: `curl` with the value, `echo "$API_TOKEN" > a.txt`, `printenv`. This is
not a list of all ways.

In a program given to `node`, `deno` or `bun`, a simple test of the variable passes,
and so does showing its whole value on the screen: `!!process.env.API_TOKEN`,
`console.log(process.env.API_TOKEN)`. A program that does more with the variable may
be blocked. `fetch` with the value, `writeFileSync` with it and `console.log(process.env)` are
blocked. Programs of other languages have their own, simpler rules, and the answers
for them can differ.

A variable counts if its name ends in a word such as `PASSWORD`, `SECRET`, `TOKEN`,
`CREDENTIAL`, `_KEY` or `_PASS`. An `S`, a number or an ending such as `_OLD` or
`_PROD` can follow. These values are not masked, because ordinary text holds them too:

- less than eight characters, or only one or two different ones;
- a path, which is every value that starts with `~/`, `./` or `../`, or that starts
  with `/` and has no `+` or `=`. **A random key can look like that too, and is then
  not masked**;
- an address without a user name or password, and a date of eight digits;
- a common word or default value, such as `disabled` or `changeme`;
- the value that `HOME`, `USER`, `LOGNAME`, `HOSTNAME`, `SHELL` or `PWD` has too.

**This reduces accidental leaks and does not prevent them all.** A value is found only
if the hook has the variable and the output holds the value as a whole:

| Not masked | Why |
| --- | --- |
| Claude Code: the output of a failed call | No hook can change it. The agent is told the name of the variable, or else of the rule, and that the key has to be changed |
| Codex: what a command prints while it still runs, and the result of a failed MCP call | Codex starts no hook for them |
| Codex: the output on the screen, and the session files that Codex keeps in `CODEX_HOME` (`~/.codex`) | A hook changes only what the model gets. Both hold the original output, also after the session |
| A value that a command sets or fetches itself, or that comes from a container or another computer | The hook does not have it |
| Claude Code: a variable from `CLAUDE_ENV_FILE`, or one that only a startup file of the shell sets when you did not start Claude Code from a terminal | Commands get it and hooks do not |
| Codex: a variable from `shell_environment_policy.set`, or one that only `.zshrc` sets when you did not start Codex from a terminal | Commands get it and hooks do not |
| A value that is cut off, split over lines, spaced out, escaped or in another case | It is not the same text |
| `agent-guard exec`: a value that is not valid UTF-8 | Values are compared as text, and the output still has the original bytes |

The value stays in the memory of the check. Agent Guard writes it into no message, no
file and no argument of another program. `AGENT_GUARD_KNOWN_VALUE_REDACT=off` in your
settings file turns this off.

### `.gitleaksignore`

A check of a repository lists each value as `file:rule:line`. If a value is
harmless, such as a published example key, put that entry on a line of the
`.gitleaksignore` in the top folder of the repository. A comment
`gitleaks:allow` on the line of the value does the same.

| Check | Do they count? |
| --- | --- |
| `scan-staged`, `scan-working-tree`, `scan-path`, Git hook, GitHub Action, and the check of a commit or push by an agent | Yes |
| Text that is no file of the repository: commands, tool output, prompts, and the content that a tool is about to write | No |

To let an agent write one known value again and again, add an
[exception](#exceptions).

## Masked file views

`agent-guard mask-file FILE` prints a settings file with `[REDACTED]` in the place
of every value. Keys, comments and the structure stay. `--key-paths` prints the
path of each value instead.

The name of the file tells its format:

| Format | File names |
| --- | --- |
| JSON | `*.json` |
| YAML | `*.yaml`, `*.yml` |
| INI | `*.ini`, `*.cfg`, `*.cnf`, `*.conf`, `.npmrc`, `.pypirc`, `.aws/credentials`, `.aws/config` |
| dotenv | `.env`, `.env.*`, `*.env`, `.flaskenv`, `.flaskenv.*`, `.dev.vars`, `.dev.vars.*` |

A file has no view when it is larger than 64 KiB, has another name, or uses parts
of its format in which a value can go on over several lines, such as a block
scalar in YAML. The command then prints nothing and fails.

With `AGENT_GUARD_DENY_READ_MODE=mask`, an agent that is kept from reading such a
file with its `Read` tool or a plain `cat FILE` gets this view in the message. Two
files next to your settings change what it shows. Both hold one regular
expression a line:

- `mask-allow-keys.txt`: the values with these paths are shown. An expression has
  to match the whole path, such as `server\.port`. The file does not count when it
  lies in the working folder or in a repository.
- `mask-deny-values.txt`: text that no view shows, also if the path is allowed.
  `AGENT_GUARD_MASK_DENY_VALUES` names a further file of this kind.

A secret value that a rule finds stays masked in every case.

## Added rules

A company and a user can add rules in two files, `rules.toml` for calls and
`secrets.toml` for secret values:

| | Folder | Who may change it |
| --- | --- | --- |
| Company, macOS | `/Library/Application Support/agent-guard` | The administrator only |
| Company, Linux | `/etc/agent-guard` | The administrator only |
| User | `~/.config/agent-guard` | The user only |

Added rules only make Agent Guard stricter. No rule turns a block into a pass, or
shows a value that would be masked. If a file cannot be used, because it has a
mistake, is a link in the company folder or can be changed by others, every call
is blocked and the message names the file and the line. `rules check` and `doctor`
work also then.

Test a file before you use it:

```sh
agent-guard rules check ./rules --try 'terraform apply'
```

It reads the files in the folder `./rules`, tells what each rule does, and says
which of them the command would meet. It does not run the command. Without a
folder it checks the files in use.

### Rules for calls

```toml
version = 1

[[rule]]
id = "terraform-apply"
command = "terraform apply"
effect = "ask"
message = "Changes to the infrastructure go through the pipeline"

[[rule]]
id = "production-context"
command = "kubectl"
args = ["--context", "production"]
effect = "deny"

[[rule]]
id = "customer-exports"
file = "exports/*.csv"
effect = "deny"

[[rule]]
id = "send-mail"
tool = "mcp__mail__send"
input = { external = true }
effect = "warn"
mode = "count"
```

| Key | Meaning |
| --- | --- |
| `id` | The name in messages and in the log: letters, digits, `.`, `_`, `-` |
| `tool` | The name of a tool. `*` stands for any text |
| `input` | With `tool`: the call must have these values in its input |
| `command` | A program with the words that follow it. It also fits behind `sudo`, in a pipe or in `bash -c` |
| `args` | With `command`: words that must be among the arguments |
| `file` | A file name or path that is opened or sent, by any tool. `*` stands for any text |
| `effect` | `deny` blocks, `ask` lets the user decide, `warn` tells the agent and the user |
| `mode` | `count` only writes to the log. Use it to see how often a new rule fits |
| `message` | One line for whoever reads the message |

A rule has exactly one of `tool`, `command` and `file`. Where nobody can answer a
question, as in Codex or in Claude Code without a terminal, `ask` blocks.

A rule sees the command, not what a script does. Keep the permission itself where
it is granted, for example in the role of the account.

### Rules for secret values

A `secrets.toml` has the rules of a gitleaks configuration with a `version` on
top:

```toml
version = 1

[[rules]]
id = "internal-token"
description = "Token of the internal gateway"
regex = '''\bigw_[0-9a-f]{40}\b'''
keywords = ["igw_"]
```

`id` and `regex` are required. `description`, `secretGroup`, `keywords`, `entropy`
and `allowlists` mean the same as in gitleaks.

### Personal data

A rule with `class = "personal"` masks a value in tool output and lets it pass
everywhere else. Use it for data that an agent does not need to see but may
write:

```toml
version = 1

[[rules]]
id = "customer-number"
description = "Customer number"
regex = '''\bCUST-[0-9]{8}\b'''
class = "personal"
```

This replaces the check for personal data of older releases, which sent text to a
service. Agent Guard has no such rules built in, because names, addresses and
numbers are too common in code. Add those that fit your data, then remove
`AGENT_GUARD_PII_HOOK_MODE`.

### Exceptions

A value that a rule finds by the text around it, such as an identifier behind
`token =`, can be harmless in one file. An `[[allow]]` in `rules.toml` lets the
agent write it there:

```toml
[[allow]]
id = "test-client-id"
value_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
repository = "github.com/example/shop"
path = "tests/fixtures/*.json"
```

| Key | Meaning |
| --- | --- |
| `value_sha256` | The hash of the value alone, in small letters |
| `repository` | The `origin` as `github.com/owner/name`, or the path of the folder |
| `path` | The files in the repository. `*` stands for any text |

To get the hash, type the value where only you see it:

```sh
read -rs VALUE; printf '%s' "$VALUE" | shasum -a 256; unset VALUE
```

An exception does not cover a value that a rule recognises by its own shape, such
as a GitHub token. It needs the log, where its use is written. A commit of the
file is checked without it: for that, use
[`.gitleaksignore`](#gitleaksignore), which everybody who works on the repository
can see. The file of a company can turn the exceptions of its users off with
`personal_exceptions = "forbid"` below `version`.

### Policy packs of older releases

Version 4.0 does not read the JSON files in a `policies` folder. While one is
there, calls are blocked, so that no rule disappears unnoticed. Run
`agent-guard rules check`: it tells for each old rule what it becomes in
`rules.toml` or `secrets.toml`, or that nothing takes its place. Move the rules
that you need and delete the pack. If a rule cannot be moved, delete it: that is
enough to unblock the calls.

## Log

Agent Guard keeps a log of its own runs in
`${XDG_STATE_HOME:-~/.local/state}/agent-guard`, for a week or 999 runs. A record
has the time, the host, the event, the result, the reason, the ids of the added
rules and the duration. It has no command, no path, no prompt and no output.

A record has `"only_variables":true` if nothing in the output would have been masked
without the [values of secret variables](#values-of-secret-variables). It tells
neither which variable nor how many. If this is often there, a variable may have a
value that is an ordinary word for you.

The folder `checked-files` there makes the check of changed files fast where much
is changed: it keeps a hash of each changed file that held no secret value, for a
week. No text, path or value can be read from it. You can delete it at any time;
the next check then looks at everything again. An agent may neither write to it nor
delete it.

```sh
agent-guard logs
agent-guard logs export --output agent-guard-log.jsonl
```

The first command counts the blocked calls by reason. The second writes a new file
that only you can read, and never replaces one. Both fail when the log cannot be
read. Nothing is sent anywhere.
