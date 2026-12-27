---
allowed-tools: Bash("${CLAUDE_PLUGIN_ROOT}/bin/agent-guard" scan-working-tree)
description: Look once for secrets in what the repository has not committed yet, which is staged content, edits in the working tree and untracked files that are not ignored. Use it for a quick "does the current state contain secrets?". It does not replace the pre-commit hook. For ignored files or a folder outside the repository, use `agent-guard scan-path <dir>` instead.
---

# /agent-guard:verify

Looks once for secrets in what differs from `HEAD`, in the working tree and in the
index, and in untracked files.

It does not look at:

- **ignored files.** A local `.env` would be found on every run. To look at a
  whole folder, use `agent-guard scan-path <dir>`.
- **commits.** A secret in `HEAD` or before it is not reported here.

## Run

!`"${CLAUDE_PLUGIN_ROOT}/bin/agent-guard" scan-working-tree`

## Read the result

- **Exit 0**: no secret was found in what was looked at. Say that, and not "the
  directory is clean" or "safe to commit". The next edit can change it.
- **Exit 1**: a secret was found. The output names each one as `file:rule:line`,
  never its value. Report the lines as they are. Propose a fix only when the user
  asks.
- **Exit 3**: the check did not finish. This is neither clean nor a finding.
  Report the message as it is.
- **Exit 2** with "there is no program": the installation is incomplete. Suggest
  `/agent-guard:setup-agent-guard`.

Keep the answer short.
