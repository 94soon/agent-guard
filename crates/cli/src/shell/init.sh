# shellcheck shell=sh
# The agent-guard shell integration, from `agent-guard shell-init`.
#
# The output of a command that you type after `!` in Claude Code goes to the
# model, and no hook sees it. `agx COMMAND` masks the secrets in it.
export AGENT_GUARD_SHELL_INIT_VERSION=@VERSION@

# In a background job, bash 3.2 of macOS replaces the job with a program that a
# function starts through `command`, and the rest of the function never runs.
# So the functions start each program in a subshell.
agx() {
  if __ag_exe=$(__agentguard_exe); then
    (command "$__ag_exe" exec -- "$@")
    return
  fi
  echo 'agent-guard: the program is not there, so nothing could mask the output of this command. It did not run. Install agent-guard again.' >&2
  return 127
}
