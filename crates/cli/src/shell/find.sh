# shellcheck shell=sh
# Prints the path of the agent-guard program. The paths stand in the function,
# because the shell copy that Claude Code makes keeps no variables.
__agentguard_exe() {
  if [ -x @PROGRAM@ ]; then
    printf '%s' @PROGRAM@
    return
  fi
  # An update can remove the version that the link names.
  __ag_exe=$(
    {
      for __ag_exe in @VERSIONS@/[0-9]*.[0-9]*.[0-9]*/bin/agent-guard; do
        [ -x "$__ag_exe" ] && printf '%s\n' "$__ag_exe"
      done
    } 2>/dev/null | tail -n 1
  )
  [ -n "$__ag_exe" ] || __ag_exe=$(command -v agent-guard)
  [ -x "$__ag_exe" ] && printf '%s' "$__ag_exe"
}
