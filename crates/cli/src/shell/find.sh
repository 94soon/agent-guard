# shellcheck shell=sh
# Prints the path of the agent-guard program. The paths stand in the function,
# because the shell copy that Claude Code makes keeps no variables.
__agentguard_exe() {
  if [ -x @PROGRAM@ ]; then
    printf '%s' @PROGRAM@
    return
  fi
  # An update can remove the version that the link names. The newest one counts,
  # and 4.0.0 is newer than 4.0.0-rc.2.
  __ag_exe=$(
    {
      for __ag_exe in @VERSIONS@/[0-9]*.[0-9]*.[0-9]*/bin/agent-guard; do
        [ -x "$__ag_exe" ] || continue
        __ag_version=${__ag_exe%/bin/agent-guard}
        __ag_version=${__ag_version##*/}
        # The bash of macOS wants both parentheses of a pattern here.
        case $__ag_version in
          (*-*) __ag_version=${__ag_version%%-*}.0.${__ag_version##*.} ;;
          (*) __ag_version=$__ag_version.1.0 ;;
        esac
        printf '%s %s\n' "$__ag_version" "$__ag_exe"
      done
    } 2>/dev/null | sort -t . -k 1,1n -k 2,2n -k 3,3n -k 4,4n -k 5,5n | tail -n 1
  )
  __ag_exe=${__ag_exe#* }
  [ -n "$__ag_exe" ] || __ag_exe=$(command -v agent-guard)
  [ -x "$__ag_exe" ] && printf '%s' "$__ag_exe"
}
