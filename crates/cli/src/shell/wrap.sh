
# shellcheck shell=sh
# In Claude Code, `cat`, `head` and `printenv` mask their output too. These are
# functions, because its copy of the shell drops every alias.
__agentguard_wrap() {
  if [ -n "${CLAUDECODE:-}" ]; then
    if __ag_exe=$(__agentguard_exe); then
      (command "$__ag_exe" exec --from-shell "$$" -- "$@")
      return
    fi
    echo 'agent-guard: the program is not there, so this output is NOT masked. Install agent-guard again.' >&2
  fi
  (command "$@")
}
# An alias of the same name would change the definition while it is read, so it
# goes away for that time. No alias is no error, also under `set -e`.
for __ag_name in cat head printenv; do
  __ag_alias=$(alias "$__ag_name" 2>/dev/null) || :
  unalias "$__ag_name" 2>/dev/null || :
  eval "$__ag_name() { __agentguard_wrap $__ag_name \"\$@\"; }"
  [ -z "$__ag_alias" ] || eval "alias ${__ag_alias#alias }"
done
unset __ag_name __ag_alias
