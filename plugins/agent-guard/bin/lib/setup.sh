# shellcheck shell=sh
# A code module of bin/agent-guard, which sources it before dispatch: the
# setup and setup-shell commands. Sourcing it defines functions and sets their
# initial state only (tests/lib-files.sh). The last line names its release.

setup_status_line() {
  name=$1
  if command -v "$name" >/dev/null 2>&1; then
    # stdin closed: `awk version` is an awk program that would read the terminal.
    ver=$($name --version </dev/null 2>/dev/null | head -1)
    if [ -z "$ver" ]; then
      ver=$($name version </dev/null 2>/dev/null | head -1)
    fi
    info "$PROGRAM: $name  ok  (${ver:-installed})"
    return 0
  fi
  info "$PROGRAM: $name  missing"
  return 1
}

# Runs one search, because a program that is there may still not start.
setup_secrets_status_line() {
  if ! secrets_ready; then
    info "$PROGRAM: secret search  missing  ($(secrets_missing_message))"
    return 1
  fi
  if ! scan_text_direct "a text without a secret" ok; then
    info "$PROGRAM: secret search  not working  ($SECRETS_PROGRAM; install agent-guard again)"
    return 1
  fi
  info "$PROGRAM: secret search  ok  ($SECRETS_PROGRAM)"
}

setup_jq_lookbehind_status_line() {
  if jq_lookbehind_supported; then
    info "$PROGRAM: jq regex lookbehind  supported"
  else
    info "$PROGRAM: jq regex lookbehind  unavailable (PostToolUse uses the conservative shape-preserving fallback)"
  fi
  return 0
}

# $1 is the package name and $2 the download page when no known package
# manager is available.
setup_suggest_pkg_install() {
  if command -v brew >/dev/null 2>&1; then
    info "  brew install $1"
  elif command -v apt-get >/dev/null 2>&1; then
    info "  sudo apt-get install -y $1"
  elif command -v dnf >/dev/null 2>&1; then
    info "  sudo dnf install -y $1"
  else
    info "  $2"
  fi
}

SETUP_HELP_SHOWN=0
do_setup() {
  install=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --install) install=1 ;;
      # Releases before 4.0 downloaded gitleaks and its helper with these.
      --gitleaks-version|--gitleaks-checksum)
        info "$PROGRAM: setup: $1 has no effect: Agent Guard finds secrets without gitleaks"
        [ $# -eq 1 ] || shift
        ;;
      --gitleaks-version=*|--gitleaks-checksum=*|--install-gitleaks-helper)
        info "$PROGRAM: setup: ${1%%=*} has no effect: Agent Guard finds secrets without gitleaks" ;;
      -h|--help)
        cat >&2 <<'EOF'
Usage:
  agent-guard setup [--install]

Reports whether everything Agent Guard needs is there, and names the command
that installs what is missing. It installs nothing.

--install also brings an earlier shell integration up to date: where ~/.zshrc
or ~/.bashrc already has the agent-guard block, it reruns setup-shell for it
when the block or the file it sources is an older form (a backup of the rc is
kept and named).
EOF
        SETUP_HELP_SHOWN=1
        return 0
        ;;
      *) die "setup: unknown argument: $1" ;;
    esac
    shift
  done

  jq_ok=1; awk_ok=1; git_ok=1; setup_ok=1
  setup_status_line jq       || jq_ok=0
  [ "$jq_ok" -eq 0 ] || setup_jq_lookbehind_status_line
  setup_status_line awk      || awk_ok=0
  setup_status_line git      || git_ok=0
  setup_secrets_status_line  || setup_ok=0
  # setup and doctor can establish only local dependencies.
  # A host must still dispatch one of its hook commands before runtime
  # protection can be observed; never imply that this CLI has inspected that
  # boundary or authenticated a host decision.
  info "$PROGRAM: host hook protection: unverified (dependency checks do not observe tool dispatch)"

  [ "$install" -eq 0 ] || setup_shell_migrate || setup_ok=0
  if [ "$jq_ok" -eq 0 ]; then
    info "$PROGRAM: install jq with your package manager:"
    setup_suggest_pkg_install jq https://stedolan.github.io/jq/download/
  fi
  if [ "$awk_ok" -eq 0 ]; then
    info "$PROGRAM: install awk with your package manager:"
    setup_suggest_pkg_install gawk https://www.gnu.org/software/gawk/
  fi
  if [ "$git_ok" -eq 0 ]; then
    info "$PROGRAM: install git with your package manager:"
    setup_suggest_pkg_install git https://git-scm.com/downloads
  fi
  [ "$jq_ok$awk_ok$git_ok$setup_ok" = 1111 ] || return 1
  info "$PROGRAM: setup ok (dependencies only)"
}

# Write (or replace in place) the managed block in ONE rc file. Split out of
# do_setup_shell so a fish login shell can install into both POSIX rc files.
setup_shell_write_rc() {  # $1 = rc path, $2 = the line to manage
  rc=$1 line=$2
  begin=$SHELL_INIT_BLOCK_BEGIN
  end=$SHELL_INIT_BLOCK_END

  # If the rc is a symlink (e.g. into a dotfiles repo), edit the file it points
  # at rather than replacing the link with a regular file. Walk the chain by hand
  # (BSD readlink lacks -f), matching script_path() above.
  rc_real=$rc hops=0
  while [ -L "$rc_real" ]; do
    hops=$((hops + 1)); [ "$hops" -le 40 ] || die "setup-shell: too many symlink hops resolving $rc"
    t=$(readlink -- "$rc_real")
    case "$t" in /*) rc_real=$t ;; *) rc_real=$(dirname -- "$rc_real")/$t ;; esac
  done
  rc_dir=$(dirname -- "$rc_real")
  [ -d "$rc_dir" ] || die "setup-shell: directory does not exist: $rc_dir"

  # Build the new content in a temp file in the SAME directory as the target, so
  # the final `mv` is an atomic same-filesystem rename: the rc is never left
  # half-written, even if this process is killed mid-run.
  tmp=$(mktemp "$rc_dir/.agent-guard-rc.XXXXXX" 2>/dev/null) \
    || die "setup-shell: failed to create temp file in $rc_dir"
  rc_block="$begin
$line
$end"
  rc_backup=
  if [ -f "$rc_real" ]; then
    # Seed perms/owner from the existing rc (a plain `>` below keeps the inode's
    # mode while rewriting content); a brand-new rc keeps mktemp's private 0600.
    cp -p "$rc_real" "$tmp" 2>/dev/null || :
    # Replace the first managed block where it stands (so rc lines after it keep
    # their order), drop any later copies, and append when there is none. REFUSE
    # on a begin marker with no matching end (`exit skip`): silently dropping
    # everything after an unbalanced marker would eat unrelated rc content. The
    # block travels through ENVIRON because `awk -v` rewrites backslashes.
    if ! AGENT_GUARD_RC_BLOCK=$rc_block awk -v b="$begin" -v e="$end" '
      $0==b { skip=1; if (!done) { print ENVIRON["AGENT_GUARD_RC_BLOCK"]; done=1 } }
      skip==0 { print }
      $0==e { skip=0 }
      END { if (skip) exit 1; if (!done) print ENVIRON["AGENT_GUARD_RC_BLOCK"] }
    ' "$rc_real" >"$tmp"; then
      rm -f "$tmp"
      die "setup-shell: $rc_real has '$begin' with no matching '$end'; refusing to overwrite. Fix or remove that block, then re-run."
    fi
    if cmp -s "$tmp" "$rc_real"; then
      rm -f "$tmp"
      info "$PROGRAM: shell integration in $rc_real is already current"
      return 0
    fi
    # Undo is restoring this copy. mktemp never reuses a name; cp -p then gives
    # it the rc's mode.
    rc_backup=$(mktemp "$rc_real.agent-guard-backup-$(date +%Y%m%d%H%M%S).XXXXXX" 2>/dev/null) \
      && cp -p "$rc_real" "$rc_backup" \
      || { rm -f "$tmp" ${rc_backup:+"$rc_backup"}; die "setup-shell: failed to back up $rc_real; nothing was changed"; }
  else
    printf '%s\n' "$rc_block" >"$tmp"
  fi
  mv "$tmp" "$rc_real" || { rm -f "$tmp"; die "setup-shell: failed to write $rc_real"; }

  info "$PROGRAM: shell integration written to $rc_real"
  [ -z "$rc_backup" ] \
    || info "$PROGRAM: the previous $rc_real is saved as $rc_backup; to undo, restore that file or delete the agent-guard block"
}

setup_shell_write_bootstrap() {  # $1 = bootstrap path, $2 = file content
  bootstrap_dir=${1%/*}
  # `mv` onto a directory (or a link to one) would move the file inside it.
  [ ! -d "$1" ] || die "setup-shell: $1 is a directory; remove it, then re-run."
  (umask 077; mkdir -p -- "$bootstrap_dir") 2>/dev/null \
    || die "setup-shell: failed to create $bootstrap_dir"
  bootstrap_tmp=$(mktemp "$bootstrap_dir/.shell-init.XXXXXX" 2>/dev/null) \
    || die "setup-shell: failed to create temp file in $bootstrap_dir"
  printf '%s\n' "$2" >"$bootstrap_tmp" \
    && mv "$bootstrap_tmp" "$1" \
    || { rm -f "$bootstrap_tmp"; die "setup-shell: failed to write $1"; }
  info "$PROGRAM: shell resolver written to $1"
}

# The setup skill itself runs through an agent Bash tool, where $SHELL can name
# the bash/zsh snapshot instead of the user's account login shell. Query the
# account database as a second signal: getent covers NSS-backed Linux systems,
# while dscl covers macOS. This lookup is best-effort and never makes setup fail.
setup_shell_account_shell() (
  set -f
  account_user=$(id -un 2>/dev/null) || account_user=
  [ -n "$account_user" ] || return 1

  account_shell=
  if command -v getent >/dev/null 2>&1; then
    account_record=$(getent passwd "$account_user" 2>/dev/null) || account_record=
    if [ -n "$account_record" ]; then
      account_old_ifs=$IFS
      IFS=:
      # getent was queried for exactly one account. Field 7 is its login shell.
      # shellcheck disable=SC2086
      set -- $account_record
      IFS=$account_old_ifs
      [ "$#" -ge 7 ] && account_shell=$7
    fi
  fi

  if [ -z "$account_shell" ] && command -v dscl >/dev/null 2>&1; then
    account_record=$(dscl . -read "/Users/$account_user" UserShell 2>/dev/null) \
      || account_record=
    case "$account_record" in
      UserShell:*) account_shell=${account_record#UserShell:}
        account_shell=${account_shell#"${account_shell%%[![:space:]]*}"} ;;
    esac
  fi

  case "$account_shell" in
    /*) printf '%s\n' "$account_shell" ;;
    *) return 1 ;;
  esac
)

# Prints the command-wrapping choice an earlier setup-shell recorded, for the
# rc files given ($@: the files a bare setup-shell would write). The managed
# block is the record: it sources shell-init-no-wrapping.sh (or, before v3.9,
# carries `shell-init --no-command-wrapping` inline) only for an opt-out. Prints
# `off` when every balanced block found is an opt-out, `on` when any block loads
# wrapping. With no block in those files (setup-shell ran with --rc, or the
# block was removed), an opt-out resolver file with no default one beside it
# still reads as `off`. Everything else is the default, `on`. Writes nothing.
setup_shell_recorded_wrapping() {
  srw_states=
  for srw_rc do
    [ -f "$srw_rc" ] && [ -r "$srw_rc" ] || continue
    srw_states="$srw_states $(awk -v b="$SHELL_INIT_BLOCK_BEGIN" -v e="$SHELL_INIT_BLOCK_END" '
      $0 == b { inb = 1; off = on = 0; next }
      $0 == e && inb { if (off) printf " off"; else if (on) printf " on"; inb = 0; next }
      inb && (index($0, "shell-init-no-wrapping.sh") || index($0, "shell-init --no-command-wrapping")) { off = 1; next }
      inb && index($0, "shell-init") { on = 1 }
    ' "$srw_rc" 2>/dev/null)"
  done
  case "$srw_states " in
    *" on "*) printf '%s\n' on; return 0 ;;
    *" off "*) printf '%s\n' off; return 0 ;;
  esac
  if [ -f "$HOME/.agent-guard/shell-init-no-wrapping.sh" ] \
     && [ ! -e "$HOME/.agent-guard/shell-init.sh" ]; then
    printf '%s\n' off
  else
    printf '%s\n' on
  fi
}

# `setup-shell` — write ~/.agent-guard/shell-init.sh (the validating resolver
# that evals `shell-init`) and a managed rc block that only sources it, so the
# wrappers load in every new shell (hence every Claude Code shell snapshot).
# This is the one manual step a plugin-only install needs: a plugin cannot edit
# your rc, so run this once (by absolute path if agent-guard is not yet on
# $PATH). Idempotent — re-running rewrites the file and replaces the managed
# block in place, including an older inline block.
do_setup_shell() {
  sh_target= rc= wrapping= want_help=0 print_wrapping=0
  # Parse every argument before acting on --help, matching shell-init: a
  # rejected option must fail even when --help precedes it, so no invocation
  # carrying a removed/unknown flag can exit 0.
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --bash) sh_target=bash ;;
      --zsh) sh_target=zsh ;;
      --rc) shift; rc=${1:-}; [ -n "$rc" ] || die "setup-shell: --rc requires a path" ;;
      --no-command-wrapping) wrapping=' --no-command-wrapping' ;;
      --print-command-wrapping) print_wrapping=1 ;;
      -h|--help) want_help=1 ;;
      *) cli_ref_init; die "setup-shell: unknown option: $1 (see: $AG_CLI_REF setup-shell --help)" ;;
    esac
    shift
  done
  if [ "$print_wrapping" -eq 1 ] && [ -n "$wrapping" ]; then
    die "setup-shell: --print-command-wrapping writes nothing and cannot be combined with --no-command-wrapping"
  fi
  if [ "$want_help" -eq 1 ]; then
    {
      printf '%s\n' "Usage: $PROGRAM setup-shell [--bash|--zsh|--rc FILE] [--no-command-wrapping]"
      printf '%s\n' "       $PROGRAM setup-shell [--bash|--zsh|--rc FILE] --print-command-wrapping"
      printf '%s\n' "Adds one line to your shell rc that sources ~/.agent-guard/shell-init.sh,"
      printf '%s\n' "and writes that file (idempotent; an older inline block is replaced)."
      printf '%s\n' "A changed rc is first copied to <rc>.agent-guard-backup-<time>.<random>."
      printf '%s\n' "Restart your shell and any sessions launched from it afterwards to apply."
      printf '%s\n' "If the process or account login shell is fish, setup writes both ~/.bashrc"
      printf '%s\n' "and ~/.zshrc: fish cannot eval the POSIX snippet, and agent shell snapshots"
      printf '%s\n' "run one of those two. Account lookup is best-effort (getent on Linux, dscl"
      printf '%s\n' "on macOS); if it fails, setup falls back to the process SHELL."
      printf '%s\n' "Command wrapping is enabled by default. Use --no-command-wrapping for"
      printf '%s\n' "a persistent opt-out, or AGENT_GUARD_COMMAND_WRAPPING=off at runtime."
      printf '%s\n' "--print-command-wrapping prints on or off: the choice recorded in the rc"
      printf '%s\n' "files this command would write. It writes nothing; update keeps that choice."
    } >&2
    return 0
  fi

  # Pick the rc file: explicit --rc wins, else derive from the chosen/detected
  # shell. Fish in either the process environment or account login record is the
  # one case with no single answer. The setup skill runs inside an agent Bash
  # tool, whose $SHELL may describe its bash/zsh snapshot rather than the account
  # login shell, so relying on that variable alone misses real fish users.
  # `shell-init` emits POSIX shell code that fish cannot eval, so there is no fish
  # rc to install into, and Claude Code builds its `!`/Bash snapshot from bash or
  # zsh without telling us which. Install into both so the wrapping loads either
  # way. Explicit --bash / --zsh / --rc always wins. If lookup fails, retain the
  # old process-SHELL behavior; an unknown process and account shell falls back
  # to zsh rather than widening the write set.
  if [ -z "$rc" ]; then
    if [ -z "$sh_target" ]; then
      process_shell=${SHELL:-}
      account_shell=$(setup_shell_account_shell) || account_shell=
      process_kind= account_kind=
      case "${process_shell##*/}" in
        bash) process_kind=bash ;;
        zsh) process_kind=zsh ;;
        fish) process_kind=fish ;;
      esac
      case "${account_shell##*/}" in
        bash) account_kind=bash ;;
        zsh) account_kind=zsh ;;
        fish) account_kind=fish ;;
      esac
      case "$process_kind:$account_kind" in
        fish:*|*:fish) sh_target=fish ;;
        bash:*|zsh:*) sh_target=$process_kind ;;
        *:bash|*:zsh) sh_target=$account_kind ;;
        *) sh_target=zsh ;;
      esac
    fi
    case "$sh_target" in bash) rc=$HOME/.bashrc ;; fish) rc= ;; *) rc=$HOME/.zshrc ;; esac
  fi

  # Read the record from exactly the rc files the write below would replace.
  if [ "$print_wrapping" -eq 1 ]; then
    [ -n "${HOME:-}" ] || die "setup-shell: HOME is not set"
    if [ "$sh_target" = fish ]; then
      setup_shell_recorded_wrapping "$HOME/.bashrc" "$HOME/.zshrc"
    else
      setup_shell_recorded_wrapping "$rc"
    fi
    return 0
  fi

  # Bootstrap through the same validated resolver as a loaded shell. A healthy
  # current wins; only an unavailable current permits complete-cache recovery.
  stable=$(sh_squote "$STABLE_BIN")
  cache_base=$(sh_squote "$PLUGIN_CACHE_BASE")
  resolver=$(sh_squote "$(shell_init_resolver)")
  line="eval \"\$(
_agbin=$stable
_agbase=$cache_base
__agentguard_bin=\$_agbin
__agentguard_plugin_base=\$_agbase
eval $resolver
_agi=
_agresolved=\$(__agentguard_exe) || _agresolved=
if [ -n \"\$_agresolved\" ]; then
  _agi=\$(\"\$_agresolved\" shell-init${wrapping} 2>/dev/null) || _agi=
fi
if [ -z \"\$_agi\" ]; then
  _agfallback=\$(__agentguard_path_bin) || _agfallback=
  if [ -n \"\$_agfallback\" ] && [ \"\$_agfallback\" != \"\$_agresolved\" ]; then
    _agi=\$(\"\$_agfallback\" shell-init${wrapping} 2>/dev/null) || _agi=
  fi
fi
[ -n \"\$_agi\" ] && printf '%s\\n' \"\$_agi\"
)\""
  path_line=
  if [ -n "$PLUGIN_CACHE_BASE" ]; then
    stable_dir=$(sh_squote "$PLUGIN_CACHE_BASE/current/bin")
    path_line="case :\$PATH: in *:$stable_dir:*) ;; *) PATH=$stable_dir\${PATH:+:\$PATH} ;; esac; export PATH"
  fi
  [ -n "${HOME:-}" ] || die "setup-shell: HOME is not set"
  # One file per wrapping choice, so an opt-out rc and a default rc on the same
  # account do not overwrite each other's resolver.
  bootstrap_rel=.agent-guard/shell-init${wrapping:+-no-wrapping}.sh
  bootstrap=$HOME/$bootstrap_rel
  # Clear an inherited marker first: shell-init re-exports it only when it
  # loads, so a missing binary must not look protected to SessionStart.
  setup_shell_write_bootstrap "$bootstrap" "$SHELL_INIT_BOOTSTRAP_STAMP
unset AGENT_GUARD_SHELL_INIT_VERSION
${path_line:+$path_line
}$line"
  # `~` keeps the rc line free of quoting; `[ ! -r ] ||` (not `[ -r ] &&`) ends
  # with status 0 when the file is missing, so a `set -e` caller sourcing the rc
  # survives and the first prompt's $? stays 0.
  line="[ ! -r ~/$bootstrap_rel ] || . ~/$bootstrap_rel"

  if [ "$sh_target" = fish ]; then
    setup_shell_write_rc "$HOME/.bashrc" "$line"
    setup_shell_write_rc "$HOME/.zshrc" "$line"
    fish_exec=$STABLE_BIN
    [ -x "$fish_exec" ] || fish_exec=$SELF_BIN
    info "$PROGRAM: fish shell detected. The integration is POSIX shell code, so it cannot load in fish itself: no automatic agx and no nudge at your fish prompt."
    info "$PROGRAM: agent shell snapshots run bash or zsh, which do read the files above, so command wrapping still applies to agent-run commands."
    info "$PROGRAM: a plugin-only install may not put agent-guard on fish's PATH; use the PATH-safe agx function in docs/operations.md (fish), or this executable with 'exec -- <cmd>':"
    info "$PROGRAM: fish executable: $fish_exec"
  else
    setup_shell_write_rc "$rc" "$line"
  fi
  info "$PROGRAM: restart your shell and any sessions launched from it to apply"
}

# `setup --install` reruns setup-shell, keeping the recorded wrapping choice,
# for ~/.zshrc or ~/.bashrc when its managed block is the inline form or the
# file the block sources is missing or older. An rc without a managed block is
# left alone: adding one turns on command wrapping, which only setup-shell does.
setup_shell_migrate() {
  [ -n "${HOME:-}" ] || return 0
  sm_status=0
  for sm_sh in zsh bash; do
    sm_rc=$HOME/.${sm_sh}rc
    shell_init_rc_has_block "$sm_rc" || continue
    sm_flag= sm_init=$HOME/.agent-guard/shell-init.sh
    if [ "$(setup_shell_recorded_wrapping "$sm_rc")" = off ]; then
      sm_flag=--no-command-wrapping sm_init=$HOME/.agent-guard/shell-init-no-wrapping.sh
    fi
    if ! shell_init_rc_inline_block "$sm_rc" >/dev/null \
       && [ -f "$sm_init" ] && [ -r "$sm_init" ] && shell_init_bootstrap_current "$sm_init"; then
      continue
    fi
    # A subshell: setup-shell's fatal errors end only this rc's update.
    (do_setup_shell --rc "$sm_rc" ${sm_flag:+"$sm_flag"}) || sm_status=1
  done
  return "$sm_status"
}

AG_LIB_VERSION=3.22.7
