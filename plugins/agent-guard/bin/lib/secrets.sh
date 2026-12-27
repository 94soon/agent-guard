# shellcheck shell=sh
# shellcheck disable=SC2034,SC2154 # variables shared with bin/agent-guard
# A code module of bin/agent-guard, which sources it before dispatch: finding
# secrets. The program `agent-guard-hook secrets` does the search
# (native/hook-core/src/secrets), and the functions here hand it the text and
# turn its answer into a scan status. The last line names its release.

# The platforms that a release has the program for, as `uname -sm` names them.
SECRETS_PLATFORMS='Darwin-arm64 Darwin-x86_64 Linux-x86_64 Linux-aarch64 Linux-armv7l Linux-armv6l Linux-i686'
SECRETS_PROGRAM=

# Sets SECRETS_PROGRAM to the program for this platform. Fails without one.
secrets_ready() {
  [ -z "$SECRETS_PROGRAM" ] || return 0
  secrets_platform_init
  [ -f "$ROOT_DIR/libexec/agent-guard-hook-$secrets_platform" ] \
    && [ -x "$ROOT_DIR/libexec/agent-guard-hook-$secrets_platform" ] || return 1
  SECRETS_PROGRAM=$ROOT_DIR/libexec/agent-guard-hook-$secrets_platform
}

secrets_platform_init() {
  [ -n "$AG_PLATFORM" ] || AG_PLATFORM=$(uname -sm 2>/dev/null) || AG_PLATFORM=
  secrets_platform=${AG_PLATFORM%% *}-${AG_PLATFORM#* }
  # Messages repeat the name, some of them in hand-built JSON.
  case $secrets_platform in *[!A-Za-z0-9_.-]*) secrets_platform=unknown ;; esac
}

# Says what to do about a missing program.
secrets_missing_message() {
  secrets_platform_init
  case " $SECRETS_PLATFORMS " in
    *" $secrets_platform "*)
      printf 'Nothing can look for secrets without the agent-guard program for %s: install agent-guard again' "$secrets_platform" ;;
    *)
      printf 'No release has the agent-guard program for %s, and nothing can look for secrets without it: build it from source as %s/blob/main/docs/installation.md describes' "$secrets_platform" "$AG_REPO_URL" ;;
  esac
}

# Ends the command with status $1 when nothing can look for secrets.
need_secrets_program() {
  secrets_ready || die_with_status "${1:-2}" "$(secrets_missing_message)"
}

# Runs the program's command "$@" with the user's gitleaks configuration.
secrets_run() {
  [ -z "$GITLEAKS_CONFIG" ] || set -- --config "$GITLEAKS_CONFIG" "$@"
  "$SECRETS_PROGRAM" secrets "$@"
}

# Searches file $3 for secrets, as the place $2 (input, prompt, output or
# repository) asks for it, and names the file $1 in messages.
secrets_find() {
  [ "$HOOK_SCANNER_UNAVAILABLE" = 0 ] || return "$SCAN_STATUS_UNAVAILABLE"
  secrets_ready || {
    info "$PROGRAM: $(secrets_missing_message)"
    return "$SCAN_STATUS_UNAVAILABLE"
  }
  sf_label=$1 sf_file=$3 sf_report= sf_check=secret
  [ "$2" != output ] || sf_check=output
  set -- find "$2"
  # Without the two files the search goes on, and no exception applies.
  if [ -n "$AG_SECRET_EXCEPTIONS" ] && mktemp_files sf_exceptions sf_report \
      && printf '%s' "$AG_SECRET_EXCEPTIONS" >"$sf_exceptions"; then
    set -- --exceptions "$sf_exceptions" --report "$sf_report" "$@"
  fi
  sf_found=$(secrets_find_once "$@" 2>&1)
  sf_status=$?
  # A process that a signal ended gave no answer, so it gets a second chance.
  if [ "$sf_status" -gt 128 ]; then
    sf_found=$(secrets_find_once "$@" 2>&1)
    sf_status=$?
  fi
  if [ -s "$sf_report" ] && ! secrets_exceptions_note "$sf_check" "$sf_report" "$sf_status"; then
    sf_status=1 sf_found='a personal exception applies, but its use could not be recorded'
  fi
  secrets_status "$sf_label" "$sf_status" "$sf_found"
}

# A subshell opens the file, because bash gives a failed redirection the status
# of a finding.
secrets_find_once() (
  { command exec <"$sf_file"; } 2>/dev/null || exit 2
  secrets_run "$@"
)

# Turns the program's status $2 and output $3 for the text $1 into a scan
# status, and tells about anything but a clean text.
secrets_status() {
  case "$2:$3" in
    0:clean) return 0 ;;
    1:*)
      # Scans of changed files run in subshells; post_tool_late reads this empty
      # file when the time limit comes before they return.
      [ "${POST_TOOL_FILES:-}" != pending ] || [ -z "${AGENT_GUARD_RUNDIR:-}" ] \
        || { true >"$AGENT_GUARD_RUNDIR/.files-found"; } 2>/dev/null
      info "$PROGRAM: secret-like value detected in $1"
      ss_result=1
      ;;
    *)
      info "$PROGRAM: could not look for secrets in $1"
      ss_result=2
      ;;
  esac
  [ -z "$3" ] || printf '%s\n' "$3" | sed 's/^/  /' >&2
  return "$ss_result"
}

# Records the personal exceptions of check $1 that the program's report $2
# names. $3 is the status of the search: an exception lets something through
# only when nothing else was found. Fails when its use could not be recorded.
secrets_exceptions_note() {
  sen_unusable=$(jq -c .unusable "$2") && sen_used=$(jq -c .used "$2") || return 1
  [ "$sen_unusable" = '[]' ] || personal_exception_unusable "$1" "$sen_unusable"
  [ "$3" -ne 0 ] || [ "$sen_used" = '[]' ] || personal_exception_audit "$1" "$sen_used" allow
}

# Sets scan_input_path to a new file in the private run directory, which must
# be this user's directory and no link.
scan_input_claim() {
  scan_input_path=
  [ -n "${AGENT_GUARD_RUNDIR:-}" ] && [ -d "$AGENT_GUARD_RUNDIR" ] \
    && [ ! -L "$AGENT_GUARD_RUNDIR" ] && [ -O "$AGENT_GUARD_RUNDIR" ] || return 1
  if rundir_temp_file >/dev/null; then
    scan_input_path=$rt_file
  else
    scan_input_path=$(mktemp "$AGENT_GUARD_RUNDIR/agent-guard.XXXXXX" 2>/dev/null) \
      || scan_input_path=
  fi
  [ -n "$scan_input_path" ]
}

# Searches the output of a command. $1 = label and $2 = place, as for
# secrets_find; the rest is the command. Its output goes through a file: a
# writer that dies before it writes would leave the reader of a pipe an empty
# text, which is clean. The output of a command that failed is incomplete, so
# that is an error and never the search of a part.
scan_command_output() {
  sco_label=$1 sco_place=$2
  shift 2
  if ! scan_input_claim; then
    [ "$HOOK_SCANNER_UNAVAILABLE" = 0 ] || return "$SCAN_STATUS_UNAVAILABLE"
    info "$PROGRAM: no private file to scan $sco_label from"
    return 2
  fi
  sco_file=$scan_input_path
  ( "$@" ) >|"$sco_file"
  sco_status=$?
  if [ "$sco_status" -gt 128 ]; then
    ( "$@" ) >|"$sco_file"
    sco_status=$?
  fi
  if [ "$sco_status" -eq 0 ]; then
    secrets_find "$sco_label" "$sco_place" "$sco_file"
    sco_status=$?
  else
    sco_status=2
  fi
  # Not ":": a failed redirection of that special builtin ends the shell
  # before the status is returned.
  { true >|"$sco_file"; } 2>/dev/null
  return "$sco_status"
}

# Searches text $2. $1 = label, $3 = place, input when it is missing.
scan_text_direct() {
  [ -n "$2" ] || return 0
  scan_command_output "$1" "${3:-input}" printf '%s\n' "$2"
}

# Searches the content $3 that a tool wants to write to file $2, without the
# checksums of a lockfile. The path decides whether it is one, so the same
# text in another file is still searched.
scan_file_text_direct() {
  [ -n "$3" ] || return 0
  [ -n "$2" ] || { scan_text_direct "$1" "$3"; return; }
  sft_source=$(mktemp_file) || die "failed to create temp file"
  printf '%s\n' "$3" >"$sft_source"
  scan_command_output "$1" input filter_lockfile_hashes "$2" "$sft_source"
  sft_status=$?
  rm -f "$sft_source"
  return "$sft_status"
}

AG_LIB_VERSION=3.22.7
