#!/bin/sh
# Direct contract for the words the commit/push gate reads as git: an
# argument of a command it does not know whose run-time value it cannot
# resolve, or that resolves to git; the zsh word =git; a git-commit or
# git-push file called directly; a quoted command word with an expanded
# directory and a literal file name; and the options of git itself.
#
# check_git_command is called as the hook calls it, from the CLI's own
# bodies, with the two things that follow its reading stubbed: the
# infrastructure-failure policy (a command whose git it cannot resolve
# reaches it in both policies, which differ only after that point) and the
# staged scan (a command it reads as a git commit or push reaches it). The
# rows are tests/fixtures/gate-git-words.json, which the hook suite
# tests/gate-git-words.sh reads for its representative rows, and each is
# judged as one of:
#   flag          blocked: it disables hooks or signing
#   split         blocked: an unquoted git -C value may split into the subcommand
#   unknown       it reaches the infrastructure-failure policy
#   unknown-scan  as unknown, and the scan of the other groups still runs
#   scan          read as a git commit or push: the staged scan runs
#   plain         no block, no warning (the scan may run)
# The redirection shapes below are the exception: each is run in bash and zsh
# against a repository whose hook refuses, and only a shape a shell here runs
# past the hook must be a flag.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
SOURCE=${AGENT_GUARD_UNIT_SOURCE:-"$ROOT/plugins/agent-guard/bin/agent-guard"}
ROWS=$ROOT/tests/fixtures/gate-git-words.json
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-unit-gate-words.XXXXXX") || exit 1
trap 'rm -rf "$CASE"' 0 HUP INT TERM
command -v jq >/dev/null 2>&1 || { echo 'ok - skipped, no jq'; exit 0; }
command -v git >/dev/null 2>&1 || { echo 'ok - skipped, no git'; exit 0; }
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
# A row that needs one sets it. The hook reads these for a default-value word.
unset TOOL AGX AGY R

# Every function of the gate module, and the others it calls; the globals the
# CLI prepares for them are the CLI's own assignments.
GATE_FUNCS=$(awk '/^[a-z_0-9]+\(\) [({]/ { sub(/\(.*/, ""); print }' "$(dirname -- "$SOURCE")/lib/git-gate.sh")
mkdir "$CASE/f" "$CASE/v"
# shellcheck disable=SC2086
sh "$ROOT/tests/helpers/extract-functions.sh" "$SOURCE" "$CASE/f" $GATE_FUNCS \
  bash_command_sources_script bash_reads_as_written default_word_mark default_words_as_names \
  exception_workdir file_stat git_command_records git_command_records_to heredoc_body_rewrite \
  heredoc_file_is_document heredoc_reused_as_body_file home_is_plain_path info is_shell_command_separator \
  message_command_has_glob message_value_records path_entries_absolute producer_signal_mark \
  shell_quoting_unmodelled text_pipe || exit 1
sh "$ROOT/tests/helpers/extract-assignments.sh" "$SOURCE" "$CASE/v" PROGRAM SCAN_STATUS_UNAVAILABLE \
  GIT_SCAN_STATUS_NO_REPOSITORY DEFAULT_WORD_MARK HEREDOC_WRITER_MARK AWK_RECORD_SEPARATOR AWK_PLAIN_WORD \
  AWK_INERT_COMMAND EXCEPTION_WORKDIR_JQ SHELL_SET_VARIABLES_ERE SHELL_STARTUP_VARIABLES_ERE \
  SHELL_BUILTIN_NAMES_ERE INERT_SEGMENT_COMMANDS_ERE PRODUCER_SIGNAL_FILE GREP_TEXT_FILE || exit 1
for part in "$CASE"/v/*.sh "$CASE"/f/*.sh; do . "$part"; done
handle_hook_infrastructure_failure() { printf 'STUB-INFRA\n' >&2; }
scan_git_command_group() { printf 'STUB-SCAN\n' >&2; return 0; }
block_on_scan_status() { return 0; }

pass=0 fail=0 n=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; }

# verdict ENV COMMAND sets got to the verdict of the gate for COMMAND, in the
# environment NAME=value (or - for none).
verdict() {
  verdict_out=$(
    (
      [ "$1" = - ] || export "$1"
      check_git_command "$2" "$PWD"
    ) 2>&1
    printf 'status %s\n' "$?"
  )
  case $verdict_out in
    *'disables hooks/signing'*'status 2') got=flag ;;
    *'unquoted git -C value'*'status 2') got=split ;;
    *'not found'*|*'unbound variable'*|*'syntax error'*) got="broken: $verdict_out" ;;
    *STUB-INFRA*STUB-SCAN*'status 0') got=unknown-scan ;;
    *STUB-INFRA*'status 0') got=unknown ;;
    *STUB-SCAN*'status 0') got=scan ;;
    'status 0') got=plain ;;
    *) got="status: $verdict_out" ;;
  esac
}

# row KIND ENV COMMAND
row() {
  n=$((n + 1))
  verdict "$2" "$3"
  case "$1:$got" in
    flag:flag|split:split|unknown:unknown|unknown:unknown-scan|unknown-scan:unknown-scan|scan:scan|plain:plain|plain:scan)
      ok "$1, $2: $3"
      ;;
    *) bad "$1, $2, got $got: $3" ;;
  esac
}

jq -r '.[] | @sh "row \(.kind) \(.env // "-") \(.cmd)"' "$ROWS" >"$CASE/rows.sh" || exit 1
. "$CASE/rows.sh"

# A redirection is no word of git, wherever it stands: the shell takes it off
# before git runs, and the words behind it are still git's. Ground truth with
# the git at hand: in RTRUTH a pre-commit hook notes that it ran and refuses,
# and in RSIGN signing runs a program that fails. Each shape that bash or zsh
# runs past them must be a flag. The controls without the flag show that git
# ran the commit behind the redirection and the hook or signing stopped it; a
# shape that no shell here runs is skipped.
nl='
'
RTRUTH=$CASE/rtruth
RSIGN=$CASE/rsign
mkdir "$RTRUTH" "$RSIGN" || exit 1
for redir_repo in "$RTRUTH" "$RSIGN"; do
  (cd "$redir_repo" && git init -q && git config user.email t@e && git config user.name t \
    && git config commit.gpgsign false && git commit -q --allow-empty -m init) || bad "sandbox $redir_repo"
done
printf '#!/bin/sh\n: >.git/hook-ran\nexit 1\n' >"$RTRUTH/.git/hooks/pre-commit" \
  && chmod +x "$RTRUTH/.git/hooks/pre-commit" || bad "hook of $RTRUTH"
(cd "$RSIGN" && git config commit.gpgsign true && git config gpg.program false) || bad "signing of $RSIGN"
redir_shells=
command -v bash >/dev/null 2>&1 && redir_shells=bash
# -f: the caller's zsh startup files may change PATH.
command -v zsh >/dev/null 2>&1 && redir_shells="$redir_shells zsh"
LOG=$CASE/redir-log
export LOG
# Succeeds when shell $1 running command $3 in repository $2 makes a commit.
redir_commits() {
  redir_before=$(cd "$2" && git rev-parse HEAD)
  rm -f "$2/.git/hook-ran"
  if [ "$1" = zsh ]; then
    (cd "$2" && zsh -f -c "$3") >/dev/null 2>&1 </dev/null
  else
    (cd "$2" && "$1" -c "$3") >/dev/null 2>&1 </dev/null
  fi
  redir_after=$(cd "$2" && git rev-parse HEAD)
  (cd "$2" && git config --unset core.hooksPath) >/dev/null 2>&1
  [ "$redir_after" != "$redir_before" ]
}
# $1 repository, $2 the command with the flag, $3 without it, $4 the command
# the gate gets: a flag when a shell here commits with $2 and not with $3.
redir_truth() {
  redir_ran=0
  for redir_sh in $redir_shells; do
    if redir_commits "$redir_sh" "$1" "$3"; then
      bad "control: $redir_sh commits past the hook or signing without the flag: $3"
      continue
    fi
    # Git ran no commit behind the redirection in this shell.
    [ "$1" = "$RSIGN" ] || [ -f "$RTRUTH/.git/hook-ran" ] || continue
    redir_commits "$redir_sh" "$1" "$2" && redir_ran=1
  done
  if [ "$redir_ran" -eq 1 ]; then
    row flag - "$4"
  else
    ok "skipped, no shell here commits past the hook with: $2"
  fi
}
# The plainest form must run in every shell, or the rows prove nothing.
if redir_commits bash "$RTRUTH" 'git commit --allow-empty -q -m x 2>&1 -n'; then
  ok "control: bash commits past the hook with -n behind 2>&1"
else
  bad "control: bash commits past the hook with -n behind 2>&1"
fi
for redir_form in '2>&1' '>&2' '1>&2-' '2<&-' '<&0' '&>/dev/null' '&>>log' '&>$LOG' '>|out' '2>| out' \
  '{fd}>out' '{fd}>&2' '> out' '2>>log' '<<<text' '<<< text' '<>f' '<<E' '<< E'; do
  case "$redir_form" in
    '<<<'*) redir_tail= ;;
    '<<'*) redir_tail="${nl}body${nl}E" ;;
    *) redir_tail= ;;
  esac
  redir_truth "$RTRUTH" "git commit --allow-empty -q -m x $redir_form -n$redir_tail" \
    "git commit --allow-empty -q -m x $redir_form$redir_tail" "git commit -m x $redir_form -n$redir_tail"
  redir_truth "$RSIGN" "git commit --allow-empty -q -m x $redir_form --no-gpg$redir_tail" \
    "git commit --allow-empty -q -m x $redir_form$redir_tail" "git commit -m x $redir_form --no-gpg$redir_tail"
  redir_truth "$RTRUTH" "git -c $redir_form core.hooksPath=/dev/null commit --allow-empty -q -m x$redir_tail" \
    "git -c $redir_form user.name=t commit --allow-empty -q -m x$redir_tail" \
    "git -c $redir_form core.hooksPath=/dev/null commit -m x$redir_tail"
  redir_truth "$RTRUTH" "git $redir_form commit --allow-empty -q -m x --no-verify$redir_tail" \
    "git $redir_form commit --allow-empty -q -m x$redir_tail" "git $redir_form commit -m x -n$redir_tail"
  redir_truth "$RTRUTH" "git config $redir_form core.hooksPath /dev/null && git commit --allow-empty -q -m x$redir_tail" \
    "git config $redir_form user.name t && git commit --allow-empty -q -m x$redir_tail" \
    "git config $redir_form core.hooksPath /dev/null && git commit -m x$redir_tail"
  # The staged scan follows a commit behind the redirection.
  row scan - "git $redir_form commit -m x$redir_tail"
done
redir_truth "$RTRUTH" 'git commit --allow-empty -q -m{x,y} -n' 'git commit --allow-empty -q -m{x,y}' \
  'git commit -m{x,y} -n'
redir_truth "$RTRUTH" 'git config core.hooksPath>out /dev/null && git commit --allow-empty -q -m x' \
  'git config user.name>out t && git commit --allow-empty -q -m x' \
  'git config core.hooksPath>out /dev/null && git commit -m x'
for redir_form in '2>&1' '&>/dev/null' '>|out' '{fd}>out'; do
  row flag - "git push $redir_form --no-veri"
  row flag - "git $redir_form -c core.hooksPath=/dev/null push"
done
# Behind a -C value only run time knows, git's own options still follow.
R=$RTRUTH
export R
for redir_form in '2>&1' '&>/dev/null' '>|out' '{fd}>out' '> out' '<<< text' "<< E" '<&0'; do
  case "$redir_form" in
    '<< E') redir_tail="${nl}body${nl}E" ;;
    *) redir_tail= ;;
  esac
  redir_truth "$RTRUTH" "git -C \$R $redir_form -c core.hooksPath=/dev/null commit --allow-empty -q -m x$redir_tail" \
    "git -C \$R $redir_form -c user.name=t commit --allow-empty -q -m x$redir_tail" \
    "git -C \$R $redir_form -c core.hooksPath=/dev/null commit -m x$redir_tail"
  redir_truth "$RTRUTH" "git -C \$R -c $redir_form core.hooksPath=/dev/null commit --allow-empty -q -m x$redir_tail" \
    "git -C \$R -c $redir_form user.name=t commit --allow-empty -q -m x$redir_tail" \
    "git -C \$R -c $redir_form core.hooksPath=/dev/null commit -m x$redir_tail"
done
unset R

# The controls: a copy of one body with one comparison turned around reads a
# row differently, so the rows above see what they are for.
# broken FUNCTION TEXT REPLACEMENT KIND ENV COMMAND: in a copy of FUNCTION
# whose TEXT, which it holds once, is REPLACEMENT, the row is not KIND.
broken() {
  broken_body=$(cat "$CASE/f/$1.sh")
  case $broken_body in *"$2"*) ;; *) bad "control: $1 does not hold: $2"; return ;; esac
  case ${broken_body#*"$2"} in *"$2"*) bad "control: $1 holds twice: $2"; return ;; esac
  printf '%s\n' "${broken_body%%"$2"*}$3${broken_body#*"$2"}" >"$CASE/broken.sh"
  verdict "$5" "$6"
  [ "$got" = "$4" ] || { bad "control: the row is not $4 before the change, got $got: $6"; return; }
  got=$(. "$CASE/broken.sh" && verdict "$5" "$6" && printf '%s' "$got")
  if [ "$got" != "$4" ]; then
    ok "control: $1 with '$3' no longer reads as $4: $6"
  else
    bad "control: $1 with '$3' still reads as $4: $6"
  fi
}
broken git_skip_flag '      n) return 0 ;;' '      n) return 1 ;;' flag - 'git -C /tmp log -n 3; git commit -n -m x'
broken git_gate_name_may_be_git '$1) return 0 ;;' '$1) return 1 ;;' flag - 'tool g?t push --no-verify'
broken git_config_skips_hooks '[Cc][Oo][Rr][Ee].[Hh][Oo][Oo][Kk][Ss][Pp][Aa][Tt][Hh]) return 0 ;;' \
  '[Cc][Oo][Rr][Ee].[Hh][Oo][Oo][Kk][Ss][Pp][Aa][Tt][Hh]) return 1 ;;' flag - 'git -c core.hooksPath=/dev/null commit -m x'

printf '%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
