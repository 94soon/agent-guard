#!/usr/bin/env sh
# agent-guard hook launcher, interface v1 (frozen).
#
#   sh <root>/hooks/launch.sh <host> <hook-subcommand> <host-selected-root>
#
# Every plugin hook manifest command delegates here. That command may run a
# launcher from an older or newer sibling version directory, so this
# interface never changes: exactly three arguments, <host> is claude or codex,
# <hook-subcommand> matches hook-[a-z-]*. Anything else gets the
# infrastructure-failure policy below and nothing is executed.
#
# Invariants (the manifest resolver's, moved here unchanged):
# - A complete host-selected root is authoritative: its bin/agent-guard is
#   executable, its three policy files are readable, and the VERSION embedded
#   in the binary equals the directory name when that name is semver. The
#   binary checks its own bin/lib and reports a file it cannot use in the
#   host's response, which this launcher cannot shape.
# - Only when that root no longer exists (a plugin update deleted it
#   mid-session) is `current` used, if it names a complete semver version,
#   else the highest complete semver sibling. Such a root is complete only
#   when every file of bin/lib that its binary names on the line after
#   VERSION (AG_LIB_FILES) is a readable regular file in a plain bin/lib
#   directory whose last line sets AG_LIB_VERSION to the binary's VERSION.
# - A root that exists but is incomplete is never replaced by a sibling: an
#   interrupted update can leave a higher directory holding only the binary.
# - The hooks whose event carries text to or from the agent (hook-pre-tool,
#   hook-user-prompt, hook-post-tool, hook-post-tool-failure) block when the
#   check cannot run and AGENT_GUARD_INFRA_FAILURE_MODE is unset; the other
#   hooks continue. open and closed apply to every hook, and any other value
#   is read as unset.
# - With no binary, a block exits 2 with the reason every time; continuing
#   warns once per host, session and mode and exits 0. The session comes from
#   AGENT_GUARD_SESSION_ID, else the payload's session_id (jq, or a
#   compact-JSON parse without jq), else the parent PID. A marker that cannot
#   be written still warns. The output of a tool that already ran cannot be
#   withheld here: only the binary knows the shape each tool's output takes.
# - hook-user-prompt and hook-post-tool end by themselves before the host's
#   time limit: a prompt is blocked, and a tool output is masked whole by the
#   binary, which this shell signals (USR1) or, when it has not read the
#   output yet, runs again with `late` as a second argument.
# - A native core that was started and gives no answer (it runs past core_wait,
#   dies by a signal or ends with any status but its own) is a check that
#   failed: the call blocks, and a tool output is masked whole (`failed` as the
#   second argument). The binary does not check the call again.
# - The binary runs with AGENT_GUARD_HOOK_HOST pinned and stdin untouched. For
#   a hook that continues it replaces this shell (exec). For a hook that
#   blocks, this shell stays as its parent: 0 and 2 pass through, any other
#   status is a check that did not finish and becomes exit 2 with the reason,
#   and a TERM, INT or HUP sent to this shell is passed on to the binary.
#
# The whole body is one brace group, so the shell parses the entire file
# before running any of it: a truncated or half-replaced launcher fails as a
# syntax error instead of running a prefix of the policy.
{
# AGENT_GUARD_HOOK_TIMING=on appends one tab-separated record to a
# hook-timing day file in the agent-guard state directory for each call of a hook
# that blocks when its check cannot run (this shell stays to see it end); a
# hook handed over with exec is not timed. The record is format 2: end time
# in Unix seconds, host, hook subcommand, the path that ran (shell, native, or
# none when no binary ran), the exit status the host sees, wall milliseconds
# from the policy decision below, and the tool name. Format 1 had no tool
# name. This shell reads the input only for the native core (see
# AGENT_GUARD_NATIVE_HOOKS below), so the tool is named only for a call whose
# input it saved for that core, and is - for every other call.
# With AGENT_GUARD_NATIVE_HOOKS=ab every record is format 3, which adds two
# fields: the arm (n when the core ran, s when the call was picked to skip
# it, - when no arm was picked) and the core's answer from the first 128 bytes
# of its trace: the first line that is not helper (the core's word, allow,
# notice, rewrite, block, withhold, or defer and a reason code, then core- and
# the short commit it was built from), after "helper " when helper lines
# came before it (the gitleaks helper ran), keeping only a-z, 0-9, space and
# -. The reason is -
# when the core did not run (arm s), wrote nothing, or
# AGENT_GUARD_NATIVE_TRACE was already set.
# Nothing else from the payload, and nothing from the command line or the
# plugin root, is written.
# Records go to one file per UTC day, hook-timing-YYYY-MM-DD.log, whose first
# line is W, the time the file started, and the time since which no record
# has been removed (see timing_start). A day takes at most 16 MiB; past that
# it ends with one X line and the time. A background writer appends the
# record, so the exit never waits for it; writing is best effort and never
# changes the exit status. Any other value turns it off.
now_ms() {
  n=$(date +%s%N 2>/dev/null) || n=
  case "$n" in
    ""|*[!0-9]*) ;;
    *) [ "${#n}" -lt 16 ] || { printf '%s\n' "${n%??????}"; return 0; } ;;
  esac
  perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000' 2>/dev/null
}
timing=0
t0=
ti=
narm=
ntf=
nti=
case "${AGENT_GUARD_HOOK_TIMING:-}" in
  on) timing=1 ;;
esac
# timing_log PATH STATUS. The directory checks are the ones the CLI applies to
# its caches: absolute, no control character, reached without a symlink, and
# a 0700 directory the current user owns.
timing_log() {
  # This shell also reads from the pipe, so writing to it never ends it.
  [ -z "$compared" ] || echo "$2" >&8
  [ "$timing" -eq 1 ] || return 0
  # Nothing here runs a command: a slow clock or a stalled state directory
  # cannot hold up a verdict already made. The writer takes the end sample as
  # its first step, so the duration includes its own start (about a fork).
  timing_write "$1" "$2" </dev/null >/dev/null 2>&1 &
}
timing_write() {
  t1=$(now_ms)
  tp=$1
  ts=$2
  tt=
  [ -z "$ti" ] || tt=$(timing_tool)
  [ -n "$tt" ] || tt=-
  tq=
  [ -z "$nti" ] || tq=$(timing_reason)
  [ -n "$tq" ] || tq=-
  # Both samples come from the real-time clock (sh has no monotonic one); a
  # clock stepped back during the call leaves the duration unknown.
  tw=-
  case "$t0:$t1" in
    :*|*:|*[!0-9:]*) ;;
    *) [ "$t1" -lt "$t0" ] || tw=$((t1 - t0)) ;;
  esac
  case "$t1" in
    ""|*[!0-9]*) te=$(date +%s 2>/dev/null) ;;
    *) te=${t1%???} ;;
  esac
  case "$te" in
    ""|*[!0-9]*) return 0 ;;
  esac
  # The CLI's plain_absolute_path, before anything is created: absolute, no
  # control character, no empty, . or .. component, and no symlink on the way.
  tg=${XDG_STATE_HOME:-${HOME:-}/.local/state}/agent-guard
  plain_path "$tg" || return 0
  [ -d "$tg" ] || (umask 077; mkdir -p "$tg") 2>/dev/null || return 0
  # Check and write from inside the directory, so the writes stay in the
  # directory that passed the checks even if an ancestor is renamed after.
  (
    enter_private "$tg" || exit 0
    # One writer at a time: the lock covers the file checks, the retention and
    # the append. A writer waits about three seconds for it, then drops its
    # record. A lock older than a minute was left by a killed writer. Earlier
    # versions made a directory of the same name; it holds this lock too.
    tn=0
    until timing_take hook-timing.lock; do
      tn=$((tn + 1))
      if [ "$tn" -ge 60 ]; then
        # Breaking takes a second lock and looks at the age again inside it,
        # so two writers that both saw a stale lock cannot remove a new one.
        # A breaker killed while it held the second lock left it behind.
        if [ -n "$(find hook-timing.break -prune -mmin +1 2>/dev/null)" ]; then
          rmdir hook-timing.break || rm -f hook-timing.break
        fi
        timing_take hook-timing.break || exit 0
        if [ -n "$(find hook-timing.lock -prune -mmin +1 2>/dev/null)" ]; then
          rmdir hook-timing.lock || rm -f hook-timing.lock
        fi
        rm -f hook-timing.break
        timing_take hook-timing.lock && break
        exit 0
      fi
      sleep 0.05 || sleep 1
    done
    trap 'rm -f hook-timing.lock' EXIT
    umask 077
    timing_day $((te / 86400))
    tf=hook-timing-$tdate.log
    if [ ! -e "$tf" ] && [ ! -L "$tf" ]; then
      timing_start "$tf" || exit 0
    fi
    timing_file_ok "$tf" || exit 0
    # A record is under 300 bytes (the host, hook, tool and reason are
    # bounded), so the day stays within 16 MiB with its X line.
    if [ "$tz" -lt 16776192 ] && [ -n "$narm" ]; then
      printf '3\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$te" "$host" "$sub" "$tp" "$ts" "$tw" "$tt" "$narm" "$tq" >>"$tf"
    elif [ "$tz" -lt 16776192 ]; then
      printf '2\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$te" "$host" "$sub" "$tp" "$ts" "$tw" "$tt" >>"$tf"
    else
      case $(tail -n 1 "$tf") in
        X"	"*) ;;
        *) printf 'X\t%s\n' "$te" >>"$tf" ;;
      esac
    fi
  ) 2>/dev/null || :
}
# plain_path PATH: absolute, no control character, no empty, . or .. component,
# and no symlink on the way.
plain_path() {
  case "$1" in
    /*) ;;
    *) return 1 ;;
  esac
  case "$1" in *[[:cntrl:]]*) return 1 ;; esac
  ta=
  tr=${1#/}
  while [ -n "$tr" ]; do
    tc=${tr%%/*}
    case "$tc" in ''|.|..) return 1 ;; esac
    ta=$ta/$tc
    [ ! -L "$ta" ] || return 1
    case "$tr" in
      */*) tr=${tr#*/} ;;
      *) tr= ;;
    esac
  done
}
# enter_private DIR: goes into DIR, which only the current user may use.
enter_private() {
  cd -P "$1" 2>/dev/null || return 1
  # test -O is in dash, bash, ksh and busybox; a shell without it writes
  # nothing.
  # shellcheck disable=SC3067
  [ "$(pwd -P)" = "$1" ] && [ -O . ] || return 1
  timing_ls . || return 1
  case "$tm" in
    drwx------|drwx------[@.]) ;;
    *) return 1 ;;
  esac
}
# The program of 4.0 checks a copy of the saved input in the background, and its
# answer is thrown away. agent-guard-compare/answers.log beside the state
# directory gets one line for each call: the time, host, hook, tool, the status
# this launcher gave, "pass" or the reason code of the program, and its
# milliseconds. That file is all it leaves on the disk.
compared=
compare_run() {
  umask 077
  cd=${XDG_STATE_HOME:-${HOME:-}/.local/state}/agent-guard
  # The first call finds no folder there, as before: the CLI makes it.
  plain_path "$cd" && plain_path "$cd-compare" && [ -d "$cd" ] || exit 0
  ct=$(timing_tool)
  c0=$(now_ms)
  # The start of what the program prints holds its reason. The rest is not kept.
  # The status comes last.
  cw=$(compare_program 6<&- 9<&- | { dd bs=512 count=1; tail -c 16; } 2>/dev/null)
  cs=${cw##*status=}
  cw=${cw%status=*}
  c1=$(now_ms)
  case "$cs:$cw" in
    0:*) cw=pass ;;
    2:*'; reason='*)
      cw=${cw#*; reason=}
      cw=${cw%%;*}
      case "$cw" in
        protected_file|secret_command|secret_value|unreadable|check_failed|guard_config|added_rule) ;;
        *) cw=unknown ;;
      esac
      ;;
    *) cw="status $cs" ;;
  esac
  # Nothing is read when the launcher was killed.
  read -r cs <&9 || cs=-
  [ -d "$cd-compare" ] || mkdir "$cd-compare" || [ -d "$cd-compare" ] || exit 0
  enter_private "$cd-compare" || exit 0
  [ -e answers.log ] || [ -L answers.log ] || timing_ready answers.log
  timing_file_ok answers.log && [ "$tz" -lt 16777216 ] || exit 0
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$((c0 / 1000))" "$host" "$sub" "${ct:--}" "$cs" "$cw" "$((c1 - c0))" >>answers.log
}
# compare_program: prints the errors of the program, which reads fd 7, and then
# its status.
# It ends by itself after 40, 14 or 7 seconds. One that hangs before it can do
# that is killed a little later.
compare_program() {
  case "$sub" in
    hook-pre-tool) cl=45 ;;
    hook-post-tool) cl=20 ;;
    *) cl=10 ;;
  esac
  AGENT_GUARD_COMPARE=1 "$cx" hook "$host" "$sub" <&7 2>&1 >/dev/null 7<&- &
  cp=$!
  (
    trap 'kill "$!"; exit 0' TERM
    sleep "$cl" &
    wait "$!" && kill -KILL "$cp"
  ) >/dev/null 2>&1 </dev/null 7<&- &
  wait "$cp"
  cs=$?
  kill "$!"
  printf '\nstatus=%s' "$cs"
}
# timing_take NAME: creates the lock file NAME, for one caller only. The shell
# does it: with the mkdir of uutils coreutils (Ubuntu 26.04) several callers at
# once can all succeed. noclobber opens an existing non-regular file (a FIFO
# would block the writer) without O_EXCL, so any entry already there is taken.
timing_take() {
  [ ! -e "$1" ] && [ ! -L "$1" ] && (set -C; : >"$1")
}
# timing_day DAYS: sets tdate (YYYY-MM-DD) and tymd (YYYYMMDD) for a count of
# days since 1970-01-01, in shell arithmetic so a record starts no process
# for it (civil_from_days, after Howard Hinnant).
timing_day() {
  t_z=$(($1 + 719468))
  t_e=$((t_z / 146097))
  t_o=$((t_z - t_e * 146097))
  t_y=$(((t_o - t_o / 1460 + t_o / 36524 - t_o / 146096) / 365))
  t_o=$((t_o - (365 * t_y + t_y / 4 - t_y / 100)))
  t_p=$(((5 * t_o + 2) / 153))
  t_d=$((t_o - (153 * t_p + 2) / 5 + 1))
  t_m=$((t_p < 10 ? t_p + 3 : t_p - 9))
  t_y=$((t_y + t_e * 400 + (t_m <= 2)))
  [ "$t_m" -ge 10 ] || t_m=0$t_m
  [ "$t_d" -ge 10 ] || t_d=0$t_d
  tdate=$t_y-$t_m-$t_d
  tymd=$t_y$t_m$t_d
}
# timing_start FILE (inside the state directory, under the lock, for a day
# file that does not exist yet): removes the day files older than the 13 days
# before this one, then the oldest others while they hold over 48 MiB, so
# 14 days of at most 16 MiB each stay within 64 MiB. Files are removed only
# here, when a day starts. The new file's W line holds the time this record
# ends (te) and the time since which every record is kept: carried from the
# newest earlier day when nothing was removed, otherwise the start of the
# oldest day that remains (te when none does, or a W line cannot be read).
timing_start() {
  t_t=$1
  timing_day $((te / 86400 - 13))
  t_cut=$tymd
  t_del=0
  t_all=0
  t_kept=
  for t_f in hook-timing-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].log; do
    [ -f "$t_f" ] && [ ! -L "$t_f" ] || continue
    t_n=${t_f#hook-timing-}
    t_n=${t_n%.log}
    t_n=${t_n%%-*}${t_n#*-}
    t_n=${t_n%%-*}${t_n#*-}
    if [ "$t_n" -lt "$t_cut" ]; then
      rm -f "$t_f" && t_del=1
      continue
    fi
    # shellcheck disable=SC2046 # BSD wc pads the count with blanks
    set -- $(wc -c <"$t_f")
    case ${1:-} in ""|*[!0-9]*) return 1 ;; esac
    t_all=$((t_all + $1))
    t_kept="$t_kept $1:$t_f"
  done
  for t_f in $t_kept; do
    [ "$t_all" -gt 50331648 ] || break
    rm -f "${t_f#*:}" || return 1
    t_del=1
    t_all=$((t_all - ${t_f%%:*}))
    t_kept=${t_kept#* "$t_f"}
  done
  t_since=$te
  # shellcheck disable=SC2086 # one word per kept file
  set -- $t_kept
  if [ "$#" -gt 0 ]; then
    if [ "$t_del" -eq 1 ]; then
      t_f=${1#*:}
    else
      # The loop leaves t_f at the last, newest, word.
      for t_f do :; done
      t_f=${t_f#*:}
    fi
    t_w='' t_s='' t_k='' t_x=''
    IFS='	' read -r t_w t_s t_k t_x <"$t_f" || :
    case $t_w:$t_s:$t_k:$t_x in
      W:[0-9]*:[0-9]*:)
        case $t_s$t_k in *[!0-9]*) ;; *)
          if [ "$t_del" -eq 1 ]; then t_since=$t_s; else t_since=$t_k; fi
          [ "$t_since" -le "$te" ] || t_since=$te
          ;;
        esac
        ;;
    esac
  fi
  timing_ready "$t_t" || return 1
  printf 'W\t%s\t%s\n' "$te" "$t_since" >>"$t_t"
}
# timing_tool: prints the tool the saved input names, which native_run left
# open on fd 6: the first "tool_name" in its first 4096 bytes, when the whole
# value is there and is a plain name of at most 64 bytes, as in the compact
# JSON the host writes. Prints nothing otherwise. The writer calls it in a
# command substitution, so the locale is set there alone.
timing_tool() {
  LC_ALL=C
  export LC_ALL
  th=$(dd bs=4096 count=1 <&6 2>/dev/null) || return 0
  case "$th" in
    *\"tool_name\":\"*\"*) ;;
    *) return 0 ;;
  esac
  th=${th#*\"tool_name\":\"}
  th=${th%%\"*}
  case "$th" in
    ""|*[!A-Za-z0-9_.-]*) return 0 ;;
  esac
  [ "${#th}" -gt 64 ] || printf %s "$th"
}
# timing_reason: prints the core's answer from the trace file native_run left
# open on fd 7, as the header describes. The core writes a helper line when the
# gitleaks helper ran, before its answer.
timing_reason() {
  LC_ALL=C
  export LC_ALL
  tq=$(dd bs=128 count=1 <&7 2>/dev/null) || return 0
  tk=
  while :; do
    case "$tq" in
      helper"
"*) tq=${tq#helper?}; tk=helper ;;
      *) break ;;
    esac
  done
  tl=${tq%%"
"*}
  case $cut:$tl in 1:stopped*|:*) ;; *) tl='stopped 143' ;; esac
  printf %s "$tk${tk:+${tl:+ }}$tl" | tr -cd 'a-z0-9 -'
}
# timing_ready FILE (inside the state directory, under the lock): creates
# FILE as a private file and sets tz to its size. It is created with an
# explicit 0600, since a default ACL on the directory can widen a new file past
# the umask (chmod also closes the ACL mask).
timing_ready() {
  (set -C; : >"$1") || return 1
  chmod 600 "$1" || return 1
  timing_file_ok "$1"
}
# timing_file_ok FILE: a regular 0600 file with one link that the current
# user owns; sets tz to its size in bytes (wc, since GNU ls scales its size
# column by LS_BLOCK_SIZE).
timing_file_ok() {
  timing_ls "$1" || return 1
  case "$tm:$tn" in
    -rw-------:1|-rw-------[@.]:1) ;;
    *) return 1 ;;
  esac
  # shellcheck disable=SC3067
  [ -O "$1" ] || return 1
  # shellcheck disable=SC2046 # BSD wc pads the count with blanks
  set -- $(wc -c <"$1" 2>/dev/null)
  case "${1:-}" in
    ""|*[!0-9]*) return 1 ;;
  esac
  tz=$1
}
# timing_ls PATH: sets tm (mode) and tn (links), and fails on an ACL, which
# can open a private mode to others. BSD ls -e lists ACL entries on extra
# lines (and shows @ over +); GNU and busybox ls have no -e, and GNU marks an
# ACL with +, which no accepted mode has.
timing_ls() {
  tv=$(ls -lnde "$1" 2>/dev/null) || tv=$(ls -lnd "$1" 2>/dev/null) || return 1
  case "$tv" in
    *"
"*) return 1 ;;
  esac
  # shellcheck disable=SC2086 # split the line into its fields
  set -- $tv
  tm=${1:-}
  tn=${2:-}
}
host=${1-}
sub=${2-}
r=${3-}
args_ok=1
[ "$#" -eq 3 ] || args_ok=0
root_var=
case "$host" in
  claude) root_var=CLAUDE_PLUGIN_ROOT ;;
  codex) root_var=PLUGIN_ROOT ;;
  *) args_ok=0 ;;
esac
case "$sub" in
  hook-*)
    case "${sub#hook-}" in
      *[!abcdefghijklmnopqrstuvwxyz-]*) args_ok=0 ;;
    esac
    ;;
  *) args_ok=0 ;;
esac

# Text crosses the agent boundary in these events, so they block unless the
# mode says open. An unrecognised mode is read as unset.
text=0
case "$sub" in
  hook-pre-tool|hook-user-prompt|hook-post-tool|hook-post-tool-failure) text=$args_ok ;;
esac
# The open policy counts only when the user's own settings file names it (the
# binary's personal_settings_apply): a repository's project settings can set
# the environment. closed from either one stands.
ifm=${AGENT_GUARD_INFRA_FAILURE_MODE:-}
case $ifm in
  closed) ;;
  *)
    ifm=
    s=${HOME:+$HOME/.config/agent-guard/settings}
    if [ -n "$s" ] && [ -f "$s" ] && [ -O "$s" ] && [ -r "$s" ]; then
      while IFS= read -r l || [ -n "$l" ]; do
        case $l in
          AGENT_GUARD_INFRA_FAILURE_MODE=open) ifm=open ;;
          AGENT_GUARD_INFRA_FAILURE_MODE=closed) ifm=closed; break ;;
        esac
      done <"$s"
    fi
    ;;
esac
case $ifm in
  open|closed)
    mode=$ifm
    because="AGENT_GUARD_INFRA_FAILURE_MODE=$mode"
    ;;
  *)
    if [ "$text" -eq 1 ]; then
      mode=closed
      because='the secret scan did not run, which blocks by default'
    else
      mode=open
      because='AGENT_GUARD_INFRA_FAILURE_MODE=open'
    fi
    ;;
esac
unchecked=
case "$mode" in
  closed)
    action=blocking
    case "$sub" in
      hook-post-tool|hook-post-tool-failure)
        unchecked='; the tool output was not checked and could not be withheld' ;;
    esac
    ;;
  *) action=continuing ;;
esac
# Only a call this shell stays to see end is timed: a hook that blocks when
# its check cannot run. Every other call reads no clock and runs as without
# timing.
if [ "$timing" -eq 1 ] && [ "$mode" = closed ] && [ "$text" -eq 1 ]; then
  t0=$(now_ms)
  [ "${AGENT_GUARD_NATIVE_HOOKS:-}" != ab ] || narm=-
else
  timing=0
fi

semver() {
  case ${1:-} in ""|*[!0-9.]*) return 1 ;; esac
  o=$IFS
  IFS=.
  # shellcheck disable=SC2086 # split on IFS=. into major, minor, patch
  set -- $1
  IFS=$o
  [ "$#" -eq 3 ] && [ -n "$1" ] && [ -n "$2" ] && [ -n "$3" ]
}

root_ok() {
  q=$1
  e=${2:-}
  z="$q/bin/agent-guard"
  [ -x "$z" ] && [ -r "$q/config/gitleaks.toml" ] \
    && [ -r "$q/config/deny-read-paths.txt" ] \
    && [ -r "$q/config/deny-bash-patterns.txt" ] || return 1
  u=
  f=
  while IFS= read -r l; do
    case "$l" in VERSION=*) u=${l#VERSION=}; IFS= read -r f || f=; break ;; esac
  done <"$z"
  [ -n "$u" ] && { [ -z "$e" ] || [ "$u" = "$e" ]; } || return 1
  [ -n "${3:-}" ] || return 0
  case "$f" in AG_LIB_FILES=*) ;; *) return 0 ;; esac
  f=${f#AG_LIB_FILES=}
  f=${f#\'}
  f=${f%\'}
  case "$f" in *[!a-z0-9.\ -]*) return 1 ;; esac
  [ -d "$q/bin/lib" ] && [ ! -L "$q/bin/lib" ] || return 1
  set --
  for n in $f; do
    [ -f "$q/bin/lib/$n" ] && [ ! -L "$q/bin/lib/$n" ] && [ -r "$q/bin/lib/$n" ] && [ -s "$q/bin/lib/$n" ] || return 1
    set -- "$@" "$q/bin/lib/$n"
  done
  [ "$#" -gt 0 ] || return 0
  # Each file's last line names this release, as the CLI requires.
  awk -v w="AG_LIB_VERSION=$u" 'FNR == 1 && NR > 1 && p != w { b = 1; exit } { p = $0 } END { exit b || p != w }' "$@" </dev/null
}

# Policy packs (#744) are decided by the binary. With one installed, or a
# policy directory that cannot be listed, a PreToolUse call that no binary can
# check blocks even under the open policy, and so does a PostToolUse call,
# whose output a mask rule may hide. These two directories and this
# function are the binary's own, line for line (tests/policy-packs.sh
# compares them), and run shell tests only.
AG_POLICY_ORG_DIR_DARWIN='/Library/Application Support/agent-guard/policies'
AG_POLICY_ORG_DIR=/etc/agent-guard/policies
policy_packs_present() {
  for ag_pp_dir in "$AG_POLICY_ORG_DIR_DARWIN" "$AG_POLICY_ORG_DIR" \
      ${HOME:+"$HOME/.config/agent-guard/policies"}; do
    if [ -e "$ag_pp_dir" ] || [ -L "$ag_pp_dir" ]; then
      { [ -d "$ag_pp_dir" ] && [ -r "$ag_pp_dir" ] && [ -x "$ag_pp_dir" ]; } || return 0
      for ag_pp_file in "$ag_pp_dir"/*.json; do
        if [ -e "$ag_pp_file" ] || [ -L "$ag_pp_file" ]; then return 0; fi
      done
    else
      # The nearest directory above that exists must be searchable, or it
      # hides whether the policy directory is there.
      ag_pp_up=${ag_pp_dir%/*}
      while [ -n "$ag_pp_up" ]; do
        if [ -d "$ag_pp_up" ]; then
          [ -x "$ag_pp_up" ] || return 0
          break
        fi
        # A relative path ends at its first name, which %/* would keep.
        case $ag_pp_up in */*) ag_pp_up=${ag_pp_up%/*} ;; *) break ;; esac
      done
    fi
  done
  return 1
}

x=
if [ "$args_ok" -eq 1 ] && [ -n "$r" ]; then
  b=${r%/*}
  v=${r##*/}
  semver "$v" || v=
  if root_ok "$r" "$v"; then
    x="$r/bin/agent-guard"
  elif [ ! -e "$r" ]; then
    c="$b/current"
    t=
    [ -L "$c" ] && t=$(readlink "$c" 2>/dev/null) || :
    if semver "$t" && root_ok "$c" "$t" lib; then
      x="$c/bin/agent-guard"
    else
      x=$(for z in "$b"/*/bin/agent-guard; do
        [ -x "$z" ] || continue
        q=${z%/bin/agent-guard}
        v=${q##*/}
        semver "$v" || continue
        root_ok "$q" "$v" lib || continue
        printf '%s\t%s\n' "$v" "$z"
      done | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1 | cut -f 2-)
    fi
  fi
fi

if [ ! -x "$x" ]; then
  p=
  while IFS= read -r line || [ -n "$line" ]; do p=$p$line; done
  if [ "$args_ok" -ne 1 ]; then
    # No trustworthy host to key a marker on: say why on every call.
    echo "agent-guard: hook launcher was called with an unsupported host or hook subcommand; $action because $because" >&2
    [ "$mode" = closed ] && { timing_log none 2; exit 2; }
    timing_log none 0
    exit 0
  fi
  if [ "$mode" = open ] && { [ "$sub" = hook-pre-tool ] || [ "$sub" = hook-post-tool ]; } && policy_packs_present; then
    echo "agent-guard: $root_var env not set, selected root was incomplete, or no installed binary was found; blocking because a policy pack is installed; reinstall or update the agent-guard plugin, then restart the host" >&2
    exit 2
  fi
  # Same default as the CLI's warning_root: sh has no UID variable.
  d=${AGENT_GUARD_WARNING_DIR:-${TMPDIR:-/tmp}/agent-guard-warnings-$(id -u 2>/dev/null || echo user)}
  i=${AGENT_GUARD_SESSION_ID:-}
  if [ -z "$i" ] && command -v jq >/dev/null 2>&1; then
    i=$(printf %s "$p" | jq -r ".session_id // empty" 2>/dev/null)
  fi
  if [ -z "$i" ]; then
    case "$p" in
      *\"session_id\":\"*)
        i=${p#*\"session_id\":\"}
        i=${i%%\"*}
        case "$i" in ""|*[!A-Za-z0-9._:-]*) i= ;; esac
        ;;
    esac
  fi
  if [ -n "$i" ]; then
    i=$(printf %s "$i" | cksum)
  else
    i=ppid-${PPID:-0}
  fi
  k="$d/manifest-$host-$i-$mode"
  warn=1
  # Nothing is executed after this point, so the private umask stays local.
  umask 077
  if [ "$mode" = open ] && mkdir -p "$d" 2>/dev/null; then
    # Only an existing marker proves this session already warned.
    (set -C; : >"$k") 2>/dev/null || { [ -e "$k" ] && warn=0; }
  fi
  [ "$warn" -eq 0 ] || echo "agent-guard: $root_var env not set, selected root was incomplete, or no installed binary was found$unchecked; $action because $because; reinstall or update the agent-guard plugin, then restart the host" >&2
  [ "$mode" = closed ] && { timing_log none 2; exit 2; }
  timing_log none 0
  exit 0
fi

AGENT_GUARD_HOOK_HOST=$host
export AGENT_GUARD_HOOK_HOST
# A hook handed over with exec is not timed, so timing never changes how a
# hook ends.
# With a policy pack installed, an open PreToolUse or PostToolUse call is
# watched too: a binary that does not start or ends without an answer must not
# let it pass.
if [ "$mode" = open ] && { [ "$sub" = hook-pre-tool ] || [ "$sub" = hook-post-tool ]; } && policy_packs_present; then
  because='a policy pack is installed'
else
  [ "$mode" = closed ] && [ "$text" -eq 1 ] || exec "$x" "$sub"
fi

# With SIGCHLD blocked by the caller, dash's wait never sees a child end. dash
# clears its signal mask after a command it runs in the foreground; bash waits
# without the signal.
[ -n "${BASH_VERSION:-}" ] || /usr/bin/true 2>/dev/null || :
# This shell stays to see how the binary ends. A background command reads
# /dev/null unless its input is another descriptor, hence 3.
got=
child=
saving=
trap 'got=1; [ -z "$child" ] || if [ -n "$saving" ]; then stop_tree KILL; else kill -TERM "$child" 2>/dev/null; fi' TERM INT HUP
exec 3<&0
# A prompt and a tool output hook answer within the host's time limit (10 and
# 20 seconds in the manifests), whichever part of the check is slow: one timer
# covers the native core, the binary and the scanner. The first number is the
# check's; the second is what the answer after it may take. The longest tool
# output check recorded took 4.5 seconds, and 99% took 0.6.
late=
limit=
case "$sub" in
  hook-user-prompt) limit='7 1' ;;
  hook-post-tool) limit='12 6' ;;
esac
# A PreToolUse call has 60 seconds. Its native core may take the first number,
# and has three seconds more to clean up; the binary, when the core left the
# call to it, may take the others. Past core_wait the computer is too busy for
# the binary, which starts many more processes than the core.
core_wait=20
after_core='31 3'
# The check that gave no answer: its path in the timing record, the word the
# binary gets for it, and the status of a core that ended without one.
ran=shell
why=late
failed=
cut=
# The word the binary gets for a tool output whose saving failed unread.
lost=
# Signals this shell after each number of seconds in limit.
start_timer() {
  trap 'late=1$late; [ -z "$child" ] || stop_late' USR1
  (
    trap 'kill "$!"; exit 0' TERM
    for n in $limit; do
      sleep "$n" &
      wait "$!" && kill -USR1 "$$" || exit 0
    done
  ) >/dev/null 2>&1 </dev/null 3<&- 4<&- 5<&- 6<&- 7<&- 8<&- &
  timer=$!
  trap 'kill "$timer" 2>/dev/null' 0
}
[ -z "$limit" ] || start_timer
# ends_by is the signal child answers or cleans up at, if it has a trap: macOS
# may not end a stopped process by any other but KILL.
ends_by=KILL
stop_late() {
  [ "$late" = 1 ] || ends_by=KILL
  stop_tree "$ends_by"
}
# Kills every process below child, then sends child the signal $1: it runs its
# trap only once the command it waits for has ended. Each one found is stopped
# first, and the list read again until it holds no new one.
stop_tree() {
  kill -STOP "$child" 2>/dev/null
  below=' '
  for round in 1 2 3 4 5 6 7 8 9 10; do
    new=
    for pid in $(processes_below); do
      case "$below" in *" $pid "*) continue ;; esac
      kill -STOP "$pid" 2>/dev/null
      below="$below$pid "
      new=1
    done
    [ -n "$new" ] || break
  done
  # shellcheck disable=SC2086
  [ "$below" = ' ' ] || kill -KILL $below 2>/dev/null
  kill -"$1" "$child" 2>/dev/null
  kill -CONT "$child" 2>/dev/null
}
processes_below() {
  if [ -r /proc/self/status ]; then
    cat /proc/[0-9]*/status 2>/dev/null
  else
    PATH="$PATH:/bin:/usr/bin" ps -A -o pid= -o ppid= 2>/dev/null
  fi | awk -v top="$child" '
      $1 == "Pid:" { pid = $2 }
      $1 == "PPid:" { up[pid] = $2 }
      $1 ~ /^[0-9]+$/ { up[$1] = $2 }
      END { for (p in up) { n = up[p]; while (n != top && n in up && n != up[n]) n = up[n]; if (n == top) print p } }'
}
# Sets s to the exit status of child. A trapped signal ends a wait early. A
# native core that does not end is not waited for: not past TERM for a tool
# output, whose mask needs the time that is left, and never past KILL.
core=
wait_child() {
  s=127
  while :; do
    signals=$got:$late
    case $core:$late:$sub in 1:1:hook-post-tool|1:11*) s=137; break ;; esac
    wait "$child"
    ended=$?
    [ "$ended" -eq 127 ] || s=$ended
    [ "$signals" != "$got:$late" ] || break
  done
  child=
}
# Reads what is left of the input after the answer at the time limit, for as
# long as that answer may take: a host still writing it is not cut off.
drain_input() {
  [ "$late" = 1 ] && [ -z "$got" ] && command -v cat >/dev/null 2>&1 || return 0
  answered=$s
  ends_by=KILL
  cat <&3 >/dev/null 2>&1 3<&- 4<&- 5<&- 6<&- 7<&- &
  child=$!
  { [ "$late" = 1 ] && [ -z "$got" ]; } || kill -KILL "$child" 2>/dev/null
  wait_child 2>/dev/null
  s=$answered
}
# AGENT_GUARD_NATIVE_HOOKS unset, empty or on first offers the call to the
# native core packaged beside the binary, on macOS arm64 when its shipped
# checksum matches. The core decides a Claude Bash call before it runs (allow,
# block, a notice or a rewritten search); of any other call it answers only an
# allow it can prove the binary would give. For the rest it exits 3 without
# output, and the binary runs as usual. The input is saved once in a private run directory (mktemp
# -d, mode 700, a 600 file created with noclobber), opened twice, and removed
# before the core starts, so the binary reads its own unread copy; a leftover
# is removed by the CLI's run-directory reaping, and one that cannot be
# removed at once is reported and the binary answers. Input that cannot be saved
# before any of it is read leaves the call to the binary; a save that fails
# partway blocks, since the input is gone, or masks a whole tool output. A core
# that cannot start leaves the call to the binary; one that starts and gives no
# answer does not (see the invariants above). A PreToolUse call the core never answers goes to the binary once its input is saved, without
# starting the core. off, or any value but on and ab, runs no extra command.
# AGENT_GUARD_NATIVE_HOOKS=ab is on, except that a timed call (see
# AGENT_GUARD_HOOK_TIMING) whose start millisecond is odd skips the core once
# its input is saved, as a deferral would, so each record compares the two
# paths on the same kind of call. A timed call passes the core a
# private trace file (mktemp, removed once the core ends) as
# AGENT_GUARD_NATIVE_TRACE, unless that is already set, for the record's
# reason.
native_run() {
  # Only macOS arm64 has a core, but a release tag carries it to every
  # platform, so elsewhere the binary answers before any input is saved.
  nr=${x%/bin/agent-guard}
  nb="$nr/libexec/agent-guard-hook"
  [ -f "$nb" ] && [ ! -L "$nb" ] && [ -x "$nb" ] \
    && [ -f "$nb.sha256" ] && [ ! -L "$nb.sha256" ] || return 0
  case $(uname -sm 2>/dev/null) in
    'Darwin arm64') ;;
    *) return 0 ;;
  esac
  ne=
  IFS= read -r ne <"$nb.sha256" || return 0
  na=$(cd "$nr/libexec" 2>/dev/null && { sha256sum agent-guard-hook || shasum -a 256 agent-guard-hook; } 2>/dev/null) || return 0
  [ -n "$ne" ] && [ "$na" = "$ne" ] || return 0
  # The binary reads its input without cat; without one, stdin stays unread.
  if [ "$sub" = hook-post-tool ]; then nc=tee; else nc=cat; fi
  command -v "$nc" >/dev/null 2>&1 || return 0
  nd=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/agent-guard-run.$$.XXXXXX" 2>/dev/null) || return 0
  case "$nd" in
    /*) [ -d "$nd" ] && [ ! -L "$nd" ] || return 0 ;;
    *) rmdir "$nd" 2>/dev/null; return 0 ;;
  esac
  # A file that cannot be created leaves stdin unread for the binary; once cat
  # has read from it, only the saved copy can replay it, so a failure blocks.
  # A tool output, which a block does not withhold, stays in memory until it is
  # saved, and one that is not is masked whole: 100 plus the binary's status.
  # In the background, as child, so a stop before the host closes stdin ends
  # the copy instead of waiting for it.
  if [ "$nc" = tee ]; then saving=1 ends_by=USR1; fi
  (
    umask 077
    set -C
    { command : >"$nd/input"; } 2>/dev/null || exit 125
    [ -n "$saving" ] || exec cat >>"$nd/input" 2>/dev/null
    trap '' USR1
    in=$(exec tee "$nd/input" 2>/dev/null)
    s=$?
    [ "$s" -ne 0 ] || [ ! -r "$nd/input" ] || exit 0
    # Nothing was read, or what was read is lost (124).
    [ -n "$in" ] || [ "$s" -eq 0 ] || exit 124
    [ -n "$in" ] || exit 125
    n=unsaved
    [ "$s" -le 128 ] || n=late
    { printf '%s' "$in"; } 2>/dev/null | "$x" "$sub" "$n" 3<&-
    exit "$((100 + $?))"
  ) <&3 &
  child=$!
  [ -z "$got" ] || kill -TERM "$child" 2>/dev/null
  [ -z "$late" ] || stop_late
  wait_child 2>/dev/null
  saving=
  ends_by=KILL
  ns=$s
  if [ -n "$got" ]; then
    rm -f "$nd/input" 2>/dev/null
    rmdir "$nd" 2>/dev/null
    [ ! -e "$nd/input" ] || echo "agent-guard: the hook input saved for the native check could not be removed from $nd; delete that directory, and set AGENT_GUARD_NATIVE_HOOKS=off if this repeats" >&2
    echo "agent-guard: the hook was stopped before it finished its check$unchecked; blocking because $because" >&2
    timing_log native 2
    exit 2
  fi
  case "$late:$ns" in
    # Saved, though the time limit may have passed since.
    *:0) ;;
    # Unread, or stopped at the time limit, whose answer is the caller's.
    *:12[45]|1*:1[1-9]*|1*:[2-9]*)
      [ "$ns" -ne 124 ] || lost=unread
      rm -f "$nd/input" 2>/dev/null
      rmdir "$nd" 2>/dev/null
      return 0
      ;;
    *:100|*:102)
      rm -f "$nd/input" 2>/dev/null
      rmdir "$nd" 2>/dev/null
      [ ! -e "$nd/input" ] || echo "agent-guard: the hook input saved for the native check could not be removed from $nd; delete that directory, and set AGENT_GUARD_NATIVE_HOOKS=off if this repeats" >&2
      drain_input
      timing_log shell "$((ns - 100))"
      exit "$((ns - 100))"
      ;;
  esac
  if [ "$ns" -ne 0 ] || [ ! -f "$nd/input" ] || [ -L "$nd/input" ] \
      || ! { command exec 4<"$nd/input" 5<"$nd/input"; } 2>/dev/null; then
    rm -f "$nd/input" 2>/dev/null
    rmdir "$nd" 2>/dev/null
    [ ! -e "$nd/input" ] || echo "agent-guard: the hook input saved for the native check could not be removed from $nd; delete that directory, and set AGENT_GUARD_NATIVE_HOOKS=off if this repeats" >&2
    echo "agent-guard: the hook input could not be saved for the native check$unchecked; blocking because $because; retry the call, or set AGENT_GUARD_NATIVE_HOOKS=off if it keeps failing" >&2
    timing_log native 2
    exit 2
  fi
  # A tool name is written literally or with a \u00 escape. This filter
  # may offer extra calls (or fail); the core parses the actual tool name.
  nk=
  if [ "$sub" = hook-pre-tool ]; then
    LC_ALL=C grep -E -q -e '"(Read|Write|Edit)"' -e '\\u00' \
      -e '"tool_name"[[:space:]]*:[[:space:]]*"Bash"' "$nd/input" 2>/dev/null
    [ "$?" -ne 1 ] || nk=1
  fi
  # Only the core checks that the exclusions it gave a folder search were in
  # the command that ran (native/hook-core/src/bash/recheck.rs), so an output
  # that names such a search picks arm n on any millisecond.
  nw=
  if [ "$narm:$sub" = -:hook-post-tool ]; then
    set --
    for nm in "${AGENT_GUARD_WARNING_DIR:-}"/search-* "${TMPDIR:-/tmp}"/agent-guard-warnings-*/search-*; do
      [ ! -e "$nm" ] || set -- "$@" -e "${nm##*/search-}"
    done
    if [ "$#" -gt 0 ]; then
      LC_ALL=C grep -F -q "$@" "$nd/input" 2>/dev/null
      [ "$?" -eq 1 ] || nw=1
    fi
  fi
  # Opened here: bash 3.2 dies when a function called by this one runs it. The
  # CLI chooses its shell by whether the host left descriptor 9 open.
  cx="$nr/libexec/Darwin arm64/agent-guard"
  if [ -x "$cx" ] && [ ! -e /dev/fd/9 ] && { mkfifo -m 600 "$nd/status" \
      && command exec 6<"$nd/input" 7<"$nd/input" 8<>"$nd/status" 9<"$nd/status"; } 2>/dev/null; then
    # In ( ), since dash keeps what a function call redirects open for as long as
    # the function runs: the host would wait for its pipes.
    ( compare_run ) </dev/null >/dev/null 2>&1 3<&- 4<&- 5<&- 8<&- &
    exec 6<&- 7<&- 9<&-
    compared=1
  fi
  # A third reader, for the timing writer alone: every command this shell
  # starts closes it.
  if [ "$timing" -eq 1 ] && { command exec 6<"$nd/input"; } 2>/dev/null; then ti=1; fi
  rm -f -d "$nd/status" "$nd/input" "$nd" 2>/dev/null
  if [ -e "$nd/input" ] || [ -L "$nd/input" ]; then
    # The input stays on disk: no native answer, and the user is told.
    exec 4<&- 3<&5 5<&-
    echo "agent-guard: the hook input saved for the native check could not be removed from $nd; delete that directory, and set AGENT_GUARD_NATIVE_HOOKS=off if this repeats" >&2
    return 0
  fi
  # Under ab such a call picks no arm: it is not offered to the core.
  if [ -n "$nk" ]; then
    exec 4<&- 3<&5 5<&-
    return 0
  fi
  if [ "$narm" = - ]; then
    narm=n
    case "$nw:$t0" in :*[13579]) narm=s ;; esac
    if [ "$narm" = s ]; then
      exec 4<&- 3<&5 5<&-
      return 0
    fi
    if [ -z "${AGENT_GUARD_NATIVE_TRACE+set}" ]; then
      ntf=$(mktemp "${TMPDIR:-/tmp}/agent-guard-trace.XXXXXX" 2>/dev/null) || ntf=
      case "$ntf" in
        /*) [ -f "$ntf" ] && [ ! -L "$ntf" ] && { command exec 7<"$ntf"; } 2>/dev/null && nti=1 ;;
      esac
      if [ -z "$nti" ] && [ -n "$ntf" ]; then
        rm -f "$ntf" 2>/dev/null
        ntf=
      fi
    fi
  fi
  # TERM lets the core end its scanner and remove its files before KILL.
  ends_by=TERM
  if [ -z "$limit" ]; then
    limit="$core_wait 3"
    start_timer
  fi
  if [ -n "$nti" ]; then
    AGENT_GUARD_NATIVE_TRACE=$ntf "$nb" "$nr" "$host" "$sub" <&4 3<&- 4<&- 5<&- 6<&- 7<&- 8<&- &
  else
    "$nb" "$nr" "$host" "$sub" <&4 3<&- 4<&- 5<&- 6<&- 8<&- &
  fi
  child=$!
  [ -z "$got" ] || kill -KILL "$child" 2>/dev/null
  [ -z "$late" ] || stop_late
  core=1 stopping=$child
  # The shell's report of a core that died by a signal is not for the host.
  wait_child 2>/dev/null
  core=
  [ -z "$got" ] || s=143
  # Whatever its trace says, or has yet to say, the time limit ended it.
  [ -z "$late" ] || cut=1
  # The timing writer reads the trace from fd 7.
  if [ "$late:$sub" = 1:hook-post-tool ]; then
    # The core has three seconds to clean up, during and after the answer.
    (
      for n in 1 2 3; do
        sleep 1
        kill -0 "$stopping" || break
        # With whatever it has started since TERM.
        [ "$n" -lt 3 ] || { child=$stopping; stop_tree KILL; }
      done
      [ -z "$nti" ] || rm -f "$ntf"
    ) >/dev/null 2>&1 </dev/null 3<&- 4<&- 5<&- 6<&- 7<&- 8<&- &
  else
    [ -z "$nti" ] || rm -f "$ntf" 7<&- 2>/dev/null
  fi
  ends_by=KILL
  exec 4<&-
  if [ -n "$got" ]; then
    exec 5<&-
    echo "agent-guard: the hook was stopped before it finished its check$unchecked; blocking because $because" >&2
    timing_log native 2
    exit 2
  fi
  case "$s" in 0|2) timing_log native "$s"; exit "$s" ;; esac
  exec 3<&5 5<&-
  case "$late:$s" in
    # 3 is the core's hand-over; the others are the shell's for a file it
    # cannot run.
    :3|:126|:127)
      if [ "$sub" = hook-pre-tool ]; then
        kill "$timer" 2>/dev/null
        limit=$after_core
        start_timer
      fi
      return 0
      ;;
    # The answer has its whole time from here.
    :*)
      kill "$timer" 2>/dev/null
      failed=$s why=failed late=1 limit=${limit#* }
      start_timer
      ;;
  esac
  ran=native
}
case "${AGENT_GUARD_NATIVE_HOOKS:-on}:$host:$sub" in
  # The core reads the policy packs and the personal settings file as the
  # binary does and leaves any call they decide, or might, to the binary. After
  # a tool that covers a mask rule that applies and the exceptions for a file a
  # file tool wrote; only the core checks a search it changed (native_run).
  on:claude:hook-pre-tool|ab:claude:hook-pre-tool) native_run ;;
  on:claude:hook-user-prompt|on:codex:hook-user-prompt|on:claude:hook-post-tool) native_run ;;
  ab:claude:hook-user-prompt|ab:codex:hook-user-prompt|ab:claude:hook-post-tool) native_run ;;
esac
s=1
if [ -z "$late" ]; then
  if [ "$sub" = hook-post-tool ]; then ends_by=USR1; else ends_by=TERM; fi
  "$x" "$sub" ${lost:+"$lost"} <&3 3<&- 4<&- 6<&- 7<&- &
  child=$!
  [ -z "$got" ] || kill -TERM "$child" 2>/dev/null
  [ -z "$late" ] || stop_late
  wait_child
fi
# The time limit passed before the binary was ready to answer at it, or the
# core failed, so the tool output is still unread in 3.
case "$got:$late:$sub:$s" in
  :1:hook-post-tool:[02]) ;;
  :1:hook-post-tool:*)
    "$x" "$sub" "$why" <&3 3<&- 4<&- 6<&- 7<&- &
    child=$!
    [ "$late" = 1 ] || stop_late
    wait_child
    ;;
esac
drain_input
exec 3<&-
[ -z "$got" ] || s=143
case "$s" in 0|2) timing_log "$ran" "$s"; exit "$s" ;; esac
if [ -n "$late" ] && [ -z "$got" ]; then
  if [ -n "$failed" ]; then
    echo "agent-guard: the native check ended with status $failed and gave no answer$unchecked; blocking because $because; retry the call, and set AGENT_GUARD_NATIVE_HOOKS=off if it keeps failing" >&2
  else
    echo "agent-guard: the check did not finish within ${limit%% *} seconds$unchecked; blocking because $because; retry the call, with a smaller input if it keeps failing" >&2
  fi
  timing_log "$ran" 2
  exit 2
fi
echo "agent-guard: the hook ended with status $s before it finished its check$unchecked; blocking because $because; retry the call, and reinstall or update the agent-guard plugin if it keeps failing" >&2
timing_log shell 2
exit 2
}
