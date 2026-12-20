#!/bin/sh
# The protected-path regex cache and the state directory it lives in, called
# directly. The cache may only rule a command out: a cache the scan cannot
# trust (a line matching everything, a directory in its place, a stale name, a
# state directory that is not private) costs time, never protection. The
# expectations are literals: tests/fixtures/deny-path-cache-rows.tsv, shared
# with tests/deny-path-regex-cache.sh, and the lists below.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
SOURCE=${AGENT_GUARD_UNIT_SOURCE:-"$ROOT/plugins/agent-guard/bin/agent-guard"}
ROWS=$ROOT/tests/fixtures/deny-path-cache-rows.tsv
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-unit-deny-cache.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'chmod -R u+rwx "$CASE" 2>/dev/null; rm -rf "$CASE"' 0 HUP INT TERM
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$*"; }
check() { label=$1; shift; if "$@"; then ok "$label"; else bad "$label"; fi; }

FUNCTIONS='text_is_printable_ascii deny_entry_chars deny_entry_next_char deny_entry_char_is_alnum
  deny_path_regex_fragment deny_path_shell_expanded_fragment deny_path_spanning_component_alternatives
  deny_path_pin_char_pattern deny_path_sx_concat deny_path_sx_prefixes deny_path_sx_suffixes
  deny_path_char_hex_pattern deny_path_shell_expansion_char_pattern deny_path_command_regex_set
  deny_path_cache_file deny_path_cache_rules_out deny_path_cache_store deny_path_cache_complete
  producer_signal_seen producer_signal_mark text_pipe file_stat
  audit_begin audit_word_in audit_directory audit_location plain_absolute_path private_dir_ok state_cache_ready'
# shellcheck disable=SC2086
sh "$ROOT/tests/helpers/extract-functions.sh" "$SOURCE" "$CASE" $FUNCTIONS || exit 1
for function in $FUNCTIONS; do . "$CASE/$function.sh"; done

mode_of() {
  case "$(uname -s)" in
    Darwin|*BSD|DragonFly) stat -f '%Lp' "$1" ;;
    *) stat -c '%a' "$1" ;;
  esac 2>/dev/null
}
tree() { [ -e "$1" ] || [ -L "$1" ] || return 0; (cd "$1" && find . -mindepth 1 | LC_ALL=C sort); }

DENY_READ_PATHS=$CASE/list SELF_BIN=$CASE/agent-guard AG_LIB_DIR=$CASE/lib VERSION=test
AG_STATE_DIR=$CASE/state AGENT_GUARD_RUNDIR= DENY_PATH_RUNDIR_CACHE=on DENY_PATH_CACHE_ID=
GREP_TEXT_FILE= PRODUCER_SIGNAL_FILE= PRODUCER_SIGNAL_STUCK=
mkdir "$CASE/lib" "$AG_STATE_DIR" && chmod 700 "$AG_STATE_DIR"
: >"$SELF_BIN"
: >"$AG_LIB_DIR/bash-paths.sh"
STATE=$AG_STATE_DIR

# $1 text, $2 mode: out when the cache rules the text out, else kept.
rules_out() { if (deny_path_cache_rules_out "$1" "$2"); then echo out; else echo kept; fi; }
# $1 mode: the cache file name for the current list, script and locale.
cache_name() { (deny_path_cache_file "$1" && printf '%s' "${dpc_file##*/}"); }

# --- The shipped deny list, every row of the shared table -----------------------
# The real regexes: a row the hook blocks on its raw text must never be ruled out.
DENY_READ_PATHS=$ROOT/plugins/agent-guard/config/deny-read-paths.txt
rows_ok() {
  rows_bad=0 rows_n=0
  while IFS='	' read -r row_status row_literal row_sx row_cmd; do
    case $row_status in '#'*|'') continue ;; esac
    rows_n=$((rows_n + 1))
    row_got="$(rules_out "$row_cmd" literal) $(rules_out "$row_cmd" shell-expanded)"
    [ "$row_got" = "$row_literal $row_sx" ] || { rows_bad=1; printf '# %s: got %s, want %s %s\n' "$row_cmd" "$row_got" "$row_literal" "$row_sx"; }
  done <"$ROWS"
  [ "$rows_n" -ge 10 ] && [ "$rows_bad" -eq 0 ]
}
n_files() { ls "$STATE" | grep -c '^deny-path-regex-'; }
check 'a cold cache rules out or keeps every row as the table says' rows_ok
check 'both modes are cached in the state directory' test "$(n_files)" -eq 2
check 'a warm cache gives the same answers' rows_ok

# Control: a rules_out that answers the other way must fail the table.
sed 's/^  \[ "\$?" -eq 1 \]$/  [ "$?" -ne 1 ]/' "$CASE/deny_path_cache_rules_out.sh" >"$CASE/flipped.sh"
check 'the control copy of deny_path_cache_rules_out differs on exactly one line' \
  test "$(diff "$CASE/deny_path_cache_rules_out.sh" "$CASE/flipped.sh" | grep -c '^>')" -eq 1
if (. "$CASE/flipped.sh"; rows_ok >/dev/null 2>&1); then
  bad 'a flipped comparison in deny_path_cache_rules_out fails the table'
else
  ok 'a flipped comparison in deny_path_cache_rules_out fails the table'
fi

# --- A two-entry list with plain regexes -----------------------------------------
deny_path_command_regex_set() { echo built >>"$CASE/builds"; dcr_regex=$1; }
DENY_READ_PATHS=$CASE/list
printf 'alpha\nbeta\n' >"$DENY_READ_PATHS"
fresh() { chmod -R u+rwx "$STATE" 2>/dev/null; rm -rf "$STATE"; mkdir "$STATE" && chmod 700 "$STATE"; : >"$CASE/builds"; }
builds() { wc -l <"$CASE/builds" | tr -d ' '; }
cache_file() { ls "$STATE" | grep "^deny-path-regex-$1-" | head -n 1; }

fresh
check 'a usable state directory rules a clean command out' test "$(rules_out gamma literal)" = out
check 'the cache file holds one regex per entry and is private' \
  test "$(cat "$STATE/$(cache_file literal)")" = "$(printf 'alpha\nbeta')" -a "$(mode_of "$STATE/$(cache_file literal)")" = 600
check 'a matching command is kept for the per-entry loop' test "$(rules_out 'cat beta' literal)" = kept
check 'a warm cache is read, not built again' test "$(rules_out gamma literal):$(builds)" = out:2

f=$STATE/$(cache_file literal)
printf '.\n' >"$f"
check 'a line that matches every command is not trusted' test "$(rules_out gamma literal)" = kept
printf 'a\\\n' >"$f"
check 'a line that is not a valid regex is not trusted' test "$(rules_out gamma literal 2>/dev/null)" = kept
rm -f "$f"; mkdir "$f"
check 'a directory in place of the cache file is not followed' test "$(rules_out gamma literal)" = kept
check 'a directory in place of the cache file is left alone' test -d "$f" -a -z "$(ls -A "$f")"
rmdir "$f"
printf 'planted\n' >"$CASE/elsewhere"
ln -s "$CASE/elsewhere" "$f"
check 'a symlink in place of the cache file is not followed' test "$(rules_out gamma literal)" = kept
check 'nothing is written through a symlinked cache file' test "$(cat "$CASE/elsewhere")" = planted
rm -f "$f"

# A name that follows the list, the script and the module: a stale file is never
# looked up. Each change is made to content (size and mtime) and then to mtime alone.
fresh
name0=$(cache_name literal)
check 'the cache name is built from the stamps' test -n "$name0"
rules_out gamma literal >/dev/null
when=0
for target in "$DENY_READ_PATHS" "$SELF_BIN" "$AG_LIB_DIR/bash-paths.sh"; do
  before=$(cache_name literal)
  { cat "$target"; echo '# changed'; } >"$CASE/edited" && cat "$CASE/edited" >"$target"
  check "editing ${target##*/} gives a new cache name" test "$(cache_name literal)" != "$before"
  before=$(cache_name literal)
  when=$((when + 1))
  touch -m -t "20200101010$when" "$target"
  check "a new mtime on ${target##*/} gives a new cache name" test "$(cache_name literal)" != "$before"
done
printf 'alpha\nbeta\ngamma-new\n' >"$DENY_READ_PATHS"
check 'an entry added to the list is not hidden by the old cache file' \
  test "$(rules_out 'cat gamma-new' literal)" = kept
printf 'alpha\nbeta\n' >"$DENY_READ_PATHS"

# Same-size updates that write new content the ordinary way, each with a new
# mtime: copied over in place, saved through a new file (an editor), restored by
# git checkout.
mkdir "$CASE/same" && git -C "$CASE/same" init -q || exit 1
printf 'alpha\n' >"$CASE/same/list"
git -C "$CASE/same" add list && git -C "$CASE/same" -c user.email=t@t -c user.name=t commit -qm a || exit 1
DENY_READ_PATHS=$CASE/same/list
for way in cp editor git; do
  before=$(cache_name literal)
  case $way in
    cp) printf 'bravo\n' >"$CASE/same-new" && cp "$CASE/same-new" "$DENY_READ_PATHS" ;;
    editor) printf 'delta\n' >"$DENY_READ_PATHS.swp" && mv -f "$DENY_READ_PATHS.swp" "$DENY_READ_PATHS" ;;
    git) git -C "$CASE/same" checkout -q -- list ;;
  esac
  check "a same-size update by $way gives a new cache name" test "$(cache_name literal)" != "$before"
done
DENY_READ_PATHS=$CASE/list

# The locale that classifies characters (LC_ALL, else LC_CTYPE, else LANG) is in
# the name; LC_COLLATE and a LANG that LC_CTYPE overrides are not.
name_in() { (unset LC_ALL LC_CTYPE LANG LC_COLLATE; export "$@"; cache_name literal); }
check 'LANG under the same LC_CTYPE shares the name' \
  test "$(name_in LC_CTYPE=en_US.UTF-8 LANG=C)" = "$(name_in LC_CTYPE=en_US.UTF-8 LANG=en_US.UTF-8 LC_COLLATE=en_US.UTF-8)"
check 'an LC_ALL that names the same locale shares the name' \
  test "$(name_in LC_CTYPE=en_US.UTF-8)" = "$(name_in LC_ALL=en_US.UTF-8 LC_CTYPE=C LANG=C)"
check 'another LC_ALL gets its own name' \
  test "$(name_in LC_CTYPE=en_US.UTF-8)" != "$(name_in LC_ALL=C LC_CTYPE=en_US.UTF-8)"
check 'a name with a character outside the alphabet is refused' \
  test "$(name_in LANG=a/b || echo refused)" = refused
long=$(name_in LC_ALL=en_US.UTF-8 LC_CTYPE=en_US.UTF-8 LANG=en_US.UTF-8)
fresh
(export LC_ALL=en_US.UTF-8 LC_CTYPE=en_US.UTF-8 LANG=en_US.UTF-8; deny_path_cache_rules_out gamma literal)
check "a cache name and its 7-byte temporary suffix fit a file name (got ${#long})" \
  test -n "$long" -a "$((${#long} + 7))" -le 255 -a "$(n_files)" -eq 1

# Past six files for one mode, the next write keeps only its own.
fresh
n=0
while [ "$n" -lt 7 ]; do : >"$STATE/deny-path-regex-literal-old-$n"; n=$((n + 1)); done
rules_out gamma literal >/dev/null
check 'a pile of old cache files is pruned to the current one' \
  test "$(ls "$STATE" | grep -c '^deny-path-regex-literal-')" -eq 1

# --- A write that fails part way publishes nothing -------------------------------
# A file missing an entry would rule that entry's commands out.
store_status() { # $1 list, $2 stub body; the status of deny_path_cache_store
  mkdir -p "$CASE/store"
  (
    DENY_READ_PATHS=$1 AG_STATE_DIR=$CASE/store dpc_file=$CASE/store/published
    eval "$2"
    deny_path_cache_store literal
    echo $?
  )
}
published() { ls "$CASE/store" | wc -l | tr -d ' '; }
printf ' # padding\nsecretfile.txt\n' >"$CASE/padded-list"
check 'a complete list is published' \
  test "$(store_status "$CASE/list" 'deny_path_command_regex_set() { dcr_regex=$1; }'):$(wc -l <"$CASE/store/published" | tr -d ' ')" = 0:2
rm -f "$CASE/store/published"
check 'a write that fails part way is refused' \
  test "$(store_status "$CASE/list" 'printf() { [ "${2-}" != beta ] || return 1; command printf "$@"; }')" = 1
check 'a failed regex for one entry is refused' \
  test "$(store_status "$CASE/list" 'deny_path_command_regex_set() { [ "$1" != beta ] || return 1; dcr_regex=$1; }')" = 1
# A read error ends the loop like end of file; the entry count catches it. The
# first line starts with a space, so the loop treats it as an entry.
check 'a list read that stops early is refused' \
  test "$(store_status "$CASE/padded-list" 'reads=0; read() { reads=$((reads + 1)); [ "$reads" -le 1 ] || { dpc_entry=; return 1; }; command read "$@"; }')" = 1
check 'no refused write publishes a file' test "$(published)" -eq 0

# --- The run-directory cache (no state directory) --------------------------------
rules_out_in() { # $1 run directory, $2 command -> status, then whether the cache stays on
  (
    AG_STATE_DIR= AGENT_GUARD_RUNDIR=$1
    deny_path_command_regex_set() { [ -z "${FAIL_ENTRY:-}" ] || [ "$1" != "$FAIL_ENTRY" ] || return 1; dcr_regex=$1; }
    deny_path_cache_rules_out "$2" literal
    echo "$?:$DENY_PATH_RUNDIR_CACHE"
  )
}
mkdir "$CASE/real-run"
ln -s "$CASE/real-run" "$CASE/link-run"
: >"$CASE/file-run"
mkdir "$CASE/locked-run" && chmod 500 "$CASE/locked-run"
check 'a usable run directory rules a clean command out' test "$(rules_out_in "$CASE/real-run" gamma)" = 0:on
check 'the run-directory file holds one regex per entry' \
  test "$(cat "$CASE/real-run/deny-path-regex-literal")" = "$(printf 'alpha\nbeta')"
check 'a matching command is not ruled out' test "$(rules_out_in "$CASE/real-run" 'cat beta')" = 1:on
printf '.\n' >"$CASE/real-run/deny-path-regex-literal"
check 'a match-all line in the run-directory file is not trusted' test "$(rules_out_in "$CASE/real-run" gamma)" = 1:on
rm -f "$CASE/real-run/deny-path-regex-literal"
mkdir "$CASE/real-run/deny-path-regex-literal"
check 'a directory in place of the run-directory file is not followed' test "$(rules_out_in "$CASE/real-run" gamma)" = 1:on
rmdir "$CASE/real-run/deny-path-regex-literal"
check 'a symlinked run directory is not used' test "$(rules_out_in "$CASE/link-run" gamma)" = 1:on
check 'a run directory that is a file is not used' test "$(rules_out_in "$CASE/file-run" gamma)" = 1:on
check 'a missing run directory is not used' test "$(rules_out_in "$CASE/no-such-run" gamma)" = 1:on
check 'an empty run directory name is not used' test "$(rules_out_in '' gamma)" = 1:on
check 'the refused run directories hold no cache file' \
  test -z "$(ls -A "$CASE/real-run")" -a ! -e "$CASE/no-such-run"
if [ "$(id -u)" -ne 0 ]; then
  check 'an unwritable run directory is not used' test "$(rules_out_in "$CASE/locked-run" gamma)" = 1:on
else
  ok 'an unwritable run directory is not used # SKIP root ignores directory modes'
fi
check 'an unwritable run directory holds no cache file' test -z "$(ls -A "$CASE/locked-run")"
chmod 700 "$CASE/locked-run"
check 'an incomplete build is refused and turns the run-directory cache off' \
  test "$(FAIL_ENTRY=beta rules_out_in "$CASE/real-run" gamma)" = 1:off
check 'an incomplete build publishes no file' test -z "$(ls -A "$CASE/real-run")"

# --- The state directory: audit_begin decides whether the caches have a home -----
# A state directory that is not private is not used: AG_STATE_DIR stays empty,
# so the readiness cache, the clean-scan cache and the regex cache all skip it,
# and nothing is written into it or through it.
AUDIT_COMMANDS=hook-pre-tool
XDG_STATE_HOME=$CASE/xdg HOME=$CASE/home
export XDG_STATE_HOME HOME
SD=$XDG_STATE_HOME/agent-guard
# $1 AGENT_GUARD_SCAN_CACHE with logging off: the directory audit_begin chose,
# and "ready" when the caches that need a state directory may use it.
begin() {
  (
    AGENT_GUARD_LOG_MODE=off AGENT_GUARD_SCAN_CACHE=$1
    export AGENT_GUARD_LOG_MODE AGENT_GUARD_SCAN_CACHE
    AG_STATE_DIR=
    audit_begin hook-pre-tool
    printf '%s' "$AG_STATE_DIR"
    ! state_cache_ready || printf ' ready'
  )
}
reset_xdg() { chmod -R u+rwx "$XDG_STATE_HOME" 2>/dev/null; rm -rf "$XDG_STATE_HOME" "$CASE/elsewhere"; mkdir "$CASE/elsewhere" && chmod 700 "$CASE/elsewhere"; }
for scan in '' off 1 ON; do
  reset_xdg
  check "logging off with AGENT_GUARD_SCAN_CACHE='$scan' chooses no state directory and creates none" \
    test -z "$(begin "$scan")" -a ! -e "$XDG_STATE_HOME"
done
reset_xdg
check 'logging off with AGENT_GUARD_SCAN_CACHE=on creates a private directory the caches may use' \
  test "$(begin on)" = "$SD ready" -a "$(mode_of "$SD")" = 700 -a -z "$(tree "$SD")"
reset_xdg
mkdir -p "$XDG_STATE_HOME" && (umask 022; mkdir "$SD")
check 'a 0755 state directory is not used' test -z "$(begin on)"
check 'a 0755 state directory is left empty and unchanged' test -z "$(tree "$SD")" -a "$(mode_of "$SD")" = 755
reset_xdg
mkdir -p "$XDG_STATE_HOME" && ln -s "$CASE/elsewhere" "$SD"
check 'a symlinked state directory is not used' test -z "$(begin on)"
check 'nothing is written through a symlinked state directory' test -z "$(tree "$CASE/elsewhere")"
reset_xdg
mkdir "$CASE/elsewhere/agent-guard" && chmod 700 "$CASE/elsewhere/agent-guard"
ln -s "$CASE/elsewhere" "$XDG_STATE_HOME"
check 'a symlinked parent of the state directory is not used' test -z "$(begin on)"
check 'nothing is written through a symlinked parent' test -z "$(tree "$CASE/elsewhere/agent-guard")"
rm -f "$XDG_STATE_HOME"
XDG_STATE_HOME=relative/state
mkdir "$CASE/cwd"
check 'a relative state location is not used' test -z "$(cd "$CASE/cwd" && begin on)"
check 'nothing is created under a relative state location' test -z "$(tree "$CASE/cwd")"
XDG_STATE_HOME=$CASE/xdg
if [ "$(id -u)" = 0 ] && id nobody >/dev/null 2>&1; then
  reset_xdg
  mkdir -p "$SD" && chmod 700 "$SD" && chown nobody "$SD"
  check 'a state directory owned by another user is not used' test -z "$(begin on)"
else
  ok 'a state directory owned by another user is not used # SKIP needs root and a nobody user'
fi

printf '1..%s\n' "$((pass + fail))"
printf '# pass %s fail %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
