#!/bin/sh
# In a deny-read rule, a "?" and a bracket expression stand for one whole
# character of a name, whichever shell runs the CLI and whatever the locale
# is. Every row below calls the matching functions directly, sourced into dash,
# bash and bash started as sh, each with LC_ALL=C, a UTF-8 locale and no locale
# variable at all. A row a rule must block is followed by one the same rule
# must leave alone. Every name is synthetic and no file content is read.
# tests/deny-rule-characters.sh keeps the hook path of these rules.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
SOURCE=${AGENT_GUARD_UNIT_SOURCE:-${AGENT_GUARD_TEST_BINARY:-$ROOT/plugins/agent-guard/bin/agent-guard}}
FUNCTIONS='text_is_printable_ascii deny_match_counts_characters deny_rules_by_character
  deny_wildcard_rules_match candidate_matches_deny deny_entry_chars deny_entry_next_char
  deny_entry_char_is_alnum bash_shell_expanded_match_is_pinned
  candidate_deny_verdict candidate_parent_matches_deny candidate_matches_raw_deny
  candidate_is_allowed candidate_is_env_source_module candidate_has_default_env_exception
  bash_matches_deny_path_mode deny_path_sx_reads_as_literal deny_path_command_regex
  deny_path_command_regex_set deny_path_entry_pin_regex deny_path_regex_fragment
  deny_path_shell_expanded_fragment deny_path_spanning_component_alternatives
  deny_path_pin_char_pattern deny_path_sx_concat deny_path_sx_prefixes deny_path_sx_suffixes
  deny_path_char_hex_pattern deny_path_shell_expansion_char_pattern
  text_pipe producer_signal_mark info'
RULES=$ROOT/tests/fixtures/deny-rule-characters-rules.txt
ROWS=$ROOT/tests/fixtures/deny-rule-characters-rows.txt

ok() { printf 'ok - %s\n' "$*"; }
bad() { printf 'not ok - %s\n' "$*"; : >"$CASE/failed"; }

# --- Rows, in the shell and locale this file was started with ----------------
if [ "${1-}" = --rows ]; then
  CASE=$2 label=$3 fn=$4
  for function in $FUNCTIONS; do
    . "$fn/$function.sh"
  done
  # A list file of this process: the shells run side by side.
  list=$CASE/unit-rules.$$
  DENY_READ_PATHS=$list DENY_READ_PATHS_CUSTOM=1

  # expectation|rule|name. m: the rule matches the name; n: it does not. A
  # backslash and three digits stand for one byte that is not UTF-8 text.
  while IFS='|' read -r expected rule raw; do
    case "$expected" in ''|\#*) continue ;; esac
    name=$(printf "$raw")
    printf '%s\n' "$rule" >"$DENY_READ_PATHS"
    case "$expected:$(deny_rules_by_character path "$name" 2>/dev/null)" in
      m:match|n:clear) ok "$label: $rule $expected $raw" ;;
      *) bad "$label: $rule $expected $raw" ;;
    esac
  done <<'ROWS'
# "?" is one character of two, three or four bytes
m|notes-?.txt|notes-é.txt
m|notes-?.txt|notes-한.txt
m|notes-?.txt|notes-😀.txt
n|notes-?.txt|notes-éé.txt
n|notes-?.txt|notes-한글.txt
n|notes-?.txt|notes-😀😀.txt
m|notes-??.txt|notes-é한.txt
n|notes-??.txt|notes-é.txt
m|notes-?.txt|notes-a.txt
n|notes-?.txt|notes-ab.txt
# a range and a set
m|memo-[가-힣].md|memo-한.md
n|memo-[가-힣].md|memo-あ.md
n|memo-[가-힣].md|memo-x.md
m|memo-[à-ÿ].md|memo-é.md
n|memo-[à-ÿ].md|memo-한.md
m|memo-[a-f].md|dir-한/memo-c.md
n|memo-[a-f].md|dir-한/memo-g.md
m|key-[é한😀].seal|key-😀.seal
n|key-[é한😀].seal|key-힣.seal
# a negated bracket expression
m|log-[!a-z].txt|log-é.txt
m|log-[!a-z].txt|log-😀.txt
n|log-[!a-z].txt|log-b.txt
m|log-[^가-힣].txt|log-é.txt
n|log-[!가-힣].txt|log-한.txt
# a class: exact for ASCII, and always a match for any other character
m|rep-[[:digit:]].txt|dir-한/rep-7.txt
n|rep-[[:digit:]].txt|dir-한/rep-x.txt
m|rep-[[:alpha:]].txt|rep-한.txt
m|rep-[![:alpha:]].txt|rep-한.txt
m|rep-[[=a=]].txt|rep-한.txt
# an equivalence class is whatever the locale says: every character matches
m|rep-[[=a=]].txt|rep-A.txt
m|rep-[![=a=]].txt|rep-a.txt
# also where one ends a range, and a class there
m|rep-[a-[=c=]].txt|rep-z.txt
m|rep-[a-[:digit:]].txt|rep-z.txt
n|rep-[a-[.c.]].txt|rep-z.txt
# a class that only bash has, and a name no shell has: every character matches
m|rep-[[:ascii:]].txt|rep-a.txt
n|rep-[![:ascii:]].txt|rep-a.txt
m|rep-[[:word:]].txt|rep-_.txt
m|rep-[[:nosuch:]].txt|rep-a.txt
m|rep-[![:nosuch:]].txt|rep-a.txt
# a collating symbol is the character it names
m|rep-[[.a.]].txt|dir-한/rep-a.txt
n|rep-[[.a.]].txt|rep-한.txt
# one with a name stands for a character only the shell knows: every
# character matches
m|rep-[[.hyphen.]].txt|rep--.txt
m|rep-[[.hyphen.]].txt|rep-a.txt
m|rep-[a-[.hyphen.]].txt|rep-한.txt
# "*" beside them
m|*-?.md|한글-가.md
n|*-?.md|한글-가나.md
# a protected directory above the name, and a rule matched below a slash
m|memo-?|top/memo-한/inner/file.txt
m|memo-?|/abs/dir/memo-한
n|memo-?|/abs/dir/memo-한글
# bytes that are not UTF-8: each one, or a run of them, or every byte of
# the name counts as a character
m|notes-?.txt|notes-\351.txt
m|notes-?.txt|notes-\343\201.txt
m|notes-?.txt|notes-\377\376.txt
m|notes-??.txt|notes-\377\376.txt
m|notes-???.txt|notes-é\377.txt
n|notes-?.txt|notes-\351x.txt
m|log-[!a-z].txt|log-\351.txt
m|memo-[가-힣].md|memo-\355\225.md
n|key-[ab].seal|key-\351.seal
# a backslash quotes the next character, and one at the end matches nothing
m|memo-\??.md|memo-?한.md
n|memo-\??.md|memo-가한.md
n|memo-?\|memo-한\\
# a bracket that is never closed is a literal
m|a[b|dir-한/a[b
n|a[b|dir-한/ab
ROWS

  # The rows of the shared table, decided as the hook decides them: a path by
  # candidate_matches_deny, a command by the literal and shell-expanded passes
  # over its text.
  DENY_READ_PATHS=$RULES
  deny_path_cache_rules_out() { return 1; }
  GREP_TEXT_FILE= PRODUCER_SIGNAL_FILE= PRODUCER_SIGNAL_STUCK= DENY_PATH_SX_LITERAL_LIST= DENY_PATH_CLEAN_MODE= DENY_PATH_CLEAN_TEXT=
  while IFS='|' read -r expected tool value dir hook; do
    case "$expected" in ''|\#*) continue ;; esac
    [ "$dir" != box ] || continue
    case "$tool" in
      Bash) (bash_matches_deny_path_mode "$value" literal || bash_matches_deny_path_mode "$value" shell-expanded) ;;
      *) candidate_matches_deny "/r/$value" ;;
    esac 2>/dev/null
    case "$expected:$?" in
      2:0|0:1) ok "$label: $tool $value exits $expected" ;;
      *) bad "$label: $tool $value exits $expected" ;;
    esac
  done <"$ROWS"
  DENY_READ_PATHS=$list

  # A rule holding a slash, against the resolved path and the path as written.
  while IFS='|' read -r expected rule real written; do
    printf '%s\n' "$rule" >"$DENY_READ_PATHS"
    case "$expected:$(deny_rules_by_character tree "$real" "$written" 2>/dev/null)" in
      m:match|n:clear) ok "$label: tree $rule $expected $real $written" ;;
      *) bad "$label: tree $rule $expected $real $written" ;;
    esac
  done <<'ROWS'
m|box-?/list.txt|/r/box-é/list.txt|/list.txt
n|box-?/list.txt|/r/box-éé/list.txt|/list.txt
m|box-?/list.txt|/r/other/list.txt|/box-한/list.txt
n|box-?|/r/box-é/list.txt|/r/list.txt
n|box-?.txt|/r/box-é.txt|/box-é.txt
n|notes/?.txt|/r/notes-é.txt|/notes-é.txt
ROWS

  # The same verdict as the shell's own matching for these ASCII names. No
  # row sets a letter range against a letter of the other case, which bash
  # 3.2 decides by the collation of the locale.
  parity=0
  for rule in 'a?c' 'a[bc]d' 'a[!bc]d' 'a[b-d]e' 'a[]b]c' 'a[!]b]c' 'a\*[b]' '[a-]x' \
    '*[.]t?t' 'a[[:digit:]]b' 'a[[:upper:][:digit:]]' '?' '*?' 'a**[b]' 'a\?c' '[!a]*'; do
    printf '%s\n' "$rule" >"$DENY_READ_PATHS"
    for name in abc ac abbc abd aed 'a]c' 'a*b' axb 'a[b' -x ax n.txt n.tat a5b aQ a 'a?c' b; do
      want=clear
      case "$name" in
        $rule) want=match ;;
      esac
      [ "$(deny_rules_by_character path "$name" 2>/dev/null)" = "$want" ] \
        || { parity=1; bad "$label: $rule on $name differs from the shell"; }
    done
  done
  [ "$parity" -eq 1 ] || ok "$label: ASCII names get the shell's own verdict"

  # Printable ASCII is the only text the shell matches the same way everywhere.
  IFS= read -r printable <<'ROWS'
 !"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmnopqrstuvwxyz{|}~
ROWS
  plain=0
  text_is_printable_ascii "$printable" && text_is_printable_ascii '' || plain=1
  for name in 'é' 'a한' "$(printf 'a\tb')" "$(printf 'a\351')"; do
    ! text_is_printable_ascii "$name" || plain=1
  done
  [ "$plain" -eq 0 ] && ok "$label: only printable ASCII is plain" || bad "$label: only printable ASCII is plain"

  # The character match is taken under a rule with "[", and under one with
  # "?" when the name is not plain ASCII.
  gate=0
  printf '%s\n' '# a comment with [ and ?' '*.md' '메모-*' >"$DENY_READ_PATHS"
  ! deny_match_counts_characters 'memo-한.md' || gate=1
  printf '%s\n' '*.md' 'notes-?.txt' >"$DENY_READ_PATHS"
  deny_match_counts_characters 'memo-한.md' || gate=1
  ! deny_match_counts_characters 'memo-x.md' || gate=1
  printf '%s\n' '*.md' 'memo-[a-f].md' >"$DENY_READ_PATHS"
  deny_match_counts_characters 'memo-x.md' || gate=1
  # The bundled list is read only for a name that is not plain ASCII.
  DENY_READ_PATHS_CUSTOM=0
  ! deny_match_counts_characters 'memo-x.md' || gate=1
  deny_match_counts_characters 'memo-한.md' || gate=1
  DENY_READ_PATHS_CUSTOM=1
  [ "$gate" -eq 0 ] && ok "$label: the character match is taken only when it can matter" \
    || bad "$label: the character match is taken only when it can matter"

  # An entry is read one whole character at a time, and any non-ASCII
  # character counts as a letter.
  joined=
  deny_entry_chars 'a한😀é*'
  while deny_entry_next_char; do joined="$joined<$dec_char:$dec_bytes>"; done
  [ "$joined" = '<a:1><한:3><😀:4><é:2><*:1>' ] && ok "$label: an entry is read character by character" \
    || bad "$label: an entry is read character by character ($joined)"
  # A long entry is taken apart in pieces, and no character is cut in two.
  many=$(LC_ALL=C awk 'BEGIN { while (i++ < 400) printf "한" }')
  pieces=0
  for pad in '' a aa aaa; do
    count=0
    deny_entry_chars "$pad$many"
    while deny_entry_next_char; do count=$((count + 1)); done
    [ "$count" -eq $((${#pad} + 400)) ] || pieces=1
  done
  [ "$pieces" -eq 0 ] && ok "$label: a long entry keeps its characters whole" \
    || bad "$label: a long entry keeps its characters whole"
  alnum=0
  for ch in a Z 5 한 é 😀; do deny_entry_char_is_alnum "$ch" || alnum=1; done
  for ch in - . '*' /; do ! deny_entry_char_is_alnum "$ch" || alnum=1; done
  [ "$alnum" -eq 0 ] && ok "$label: letters and digits of an entry" || bad "$label: letters and digits of an entry"

  # Only a rule with "?" or "[" is matched by character; the shell's own
  # matching keeps every other rule.
  printf '%s\n' '*.md' 'dir-한' >"$DENY_READ_PATHS"
  ! deny_wildcard_rules_match 'dir-한/memo.md' \
    && ok "$label: the other rules stay with the shell" || bad "$label: the other rules stay with the shell"

  # A rule that is not UTF-8 text does not change how the other rules read a
  # name that is.
  printf 'pair-?\351.txt\npair-??.txt\n' >"$DENY_READ_PATHS"
  ! deny_wildcard_rules_match 'pair-é.txt' && deny_wildcard_rules_match 'pair-é한.txt' \
    && ok "$label: one odd rule leaves the others alone" || bad "$label: one odd rule leaves the others alone"

  # A text far longer than a path is matched like a short one. The awk program
  # does the work in every shell, and this row takes seconds: once.
  if [ "$label" = 'dash C' ]; then
    printf '%s\n' 'notes-?.txt' >"$DENY_READ_PATHS"
    long=$(LC_ALL=C awk 'BEGIN { while (i++ < 20000) printf "0123456789" }')
    ! deny_wildcard_rules_match "$long-한" && deny_wildcard_rules_match "${long%${long#????????????????????}}/notes-한.txt" \
      && ok "$label: a long text is matched" || bad "$label: a long text is matched"
  fi

  # The list is read whatever its file is called.
  DENY_READ_PATHS=$list=rules
  printf '%s\n' 'notes-?.txt' >"$DENY_READ_PATHS"
  deny_wildcard_rules_match 'notes-한.txt' && ! deny_wildcard_rules_match 'dir-한/readme.txt' \
    && ok "$label: a list file named with an equals sign is read" || bad "$label: a list file named with an equals sign is read"

  # A match that cannot run says so, also when awk leaves the status of a
  # clean run behind.
  failed=0
  not_run() { deny_wildcard_rules_match "$1" 2>/dev/null; [ "$?" -eq 2 ]; }
  awk() { return 1; }
  not_run 'dir-한/readme.txt' || failed=1
  awk() { cat >/dev/null; echo clear; return 3; }
  not_run 'dir-한/readme.txt' || failed=1
  awk() { cat >/dev/null; }
  not_run 'dir-한/readme.txt' || failed=1
  unset -f awk
  deny_wildcard_rules_match 'notes-한.txt' || failed=1
  # It then counts as a match, and the caller is told that it did not run.
  for status in 2 7; do
    candidate_deny_verdict() { return "$status"; }
    DENY_SCAN_FAILED=0
    candidate_matches_deny 'dir-한/readme.txt' && [ "$DENY_SCAN_FAILED" -eq 1 ] || failed=1
  done
  for status in 0 1; do
    candidate_deny_verdict() { return "$status"; }
    DENY_SCAN_FAILED=0
    candidate_matches_deny 'notes-한.txt'
    [ "$?:$DENY_SCAN_FAILED" = "$status:0" ] || failed=1
  done
  # An entry that could not be split says so.
  awk() { return 3; }
  deny_entry_chars '메모'
  [ "$dec_failed" -eq 1 ] || failed=1
  unset -f awk
  deny_entry_chars '메모'
  [ "$dec_failed" -eq 0 ] || failed=1
  DENY_READ_PATHS=$CASE/no-such-list
  not_run 'dir-한/readme.txt' || failed=1
  [ "$failed" -eq 0 ] && ok "$label: a failed match protects the path" || bad "$label: a failed match protects the path"
  # Nor is a word that matched an entry called pinned by a check that could
  # not split the entry: that is a failed scan (status 2).
  failed=0
  deny_path_command_regex() { return 2; }
  bash_shell_expanded_match_is_pinned 'cat x' '메모' 'x'
  [ "$?" -eq 2 ] || failed=1
  deny_path_command_regex() { return 1; }
  bash_shell_expanded_match_is_pinned 'cat x' '메모' 'x' || failed=1
  deny_path_command_regex() { printf 'zz'; }
  deny_path_entry_pin_regex() { dec_failed=1; }
  bash_shell_expanded_match_is_pinned 'cat x' '메모' 'x'
  [ "$?" -eq 2 ] || failed=1
  [ "$failed" -eq 0 ] && ok "$label: a pin check that cannot split the entry is a failed scan" \
    || bad "$label: a pin check that cannot split the entry is a failed scan"
  exit 0
fi

# --- Every shell, every locale -----------------------------------------------
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-unit-deny-characters.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' 0 HUP INT TERM
mkdir "$CASE/fn" "$CASE/fn-bytes"
# shellcheck source=helpers/char-shells.sh
. "$ROOT/tests/helpers/char-shells.sh"

# shellcheck disable=SC2086
if ! sh "$ROOT/tests/helpers/extract-functions.sh" "$SOURCE" "$CASE/fn" $FUNCTIONS 2>"$CASE/err"; then
  printf 'not ok - the character-match functions are in the CLI\n'
  exit 1
fi

# $1 shell, $2 locale (none: no locale variable), $3 function directory, $4
# the directory the rows keep their files in.
run_rows() {
  (
    unset LC_ALL LC_CTYPE LC_COLLATE LC_MESSAGES LANG LANGUAGE
    [ "$2" = none ] || { LC_ALL=$2; export LC_ALL; }
    "$CASE/sh-$1/sh" "$0" --rows "$4" "$1 $2" "$3"
  )
}

# A control that must fail: an entry read a byte at a time, as dash and the C
# locale read it without the split, cannot give the characters of the entry.
cp "$CASE"/fn/*.sh "$CASE/fn-bytes/"
sed 's/\[ "\$dec_lines" -eq 1 \]/[ "$dec_lines" -eq 9 ]/' "$CASE/fn/deny_entry_next_char.sh" \
  >"$CASE/fn-bytes/deny_entry_next_char.sh"
if cmp -s "$CASE/fn/deny_entry_next_char.sh" "$CASE/fn-bytes/deny_entry_next_char.sh"; then
  printf 'not ok - the control copy of deny_entry_next_char was not changed\n'
  exit 1
fi
mkdir "$CASE/control"
if run_rows dash C "$CASE/fn-bytes" "$CASE/control" 2>&1 | grep -q '^not ok - dash C: an entry is read character by character'; then
  printf 'ok - rows fail when an entry is read a byte at a time\n'
else
  printf 'not ok - rows fail when an entry is read a byte at a time\n'
  : >"$CASE/failed"
fi

# Every shell and locale at once in the background, each writing its own file.
for shell in $shells; do
  for locale in C $utf8 none; do
    run_rows "$shell" "$locale" "$CASE/fn" "$CASE" >"$CASE/out-$shell-$locale" 2>&1 \
      || printf 'not ok - %s %s: the rows did not finish\n' "$shell" "$locale" >>"$CASE/out-$shell-$locale" &
  done
done
wait
for out in "$CASE"/out-*; do
  cat "$out"
  ! grep -q '^not ok' "$out" || : >"$CASE/failed"
done

if [ -e "$CASE/failed" ]; then
  printf 'FAIL unit-deny-rule-characters\n'
  exit 1
fi
printf 'PASS unit-deny-rule-characters\n'
