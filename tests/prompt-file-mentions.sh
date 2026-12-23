#!/bin/sh
# Files a Claude Code prompt names with @ get the decision a Read of the same
# path gets: a protected file blocks the prompt, everything else passes. The
# rows follow what Claude Code 2.1.355 attaches (a name after a blank or at
# the start, up to its last ASCII word character, less a #fragment; a quoted
# name whole). A Read of each mentioned file is run beside the prompt, so the
# two cannot drift apart. Codex sends such a name as text and is not checked.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-mentions.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'rm -rf "$CASE"' 0
trap 'exit 1' HUP INT TERM PIPE
unset AI_AGENT AGENT_GUARD_INFRA_FAILURE_MODE AGENT_GUARD_DENY_READ_PATHS AGENT_GUARD_DENY_READ_MODE \
  AGENT_GUARD_TRACKED_FILE_EXCEPTION AGENT_GUARD_PROMPT_GUARD_MODE XDG_CONFIG_HOME XDG_STATE_HOME
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export HOME="$CASE/home" AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks"
export AG_TEST_CLI="$ROOT/plugins/agent-guard/bin/agent-guard" AG_TEST_HOME_ROOT="$CASE"
GUARD="$ROOT/tests/helpers/agent-guard-personal"
W="$CASE/work"
mkdir -p "$HOME" "$W/sub" "$W/types" "$W/a@b" "$CASE/bin"
marker='harmless marker line'
for file in k.pem 'sp ace.pem' .env .env.example sub/.env sub/k.pem 'a@b/k.pem' '열쇠.pem' \
  a.txt sub/c.txt types/node team; do
  printf '%s\n' "$marker" >"$W/$file"
done
printf '%s\n' "$marker" >"$HOME/k.pem"
ln -s k.pem "$W/link.txt"
ln -s a.txt "$W/plain-link"
ln -s "$HOME" "$W/linked"
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() {
  fail=$((fail + 1))
  printf 'not ok - %s (status %s)\n' "$1" "$status"
  sed 's/^/  stdout: /' "$CASE/out"
  sed 's/^/  stderr: /' "$CASE/err"
}
# submit PROMPT [HOST] [CWD]: sets status; the hook itself runs elsewhere, so
# only the event's cwd can place a relative name.
submit() {
  status=0
  jq -nc --arg p "$1" --arg d "${3:-$W}" \
    '{hook_event_name: "UserPromptSubmit", session_id: "mentions", cwd: $d, prompt: $p}' >"$CASE/in"
  (cd "$CASE/bin" && AGENT_GUARD_HOOK_HOST=${2:-claude} "$GUARD" hook-user-prompt <"$CASE/in") \
    >"$CASE/out" 2>"$CASE/err" || status=$?
}
blocks() {
  submit "$2"
  if [ "$status" -eq 2 ] && grep -Fq "$3" "$CASE/err" && grep -Fq 'Remove the @' "$CASE/err" \
    && ! grep -Fq "$marker" "$CASE/out" "$CASE/err"; then ok "blocked: $1"; else bad "blocked: $1"; fi
}
passes() {
  submit "$2" "${3:-claude}"
  if [ "$status" -eq 0 ] && [ ! -s "$CASE/out" ] && [ ! -s "$CASE/err" ]; then ok "passes: $1"; else bad "passes: $1"; fi
}
nl='
'
nbsp=$(printf '\302\240')
ideographic=$(printf '\343\200\200')

blocks 'a name in a sentence' 'see @k.pem please' k.pem
blocks 'a name alone' '@k.pem' k.pem
blocks 'a dot file' 'compare with @.env' .env
blocks 'a leading ./' 'see @./k.pem' k.pem
blocks 'a path below a directory' 'see @sub/.env' sub/.env
blocks 'an absolute path' "see @$W/k.pem" "$W/k.pem"
blocks 'a path with ..' 'see @sub/../k.pem' k.pem
blocks 'a path with .. after a linked directory' 'see @linked/../k.pem' k.pem
blocks 'a path in the home directory' 'see @~/k.pem' k.pem
blocks 'a quoted path in the home directory' 'see @"~/k.pem"' k.pem
blocks 'a quoted name with a space' 'see @"sp ace.pem" now' 'sp ace.pem'
blocks 'a quoted name with blanks at its ends' 'see @" k.pem "' k.pem
blocks 'a quoted name closed on the next line' "see @\"k.pem$nl\"" k.pem
blocks 'a quoted non-ASCII name' 'see @"열쇠.pem"' '열쇠.pem'
blocks 'a non-ASCII name' 'see @열쇠.pem' '열쇠.pem'
blocks 'a path that holds an @' 'see @a@b/k.pem' 'a@b/k.pem'
blocks 'a line range' 'see @k.pem#L2-3' k.pem
blocks 'a quoted name and a line range' 'see @"sp ace.pem"#L2' 'sp ace.pem'
blocks 'a link to a protected file' 'see @link.txt' link.txt
blocks 'the second of two names' 'see @a.txt and @k.pem' k.pem
blocks 'a full stop after the name' 'see @k.pem.' k.pem
blocks 'other punctuation after the name' 'is it @k.pem?)' k.pem
blocks 'Korean after the name' '@k.pem을 봐' k.pem
blocks 'a name on its own line' "first$nl@k.pem${nl}last" k.pem
blocks 'a name after a no-break space' "see${nbsp}@k.pem" k.pem
blocks 'a name before an ideographic space' "@k.pem${ideographic}see" k.pem
blocks 'a name in a code fence' "\`\`\`$nl@k.pem$nl\`\`\`" k.pem
blocks 'a name in pasted text' "<pasted_content id=\"1\">${nl}log @k.pem$nl</pasted_content id=\"1\">" k.pem
blocks 'an argument of a command' '/note @k.pem' k.pem

submit 'see @k.pem, @a.txt and @sub/.env'
if [ "$status" -eq 2 ] && grep -Fq 'k.pem, sub/.env' "$CASE/err" && ! grep -Fq 'a.txt' "$CASE/err"; then
  ok 'the message names every protected file once'
else bad 'the message names every protected file once'; fi

submit 'see @c.txt and @k.pem' claude "$W/sub"
if [ "$status" -eq 2 ]; then ok "a name is read from the event's directory"; else bad "a name is read from the event's directory"; fi
submit 'see @a.txt and @team' claude "$W/sub"
if [ "$status" -eq 0 ]; then ok 'a name from another directory passes'; else bad 'a name from another directory passes'; fi

passes 'no @' 'summarize the build log'
passes 'an ordinary file' 'see @a.txt and @sub/c.txt'
passes 'an ordinary quoted file' 'see @"a.txt"#L1-2'
passes 'an ordinary link' 'see @plain-link'
passes 'a directory' 'list @sub and @sub/'
passes 'an env template' 'copy @.env.example'
passes 'a protected name with no such file' 'should I create @server.pem or @prod.env?'
passes 'a longer name that no file has' 'see @.env.prod.md and @k.pem.bak'
passes 'the name without @' 'why is k.pem protected?'
passes 'a name in backticks' 'why is `@k.pem` protected?'
passes 'a name in parentheses' 'the key (@k.pem) is protected'
passes 'an email address' 'mail user@k.pem or dev@example.com'
passes 'an upload argument' 'curl -F file=@k.pem and -F "f=@.env"'
passes 'a package name' 'bump @types/node and @scope/pkg@1.2.3'
passes 'a login that is an ordinary file' 'ask @team and @octocat'
passes 'a decorator' "@property$nl@app.route('/')$nl@pytest.mark.parametrize"
passes 'an MCP resource' 'see @server:resource://k.pem and @docs:file://k'
passes 'a file URL' 'see @file:///nowhere/a.txt'
passes 'a lone @' 'a @ b @. @/ @" @"" @@ @~'
passes 'Codex' 'see @k.pem and @"sp ace.pem"' codex

# Marks that Claude Code takes as a blank before the @, and those it does not.
for mark in 。 、 ？ ！; do
  blocks "a name after $mark" "봐${mark}@k.pem" k.pem
  blocks "a quoted name after $mark" "봐${mark}@\"sp ace.pem\"" 'sp ace.pem'
  passes "an ordinary file after $mark" "봐${mark}@a.txt"
done
for mark in ， ． ： ； （ 「 ・ …; do
  passes "a name after $mark" "봐${mark}@k.pem 봐${mark}@\"sp ace.pem\""
done
passes 'a second name in one word' 'see @a.txt。@k.pem'

# A quoted name loses the blanks JavaScript trims, and no others.
for blank in '\302\240' '\013' '\014' '\343\200\200' '\357\273\277' '\342\200\251'; do
  space=$(printf "$blank.")
  space=${space%.}
  blocks "a quoted name before the blank $blank" "see @\"k.pem$space\"" k.pem
  blocks "a quoted name after the blank $blank" "see @\"${space}k.pem\"" k.pem
done
for blank in '\342\200\213' '\302\205'; do
  passes "a quoted name before $blank" "see @\"k.pem$(printf "$blank")\""
done

# A # starts a fragment, or belongs to the name where that is no fragment.
printf '%s\n' "$marker" | tee "$W/#h.pem" "$W/x#y#z.pem" >"$W/#"
blocks 'a name that starts with #' 'see @#h.pem' '#h.pem'
blocks 'a quoted name that starts with #' 'see @"#h.pem"' '#h.pem'
blocks 'a name with two #' 'see @x#y#z.pem' 'x#y#z.pem'
blocks 'a quoted name with two #' 'see @"x#y#z.pem"' 'x#y#z.pem'
blocks 'a line range and another fragment' 'see @k.pem#L1#L2' k.pem
passes 'an ordinary file named #' 'see @"#" and @a.txt#L1#L2'

# A file whose name holds a line break is not checked line by line.
printf '%s\n' "$marker" >"$W/two${nl}k.pem"
submit "see @\"two${nl}k.pem\""
if [ "$status" -eq 2 ] && grep -Fq 'could not be checked' "$CASE/err"; then
  ok 'a quoted name with a line break blocks'
else bad 'a quoted name with a line break blocks'; fi
passes 'quotes across lines in prose' "he wrote \"ping @\"${nl}and k.pem${nl}\"then\" left. @\"a${nl}b\" too"
passes 'an Objective-C string' "NSString *s = @\"k${nl}\"; return @\"http://x//y\";"
passes 'a backslash in a name' 'see @a\k.pem and @"a\nk.pem"'
tab=$(printf '\t')
printf '%s\n' "$marker" | tee "$W/tab$tab\\0134.pem" >"$W/back\\0011.pem"
blocks 'a name with a tab and a backslash' "see @\"tab$tab\\0134.pem\"" 0134.pem
blocks 'a name with a backslash' 'see @back\0011.pem' 0011.pem

# .. and a / at the end are read by name, before the disk is.
blocks 'a path through a missing directory' 'see @nodir/../k.pem' k.pem
blocks 'a quoted path that ends in /' 'see @"k.pem/"' k.pem
blocks 'a quoted path that ends in /.' 'see @"k.pem/."' k.pem
blocks 'a path that doubles its /' 'see @sub//k.pem' sub//k.pem
passes 'a .. path to no file' 'see @../server.pem and @sub/../server.pem'
passes 'a .. path whose links lead elsewhere' 'see @linked/../.envrc'

# Only the length of the path itself says that no file can be opened.
repeated() { awk -v s="$1" -v n="$2" 'BEGIN { while (n-- > 0) printf "%s", s }'; }
spaces=$(repeated ' ' 9000)
blocks 'a quoted name after 9000 spaces' "see @\"${spaces}k.pem\"" k.pem
blocks 'a quoted name after 9000 spaces and a line break' "see @\"$spaces${nl}k.pem\"" k.pem
blocks 'a quoted name before 9000 spaces' "see @\"k.pem$spaces\"" k.pem
blocks 'a quoted name after 9000 spaces and .. over lines' "see @\"a$spaces$nl/../k.pem\"" k.pem
blocks 'a quoted name after 9000 lines' "see @\"$(repeated "\\n" 9000)k.pem\"" k.pem
blocks 'a quoted name after 3000 wide blanks' "see @\"$(repeated "$ideographic" 3000)k.pem\"" k.pem
blocks 'a quoted name after 5000 ./' "see @\"$(repeated ./ 5000)k.pem\"" k.pem
passes 'an ordinary file after 9000 spaces' "see @\"${spaces}a.txt\""
passes 'a name of 9000 letters' "see @$(repeated a 9000).pem and @\"$(repeated 'a ' 9000).pem\""
# 820 bytes and more that are 4100 as escapes, in names a file system takes.
slashes=$(repeated '\\' 205)
slashed="$W/$slashes/$slashes/$slashes/$slashes"
if (cd "$W" && for i in 1 2 3 4; do mkdir "$slashes" && cd "$slashes" || exit 1; done \
  && printf '%s\n' "$marker" >k.pem && printf '%s\n' "$marker" >a.txt); then
  ok 'a directory of backslashes'
else bad 'a directory of backslashes'; fi
blocks 'a name below a directory of backslashes' "see @$slashes/$slashes/$slashes/$slashes/k.pem" k.pem
passes 'an ordinary file below a directory of backslashes' "see @$slashes/$slashes/$slashes/$slashes/a.txt"
submit 'see @k.pem' claude "$slashed"
if [ "$status" -eq 2 ] && grep -Fq 'protected file' "$CASE/err"; then
  ok 'blocked: a name sent from a directory of backslashes'
else bad 'blocked: a name sent from a directory of backslashes'; fi

# A long text with an open quote is read in the time a hook has.
lines=$(repeated 'a line of a pasted log, with nothing to open\n' 2000)
blocks 'a name after a long quoted text' "say @\"$lines\" then @k.pem" k.pem
passes 'a long quoted text' "say @\"$lines\" then @a.txt"
# reads_in SECONDS NAME LINE COUNT: the names of a quoted text of COUNT lines
# are read in so much processor time, which other work on the machine does not
# add to. The last two texts are as long as the assignment check still takes.
reads_in() {
  awk -v l="$3" -v n="$4" 'BEGIN { printf "say @\"a"; while (n-- > 0) print l; print "b\" then @k.pem" }' >"$CASE/long"
  status=0
  sh -c '. "$1"; prompt_mention_paths /w <"$2"; times' sh "$ROOT/plugins/agent-guard/bin/lib/prompt.sh" "$CASE/long" \
    >"$CASE/out" 2>"$CASE/err" || status=$?
  if [ "$status" -eq 0 ] && grep -Fxq "k.pem$(printf '\t')/w/k.pem" "$CASE/out" \
    && tail -n 1 "$CASE/out" | tr 'ms' '  ' | awk -v max="$1" '{ exit !(NF == 4 && $1 * 60 + $2 + $3 * 60 + $4 < max) }'; then
    ok "read in $1 s: $2"
  else bad "read in $1 s: $2"; fi
}
reads_in 5 '1 MB of short lines' '}' 500000
reads_in 1 '320 KB of short lines' '}' 163000
reads_in 2 '320 KB of blank lines' '' 326000

# The event says where the names are read; without that they are not checked.
cwd_case() {
  status=0
  jq -nc --arg p "$2" --argjson d "$1" '{hook_event_name: "UserPromptSubmit", prompt: $p} + $d' >"$CASE/in"
  (cd "$W" && AGENT_GUARD_HOOK_HOST=claude "$GUARD" hook-user-prompt <"$CASE/in") >"$CASE/out" 2>"$CASE/err" || status=$?
}
for cwd in '{"cwd":null}' '{"cwd":3}' '{"cwd":"work"}' '{"cwd":""}' '{"cwd":["/"]}' '{}'; do
  cwd_case "$cwd" 'see @a.txt'
  if [ "$status" -eq 2 ] && grep -Fq 'could not be checked' "$CASE/err"; then ok "blocked: a name with $cwd"; else bad "blocked: a name with $cwd"; fi
  cwd_case "$cwd" 'mail dev@example.com'
  if [ "$status" -eq 0 ]; then ok "passes: no name with $cwd"; else bad "passes: no name with $cwd"; fi
done

# Only so many files can be checked in the time a hook has. Names without a
# file do not count, nor does a file named twice.
mkdir "$W/many"
names= twice= missing= i=0
while [ "$i" -lt 100 ]; do
  i=$((i + 1))
  : >"$W/many/f$i"
  names="$names @many/f$i"
  twice="$twice @many/f1 @\"many/f1\" @./many/f2"
  missing="$missing @many/g$i @many/h$i @many/i$i"
done
LIMIT=50
at_limit=${names%% @many/f$((LIMIT + 1)) *}
passes "$LIMIT files" "$at_limit$missing$twice"
submit "$at_limit @a.txt"
if [ "$status" -eq 2 ] && grep -Fq "more than $LIMIT files" "$CASE/err"; then ok "$((LIMIT + 1)) files block"; else bad "$((LIMIT + 1)) files block"; fi

# A deny check that fails says so, and does not call the file protected.
mkdir "$CASE/no-match"
cat >"$CASE/no-match/awk" <<'SHIM'
#!/bin/sh
for arg do
  case "$arg" in mode=*) cat >/dev/null; exit 23 ;; esac
done
exec "$REAL_AWK" "$@"
SHIM
chmod 755 "$CASE/no-match/awk"
REAL_AWK=$(command -v awk)
export REAL_AWK
printf '%s\n' '*.pem' 'secret-?.txt' >"$CASE/deny.txt"
printf '%s\n' "$marker" >"$W/한글.txt"
(
  PATH="$CASE/no-match:$PATH" AGENT_GUARD_DENY_READ_PATHS="$CASE/deny.txt"
  export PATH AGENT_GUARD_DENY_READ_PATHS
  submit 'see @한글.txt'
  exit "$status"
)
status=$?
if [ "$status" -eq 2 ] && grep -Fq 'could not be checked' "$CASE/err" && grep -Fq '한글.txt' "$CASE/err" \
  && ! grep -Fq 'protected' "$CASE/err"; then ok 'a deny check that fails says so'; else bad 'a deny check that fails says so'; fi

# The check is the read policy, not the prompt secret check.
for mode in warn off mask; do
  AGENT_GUARD_PROMPT_GUARD_MODE=$mode
  export AGENT_GUARD_PROMPT_GUARD_MODE
  blocks "with AGENT_GUARD_PROMPT_GUARD_MODE=$mode" 'see @k.pem' k.pem
done
unset AGENT_GUARD_PROMPT_GUARD_MODE

# A name the check could not read is not a clean one.
cat >"$CASE/bin/awk" <<'SHIM'
#!/bin/sh
for arg do
  case "$arg" in *'function mention'*) cat >/dev/null; exit 23 ;; esac
done
exec "$REAL_AWK" "$@"
SHIM
chmod 755 "$CASE/bin/awk"
old_path=$PATH
PATH="$CASE/bin:$PATH"
submit 'see @a.txt'
if [ "$status" -eq 2 ] && grep -Fq 'could not be checked' "$CASE/err"; then
  ok 'names that could not be read block'
else bad 'names that could not be read block'; fi
passes 'no @ while the names cannot be read' 'summarize the build log'
PATH=$old_path

# The Read decision for the same files, exceptions included.
git -C "$W" init -q
git -C "$W" add -f k.pem .env a.txt 'sp ace.pem' .env.example
git -C "$W" -c user.name=t -c user.email=t@example.com commit -qm t
printf 'changed\n' >>"$W/.env"
for file in k.pem .env sub/.env sub/k.pem 'sp ace.pem' .env.example a.txt link.txt sub/c.txt; do
  read_status=0
  jq -nc --arg f "$W/$file" --arg d "$W" \
    '{hook_event_name: "PreToolUse", session_id: "mentions", cwd: $d, tool_name: "Read", tool_input: {file_path: $f}}' \
    | "$GUARD" hook-pre-tool >/dev/null 2>&1 || read_status=$?
  submit "see @\"$file\""
  if [ "$status" -eq "$read_status" ]; then ok "as a Read of it: $file ($status)"; else bad "as a Read of it: $file (Read $read_status)"; fi
  case $file in k.pem) tracked=$status ;; .env) changed=$status ;; esac
done
if [ "$tracked:$changed" = 0:2 ]; then
  ok 'an unchanged tracked file passes and a changed one blocks'
else bad 'an unchanged tracked file passes and a changed one blocks'; fi

printf '%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
