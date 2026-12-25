#!/usr/bin/env sh
# What the tools outside Bash may read. Only a field that names a path is
# compared with deny-read-paths, and a Grep over a folder leaves the protected
# files under it out: PreToolUse adds their names to the end of `glob`, and
# PostToolUse withholds the result of a search that ran without them. With
# ripgrep on PATH each changed search also runs for real, with the arguments
# Claude Code gives its own copy. Every file is synthetic.
set -u

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-folder-search.XXXXXX") || exit 1
CASE=$(CDPATH='' cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' EXIT HUP INT TERM
export AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
unset AI_AGENT AGENT_GUARD_HOOK_TIMING RIPGREP_CONFIG_PATH
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks"
export HOME="$CASE/home" AG_TEST_HOME_ROOT="$CASE"
mkdir "$HOME"
GUARD="$ROOT/tests/helpers/agent-guard-personal"

checked=0 failed=0
check() { # DESCRIPTION CONDITION
  checked=$((checked + 1))
  if eval "$2"; then
    printf 'ok - %s\n' "$1"
  else
    failed=$((failed + 1))
    printf 'not ok - %s (status %s)\n' "$1" "$status"
    sed 's/^/#   /' "$CASE/out" "$CASE/err"
  fi
}
# hook EVENT INPUT [NAME=VALUE...]
hook() {
  hook_event=$1 hook_input=$2
  shift 2
  printf '%s' "$hook_input" | env "$@" "$GUARD" "hook-$hook_event" >"$CASE/out" 2>"$CASE/err"
  status=$?
}
call() { jq -nc --arg d "${3-$R}" --arg t "$1" --argjson i "$2" '{hook_event_name: "PreToolUse", session_id: "folder-search", cwd: $d, tool_name: $t, tool_input: $i}'; }
ran() { jq -nc --arg d "$R" --argjson i "$1" '{hook_event_name: "PostToolUse", session_id: "folder-search", cwd: $d,
  tool_name: "Grep", tool_input: $i, tool_response: {mode: "content", numFiles: 1, filenames: ["src/app.ts"], content: "src/app.ts:MARKERWORD", numLines: 1}}'; }
passed() { [ "$status" -eq 0 ] && [ ! -s "$CASE/out" ]; }
blocked() { [ "$status" -eq 2 ] && grep -Fq 'blocked sensitive file access' "$CASE/err"; }
new_glob() { jq -r '.hookSpecificOutput.updatedInput.glob' "$CASE/out"; }

R=$CASE/repo
mkdir -p "$R/src" "$R/config" "$R/logs" "$R/home/.aws" "$R/pkg/certs" "$R/venv/.env/lib" "$R/plain"
for file in src/app.ts src/env.ts src/config.env.ts .env.example config/server.pem config/filled.pem .env \
  logs/debug.log local.key .npmrc home/.aws/credentials pkg/certs/ca.pem venv/.env/lib/README.md \
  src/UPPER.PEM 'src/two words.pem' 'src/a,b{c}[d].key' plain/credentials plain/README.md; do
  printf 'MARKERWORD token\n' >"$R/$file"
done
printf '.env\nlogs/\n' >"$R/.gitignore"
printf 'certs/\n' >"$R/pkg/.gitignore"
(
  cd "$R" && git init -q . && git add .gitignore pkg/.gitignore src/app.ts src/env.ts src/config.env.ts .env.example config \
    && git -c user.name=t -c user.email=t@example.invalid commit -qm fixture
) || { printf 'not ok - could not build the fixture repository\n'; exit 1; }
printf 'MARKERWORD filled in\n' >"$R/config/filled.pem"
cat >"$CASE/protected" <<'EOF'
config/filled.pem
.env
local.key
.npmrc
home/.aws/credentials
pkg/certs/ca.pem
venv/.env/lib/README.md
src/UPPER.PEM
src/two words.pem
src/a,b{c}[d].key
EOF

# --- fields that name a path --------------------------------------------------------
while IFS='|' read -r tool given; do
  hook pre-tool "$(call "$tool" "$given" "$R/plain")"
  check "$tool passes with a protected name only in text: $given" passed
done <<'EOF'
Read|{"file_path":"README.md","note":".env"}
NotebookRead|{"notebook_path":"a.ipynb","note":"id_rsa"}
Grep|{"pattern":".env","path":"README.md"}
Grep|{"pattern":"--file=.env","path":"README.md"}
Grep|{"pattern":"x","path":"README.md","glob":"!.env !*.pem"}
Glob|{"pattern":"**/.env*"}
WebSearch|{"query":"how to load .env"}
WebFetch|{"url":"https://example.invalid/docs/.env","prompt":"what is id_rsa"}
WebFetch|{"url":"file:///srv/app/a%2Db.md?name=.env","prompt":"x"}
WebFetch|{"url":" https://example.invalid/file/server.pem?u=file:///srv/app/.env","prompt":"x"}
WebFetch|{"url":"view-source:http://example.invalid/profile:x/.env","prompt":"x"}
EOF
while IFS='|' read -r tool given; do
  hook pre-tool "$(call "$tool" "$given")"
  check "$tool is blocked for the path it names: $given" blocked
done <<'EOF'
Read|{"file_path":".env"}
Read|{"file_path":["README.md",".env"]}
NotebookRead|{"notebook_path":"local.key"}
Grep|{"pattern":"x","path":".env"}
Grep|{"pattern":"x","glob":"*.pem"}
Grep|{"pattern":"x","glob":"!*.ts *.pem *.md"}
WebFetch|{"url":"file:///srv/app/.env","prompt":"x"}
WebFetch|{"url":"FILE:///srv/app/%2Eenv?x#y","prompt":"x"}
WebFetch|{"url":" \tfile:///srv/app/.env ","prompt":"x"}
WebFetch|{"url":"fi\nle:///srv/app/.e\tnv","prompt":"x"}
WebFetch|{"url":"view-source:file:///srv/app/.env","prompt":"x"}
WebFetch|{"url":["https://example.invalid/","file:///srv/app/.env"],"prompt":"x"}
WebFetch|{"url":"view-source: file:///srv/app/.env","prompt":"x"}
WebFetch|{"url":"\u00a0file:///srv/app/.env","prompt":"x"}
WebFetch|{"url":"jar:file:///srv/app/.env","prompt":"x"}
WebFetch|{"url":"blob:file:///srv/app/.env","prompt":"x"}
EOF

# --- the search as the host runs it ---------------------------------------------------
# search INPUT prints the files the search finds, from the top of the repository.
search() (
  set -f
  dir=$(printf '%s' "$1" | jq -r '.path // "."')
  glob=$(printf '%s' "$1" | jq -r '.glob // ""')
  type=$(printf '%s' "$1" | jq -r '.type // ""')
  set -- --hidden --no-follow --glob '!.git' -l MARKERWORD
  for word in $glob; do
    case $word in *'{'*) ;; *) word=$(printf '%s' "$word" | tr ',' ' ') ;; esac
    for one in $word; do set -- "$@" --glob "$one"; done
  done
  [ -z "$type" ] || set -- "$@" --type "$type"
  cd "$R/$dir" && rg "$@" . | sed "s|^\./|$dir/|; s|^\./||" | LC_ALL=C sort
)
command -v rg >/dev/null 2>&1 && have_rg=1 || { have_rg=''; printf '# no ripgrep on PATH: the changed searches were not run\n'; }

while IFS='|' read -r given names; do
  hook pre-tool "$(call Grep "$given")"
  if [ -z "$names" ]; then
    check "Grep $given needs no exclusion" passed
    after=$given
  else
    # shellcheck disable=SC2034
    got=$(new_glob | tr ' ' '\n' | grep '^!' | LC_ALL=C sort | tr '\n' ' ')
    # shellcheck disable=SC2034
    want=$(printf '%s\n' "$names" | tr ' ' '\n' | LC_ALL=C sort | tr '\n' ' ')
    check "Grep $given leaves out $names" '[ "$status" -eq 0 ] && [ "$got" = "$want" ]'
    check "Grep $given: the answer decides no permission and keeps the other fields" \
      'jq -e --argjson given "$given" ".hookSpecificOutput | (has(\"permissionDecision\") | not) and .hookEventName == \"PreToolUse\"
        and (.additionalContext | contains(\"leaves out protected files\")) and (.updatedInput | del(.glob)) == (\$given | del(.glob))" "$CASE/out" >/dev/null'
    after=$(jq -c '.hookSpecificOutput.updatedInput' "$CASE/out")
    # The round trip, for no glob and for each glob the caller wrote.
    case $given in
      *output_mode*|*'"glob"'*)
        hook pre-tool "$(call Grep "$after")"
        check "Grep $given: the changed call is not changed again" passed
        hook post-tool "$(ran "$after")"
        check "Grep $given: the result of the changed call is shown" passed
        hook post-tool "$(ran "$given")"
        check "Grep $given: the result is withheld when the exclusions are gone" \
          '[ "$status" -eq 2 ] && jq -e ".hookSpecificOutput.updatedToolOutput.content == \"[REDACTED]\"" "$CASE/out" >/dev/null && ! grep -q MARKERWORD "$CASE/out"'
        ;;
    esac
  fi
  [ -n "$have_rg" ] || continue
  search "$given" | grep -Fxv -f "$CASE/protected" >"$CASE/want"
  search "$after" >"$CASE/got"
  check "Grep $given: ripgrep finds every other file and no protected one" 'diff "$CASE/want" "$CASE/got" >>"$CASE/err"'
done <<'EOF'
{"pattern":"token","output_mode":"content"}|!filled.pem !.env !local.key !.npmrc !**/.aws/credentials !ca.pem !UPPER.PEM !two?words.pem !a?b?c??d?.key
{"pattern":"x","glob":"*"}|!filled.pem !.env !local.key !.npmrc !**/.aws/credentials !ca.pem !UPPER.PEM !two?words.pem !a?b?c??d?.key
{"pattern":"x","glob":"!UPPER.PEM *.{ts,PEM,pem}","path":"src"}|!UPPER.PEM !UPPER.PEM !two?words.pem !a?b?c??d?.key
{"pattern":"x","glob":"!UPPER.PEM,*","path":"src"}|!UPPER.PEM,* !UPPER.PEM !two?words.pem !a?b?c??d?.key
{"pattern":"x","type":"ts","path":"src"}|!UPPER.PEM !two?words.pem !a?b?c??d?.key
{"pattern":"x","path":"home/.aws"}|!credentials
{"pattern":"x","path":"venv"}|!.env
{"pattern":"x","path":"config"}|!filled.pem
{"pattern":"token","path":"plain","output_mode":"content"}|
{"pattern":"x","path":"logs"}|
EOF

# --- a search the names cannot be worked out for ------------------------------------------
hook pre-tool "$(call Grep '{"pattern":"x","path":"gone"}')"
check 'Grep in a folder that is not there leaves out the whole list and says so' \
  'new_glob | grep -Fq "!.[eE][nN][vV]* " && new_glob | grep -Fq " ![cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS] " && grep -Fq "including templates" "$CASE/out"'
hook pre-tool "$(call Grep '{"pattern":"x"}' '')"
check 'Grep in an unknown folder leaves out the whole list' 'grep -Fq "including templates" "$CASE/out"'
# A find that ended with status 1 and names no folder it may not read.
mkdir "$CASE/walk"
printf '#!/bin/sh\nexit 1\n' >"$CASE/walk/find"
chmod 755 "$CASE/walk/find"
hook pre-tool "$(call Grep '{"pattern":"x","path":"config"}')" PATH="$CASE/walk:$PATH"
check 'Grep in a folder not looked through to its end leaves out the whole list and runs' \
  '[ "$status" -eq 0 ] && new_glob | grep -Fq " !*.[pP][eE][mM]" && grep -Fq "including templates" "$CASE/out"'
after=$(jq -c '.hookSpecificOutput.updatedInput' "$CASE/out")
hook post-tool "$(ran '{"pattern":"x","path":"config"}')" PATH="$CASE/walk:$PATH"
check 'its result is withheld without the whole list' '[ "$status" -eq 2 ] && ! grep -q MARKERWORD "$CASE/out"'
hook post-tool "$(ran "$after")" PATH="$CASE/walk:$PATH"
check 'its result is shown with the whole list' passed
# A find that looks through the folder, then gives the text in says, in the
# locale it runs in, and ends as the file how says.
cat >"$CASE/walk/find" <<EOF
#!/bin/sh
$(command -v find) "\$@"
if [ "\${LC_ALL:-}" = C ]; then cat "$CASE/walk/says"; else echo 'find: ./a: Accès refusé'; fi >&2
read -r how <"$CASE/walk/how"
[ "\$how" = signal ] && kill -SEGV \$\$
exit "\$how"
EOF
denied='find: ./a: Permission denied\n'
while IFS='|' read -r how says names; do
  printf '%s\n' "$how" >"$CASE/walk/how"
  # shellcheck disable=SC2059
  printf "$says" >"$CASE/walk/says"
  hook pre-tool "$(call Grep '{"pattern":"x","path":"config"}')" PATH="$CASE/walk:$PATH" LC_ALL=fr_FR.UTF-8 LANG=fr_FR.UTF-8
  if [ "$names" = found ]; then
    check "find ending with $how after [$says] keeps the names found" '[ "$status" -eq 0 ] && [ "$(new_glob)" = "!filled.pem" ]'
  else
    check "find ending with $how after [$says] leaves out the whole list" '[ "$status" -eq 0 ] && grep -Fq "including templates" "$CASE/out"'
  fi
  hook post-tool "$(ran '{"pattern":"x","path":"config","glob":"!filled.pem"}')" PATH="$CASE/walk:$PATH" LC_ALL=fr_FR.UTF-8 LANG=fr_FR.UTF-8
  if [ "$names" = found ]; then
    check "and the result without the names found is shown" passed
  else
    check "and the result without the names found alone is withheld" '[ "$status" -eq 2 ] && ! grep -q MARKERWORD "$CASE/out"'
  fi
done <<EOF
1|$denied|found
1|${denied}find: ./b: Operation not permitted\n|found
1|find: './a b': Permission denied\n|found
1|find: .: Permission denied\n|found
1|find: '.': Permission denied\n|found
1|find: ./fts_read: Permission denied\n|found
1|find: fts_read: Permission denied\n|all
1|${denied}find: fts_read: Permission denied\n|all
1|find: Permission denied\n|all
1|find: a: Permission denied\n|all
1|find: ..: Permission denied\n|all
1|find: './a: Permission denied\n|all
1|./a: Permission denied\n|all
1|${denied}find: ./b: Input/output error\n|all
1|${denied}find: ./b: Permission den|all
1|find: ./a: Accès refusé\n|all
1||all
2|$denied|all
signal|$denied|all
EOF
mkdir -p "$R/part/shut"
printf 'MARKERWORD token\n' | tee "$R/part/a.pem" "$R/part/.env.example" >"$R/part/b.txt"
chmod 000 "$R/part/shut"
if ls "$R/part/shut" >/dev/null 2>&1; then
  printf '# this user reads every folder: the closed folder was not checked\n'
else
  hook pre-tool "$(call Grep '{"pattern":"x","path":"part"}')"
  check 'a folder this user may not read keeps the usual names' '[ "$status" -eq 0 ] && [ "$(new_glob)" = "!a.pem" ]'
  after=$(jq -c '.hookSpecificOutput.updatedInput' "$CASE/out")
  hook post-tool "$(ran "$after")"
  check 'and the result of that search is shown' passed
  if [ -n "$have_rg" ]; then
    # shellcheck disable=SC2034
    got=$(search "$after" 2>/dev/null | tr '\n' ' ')
    check 'and ripgrep finds every other file' '[ "$got" = "part/.env.example part/b.txt " ]'
  fi
fi
chmod 700 "$R/part/shut"
mkdir "$R/many"
i=0
while [ "$i" -le 200 ]; do : >"$R/many/k$i.key"; i=$((i + 1)); done
hook pre-tool "$(call Grep '{"pattern":"x","path":"many"}')"
check 'Grep over more names than the limit leaves out the whole list' 'grep -Fq "including templates" "$CASE/out"'
hook pre-tool "$(call Grep '{"pattern":"x","glob":["*"]}')"
check 'Grep with a glob nothing can be added to is blocked' '[ "$status" -eq 2 ] && grep -Fq "could not be left out" "$CASE/err"'
hook pre-tool "$(call Grep '{"pattern":"x"}')" AGENT_GUARD_HOOK_HOST=codex
check 'a host that takes no changed input without an approval is blocked' '[ "$status" -eq 2 ] && [ ! -s "$CASE/out" ]'

# --- the searched folder itself ----------------------------------------------------------
ln -s "$R/venv/.env/lib" "$CASE/inside"
ln -s "$R/plain" "$CASE/named.pem"
mkdir -p "$R/venv/UPPER.PEM" "$CASE/samples/.env.example" "$CASE/elsewhere/deep"
ln -s "$CASE/elsewhere/deep" "$R/venv/UPPER.PEM/out"
while IFS='|' read -r given dir; do
  hook pre-tool "$(call Grep "$given" "$dir")"
  check "Grep $given in ${dir#"$CASE"/} is blocked: the folder is protected" '[ "$status" -eq 2 ] && [ ! -s "$CASE/out" ]'
done <<EOF
{"pattern":"x"}|$R/venv/.env/lib
{"pattern":"x","path":"."}|$R/venv/.env/lib
{"pattern":"x","path":"../lib"}|$R/venv/.env/lib
{"pattern":"x"}|$CASE/inside
{"pattern":"x","path":"inside"}|$CASE
{"pattern":"x"}|$R/venv/UPPER.PEM
{"pattern":"x","path":"UPPER.PEM/out/.."}|$R/venv
{"pattern":"x"}|$CASE/samples/.env.example
{"pattern":"x","path":".env.example"}|$CASE/samples
EOF
hook pre-tool "$(call Grep '{"pattern":"x","path":".env.example"}')"
check 'one file with a template name is searched' passed
while IFS='|' read -r given; do
  hook pre-tool "$(call Grep "$given" "$R/venv/.env")"
  check "Grep $given is blocked: blanks around the path" '[ "$status" -eq 2 ] && [ ! -s "$CASE/out" ]'
done <<'EOF'
{"pattern":"x","path":"lib "}
{"pattern":"x","path":"\tlib"}
{"pattern":"x","path":"  "}
{"pattern":"x","path":"\u00a0lib"}
{"pattern":"x","path":"lib\ufeff"}
EOF
hook pre-tool "$(call Grep '{"pattern":"x"}' "$CASE/named.pem")"
check 'a link with a protected name to another folder is judged as that folder' passed
hook post-tool "$(ran '{"pattern":"x"}' | jq -c --arg d "$R/venv/.env/lib" '.cwd = $d')"
check 'the result of a search inside a protected folder is withheld' '[ "$status" -eq 2 ] && ! grep -q MARKERWORD "$CASE/out"'

tab=$(printf 'ta\tb') line=$(printf 'new\nline')
for dir in "$tab" "$line"; do
  mkdir -p "$CASE/odd/$dir/home/.aws" "$CASE/odd/$dir/src"
  : >"$CASE/odd/$dir/home/.aws/credentials"
  hook pre-tool "$(call Grep '{"pattern":"x"}' "$CASE/odd/$dir")"
  check "a control character in the folder name keeps the exclusions: $dir" '[ "$(new_glob)" = "!**/.aws/credentials" ]'
done
hook pre-tool "$(call Grep '{"pattern":"x","path":"ta\tb"}' "$CASE/odd")"
check 'a tab in the path keeps the exclusions' '[ "$(new_glob)" = "!**/.aws/credentials" ]'
hook pre-tool "$(jq -nc --arg d "$CASE/odd/end" '{cwd: ($d + "\n"), tool_name: "Grep", tool_input: {pattern: "x"}}')"
check 'a folder name that ends in a newline is blocked' '[ "$status" -eq 2 ]'
# By name `out/..` is this folder, through the link it is src's parent.
mkdir -p "$CASE/links/sub"
ln -s "$CASE/elsewhere/deep" "$CASE/links/out"
hook pre-tool "$(call Grep '{"pattern":"x","path":"out/.."}' "$CASE/links")"
check 'a path that names two folders leaves out the whole list' 'grep -Fq "including templates" "$CASE/out"'

T=$CASE/twin
mkdir "$T"
(
  cd "$T" && printf 'a\n' >'x?y.pem' && git init -q . && git add . \
    && git -c user.name=t -c user.email=t@example.invalid commit -qm twin
) || { printf 'not ok - could not build the twin repository\n'; exit 1; }
hook pre-tool "$(call Grep '{"pattern":"x"}' "$T")"
check 'a committed name with a question mark stays in the results' passed
: >"$T/x$(printf '\t')y.pem"
hook pre-tool "$(call Grep '{"pattern":"x"}' "$T")"
check 'a file that reads as a committed one is left out' '[ "$(new_glob)" = "!x?y.pem" ]'

# --- together with the other answers ----------------------------------------------------
hook post-tool "$(ran '{"pattern":"x"}')" AGENT_GUARD_OUTPUT_REDACT=off
check 'the result is withheld with output masking off too' '[ "$status" -eq 2 ] && ! grep -q MARKERWORD "$CASE/out"'
# Through the launcher, whose time limit gives an answer with another reason.
ran '{"pattern":"x"}' | jq -c '.tool_response.content = "MARKERWORD harmless line\n" * 90000' \
  | "$GUARD" --run sh "$ROOT/plugins/agent-guard/hooks/launch.sh" claude hook-post-tool "$ROOT/plugins/agent-guard" \
    >"$CASE/out" 2>"$CASE/err"
status=$?
check 'a result of two megabytes is withheld for the missing exclusions, within the time limit' \
  '[ "$status" -eq 2 ] && jq -e ".hookSpecificOutput.updatedToolOutput.content == \"[REDACTED]\"" "$CASE/out" >/dev/null \
    && grep -Fq "ran without the exclusions" "$CASE/err" && ! grep -Fq "may reject" "$CASE/err"'
(
  umask 077
  mkdir -p "$HOME/.config/agent-guard/policies"
  printf '%s' '{"id":"p","version":1,"rules":[{"id":"w","events":["PreToolUse"],"when":{"tool_name":"^Grep$"},"effect":"warn"}]}' \
    >"$HOME/.config/agent-guard/policies/warn.json"
)
hook pre-tool "$(call Grep '{"pattern":"x","path":"config"}')"
check 'a policy pack warning about the same call and the changed input are one answer' \
  '[ "$status" -eq 0 ] && jq -se "length == 1 and (.[0] | has(\"systemMessage\") and .hookSpecificOutput.updatedInput.glob == \"!filled.pem\"
    and (.hookSpecificOutput.additionalContext | contains(\"filled.pem\") and contains(\"policy pack\")))" "$CASE/out" >/dev/null'

printf '%s folder search checks, %s failed\n' "$checked" "$failed"
[ "$failed" -eq 0 ]
