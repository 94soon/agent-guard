#!/bin/sh
# A command that writes the value of a secret-named environment variable to a
# file (#497): a $NAME or ${NAME} expansion in a command with a > or >>
# redirect, or in the body of an unquoted here-document.
#
# Ground truth, not the verdict alone: every case also runs in bash with a
# random canary in the secret-named variable, and the gate must block exactly
# the cases whose run left the canary in a file under the work directory.
# Must-pass neighbours (a non-secret variable, a literal, a quoted delimiter, an
# escaped or single-quoted name, a length, a test, stderr, /dev/null) prove the
# rule is not "any redirect".
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
BIN=${AGENT_GUARD_TEST_BINARY:-$ROOT/plugins/agent-guard/bin/agent-guard}
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-secret-env-write.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'rm -rf "$CASE"' 0 HUP INT TERM
export AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks"
# A looser setting reaches agent-facing commands only from the personal
# settings file; the shim writes each call's settings under this HOME.
export HOME="$CASE/home"
mkdir -p "$HOME"
export AG_TEST_CLI="$BIN" AG_TEST_HOME_ROOT="$CASE"
BIN="$ROOT/tests/helpers/agent-guard-personal"
canary=9$(od -An -N10 -tx1 /dev/urandom | tr -d ' \n')
tab=$(printf '\t')
# ssh runs its words as one shell command on the host; this stand-in runs
# them here, so a row with ssh has a ground truth.
mkdir "$CASE/shim" || exit 1
printf '#!/bin/sh\nshift\nexec sh -c "$*"\n' >"$CASE/shim/ssh" && chmod +x "$CASE/shim/ssh" || exit 1

pass=0 fail=0 n=0 blocked=0 allowed=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; }

codex_kept=
check() { # $1 expected status, $2 command
  n=$((n + 1))
  w="$CASE/w$n"
  mkdir -p "$w/notes"
  ( cd "$w" && EXAMPLE_SECRET_TOKEN=$canary EXAMPLE_NOTE=public-note \
      PATH="$CASE/shim:$PATH" bash -c "$2" >/dev/null 2>&1 )
  if grep -rqF -- "$canary" "$w"; then truth=2; else truth=0; fi
  rm -rf "$w"
  mkdir -p "$w/notes"
  if [ "$truth" -ne "$1" ]; then
    bad "case $n: ground truth $truth differs from expected $1: $2"
    return
  fi
  for host in claude codex; do
    # Both hosts get the same event, and the host changes the block message
    # and the output envelope, never the decision. Codex keeps the first
    # blocking and the first passing command.
    if [ "$host" = codex ]; then
      case "$codex_kept" in *":$1:"*) continue ;; esac
      codex_kept="$codex_kept:$1:"
    fi
    jq -nc --arg c "$2" --arg d "$w" \
      '{tool_name:"Bash",tool_input:{command:$c},cwd:$d,session_id:"secret-env-write"}' \
      | AGENT_GUARD_HOOK_HOST=$host "$BIN" hook-pre-tool >/dev/null 2>"$CASE/err"
    status=$?
    if [ "$status" -ne "$1" ]; then
      bad "case $n ($host): expected $1 got $status: $2"
      sed 's/^/  stderr: /' "$CASE/err"
      continue
    fi
    if [ "$status" -eq 2 ] && ! grep -q 'reason=bash_secret_env_value_file_write' "$CASE/err"; then
      bad "case $n ($host): blocked for another reason: $2"
      sed 's/^/  stderr: /' "$CASE/err"
      continue
    fi
    ok "case $n ($host): $1"
  done
  if [ "$1" -eq 2 ]; then blocked=$((blocked + 1)); else allowed=$((allowed + 1)); fi
}

# Must block: the shapes from #497 and their close variants.
check 2 'cat > notes/note.md <<EOF
$EXAMPLE_SECRET_TOKEN
EOF'
check 2 'echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md'
check 2 'echo "${EXAMPLE_SECRET_TOKEN}" >> notes/note.md'
check 2 'echo $EXAMPLE_SECRET_TOKEN>notes/note.md'
check 2 'printf '"'"'%s\n'"'"' "$EXAMPLE_SECRET_TOKEN" > notes/note.md'
check 2 'cat <<EOF > notes/note.md
token=${EXAMPLE_SECRET_TOKEN}
EOF'
check 2 "cat <<-EOF > notes/note.md
${tab}value: \$EXAMPLE_SECRET_TOKEN
${tab}EOF"
check 2 'mkdir -p notes && echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md'
check 2 'echo "$EXAMPLE_SECRET_TOKEN" | cat > notes/note.md'
check 2 'cat <<< "$EXAMPLE_SECRET_TOKEN" > notes/note.md'
check 2 'echo "$EXAMPLE_SECRET_TOKEN" 1> notes/note.md'
check 2 'echo "$EXAMPLE_SECRET_TOKEN" &> notes/note.md'
check 2 'echo "$EXAMPLE_SECRET_TOKEN" >| notes/note.md'
check 2 '>notes/note.md echo "$EXAMPLE_SECRET_TOKEN"'
check 2 'echo "x${EXAMPLE_SECRET_TOKEN:-}" > notes/note.md'
check 2 'echo start; echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md; echo done'
check 2 'cat > notes/a.md <<'"'"'A'"'"'
$EXAMPLE_SECRET_TOKEN
A
cat > notes/b.md <<B
$EXAMPLE_SECRET_TOKEN
B'
check 2 'echo "$EXAMPLE_SECRET_TOKEN" |
  cat > notes/note.md'
check 2 'bash -c '"'"'echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md'"'"
check 2 'bash -c '"'"'echo "$EXAMPLE_SECRET_TOKEN"'"'"' > notes/note.md'
check 2 '(echo "$EXAMPLE_SECRET_TOKEN";) > notes/note.md'
check 2 '{ echo "$EXAMPLE_SECRET_TOKEN"; } > notes/note.md'
check 2 'for i in 1; do echo "$EXAMPLE_SECRET_TOKEN"; done > notes/note.md'
check 2 'if true; then
  echo "$EXAMPLE_SECRET_TOKEN"
fi > notes/note.md'
check 2 'echo "$(printf %s "$EXAMPLE_SECRET_TOKEN")" > notes/note.md'
check 2 'echo "$(echo $EXAMPLE_SECRET_TOKEN > notes/note.md)"'
check 2 'printf %s "$EXAMPLE_SECRET_TOKEN" 2> notes/note.md >&2'
check 2 'eval '"'"'echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md'"'"
check 2 'bash -c "echo \"\$EXAMPLE_SECRET_TOKEN\"" > notes/note.md'
check 2 'echo out=$EXAMPLE_SECRET_TOKEN > notes/note.md'
check 2 'echo out="$EXAMPLE_SECRET_TOKEN" > notes/note.md'
check 2 'eval '"'"'echo "$EXAMPLE_SECRET_TOKEN"'"'"' > notes/note.md'
check 2 'echo "$EXAMPLE_SECRET_TOKEN" 3> notes/note.md >&3'
check 2 'trap '"'"'echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md'"'"' EXIT'
check 2 'bash -ec '"'"'echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md'"'"
check 2 'bash -ec "echo \"\$EXAMPLE_SECRET_TOKEN\" > notes/note.md"'
check 2 'ssh host '"'"'echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md'"'"
check 2 'case x in x) echo "$EXAMPLE_SECRET_TOKEN";; esac > notes/note.md'
check 2 'T=$(echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md) true'
check 2 'echo "$EXAMPLE_SECRET_TOKEN" | cat > notes/note.md | cat'
check 2 '{ printf %s "$EXAMPLE_SECRET_TOKEN" >&2; } 2> notes/note.md'
check 2 'cat > notes/a.md <<A; cat > notes/b.md <<'"'"'B'"'"'
$EXAMPLE_SECRET_TOKEN
A
$EXAMPLE_SECRET_TOKEN
B'

# tee writes its file operands, and a leading zero does not change a descriptor.
for c in '| tee notes/note.md' '| tee -a notes/note.md' '| tee notes/a.md notes/b.md' \
  '| tee /dev/null notes/note.md' '| tee "notes/note.md" >/dev/null' \
  '| tee -- -x' '| tee -a -- --out' '| tee -\- -x' '| \tee notes/note.md' '| "tee" notes/note.md' "| t'e'e notes/note.md" \
  "| \$'tee' notes/note.md" '| $"tee" notes/note.md' "| env \$'tee' notes/note.md" "| \$'env' tee notes/note.md" \
  "| \$'t\\x65e' notes/note.md" "| \$'\\x74ee' notes/note.md" "| \$'t\\145e' notes/note.md" "| \$'t\\x65\\x65' notes/note.md" \
  "| \$'/usr/bin/t\\x65e' notes/note.md" "| \$'env' \$'t\\x65e' notes/note.md" "| tee \$'\\x2d\\x2d' -x" \
  "| tee -\$'-' -x" '| tee -$"-" -x' "| tee -\$'\\x2d' -x" \
  '| /usr/bin/"tee" notes/note.md' '| env "tee" notes/note.md' \
  '| tee >/dev/null notes/note.md' '| command tee notes/note.md' '| env tee notes/note.md' \
  '| /usr/bin/tee notes/note.md' '| tee -a \
  notes/note.md' '01> notes/note.md' '01>> notes/note.md' '02> notes/note.md >&02'; do
  check 2 "echo \"\$EXAMPLE_SECRET_TOKEN\" $c"
done
for c in '| te\
e notes/note.md' '| "te"\
e notes/note.md' '| env te\
e notes/note.md' '| \
tee notes/note.md' '| tee -\
- -x' '| {tee,notes/note.md}' '| t{e,}e notes/note.md' '| /usr/bin/te[e] notes/note.md' \
  '| /usr/bin/t?e notes/note.md' '| tee -{-,} -x' '| ~/../../../../../../../../../../../../../../usr/bin/tee notes/note.md' \
  '| X=$(echo x) tee notes/note.md' '| X=1 tee notes/note.md' '| 2>/dev/null tee notes/note.md' '| eval tee notes/note.md' \
  '| nice -n 5 tee notes/note.md' '| env -u EXAMPLE_NOTE EXAMPLE_X=1 tee notes/note.md' '| command -p tee notes/note.md' \
  '| exec -a x tee notes/note.md' '| time -p tee notes/note.md' '| "${EXAMPLE_NOTE:+/usr/bin/tee}" notes/note.md'; do
  check 2 "echo \"\$EXAMPLE_SECRET_TOKEN\" $c"
done
if command -v timeout >/dev/null 2>&1; then
  check 2 'echo "$EXAMPLE_SECRET_TOKEN" | timeout -s KILL 5 tee notes/note.md'
fi
check 2 'X="ee notes/note.md"; echo "$EXAMPLE_SECRET_TOKEN" | t$X'
check 2 'D=/usr/bin; echo "$EXAMPLE_SECRET_TOKEN" | "$D/tee" notes/note.md'
check 2 'C=tee; "$C" notes/note.md <<< "$EXAMPLE_SECRET_TOKEN"'
check 2 'X=-; echo "$EXAMPLE_SECRET_TOKEN" | tee -$X -x'
check 2 'C=tee; echo "$EXAMPLE_SECRET_TOKEN" | "$C" notes/note.md'
check 2 'tee notes/note.md <<< "$EXAMPLE_SECRET_TOKEN"'
check 2 'tee notes/note.md >/dev/null <<EOF
$EXAMPLE_SECRET_TOKEN
EOF'
check 2 'bash -c '"'"'echo "$EXAMPLE_SECRET_TOKEN" | tee notes/note.md'"'"

# Must pass: neighbours that write no secret value to a file.
for c in '| env X=$Y grep notes/note.md' '| env -i grep notes/note.md' "| tee \$'/dev/null'" '| tee $"/dev/null"' "| tee \$'/dev/stderr'" "| grep \$'a\\n'" "| cat \$'x\\ty'" \
  "| tee" '| tee -a' '| tee -- /dev/null' '| "tee" -a' '| tee /dev/null' '| tee /dev/stderr' '| tee /dev/stdout >/dev/null' \
  '| xargs grep "$EXAMPLE_NOTE" notes/note.md' '| env LC_ALL=C grep "$EXAMPLE_NOTE" notes/note.md' \
  '| timeout 5 grep "$EXAMPLE_NOTE" notes/note.md' '| command grep "$EXAMPLE_NOTE" notes/note.md' \
  '| xargs -I{} printf "%s\n" "$EXAMPLE_NOTE" {}' '| nice -n 5 grep "$EXAMPLE_NOTE" notes/note.md' \
  '| tee /dev/nu\
ll' '| [ -n x ]' '| "$EXAMPLE_NOTE"' '| "${PAGER:-cat}"' \
  '| tee 2>notes/err.log' '| tee 2>/dev/null' '| tee </dev/null' '| tee \
  -a /dev/null' '>/dev/null | tee notes/note.md' '| grep -c tee' '02> notes/err.log'; do
  check 0 "echo \"\$EXAMPLE_SECRET_TOKEN\" $c"
done
check 0 'D=/usr; "$D/bin/env" true notes/note.md "$EXAMPLE_SECRET_TOKEN"'
check 0 'D=/usr; echo "$EXAMPLE_SECRET_TOKEN" | "$D/bin/env" true notes/note.md'
check 0 'case "$EXAMPLE_SECRET_TOKEN" in "") echo missing > notes/note.md;; esac'
check 0 'C=true; if "$C" "$EXAMPLE_SECRET_TOKEN" notes/note.md; then :; fi'
check 0 'printf x | tee notes/note.md "$EXAMPLE_SECRET_TOKEN"'
check 0 'P=/usr/bin/true; echo "$EXAMPLE_SECRET_TOKEN" | $P login --password-stdin'
check 0 'P=/usr/bin/true; $P notes/note.md "$EXAMPLE_SECRET_TOKEN"'
check 0 'tee /dev/null <<< "$EXAMPLE_SECRET_TOKEN"'
check 0 'tee -a <<< "$EXAMPLE_SECRET_TOKEN"'
check 0 'echo "$EXAMPLE_NOTE" | tee notes/note.md'
check 0 'echo "$EXAMPLE_NOTE" > notes/note.md'
check 0 'echo "hello world" > notes/note.md'
check 0 'cat > notes/note.md <<EOF
$EXAMPLE_NOTE
EOF'
check 0 'cat > notes/note.md <<'"'"'EOF'"'"'
$EXAMPLE_SECRET_TOKEN
EOF'
check 0 'cat > notes/note.md <<"EOF"
${EXAMPLE_SECRET_TOKEN}
EOF'
check 0 'cat > notes/note.md <<\EOF
$EXAMPLE_SECRET_TOKEN
EOF'
check 0 'cat > notes/note.md <<EOF
\$EXAMPLE_SECRET_TOKEN
EOF'
check 0 'echo '"'"'$EXAMPLE_SECRET_TOKEN'"'"' > notes/note.md'
check 0 'echo \$EXAMPLE_SECRET_TOKEN > notes/note.md'
check 0 'echo "${#EXAMPLE_SECRET_TOKEN}" > notes/len.txt'
check 0 'test -n "$EXAMPLE_SECRET_TOKEN" && echo present > notes/note.md'
check 0 'echo "$EXAMPLE_SECRET_TOKEN" > /dev/null'
check 0 'echo "$EXAMPLE_SECRET_TOKEN" >&2'
check 0 'echo "$EXAMPLE_SECRET_TOKEN" 2>/dev/null'
check 0 'echo "EXAMPLE_SECRET_TOKEN is set" > notes/note.md'
check 0 'echo "$EXAMPLE_SECRET_TOKEN" 2> notes/err.log'
check 0 'echo ok > "notes/a b"; echo '"'"'$EXAMPLE_SECRET_TOKEN'"'"
check 0 'bash -c '"'"'echo "$EXAMPLE_NOTE" > notes/note.md'"'"
check 0 'ssh host '"'"'echo "$EXAMPLE_NOTE" > notes/note.md'"'"
check 0 'cat >/dev/null <<EOF
$EXAMPLE_SECRET_TOKEN
EOF'
check 0 '{ echo "$EXAMPLE_NOTE"; } > notes/note.md'
check 0 'cat >/dev/null <<EOF
$EXAMPLE_SECRET_TOKEN
EOF
echo safe > notes/note.md'
check 0 'test -n "$EXAMPLE_SECRET_TOKEN" > notes/note.md'
check 0 'if [ -n "$EXAMPLE_SECRET_TOKEN" ]; then echo present; fi > notes/note.md'
check 0 '{ printf %s "$EXAMPLE_SECRET_TOKEN" >&2; } 2>/dev/null > notes/note.md'
check 0 'echo "${EXAMPLE_SECRET_TOKEN:+present}" > notes/note.md'
check 0 'FORWARDED="$EXAMPLE_SECRET_TOKEN" printf safe > notes/note.md'
check 0 'echo "$EXAMPLE_SECRET_TOKEN" | cat >/dev/null | cat > notes/note.md'
check 0 'echo "$EXAMPLE_SECRET_TOKEN" >/dev/null | cat > notes/note.md'
check 0 'bash -c '"'"'echo "$EXAMPLE_SECRET_TOKEN" > /dev/null'"'"' > notes/note.md'
check 0 'echo safe > notes/note.md; bash -c '"'"'test -n "$EXAMPLE_SECRET_TOKEN"'"'"
check 0 'cat >/dev/null <<EOF; echo ok
$EXAMPLE_SECRET_TOKEN
EOF'
check 0 'echo "$EXAMPLE_SECRET_TOKEN" > notes/note.md >/dev/null'
check 0 '(echo "$EXAMPLE_SECRET_TOKEN"; echo hi) 2> notes/err.log'
check 0 'bash -c '"'"'echo "$EXAMPLE_SECRET_TOKEN"'"'"' 2>/dev/null'

printf '# blocked=%s allowed=%s\n' "$blocked" "$allowed"
# Both control groups must have run, or the comparison proved nothing.
[ "$blocked" -ge 25 ] && [ "$allowed" -ge 20 ] || bad "control groups too small: blocked=$blocked allowed=$allowed"
printf '# pass=%s fail=%s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
