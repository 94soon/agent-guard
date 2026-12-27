#!/usr/bin/env sh
# The cat, head and printenv wrappers leave a file the user redirects to as the
# real program writes it, and still mask what reaches the transcript (94S-4017).
# Each case runs like a Claude Code call: a shell that loaded only the functions
# of the rc setup-shell wrote, with stdout and stderr on one task output file.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-wrapper-files.XXXXXX") || exit 1
trap 'rm -rf "$CASE"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$CASE/bin" "$CASE/home" "$CASE/work" "$CASE/claude-501/project/session/tasks"
ln -s "$ROOT/tests/fixtures/mock-gitleaks" "$CASE/bin/gitleaks"
ln -s "$ROOT/plugins/agent-guard/bin/agent-guard" "$CASE/bin/agent-guard"
export HOME="$CASE/home" PATH="$CASE/bin:$PATH" CLAUDECODE=1
export AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
unset AI_AGENT AGENT_GUARD_BIN AGENT_GUARD_COMMAND_WRAPPING AGENT_GUARD_GITLEAKS_BIN

# A plugin install, which the resolver checks file by file.
export CACHE="$CASE/cache"
version=$(agent-guard version)
version=${version##* }
mkdir "$CACHE"
cp -R "$ROOT/plugins/agent-guard" "$CACHE/$version"
ln -s "$version" "$CACHE/current"

cd "$CASE/work" || exit 1
VALUE=wrapper-synthetic-value
export DEMO_PASSWORD="$VALUE"
printf 'DB_PASSWORD=%s\n' "$VALUE" >secret
printf 'DB_PASSWORD=%s\n\000tail without a newline' "$VALUE" >bytes

fail=0
ok() { printf 'ok - %s\n' "$*"; }
not_ok() { fail=1; printf 'not ok - %s\n' "$*"; }

# Run $1 in $shell with stdout on $2 and stderr on $3, as Claude Code does: more
# commands follow, so the shell does not replace itself with the last one.
run_call() {
  "$shell" -c '. "$1"; eval "$2"; rc=$?; :; exit "$rc"' _ "$CASE/snapshot.$shell" "$1" \
    </dev/null >>"$2" 2>>"$3"
}
TASK="$CASE/claude-501/project/session/tasks/call.output"

# $1 = command that writes to out and err: the same files and status as with the
# real programs, and nothing in the transcript that they do not write there.
same_as_real() {
  rm -f out err "$TASK"
  run_call "$1" "$TASK" "$TASK"
  got=$?
  mv "$TASK" "$CASE/got.transcript"
  mv out "$CASE/got.out"
  [ ! -f err ] || mv err "$CASE/got.err"
  "$shell" -c "$1" </dev/null >"$CASE/want.transcript" 2>&1
  want=$?
  [ -f err ] || rm -f "$CASE/got.err"
  if [ "$got" = "$want" ] && cmp -s out "$CASE/got.out" \
     && cmp -s "$CASE/want.transcript" "$CASE/got.transcript" \
     && { [ ! -f err ] || cmp -s err "$CASE/got.err"; }; then
    ok "$shell keeps the real bytes: $1"
  else
    not_ok "$shell keeps the real bytes (status $got, want $want): $1"
  fi
}

# $1 = command, $2 and $3 = its stdout and stderr (default: the task file). The
# value appears in no file, and the mark shows that the wrapper ran.
masked() {
  rm -f out err other "$TASK"
  run_call "$1" "${2:-$TASK}" "${3:-$TASK}"
  if grep -q "$VALUE" "${2:-$TASK}" "${3:-$TASK}" \
     || ! grep -qF '[REDACTED]' "${4:-${2:-$TASK}}"; then
    not_ok "$shell masks${2:+ (stdout ${2##*/}, stderr ${3##*/})}: $1"
  else
    ok "$shell masks${2:+ (stdout ${2##*/}, stderr ${3##*/})}: $1"
  fi
}

HEREDOC="cat > out <<'EOF'
답에 \"token:\"이라고 적힌 글과 12,154문단, agent-guard, GitHub를 봅니다.
**굵은 글**이 있습니다.
EOF"

if [ "$#" -eq 0 ]; then
  set -- bash zsh
  if CI=true sh "$ROOT/tests/shell-wrapper-files.sh" no-such-shell >/dev/null 2>&1; then
    not_ok "a shell missing in CI fails this suite"
  else
    ok "a shell missing in CI fails this suite"
  fi
fi
for shell; do
  if ! command -v "$shell" >/dev/null 2>&1; then
    if [ -n "${CI:-}" ]; then not_ok "$shell is not installed"; else ok "$shell is not installed; skipped"; fi
    continue
  fi
  agent-guard setup-shell --rc "$CASE/rc" >/dev/null 2>&1
  "$shell" -c '. "$1"; typeset -f' _ "$CASE/rc" >"$CASE/snapshot.$shell" 2>/dev/null

  same_as_real "$HEREDOC"
  same_as_real 'cat bytes > out'
  same_as_real 'printf "first\n" > out; cat bytes >> out'
  same_as_real 'set -C; cat bytes >| out'
  same_as_real 'head -c 40 bytes > out'
  same_as_real 'printenv DEMO_PASSWORD > out'
  same_as_real 'cat secret missing > out'
  same_as_real 'cat secret missing > out 2> err'
  same_as_real 'cat secret missing > out 2>&1'
  same_as_real 'cat secret > out 2>/dev/null'
  same_as_real '{ cat secret; head -n 1 bytes; } > out'
  same_as_real 'for f in secret bytes; do cat "$f"; done > out'
  same_as_real 'save() { cat "$1"; }; save bytes > out'
  same_as_real '( cat bytes ) > out'
  same_as_real '( cat bytes ) > out 2>&1'
  # bash 3.2 replaces a background job with the program a function runs through
  # `command`, so the file stayed empty with status 0 (94S-4048).
  same_as_real 'cat bytes > out & wait'
  same_as_real 'head -c 40 bytes > out & wait'
  same_as_real 'printenv DEMO_PASSWORD > out & wait'
  same_as_real 'cat secret missing > out & wait $!'
  same_as_real 'save() { cat bytes; echo "status $?"; }; save > out & wait'

  masked 'cat secret & wait'
  masked '{ echo first; cat secret; } & wait'
  masked 'agx cat secret & wait'
  masked '__agentguard_plugin_base=$CACHE __agentguard_bin=$CACHE/current/bin/agent-guard; cat secret & wait'
  masked 'cat secret'
  masked 'cat secret 2>/dev/null'
  masked 'cat secret 2>&1'
  masked 'cat secret 2> err'
  masked '( cat secret ) 2>/dev/null'
  masked 'head -n 1 secret'
  masked 'printenv DEMO_PASSWORD'
  masked 'cat secret | tr a-z a-z'
  masked '{ cat secret >&3; } 3>&1 > out'
  # Where a `!` command writes is not known, so no layout but the one above may
  # count as a redirection.
  masked 'cat secret' "$CASE/plain" "$CASE/plain"
  masked 'cat secret' "$CASE/plain-out" "$CASE/plain-err"
  masked 'cat secret 2>/dev/null' "$CASE/split-out" "$TASK"
  masked 'cat secret 2>&1' "$CASE/joined-out" "$TASK"
done

exit "$fail"
