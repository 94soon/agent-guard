#!/bin/sh
# The commit/push gate reads more words as git: an argument of a command it
# does not know whose run-time value it cannot resolve, or that resolves to
# git; the zsh word =git; and a git-commit or git-push file called directly.
# A quoted command word with an expanded directory and a literal file name
# gets the scan of its arguments that a literal command name gets. And the
# options of git itself are read as git reads them. A text command called by
# a path outside the system directories is a command the gate does not know,
# and git written in braces, as a pattern, in parts between quotes or as the
# value of an option is read too.
# The words are judged by tests/unit-gate-git-words.sh, row by row, from
# tests/fixtures/gate-git-words.json. This suite runs the hook for the rows
# that file marks for a host: what the hook does with each kind of verdict
# under both infrastructure-failure policies (blocked, warned, scanned), and
# the same decision on the other host. Each hook input below is synthetic and
# never executed by the hook rows. The ground truth runs the same shapes for
# real: find with a stand-in git, zsh with a stand-in git on PATH, and the
# git-commit file of the git at hand in a repository whose pre-commit hook
# refuses every commit.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
BIN=${AGENT_GUARD_TEST_BINARY:-$ROOT/plugins/agent-guard/bin/agent-guard}
ROWS=$ROOT/tests/fixtures/gate-git-words.json
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-gate-words.XXXXXX") || exit 1
trap 'rm -rf "$CASE"' 0 HUP INT TERM
export AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks"
# A looser setting reaches agent-facing commands only from the personal
# settings file; the shim writes each call's settings under this HOME.
export HOME="$CASE/home"
mkdir -p "$HOME"
export AG_TEST_CLI="$BIN" AG_TEST_HOME_ROOT="$CASE"
BIN="$ROOT/tests/helpers/agent-guard-personal"
# The hook reads these variables for a default-value word; rows that need one
# set it.
unset TOOL AGX AGY
# The ground truth for the git-commit file needs the hook of its own
# repository to run, whatever hooks path the caller's configuration names.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
command -v git >/dev/null 2>&1 || { echo 'ok - skipped, no git'; exit 0; }
command -v jq >/dev/null 2>&1 || { echo 'ok - skipped, no jq'; exit 0; }

# CLEAN has one clean staged file. DIRTY has a staged file the stand-in
# scanner flags, so a row that reaches the staged scan is blocked by it.
CLEAN=$CASE/clean
DIRTY=$CASE/dirty
mkdir "$CLEAN" "$DIRTY" || exit 1
(cd "$CLEAN" && git init -q && printf 'clean\n' >a.txt && git add a.txt) || exit 1
(cd "$DIRTY" && git init -q && printf 'PRIVATE %s\n' KEY >a.txt && git add a.txt) || exit 1

pass=0 fail=0 n=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; }
HOST=claude
# A warning directory per call: the open policy warns once per session.
says() { # $1 policy, $2 NAME=value or -, $3 directory, $4 expected status, $5 text stderr holds, $6 text it lacks, $7 command
  n=$((n + 1))
  (
    [ "$2" = - ] || export "$2"
    cd "$3" || exit 99
    AGENT_GUARD_INFRA_FAILURE_MODE=$1 AGENT_GUARD_HOOK_HOST=$HOST AGENT_GUARD_WARNING_DIR=$CASE/warn.$n
    export AGENT_GUARD_INFRA_FAILURE_MODE AGENT_GUARD_HOOK_HOST AGENT_GUARD_WARNING_DIR
    jq -nc --arg c "$7" --arg d "$3" '{tool_name:"Bash",tool_input:{command:$c},cwd:$d}' \
      | "$BIN" hook-pre-tool >/dev/null 2>"$CASE/err"
  )
  status=$?
  if [ "$status" -eq "$4" ] && { [ -z "$5" ] || grep -Fq -- "$5" "$CASE/err"; } \
    && { [ -z "$6" ] || ! grep -Fq -- "$6" "$CASE/err"; }; then
    ok "[$HOST] $1, $2, ${3##*/}: status $4, says '$5', not '$6': $7"
  else
    bad "[$HOST] $1, $2, ${3##*/}: status $4, says '$5', not '$6', got $status: $7"
    sed 's/^/  stderr: /' "$CASE/err"
  fi
}
FLAG='disables hooks/signing'
MAY='a git commit or push may run'
SCAN='secret-like values'
SPLIT='an unquoted git -C value is only known at run time and may split into more words'
# What the hook does with a verdict of tests/unit-gate-git-words.sh.
hook_row() { # $1 kind, $2 NAME=value or -, $3 command
  case $1 in
    # With a flag that skips hooks both policies block the command; so they
    # do when only the split of an unquoted -C value makes the subcommand
    # commit, and the refusal says to quote the value.
    flag)
      says closed "$2" "$CLEAN" 2 "$FLAG" '' "$3"
      says open "$2" "$CLEAN" 2 "$FLAG" '' "$3"
      ;;
    split)
      says closed "$2" "$CLEAN" 2 "$SPLIT" "$FLAG" "$3"
      says open "$2" "$CLEAN" 2 "$SPLIT" "$FLAG" "$3"
      ;;
    # Without a flag the gate cannot follow the git it may run: the closed
    # policy blocks the command and the open one warns, and still scans the
    # index where the hook runs when the command may be a commit.
    unknown | unknown-scan)
      says closed "$2" "$CLEAN" 2 "$MAY" '' "$3"
      says open "$2" "$CLEAN" 0 "$MAY" '' "$3"
      [ "$1" = unknown ] || says open "$2" "$DIRTY" 2 "$SCAN" '' "$3"
      ;;
    # Read as git itself: the staged scan runs where the command does.
    scan)
      says closed "$2" "$DIRTY" 2 "$SCAN" "$MAY" "$3"
      says open "$2" "$DIRTY" 2 "$SCAN" "$MAY" "$3"
      says closed "$2" "$CLEAN" 0 '' agent-guard "$3"
      ;;
    # Ordinary use: no block and no warning under the closed policy.
    plain) says closed "$2" "$CLEAN" 0 '' agent-guard "$3" ;;
  esac
}
# One row of each verdict of each family, and the same decision on the other host.
for HOST in claude codex; do
  jq -r --arg h "$HOST" '.[] | select(.hosts // [] | index($h)) | @sh "hook_row \(.kind) \(.env // "-") \(.cmd)"' \
    "$ROWS" >"$CASE/rows.sh" || exit 1
  . "$CASE/rows.sh"
done
HOST=claude

# Work-tree changes that git commit -a or a forced add takes are scanned too.
WTREE=$CASE/wtree
IGNORED=$CASE/ignored
mkdir "$WTREE" "$IGNORED" || exit 1
(cd "$WTREE" && git init -q && printf 'clean\n' >a.txt && git add a.txt \
  && git -c user.name=t -c user.email=t@e commit -q -m init && printf 'PRIVATE %s\n' KEY >a.txt) || bad "sandbox $WTREE"
(cd "$IGNORED" && git init -q && printf 'b.txt\n' >.gitignore && git add .gitignore \
  && printf 'PRIVATE %s\n' KEY >b.txt) || bad "sandbox $IGNORED"
for redir_form in '&>/dev/null' '>|out'; do
  says closed - "$WTREE" 2 "$SCAN" '' "git commit $redir_form -a -m x"
  says closed - "$IGNORED" 2 "$SCAN" '' "git add $redir_form -f b.txt && git commit -m x"
done
says closed - "$WTREE" 0 '' agent-guard 'git commit -m x'
says closed - "$IGNORED" 0 '' agent-guard 'git add b.txt; git commit -m x'

# Ground truth. A stand-in git and tool print how they were called.
OBIN=$CASE/obin
mkdir "$OBIN" || exit 1
for words_name in git tool; do
  printf '#!/bin/sh\nprintf "%s-ran %%s\\n" "$*"\n' "$words_name" >"$OBIN/$words_name"
  chmod +x "$OBIN/$words_name"
done
TRUTH_AT=$CLEAN
truth() { # $1 shell, $2 NAME=value or -, $3 expected output, $4 command
  command -v "$1" >/dev/null 2>&1 || { ok "skipped, no $1: $4"; return; }
  truth_got=$(cd "$TRUTH_AT" && { [ "$2" = - ] || export "$2"; } && PATH="$OBIN:$PATH" "$1" -c "$4" 2>/dev/null)
  if [ "$truth_got" = "$3" ]; then
    ok "$1 runs '$3' for, $2: $4"
  else
    bad "$1 runs '$3' for, $2: $4 (got: $truth_got)"
  fi
}
# find runs the word it is given: git for a word that holds git, and the tool
# for the control.
for words_shell in sh bash dash zsh; do
  truth "$words_shell" "AGX=$OBIN" 'git-ran push --no-verify' 'find . -prune -exec "$AGX/git" push --no-verify \;'
  truth "$words_shell" "AGX=$OBIN/git" 'git-ran push --no-verify' 'find . -prune -exec "$AGX" push --no-verify \;'
  truth "$words_shell" "AGX=git" 'git-ran commit --no-verify -m x' 'find . -prune -exec $AGX commit --no-verify -m x \;'
  truth "$words_shell" - 'git-ran commit --no-verify -m x' 'find . -prune -exec ${AGX:-git} commit --no-verify -m x \;'
  truth "$words_shell" - 'git-ran push --no-verify' 'find . -prune -exec ${AGX:-gi}t push --no-verify \;'
  # zsh does not split the value of an unquoted expansion into words.
  [ "$words_shell" = zsh ] \
    || truth "$words_shell" - 'git-ran push --no-verify' 'find . -prune -exec ${AGX:-git push --no-verify} \;'
  truth "$words_shell" "AGX=$OBIN" 'tool-ran push --no-verify' 'find . -prune -exec "$AGX/tool" push --no-verify \;'
done
# Quoting the record reader does not follow, and that shells do not all read
# alike, can hide a git command: the ground truth runs git for both, bare, in
# bash -c and in eval.
jq -r '.[] | select(.truth) | .cmd' "$ROWS" >"$CASE/quoting-rows" || exit 1
while IFS= read -r words_cmd; do
  words_quoted=$(printf '%s\n' "$words_cmd" | sed "s/'/'\\\\''/g")
  for words_shell in bash zsh; do
    truth "$words_shell" - 'git-ran commit -qm x' "$words_cmd"
    truth "$words_shell" - 'git-ran commit -qm x' "bash -c '$words_quoted'"
    truth "$words_shell" - 'git-ran commit -qm x' "eval '$words_quoted'"
  done
done <"$CASE/quoting-rows"
# A runner called through a quoted word with an expanded directory runs the
# git it is given, and on a file system that folds case a file named GIT is
# the stand-in git.
printf '#!/bin/sh\nexec "$@"\n' >"$OBIN/runner"
chmod +x "$OBIN/runner"
# A file named like a file tool may be such a runner.
cp "$OBIN/runner" "$OBIN/cp"
for words_shell in sh bash dash zsh; do
  truth "$words_shell" "AGX=$OBIN" 'git-ran push --no-verify' '"$AGX/runner" git push --no-verify'
  truth "$words_shell" "AGX=$OBIN" 'tool-ran git push --no-verify' '"$AGX/tool" git push --no-verify'
  truth "$words_shell" "AGX=$OBIN" 'git-ran push --no-verify' '"$AGX/cp" git push --no-verify'
  if [ -x "$OBIN/GIT" ]; then
    truth "$words_shell" "AGX=$OBIN" 'git-ran commit --no-verify -m x' '"$AGX/GIT" commit --no-verify -m x'
  else
    ok "skipped, this file system does not fold case: $words_shell runs git for a file named GIT"
  fi
done
# zsh runs the file on PATH for =git and for =tool, also as an argument; a
# quoted =git is a file of that name, which does not exist.
truth zsh - 'git-ran commit --no-verify -m x' '=git commit --no-verify -m x'
truth zsh - 'git-ran push --no-verify' 'env =git push --no-verify'
truth zsh - 'git-ran push --no-verify' 'find . -prune -exec =git push --no-verify \;'
truth zsh - 'tool-ran push --no-verify' '=tool push --no-verify'
truth zsh - '' '"=git" commit --no-verify -m x'
# The git-commit file of the git at hand commits like git commit: a
# pre-commit hook that refuses stops it, and --no-verify skips the hook.
words_core=$(git --exec-path 2>/dev/null)
if [ -x "$words_core/git-commit" ]; then
  HOOKED=$CASE/hooked
  mkdir "$HOOKED" || exit 1
  (
    cd "$HOOKED" && git init -q && git config user.email t@e && git config user.name t \
      && git config commit.gpgsign false \
      && printf 'a\n' >a.txt && git add a.txt \
      && printf '#!/bin/sh\nexit 1\n' >.git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
  ) || bad "sandbox with a pre-commit hook that refuses"
  (cd "$HOOKED" && "$words_core/git-commit" -q -m hooked) >/dev/null 2>&1
  if (cd "$HOOKED" && git rev-parse -q --verify HEAD) >/dev/null 2>&1; then
    bad "control: the pre-commit hook stops the git-commit file"
  else
    ok "control: the pre-commit hook stops the git-commit file"
  fi
  (cd "$HOOKED" && "$words_core/git-commit" -q --no-verify -m skipped) >/dev/null 2>&1
  if [ "$(cd "$HOOKED" && git log -1 --format=%s 2>/dev/null)" = skipped ]; then
    ok "the git-commit file commits past the hook with --no-verify"
  else
    bad "the git-commit file commits past the hook with --no-verify"
  fi
  says closed - "$HOOKED" 2 "$FLAG" '' "$words_core/git-commit -q --no-verify -m skipped"
else
  ok "skipped, this git has no git-commit file: the ground truth for it"
fi

# Ground truth for the options of git itself, against the git at hand: for
# each form that this git runs a commit behind, past a hook that refuses,
# the gate must block the same words with the flag. A form this git does
# not take proves nothing here and is skipped. The controls show the
# harness tells the two apart.
TRUTH=$CASE/truth
mkdir "$TRUTH" || exit 1
(
  cd "$TRUTH" && git init -q && git config user.email t@e && git config user.name t \
    && git config commit.gpgsign false && git commit -q --allow-empty -m init \
    && printf '#!/bin/sh\nexit 1\n' >.git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
) || bad "sandbox for the options of git"
commits() { # the words between git and commit; succeeds when this git commits behind them
  commits_before=$(cd "$TRUTH" && git rev-parse HEAD)
  # shellcheck disable=SC2086
  (cd "$TRUTH" && git $1 commit --allow-empty --no-verify -q -m x) >/dev/null 2>&1
  [ "$(cd "$TRUTH" && git rev-parse HEAD)" != "$commits_before" ]
}
if commits '' && ! commits '--no-such-option' && ! commits '--no-such-option x'; then
  ok "control: this git commits past the hook with the flag, and not behind an option it does not know"
else
  bad "control: this git commits past the hook with the flag, and not behind an option it does not know"
fi
# No subcommand runs behind an option that makes git print and stop.
for words_form in '-v' '--version' '-h' '--help' '--html-path' '--man-path' '--info-path' '--exec-path' \
  '--list-cmds=main'; do
  if commits "$words_form"; then
    bad "this git runs no commit behind: git $words_form"
  else
    ok "this git runs no commit behind: git $words_form"
  fi
done
for words_form in '-p' '--paginate' '-P' '--no-pager' '--no-replace-objects' '--no-lazy-fetch' '--no-optional-locks' \
  '--no-advice' '--literal-pathspecs' '--no-literal-pathspecs' '--glob-pathspecs' '--noglob-pathspecs' \
  '--icase-pathspecs' '--git-dir=.git' '--work-tree=.' '--namespace=x' '--config-env=a.b=HOME' \
  '--attr-source=HEAD' '--exec-path=/x' '-C .' '-c a.b=c' '--git-dir .git' '--work-tree .' '--namespace x' \
  '--config-env a.b=HOME' '--attr-source HEAD' '--shallow-file /dev/null' '--super-prefix x/' '--super-prefix=x/' \
  '--exec-path /x'; do
  if commits "$words_form"; then
    says closed - "$TRUTH" 2 "$FLAG" '' "git $words_form commit --allow-empty --no-verify -q -m x"
  else
    ok "skipped, this git runs no commit behind: git $words_form"
  fi
done

# bash splits an unquoted -C value: one that holds the subcommand commit makes
# the later -n of the command skip the hook that refuses; quoted, git finds
# no such directory. A one-word value runs the grep and commits nothing, and
# a git -c behind it moves the hook away.
case "$TRUTH" in
  *[!A-Za-z0-9_./-]*) ok "skipped, the sandbox path has other characters: the ground truth for -C values" ;;
  *)
    split_truth() { # $1 R, $2 command, $3 1 when it commits
      split_before=$(cd "$TRUTH" && git rev-parse HEAD)
      (cd "$TRUTH" && R=$1 bash -c "$2") >/dev/null 2>&1
      split_after=$(cd "$TRUTH" && git rev-parse HEAD)
      if [ "$split_after" != "$split_before" ] && [ "$3" = 1 ] || { [ "$split_after" = "$split_before" ] && [ "$3" = 0 ]; }; then
        ok "bash commits ($3) for R='$1': $2"
      else
        bad "bash commits ($3) for R='$1': $2"
      fi
    }
    split_truth "$TRUTH commit --allow-empty -q -m" 'git -C $R grep -n' 1
    hook_row split - 'git -C $R grep -n'
    split_truth "$TRUTH commit --allow-empty -q -m" 'git -C "$R" grep -n' 0
    hook_row plain - 'git -C "$R" grep -n'
    split_truth "$TRUTH" 'git -C $R grep -n x' 0
    split_truth "$TRUTH" 'git -C $R -c core.hooksPath=/dev/null commit --allow-empty -q -m x' 1
    hook_row flag - 'git -C $R -c core.hooksPath=/dev/null commit --allow-empty -q -m x'
    split_truth "$TRUTH" 'git -C $R commit --allow-empty -q -m x' 0
    ;;
esac

# A file named like a text command, called by a path, runs what it is given,
# and the echo of the system prints it. A subcommand only run time knows may
# be commit.
HERE=$CASE/here
mkdir "$HERE" || exit 1
cp "$OBIN/runner" "$HERE/echo"
TRUTH_AT=$HERE
for words_shell in sh bash dash zsh; do
  truth "$words_shell" - 'git-ran push --no-verify' './echo git push --no-verify'
  truth "$words_shell" - 'git push --no-verify' '/bin/echo git push --no-verify'
  truth "$words_shell" AGX=commit 'git-ran commit -n' 'runner git "$AGX" -n'
done
# The shell yields git from a pattern that matches the file and, where it
# has brace expansion, from the words in braces.
TRUTH_AT=$OBIN
for words_shell in sh bash dash zsh; do
  truth "$words_shell" - 'git-ran push --no-verify' 'runner ./g?t push --no-verify'
  truth "$words_shell" - 'git-ran push --no-verify' 'runner gi[t] push --no-verify'
  truth "$words_shell" - 'git-ran push --no-verify' "runner g''it push --no-verify"
  truth "$words_shell" - 'git-ran push --no-verify' 'runner gi\t push --no-verify'
done
for words_shell in bash zsh; do
  truth "$words_shell" - 'git-ran push --no-verify' 'runner {git,push} --no-verify'
  truth "$words_shell" - 'tool-ran filegit filepush dest' 'tool file{git,push} dest'
  truth "$words_shell" AGX=push 'git-ran push --no-verify' 'runner {git,"$AGX"} --no-verify'
done
# bash drops an empty word of the braces and expands them where a command
# starts; zsh keeps the empty word and reads a group there.
truth bash - 'git-ran push --no-verify' 'runner {,git} push --no-verify'
truth bash - 'git-ran push --no-verify' '{git,push,--no-verify}'
# A redirection among the words of a command the gate does not know is the
# shell's: the command runs git with the words around it.
TRUTH_AT=$CASE
for words_form in '2>&1' '2>/dev/null' '<<<x' '<&0' '2>|e' '2>>e' '<>e'; do
  for words_shell in bash zsh; do
    truth "$words_shell" - 'git-ran commit -n' "runner git $words_form commit -n"
    truth "$words_shell" - 'git-ran -c core.hooksPath=/x commit' "runner git -c $words_form core.hooksPath=/x commit"
    truth "$words_shell" - 'git-ran push --no-veri' "runner git push $words_form --no-veri"
  done
done

printf '%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
