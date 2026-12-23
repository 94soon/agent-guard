#!/bin/sh
# Usage: case-ledger.sh BASE OLD_SUITE... -- NEW_SUITE... [--accept FILE]
# Shows that moving, splitting or deduplicating tests lost no case: records
# what the OLD suites at BASE and the NEW suites in this work tree send to the
# CLI, and reports each BASE input that no NEW suite sends and whose command
# text is nowhere in tests/. Each suite's exit status and record count go to
# stderr.
#
# Reading the report:
#   lost: {"argv":...,"stdin":...}  one BASE call no NEW suite makes. TMP and
#       ROOT stand for temporary names and the tree.
#   partial: SUITE ...  an OLD suite exited non-zero. The recorder passes every
#       call, so failed assertions do this too, but a suite that stopped early
#       (set -e, || exit) recorded only part of its inputs. Check the log tail
#       above and the count before accepting. A log that ends in the suite
#       summary line (N passed, M failed) means the suite ran to the end.
# --accept FILE: after reading each line, put it in FILE as printed:
#   grep -E "^lost: " report >FILE
#   and add any partial line by hand.
#
# A suite may take CASE_LEDGER_SECONDS (default 120). For one partition of
# tests/run.sh, set AGENT_GUARD_TEST_SHARD and a longer limit; the suites that
# partition runs are recorded with it.
#
# Limits:
# - A suite that names its own CLI (a copy of the plugin, or the one of its
#   tree) records nothing for those calls.
# - A command or prompt text counts as kept when it is a substring of anything
#   under tests/, so a loss that differs only in argv or host is not caught.
# - Rows built in loops (in a unit suite, say) stay reported as lost.
# - Suites that call functions directly record nothing: leave them out of NEW.
# - Random values differ on every run: reported as lost, and --accept cannot
#   clear them.
# - On inputs of several hundred KB git grep prints "fatal"; they stay lost.
# - Lost lines print the input as is. Run only suites whose inputs are test
#   fixtures, never ones that put an environment value in an input.
set -u
usage() { sed -n '2,/^set /s/^#//p' "$0" >&2; exit 2; }
[ $# -ge 3 ] || usage
base=$1; shift
old='' new='' accept=/dev/null side=old
while [ $# -gt 0 ]; do
  case $1 in
    --) side=new ;;
    --accept) [ $# -ge 2 ] || usage; accept=$2; shift ;;
    *) if [ "$side" = old ]; then old="$old $1"; else new="$new $1"; fi ;;
  esac
  shift
done
[ -n "$old" ] && [ "$side" = new ] && [ -r "$accept" ] || usage

helper=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)/helpers/record-hook
root=$(git rev-parse --show-toplevel) || exit 2
work=$(mktemp -d /tmp/case-ledger.XXXXXX) && work=$(CDPATH= cd -- "$work" && pwd -P) || exit 2
cleanup() {
  # Never forced: a suite that wrote into the BASE work tree leaves it behind.
  if [ -d "$work/base" ] && ! git -C "$root" worktree remove "$work/base"; then
    echo "case-ledger: left $work/base" >&2
  else
    rm -rf "$work"
  fi
}
trap cleanup 0
trap 'exit 130' HUP INT TERM
git -C "$root" worktree add -q --detach "$work/base" "$base" || exit 2

n=0 failed=0
record() { # $1 ledger, $2 tree, $3 suite
  n=$((n + 1))
  run=$work/$n
  mkdir "$run" "$run/tmp" && cp "$helper" "$run/record-hook" || exit 2
  # AG_TEST_CLI is the CLI tests/helpers/agent-guard-personal runs.
  (cd "$2" && TMPDIR=$run/tmp AGENT_GUARD_TEST_BINARY=$run/record-hook AG_TEST_CLI=$run/record-hook \
    perl -e 'alarm shift; exec @ARGV' "${CASE_LEDGER_SECONDS:-120}" sh "$3") </dev/null >"$run/log" 2>&1
  status=$? count=0
  [ ! -f "$run/record-hook.ledger" ] || count=$(wc -l <"$run/record-hook.ledger" | tr -d ' ')
  echo "case-ledger: $3: exit $status, $count recorded" >&2
  # 142 is the alarm: a partial record would hide the cases it never reached.
  if [ "$status" -eq 142 ]; then
    echo "case-ledger: $3: timed out" >&2
    failed=1
  elif [ ! -s "$run/record-hook.ledger" ]; then
    echo "case-ledger: $3: no record" >&2
    tail -5 "$run/log" >&2
    failed=1
  else
    # Temporary names and the two trees differ between the runs.
    sed -e "s|$run/tmp/[^/\" ]*|TMP|g" -e "s|$2|ROOT|g" "$run/record-hook.ledger" >>"$1"
    if [ "$status" -ne 0 ] && [ "$1" = "$work/old" ]; then
      tail -5 "$run/log" >&2
      echo "partial: $3 exit $status, $count recorded" >>"$work/lost"
    fi
  fi
}
: >"$work/old"; : >"$work/new"; : >"$work/lost"
for suite in $old; do record "$work/old" "$work/base" "$suite"; done
for suite in $new; do record "$work/new" "$root" "$suite"; done
[ "$failed" -eq 0 ] || exit 1

sort -u -o "$work/old" "$work/old"
sort -u -o "$work/new" "$work/new"
comm -23 "$work/old" "$work/new" >"$work/gone"
while IFS= read -r entry; do
  text=$(printf '%s\n' "$entry" | jq -r '.stdin | objects | .tool_input.command? // .prompt // empty')
  if [ -n "$text" ]; then
    # Fixtures hold the text JSON-escaped. git grep reads a newline as "or",
    # so a text of several lines is searched only in that form.
    printf '%s' "$text" | jq -Rs . | sed 's/^"//; s/"$//' >"$work/pattern"
    case $text in
      *'
'*) ;;
      *) printf '%s\n' "$text" >>"$work/pattern" ;;
    esac
    # A file: some texts pass Linux's limit on one argument. A text git cannot
    # search stays reported.
    git -C "$root" grep -qF -f "$work/pattern" -- tests && continue
  fi
  printf 'lost: %s\n' "$entry"
done <"$work/gone" >>"$work/lost"
if grep -vxF -f "$accept" "$work/lost"; then
  echo "case-ledger: how to read and accept these lines: sh $0" >&2
  exit 1
fi
printf 'case-ledger: no case lost (%s recorded at %s, %s here)\n' \
  "$(wc -l <"$work/old" | tr -d ' ')" "$base" "$(wc -l <"$work/new" | tr -d ' ')"
