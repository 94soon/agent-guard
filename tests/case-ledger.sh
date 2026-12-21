#!/bin/sh
# Usage: case-ledger.sh BASE OLD_SUITE... -- NEW_SUITE... [--accept FILE]
# Shows that moving, splitting or deduplicating tests lost no case: records
# what the OLD suites at BASE and the NEW suites in this work tree send to the
# CLI, and reports each BASE input that no NEW suite sends and whose command
# text is nowhere in tests/. --accept takes a file of reported "lost: " lines.
# Suites that call functions directly record nothing: leave them out of NEW,
# their rows count through the tests/ search. A suite that draws random values
# reports them as lost.
set -u
usage() { sed -n '2s/^# //p' "$0" >&2; exit 2; }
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
  (cd "$2" && TMPDIR=$run/tmp AGENT_GUARD_TEST_BINARY=$run/record-hook \
    perl -e 'alarm 120; exec @ARGV' sh "$3") </dev/null >"$run/log" 2>&1
  # 142 is the alarm: a partial record would hide the cases it never reached.
  if [ $? -eq 142 ]; then
    echo "case-ledger: $3: timed out" >&2
    failed=1
  elif [ ! -s "$run/record-hook.ledger" ]; then
    echo "case-ledger: $3: no record" >&2
    tail -5 "$run/log" >&2
    failed=1
  else
    # Temporary names and the two trees differ between the runs.
    sed -e "s|$run/tmp/[^/\" ]*|TMP|g" -e "s|$2|ROOT|g" "$run/record-hook.ledger" >>"$1"
  fi
}
: >"$work/old"; : >"$work/new"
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
done <"$work/gone" >"$work/lost"
grep -vxF -f "$accept" "$work/lost" && exit 1
printf 'case-ledger: no case lost (%s recorded at %s, %s here)\n' \
  "$(wc -l <"$work/old" | tr -d ' ')" "$base" "$(wc -l <"$work/new" | tr -d ' ')"
