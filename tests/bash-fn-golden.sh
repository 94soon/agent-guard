#!/bin/sh
# Usage: sh bash-fn-golden.sh [--update | [--controls] [FUNCTION...]]
# The tables in tests/fixtures/bash-fn are what the shell functions the Rust
# core ports give now (tests/helpers/
# bash-fn-golden.py), under this machine's awk and grep. A run that finds a
# difference fails; --update writes the tables and SOURCES (the checksums
# tests/repo-rules.sh holds the Bash check's shell code to) after a change that
# is meant. The awk and grep are the system's, so this runs on macOS only; a
# runner whose awk differs from the one that made the tables fails here, and
# the report names the tool versions. Named functions limit the comparison and
# skip the control unless --controls is passed.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
TABLES=$ROOT/tests/fixtures/bash-fn
[ "$(uname -s)" = Darwin ] || { echo 'bash-fn-golden: needs the macOS awk and grep' >&2; exit 2; }
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-golden.XXXXXX")
trap 'rm -rf "$CASE"' 0 HUP INT TERM
mkdir "$CASE/new"
controls=false
update=false
case ${1:-} in
  --update)
    shift
    [ "$#" -eq 0 ] || { echo 'bash-fn-golden: --update needs all functions' >&2; exit 2; }
    update=true
    ;;
  --controls) shift; controls=true ;;
esac
[ "$#" -ne 0 ] || controls=true
{ sw_vers | tr '\n' ' '; /usr/bin/awk --version; /usr/bin/grep --version | sed 1q; } >&2 || true
python3 -I "$ROOT/tests/helpers/bash-fn-golden.py" "$CASE/new" "$@"
sh "$ROOT/tests/helpers/bash-parity-sources.sh" "$ROOT" >"$CASE/new/SOURCES"
if [ "$update" = true ]; then
  mkdir -p "$TABLES"
  rm -f "$TABLES"/*
  cp "$CASE"/new/* "$TABLES/"
  echo "bash-fn-golden: wrote $(ls "$TABLES" | wc -l | tr -d ' ') files to tests/fixtures/bash-fn"
  exit 0
fi
expected=$TABLES
if [ "$#" -ne 0 ]; then
  expected=$CASE/expected
  mkdir "$expected"
  for table in "$CASE/new/"*; do
    cp "$TABLES/${table##*/}" "$expected/"
  done
fi
if diff -r "$CASE/new" "$expected" >"$CASE/diff" 2>&1; then
  echo 'ok - the golden tables are what the shell functions give'
else
  echo 'not ok - the golden tables differ from what the shell functions give; after a change that is meant, run: sh tests/bash-fn-golden.sh --update' >&2
  cut -c1-300 "$CASE/diff" | head -30 >&2
  exit 1
fi
[ "$controls" = true ] || exit 0
# The control: a function that gives another answer must fail the comparison.
mkdir "$CASE/control"
cp -R "$ROOT/plugins/agent-guard/bin" "$CASE/control/bin"
awk '$0 == "  return \"$((1 - qh_open))\"" { print "  return 0"; next } { print }' \
  "$ROOT/plugins/agent-guard/bin/lib/bash-paths.sh" >"$CASE/control/bin/lib/bash-paths.sh"
cmp -s "$ROOT/plugins/agent-guard/bin/lib/bash-paths.sh" "$CASE/control/bin/lib/bash-paths.sh" \
  && { echo 'not ok - the control could not change bash_quoting_may_hide_name' >&2; exit 1; }
mkdir "$CASE/control/out"
AGENT_GUARD_UNIT_SOURCE=$CASE/control/bin/agent-guard python3 -I "$ROOT/tests/helpers/bash-fn-golden.py" \
  "$CASE/control/out" bash_quoting_may_hide_name
if cmp -s "$CASE/control/out/bash_quoting_may_hide_name.jsonl" "$TABLES/bash_quoting_may_hide_name.jsonl"; then
  echo 'not ok - the control: a changed function left its golden table the same' >&2
  exit 1
fi
echo 'ok - a changed function no longer matches its golden table'
