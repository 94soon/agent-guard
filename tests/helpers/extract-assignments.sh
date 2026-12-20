#!/bin/sh
# Usage: sh extract-assignments.sh SOURCE EXISTING_OUTPUT_DIR NAME...
# Writes OUTPUT/NAME.sh holding the top-level assignment NAME=... as the CLI
# makes it, so a unit suite that sources extracted functions gets the globals
# the CLI prepared for them without a second copy of their values. A value
# in single quotes may span lines. The code modules in lib/ beside SOURCE are
# read with it, as extract-functions.sh reads them.
set -eu
SOURCE=$1 OUTPUT=$2
shift 2
[ "$#" -gt 0 ] || exit 2
FILES=$SOURCE
for lib in "$(dirname -- "$SOURCE")"/lib/*.sh; do
  [ -f "$lib" ] || continue
  FILES="$FILES
$lib"
done
for name do
  # shellcheck disable=SC2086
  (IFS='
' && set -f && awk -v name="$name" '
    function quotes(s,   t) { t = s; return gsub(/\047/, "", t) }
    !copying && index($0, name "=") == 1 { starts++; copying = 1; open = 0 }
    copying {
      print
      open = (open + quotes($0)) % 2
      if (!open) { ends++; copying = 0 }
    }
    END { if (starts != 1 || ends != 1 || copying) exit 1 }
  ' $FILES) >"$OUTPUT/$name.sh" || {
    printf 'not ok - cannot isolate %s exactly once\n' "$name" >&2
    exit 1
  }
  sh -n "$OUTPUT/$name.sh"
done
