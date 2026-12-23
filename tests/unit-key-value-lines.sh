#!/bin/sh
# The KEY=value scan of a leaf with many lines: its time and its records.
#
# The scan reads the lines below a key once for the leaf, not once for each
# key, so the time grows with the length of the input alone and every key
# still gets the answer its own remaining lines give. Values are assembled at
# run time.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
SOURCE=${AGENT_GUARD_UNIT_SOURCE:-"$ROOT/plugins/agent-guard/bin/agent-guard"}
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-unit-key-value-lines.XXXXXX")
trap 'rm -rf "$CASE"' 0
sh "$ROOT/tests/helpers/extract-functions.sh" "$SOURCE" "$CASE" secretish_env_values
sed -e "1,/<<'AG_SECRETISH_AWK'\$/d" -e '/^AG_SECRETISH_AWK$/,$d' \
  "$CASE/secretish_env_values.sh" >"$CASE/program.awk"
python3 - "$CASE/program.awk" <<'PY'
import json
import os
import resource
import subprocess
import sys

FIELD = "tok" + "en"
UPPER = "API" + "_KEY"
VALUE = "q7synth" + "etic9Z"
OTHER = "zz9Pq" + "sample4"
FILL = "your-" + FIELD
# In proportion to the length, 8 times the input takes 8 times as long; with
# its square, 64 times. A limit between the two leaves each a factor of over 2
# for a runner whose speed changes, which a limit in seconds does not.
SIZE = 320 * 1024
LIMIT = 20
failed = False


def check(ok, name):
    global failed
    failed |= not ok
    print(f"{'ok' if ok else 'not ok'} - {name}")


def scan(text):
    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime
    try:
        done = subprocess.run(["awk", "-v", "record_mode=json", "-f", sys.argv[1]],
                              input=text.encode() + b"\x1e\n", stdout=subprocess.PIPE,
                              env={**os.environ, "LC_ALL": "C"}, check=True, timeout=15)
    except subprocess.TimeoutExpired:
        return [], float("inf")
    return done.stdout.decode().splitlines(), resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime - before


for name, head, line in (
    ("short lines", "", "ab\n"),
    ("lines of an open quote", f"{FIELD}='x\n", "ab\n"),
    ("placeholders", "", f"{FIELD}: {FILL}\n"),
    ("placeholders above a value", "", f"{UPPER}= [not set here] {VALUE}\n"),
):
    part = min(scan(head + line * (SIZE // 8 // len(line)))[1] for _ in range(3))
    full = scan(head + line * (SIZE // len(line)))[1]
    check(full < LIMIT * part, f"{name}: 320 KB takes {full:.2f} s of CPU time, "
          f"{full / part:.1f} times 40 KB, under {LIMIT}")


def row(name, lines, expected):
    records = [json.loads(record) for record in scan("\n".join(lines))[0]]
    check([r["literal"] if isinstance(r, dict) else r for r in records] == expected, name)


FILL_LINE = f"{FIELD}: {FILL}"
SEVEN = "the job sets it a bit later"
NOTE = f"{UPPER}= [not set here]"
row("eight words below the last placeholder are prose", [FILL_LINE, "so", FILL_LINE, SEVEN + " on"], [])
row("seven are not, though a placeholder above them has nine", [FILL_LINE, "so then", FILL_LINE, SEVEN],
    [FILL])
row("a Korean word marks only the empty notes above it",
    [f"{UPPER}= (empty)", "\uac12", f"{UPPER}= (unset)", "so"], ["(unset", "(unset)"])
row("each key records the values below it again", [f"{NOTE} {VALUE}", f"{NOTE} so", OTHER],
    ["[not", VALUE, OTHER, "[not", OTHER])
row("a key that ends a line owns the first word below", [f"{NOTE} {FIELD}:", OTHER, VALUE], ["[not", VALUE])
sys.exit(failed)
PY
