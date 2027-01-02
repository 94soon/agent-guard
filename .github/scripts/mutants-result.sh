#!/bin/sh
# mutants-result.sh DIRECTORY: whether the tests noticed each change that
# cargo-mutants tried. A run that tried nothing tells nothing, so it fails too.
set -eu
out=${1:?the folder mutants.out required}
count() { jq -er ".$1 | numbers" "$out/outcomes.json"; }
caught=$(count caught)
missed=$(count missed)
timeout=$(count timeout)
unviable=$(count unviable)
echo "$caught noticed by a test, $missed by none, $timeout ran out of time, $unviable did not build"
if ! [ -f "$out/missed.txt" ]; then
  echo '::error::The list of the changes that no test notices is missing'
  exit 1
fi
# A test that never ends notices a change, and so would one that is only slow.
while IFS= read -r change; do
  echo "::warning title=Ran out of time::$change"
done < "$out/timeout.txt"
while IFS= read -r change; do
  echo "::error title=No test notices::$change"
done < "$out/missed.txt"
if [ "$missed" -ne 0 ] || [ -s "$out/missed.txt" ]; then exit 1; fi
# Where every test ran out of time, the computer may just be too slow.
if [ "$caught" -eq 0 ]; then
  echo '::error::No test noticed a change in time'
  exit 1
fi
