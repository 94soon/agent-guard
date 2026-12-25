#!/usr/bin/env sh
# Merges the parts of the native hook core comparison (native-platforms.yml,
# native-redaction.yml).
#
#   sh .github/scripts/merge-hook-core-parts.sh CORPUS N PARTS OUT
#
# PARTS holds hook-core-part-1 to hook-core-part-N, each with the reports
# tests/native-hook-differential.sh wrote for that part. OUT gets one
# native-hook-differential.json for the whole corpus and every other report
# the parts wrote. It fails when a part or its report is missing, a part did
# not finish or found a difference, the parts did not compare every case of
# CORPUS exactly once, the parts disagree on what they compared, a report has a
# field this merge does not know, two parts wrote different files under one
# name, or no part answered a tool of native-hook-native-allow.json.
set -eu
corpus=${1:?corpus required}
n=${2:?part count required}
parts=${3:?parts directory required}
out=${4:?output directory required}
case $n in
  '' | *[!0-9]* | 0*) echo "merge-hook-core-parts: the part count is a number above 0, not: $n" >&2; exit 2 ;;
esac
found=$(find "$parts" -mindepth 1 -maxdepth 1 -name 'hook-core-part-*' | wc -l | tr -d ' ')
[ "$found" = "$n" ] || { echo "::error::$found part directories, not $n" >&2; exit 1; }
set --
k=1
while [ "$k" -le "$n" ]; do
  dir=$parts/hook-core-part-$k
  [ -f "$dir/native-hook-differential.json" ] || { echo "::error::part $k left no comparison report" >&2; exit 1; }
  for file in "$dir"/native-hook-*.json; do
    name=${file##*/}
    [ "$name" != native-hook-differential.json ] || continue
    if [ -e "$out/$name" ]; then
      cmp -s "$file" "$out/$name" || { echo "::error::the parts wrote different $name" >&2; exit 1; }
    else
      cp "$file" "$out/$name"
    fi
  done
  set -- "$@" "$dir/native-hook-differential.json"
  k=$((k + 1))
done
# The tools the core must answer over the whole corpus; every part wrote the
# same list (checked above).
allow=$out/native-hook-native-allow.json
[ -f "$allow" ] || { echo "::error::the parts left no native-hook-native-allow.json" >&2; exit 1; }
jq -s --slurpfile corpus "$corpus" --slurpfile allow "$allow" '
  def fail($why): error("merge-hook-core-parts: " + $why);
  def same($name): (map(.[$name]) | unique) as $u
    | if ($u | length) == 1 then $u[0] else fail("the parts differ in " + $name) end;
  def total(f): map(f) | add;
  def counts(f): map(f | to_entries[]) | group_by(.key) | map({key: .[0].key, value: (map(.value) | add)}) | from_entries;
  . as $parts
  | ["tool", "platform", "entry", "locale", "baseline", "candidate", "scanner_version", "scanner_sha256",
     "corpus_sha256", "compared", "not_compared", "manifest_commands_run", "case_count", "complete", "aborted",
     "differences", "different_cases", "native", "native_expected", "native_late", "native_slow",
     "native_on_deny_matches", "expected_deny", "cases"] as $known
  | {native: ["allow", "allow_by_tool", "allowed_unclean", "block", "defer", "notice"], native_expected: ["steps", "unexpected"],
     native_late: ["cases", "steps"], native_slow: ["cases", "steps"],
     native_on_deny_matches: ["decided", "deferred", "steps", "untraced"],
     expected_deny: ["missed", "native_reasons", "not_deferred_as_expected", "steps"]} as $inner
  | if any($parts[]; . as $p | (keys | sort) != ($known | sort)
      or any($inner | to_entries[]; ($p[.key] | type) != "object" or ($p[.key] | keys) != .value))
    then fail("a report has a field this merge does not know, or lacks one") else . end
  | if any($parts[]; .complete != true or .differences != 0 or .case_count != (.cases | length))
    then fail("a part did not finish, found a difference, or miscounted its cases") else . end
  | ($corpus[0] | map(.name)) as $names
  | ($parts | map(.cases[].name)) as $got
  | if ($got | length) != ($names | length) or ($got | sort) != ($names | sort)
    then fail("the parts compared \($got | length) cases, not the \($names | length) of the corpus once each") else . end
  | {
      tool: same("tool"),
      platform: ($parts | map(.platform) | unique | join("; ")),
      entry: same("entry"), locale: same("locale"), baseline: same("baseline"), candidate: same("candidate"),
      scanner_version: same("scanner_version"), scanner_sha256: same("scanner_sha256"),
      corpus_sha256: same("corpus_sha256"), compared: same("compared"), not_compared: same("not_compared"),
      manifest_commands_run: ($parts | map(.manifest_commands_run[]) | unique),
      case_count: total(.case_count),
      complete: true,
      aborted: null,
      differences: 0,
      different_cases: [],
      native: {
        allow: total(.native.allow), block: total(.native.block), notice: total(.native.notice),
        allow_by_tool: counts(.native.allow_by_tool),
        allowed_unclean: total(.native.allowed_unclean), defer: counts(.native.defer)
      },
      native_expected: {steps: total(.native_expected.steps), unexpected: total(.native_expected.unexpected)},
      native_late: {steps: total(.native_late.steps), cases: total(.native_late.cases)},
      native_slow: {steps: total(.native_slow.steps), cases: total(.native_slow.cases)},
      native_on_deny_matches: {
        steps: total(.native_on_deny_matches.steps), deferred: total(.native_on_deny_matches.deferred),
        decided: total(.native_on_deny_matches.decided), untraced: total(.native_on_deny_matches.untraced)
      },
      expected_deny: {
        steps: total(.expected_deny.steps), missed: total(.expected_deny.missed),
        not_deferred_as_expected: total(.expected_deny.not_deferred_as_expected),
        native_reasons: counts(.expected_deny.native_reasons)
      },
      parts: ($parts | length),
      cases: total(.cases)
    }
  | . as $merged
  | if ($allow[0] | type) != "array" or ($allow[0] | length) == 0 or any($allow[0][]; type != "string")
    then fail("native-hook-native-allow.json is not a list of tools") else . end
  | ($allow[0] | map(select(($merged.native.allow_by_tool[.] // 0) <= 0))) as $missing
  | if $missing != [] then fail("the native core answered no " + ($missing | join(", ")) + " call") else $merged end' "$@" >"$out/.native-hook-differential.json.tmp" || { rm -f "$out/.native-hook-differential.json.tmp"; exit 1; }
mv "$out/.native-hook-differential.json.tmp" "$out/native-hook-differential.json"
