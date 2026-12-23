#!/bin/sh
# .github/scripts/merge-hook-core-parts.sh merges the parts of the native hook
# core comparison into the report a release reads, and fails rather than
# merge parts that leave a case out, compare one twice, disagree, did not
# pass, or are missing.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
MERGE="$ROOT/.github/scripts/merge-hook-core-parts.sh"
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-merge-parts.XXXXXX") || exit 1
trap 'rm -rf "$CASE"' 0 HUP INT TERM
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$*"; }

printf '[{"name":"a"},{"name":"b"},{"name":"c"},{"name":"d"}]\n' >"$CASE/corpus.json"
# $1 directory, $2 JSON array of case names, then jq assignments to the report.
report() {
  mkdir -p "$1"
  r_dir=$1 r_names=$2
  shift 2
  jq -n --argjson names "$r_names" '{
      tool: "cli-differential", platform: "Darwin runner", entry: "manifest", locale: null,
      baseline: {sha256: "b", shell: "sh", settings: ["X"]}, candidate: {sha256: "c", shell: "sh", settings: ["X"]},
      scanner_version: "8", scanner_sha256: "s", corpus_sha256: "k", compared: "all", not_compared: ["t"],
      manifest_commands_run: ["claude PreToolUse"], case_count: ($names | length), complete: true, aborted: null,
      differences: 0, different_cases: [],
      native: {allow: 2, allow_by_tool: {Read: 2}, allowed_unclean: 0, defer: {late: 1}},
      native_expected: {steps: 3, unexpected: 0}, native_late: {steps: 0, cases: []},
      native_slow: {steps: 0, cases: []},
      native_on_deny_matches: {steps: 1, deferred: 1, decided: 0, untraced: 0},
      expected_deny: {steps: 1, missed: 0, not_deferred_as_expected: 0, native_reasons: {deny: 1}},
      cases: ($names | map({name: ., equal: true}))
    }' >"$r_dir/native-hook-differential.json"
  for r_change do
    jq "$r_change" "$r_dir/native-hook-differential.json" >"$r_dir/r.tmp" && mv "$r_dir/r.tmp" "$r_dir/native-hook-differential.json"
  done
}
# $1 case directory: the parts of a passing comparison.
parts() {
  rm -rf "$1"
  report "$1/parts/hook-core-part-1" '["a","d"]'
  # Only part 2 answers Write: each tool counts over the corpus, not per part.
  report "$1/parts/hook-core-part-2" '["b"]' '.native.allow_by_tool.Write = 1'
  report "$1/parts/hook-core-part-3" '["c"]'
  for p_k in 1 2 3; do
    printf '["Read","Write"]\n' >"$1/parts/hook-core-part-$p_k/native-hook-native-allow.json"
  done
  printf '{"oracle":1}\n' >"$1/parts/hook-core-part-1/native-hook-oracle.json"
  printf '{"pack":1}\n' >"$1/parts/hook-core-part-2/native-hook-policy-pack.json"
  printf '[1]\n' >"$1/parts/hook-core-part-1/native-hook-corpus.json"
  printf '[1]\n' >"$1/parts/hook-core-part-3/native-hook-corpus.json"
  mkdir -p "$1/out"
}
merge() { sh "$MERGE" "$CASE/corpus.json" 3 "$1/parts" "$1/out" >"$1/log" 2>&1; }

parts "$CASE/good"
if merge "$CASE/good" && jq -e '.complete and .differences == 0 and .case_count == 4 and ([.cases[].name] | sort) == ["a","b","c","d"]
    and .native.allow == 6 and .native.allow_by_tool == {Read: 6, Write: 1} and .native.defer == {late: 3}
    and .expected_deny.native_reasons == {deny: 3} and .baseline.settings == ["X"] and .parts == 3' \
    "$CASE/good/out/native-hook-differential.json" >/dev/null \
  && [ -f "$CASE/good/out/native-hook-oracle.json" ] && [ -f "$CASE/good/out/native-hook-policy-pack.json" ] \
  && [ -f "$CASE/good/out/native-hook-corpus.json" ]; then
  ok 'three passing parts merge into one report of every case, beside the parts'"'"' other reports'
else
  bad 'three passing parts merge'
  sed 's/^/  /' "$CASE/good/log"
fi

# $1 label, $2 what the merge must say; the case directory is $CASE/x.
must_fail() {
  if merge "$CASE/x"; then
    bad "must-fail: $1 (merged)"
  elif grep -Fq -- "$2" "$CASE/x/log" && [ ! -e "$CASE/x/out/native-hook-differential.json" ]; then
    ok "must-fail: $1"
  else
    bad "must-fail: $1 (said: $(tr '\n' ' ' <"$CASE/x/log"))"
  fi
}
parts "$CASE/x"; rm -rf "$CASE/x/parts/hook-core-part-2"
must_fail 'a missing part' '2 part directories, not 3'
parts "$CASE/x"; rm "$CASE/x/parts/hook-core-part-3/native-hook-differential.json"
must_fail 'a part with no report' 'part 3 left no comparison report'
parts "$CASE/x"; mkdir "$CASE/x/parts/hook-core-part-4"
must_fail 'a part more than the count' '4 part directories, not 3'
parts "$CASE/x"; report "$CASE/x/parts/hook-core-part-2" '["b"]' '.differences = 1 | .different_cases = ["b"]'
must_fail 'a part that found a difference' 'did not finish, found a difference'
parts "$CASE/x"; report "$CASE/x/parts/hook-core-part-2" '["b"]' '.complete = false'
must_fail 'a part that did not finish' 'did not finish, found a difference'
parts "$CASE/x"; report "$CASE/x/parts/hook-core-part-2" '["b"]' '.case_count = 2'
must_fail 'a part that miscounts its cases' 'miscounted its cases'
parts "$CASE/x"; report "$CASE/x/parts/hook-core-part-2" '["a"]'
must_fail 'a case compared twice and one left out' 'not the 4 of the corpus once each'
parts "$CASE/x"; report "$CASE/x/parts/hook-core-part-2" '[]'
must_fail 'a case left out' 'the parts compared 3 cases, not the 4'
parts "$CASE/x"; report "$CASE/x/parts/hook-core-part-2" '["b"]' '.baseline.sha256 = "other"'
must_fail 'parts that compared different builds' 'the parts differ in baseline'
parts "$CASE/x"; report "$CASE/x/parts/hook-core-part-2" '["b"]' '.new_count = 1'
must_fail 'a report field the merge does not know' 'does not know, or lacks one'
parts "$CASE/x"; report "$CASE/x/parts/hook-core-part-2" '["b"]' '.native.new = 1'
must_fail 'an inner report field the merge does not know' 'does not know, or lacks one'
parts "$CASE/x"; printf '[2]\n' >"$CASE/x/parts/hook-core-part-3/native-hook-corpus.json"
must_fail 'two parts that wrote different files under one name' 'the parts wrote different native-hook-corpus.json'
parts "$CASE/x"; report "$CASE/x/parts/hook-core-part-2" '["b"]'
must_fail 'a listed tool no part answered' 'the native core answered no Write call'
parts "$CASE/x"; rm "$CASE/x/parts/hook-core-part-"[123]/native-hook-native-allow.json
must_fail 'parts with no list of tools to answer' 'the parts left no native-hook-native-allow.json'
parts "$CASE/x"; for x_k in 1 2 3; do printf '[]\n' >"$CASE/x/parts/hook-core-part-$x_k/native-hook-native-allow.json"; done
must_fail 'an empty list of tools' 'is not a list of tools'
printf '%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
