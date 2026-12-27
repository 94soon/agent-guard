#!/bin/sh
# Synthetic unit fixtures for the verdict calculator, never benchmark evidence.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d)
trap 'rm -rf "$case_dir"' 0

# The public v3.7.0 comparison (bench/native/public-default-gate.jq) runs the
# case list run-packaged.sh declares, PostToolUse output included.
public_cases=$(sed -n "s/^public_cases='\\(.*\\)'$/\\1/p" "$ROOT/bench/native/run-packaged.sh")
for name in small-clean dense-controls exec-clean exec-multiline exec-long-quoted-secret pre-unknown-tool; do
  case " $public_cases " in *" $name "*) ;; *) echo "public comparison lacks $name" >&2; exit 1 ;; esac
done
public_names=$(printf '%s\n' $public_cases | jq -R . | jq -sc .)
jq -n --argjson names "$public_names" '
  def n($v): [range(0;9) | $v];
  def usage($cpu): {user_cpu_seconds:{samples:n($cpu)},system_cpu_seconds:{samples:n(1)}};
  def row($name): {name:$name,verified:true,
    seconds:{baseline:{median:10},candidate:{median:10.5}},
    resource_usage:{baseline:usage(3),candidate:usage(3.2)}};
  {runs:9,cases:[$names[] | row(.)]}' > "$case_dir/public.json"
public() {
  jq "$2" "$case_dir/public.json" > "$case_dir/public-changed.json"
  got=$(jq --argjson names "$public_names" --argjson complete_only "$3" -f "$ROOT/bench/native/public-default-gate.jq" \
    "$case_dir/public-changed.json" 2>/dev/null || printf 'error')
  [ "$got" = "$4" ] || { echo "public comparison $1: expected $4, got $got" >&2; exit 1; }
  printf 'ok - synthetic public comparison %s gives %s\n' "$1" "$4"
}
public at-the-limit . false true
public dense-controls-latency '(.cases[] | select(.name == "dense-controls") | .seconds.candidate.median) = 10.51' false false
public small-clean-cpu '(.cases[] | select(.name == "small-clean") | .resource_usage.candidate.user_cpu_seconds.samples) |= map(3.3)' false false
public missing-dense-controls '.cases |= map(select(.name != "dense-controls"))' false false
public extra-case '.cases += [.cases[0] | .name = "many-lines"]' false false
public unverified '.cases[5].verified = false' false false
public short-screening '.runs = 21' false false
public complete-despite-regression '(.cases[] | select(.name == "dense-controls") | .seconds.candidate.median) = 12' true true
public incomplete-for-confirmation '.cases |= map(select(.name != "small-clean"))' true false

# Confirmation of screened regressions (bench/native/confirm.jq): fresh 21-pair
# rows decide, and incomplete evidence never passes.
jq -n '
  def n($v): [range(0;21) | $v];
  def usage($cpu): {user_cpu_seconds:{samples:n($cpu)},system_cpu_seconds:{samples:n(1)}};
  def row($name;$latency;$cpu): {name:$name,verified:true,
    seconds:{baseline:{median:10,samples:n(10)},candidate:{median:$latency,samples:n($latency)}},
    resource_usage:{baseline:usage(3),candidate:usage($cpu)}};
  {host:"codex",runs:21,cases:[row("escaped-control";10.1;3)]}' > "$case_dir/confirm.json"
confirm() {
  jq "$2" "$case_dir/confirm.json" > "$case_dir/confirm-changed.json"
  jq -n --argjson screened '[{"host":"codex","name":"escaped-control"}]' \
    -f "$ROOT/bench/native/confirm.jq" "$case_dir/confirm-changed.json" \
    < /dev/null > "$case_dir/confirmation.json"
  got=$(jq -r '.passed' "$case_dir/confirmation.json")
  [ "$got" = "$3" ] || { echo "confirmation $1: expected $3, got $got" >&2; exit 1; }
  printf 'ok - synthetic confirmation %s gives %s\n' "$1" "$3"
}
confirm noise-not-repeated . true
confirm latency-repeated '.cases[0].seconds.candidate.median=10.6' false
confirm cpu-repeated '.cases[0].resource_usage.candidate.user_cpu_seconds.samples|=map(3.3)' false
confirm too-few-samples '.cases[0].seconds.candidate.samples|=.[:1]' false
confirm empty-system-cpu '.cases[0].resource_usage.candidate.system_cpu_seconds.samples=[]' false
confirm missing-confirmation '.cases=[]' false
confirm short-confirmation '.runs=9' false
confirm unverified-confirmation '.cases[0].verified=false' false
confirm unrequested-case '.cases+=[.cases[0]|.name="exec-clean"]' false
confirm wrong-host '.host="claude"' false
# Nothing screened: an empty confirmation passes.
jq -n --argjson screened '[]' -f "$ROOT/bench/native/confirm.jq" < /dev/null \
  | jq -e '.passed and .complete' >/dev/null \
  || { echo 'confirmation without screened regressions did not pass' >&2; exit 1; }
printf 'ok - synthetic confirmation nothing-screened passes\n'
printf 'passed: synthetic verdict calculator tests (not performance measurements)\n'
