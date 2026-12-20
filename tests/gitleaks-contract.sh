#!/usr/bin/env sh
# The fake gitleaks that most suites run (tests/fixtures/mock-gitleaks) must
# answer like the real binary where the CLI reads the answer: the exit code,
# a report that is a JSON array, and the RuleID and Secret of a finding.
# Without a real gitleaks the suite skips, except on Linux CI, where a skip
# would leave the fake unchecked (ci.yml runs it through
# tests/real-gitleaks-rules.sh).
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
REAL=${AGENT_GUARD_TEST_REAL_GITLEAKS-$(command -v gitleaks 2>/dev/null || :)}
FAKE="$ROOT/tests/fixtures/mock-gitleaks"
CONFIG="$ROOT/plugins/agent-guard/config/gitleaks.toml"

if [ -z "$REAL" ]; then
  if [ "${CI:-}" = true ] && [ "$(uname -s)" = Linux ]; then
    printf 'not ok - the fake gitleaks contract needs a real gitleaks on Linux CI\n'
    exit 1
  fi
  printf 'skip - real gitleaks is not installed\n'
  exit 0
fi

# Exit before the cleanup trap exists: an empty CASE would make `cd -- ""`
# resolve to the current directory, which the trap then removes.
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-gl-contract.XXXXXX") || exit 1
[ -n "$CASE" ] || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'rm -rf "$CASE"' 0
trap 'exit 130' INT
trap 'exit 143' TERM

# The three inputs: a private key block, built at run time, in one file; an
# ordinary file; and a config the scanner cannot load.
mkdir "$CASE/found" "$CASE/clean"
body=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
dashes=-----
{
  printf '%s\n' "${dashes}BEGIN PRIVATE KEY$dashes" "$body$body" "$body$body"
  printf '%s\n' "${dashes}END PRIVATE KEY$dashes"
} >"$CASE/found/key.txt"
printf 'nothing to see here\n' >"$CASE/clean/note.txt"
NO_CONFIG="$CASE/no-such-config.toml"

# $1 gitleaks, $2 label, $3 stdin|dir, $4 input name, $5 config. Leaves the
# exit code in $CASE/$2.rc and the report, if any, in $CASE/$2.json.
scan() {
  rm -f "$CASE/$2.json"
  if [ "$3" = dir ]; then
    "$1" dir "$CASE/$4" --config "$5" --report-format json --report-path "$CASE/$2.json" \
      --redact --no-banner --no-color --log-level error --exit-code 1 >/dev/null 2>&1
  else
    "$1" stdin --config "$5" --report-format json --report-path "$CASE/$2.json" \
      --redact --no-banner --no-color --log-level error --exit-code 1 <"$CASE/$4/$6" >/dev/null 2>&1
  fi
  echo "$?" >"$CASE/$2.rc"
}

# What the CLI reads of a report: whether it is an array, how many findings,
# and the type of the first finding's RuleID and Secret.
shape() {
  [ -f "$CASE/$1.json" ] || { echo none; return; }
  jq -c 'if type == "array" then {array: true, findings: length, first: (.[0] // {} | {RuleID: (.RuleID | type), Secret: (.Secret | type)})} else {array: false} end' \
    "$CASE/$1.json" 2>/dev/null || echo unparsable
}

# $1 the fake to check. Prints what differs from the real binary.
contract() {
  differ=0
  for mode in dir stdin; do
    for input in found clean config; do
      cfg=$CONFIG name=$input file=key.txt
      case "$input" in
        clean) file=note.txt ;;
        config) cfg=$NO_CONFIG name=found ;;
      esac
      scan "$REAL" real-$mode-$input "$mode" "$name" "$cfg" "$file"
      scan "$1" fake-$mode-$input "$mode" "$name" "$cfg" "$file"
      [ "$(cat "$CASE/real-$mode-$input.rc")" = "$(cat "$CASE/fake-$mode-$input.rc")" ] || {
        printf 'exit code differs (%s, %s): real %s, fake %s\n' "$mode" "$input" \
          "$(cat "$CASE/real-$mode-$input.rc")" "$(cat "$CASE/fake-$mode-$input.rc")"
        differ=1
      }
      [ "$(shape real-$mode-$input)" = "$(shape fake-$mode-$input)" ] || {
        printf 'report differs (%s, %s): real %s, fake %s\n' "$mode" "$input" \
          "$(shape real-$mode-$input)" "$(shape fake-$mode-$input)"
        differ=1
      }
    done
  done
  return "$differ"
}

pass=0 fail=0
check() { # $1 name, then the command
  title=$1; shift
  if "$@"; then pass=$((pass + 1)); printf 'ok - %s\n' "$title"
  else fail=$((fail + 1)); printf 'not ok - %s\n' "$title"; fi
}

check 'the fake gitleaks answers the three inputs like the real one in dir and stdin modes' contract "$FAKE"
# The inputs must exercise the contract: the real scanner finds the key and
# rejects the config, or the comparison above proves nothing.
real_inputs_matter() {
  [ "$(cat "$CASE/real-dir-found.rc")" = 1 ] && [ "$(cat "$CASE/real-dir-clean.rc")" = 0 ] \
    && [ "$(cat "$CASE/real-dir-config.rc")" != 0 ]
}
check 'control: the real scanner finds the key, passes the plain file and rejects the config' real_inputs_matter

# A copy of the fake that exits 4 on a finding must fail the contract.
sed 's/^      exit 1$/      exit 4/' "$FAKE" >"$CASE/fake-exit4"
chmod +x "$CASE/fake-exit4"
fake_exit4_fails() { ! cmp -s "$FAKE" "$CASE/fake-exit4" && ! contract "$CASE/fake-exit4" >/dev/null; }
check 'a fake with another finding exit code fails the contract' fake_exit4_fails

printf '1..%s\n' "$((pass + fail))"
[ "$fail" -eq 0 ]
