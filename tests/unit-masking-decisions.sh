#!/bin/sh
# What the prompt guard blocks and what the output masker rewrites, decided by
# calling the detector functions directly, with the bundled mock scanner and
# no hook. Every row comes from the tables the hook suites read: the
# tests/fixtures/handback-*.json hand-back reports and the
# tests/fixtures/key-name-masking.json pairs, still-masked lines and diff.
# Values are fixed strings built from character classes at run time, so the
# repository holds no credential-shaped literal. The host and the hand-back
# frame only shape a hook's input and reply, so the rows run once, without
# them; tests/handback-values.sh and tests/key-name-masking.sh keep the rows
# marked `hook` on both hosts. The rows split over four processes of this
# file: one detector call costs about a tenth of a second.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
SOURCE=${AGENT_GUARD_UNIT_SOURCE:-${AGENT_GUARD_TEST_BINARY:-$ROOT/plugins/agent-guard/bin/agent-guard}}
KEY_NAMES=$ROOT/tests/fixtures/key-name-masking.json
DIFF_FIXTURE=$ROOT/tests/fixtures/key-name-masking-diff.txt
PARTS=4

if [ "${1-}" != --part ]; then
  CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-unit-masking.XXXXXX") || exit 1
  trap 'rm -rf "$CASE"' EXIT HUP INT TERM
  sh "$ROOT/tests/helpers/extract-functions.sh" "$SOURCE" "$CASE" \
    detect_output_secret_bundle detect_output_secret_records bundle_secret_records \
    classify_secret_bundle redact_tool_response_json select_rust_redactor \
    secretish_env_values frame_json_string_leaves frame_plaintext_leaf \
    prompt_has_secretish_assignment private_input rundir_temp_file \
    private_writes_begin private_writes_end mktemp_files mktemp_file || exit 1
  for name in JQ_SETTLE_EXTENTS JQ_SHAPE_SAFE_WALK; do
    sed -n "/^$name='/,/^'\$/p" "$SOURCE" >"$CASE/$name.var"
    [ -s "$CASE/$name.var" ] || { printf 'not ok - cannot read %s\n' "$name"; exit 1; }
  done
  pids=
  part=0
  while [ "$part" -lt "$PARTS" ]; do
    sh "$0" --part "$part" "$CASE" >"$CASE/out.$part" 2>&1 &
    pids="$pids $!"
    part=$((part + 1))
  done
  status=0
  for pid in $pids; do wait "$pid" || status=1; done
  cat "$CASE"/out.*
  checked=$(cat "$CASE"/out.* | grep -c '^\(not \)\?ok - ')
  [ "$checked" -gt 1000 ] || { printf 'not ok - only %s checks ran\n' "$checked"; status=1; }
  printf '%s masking decision checks\n' "$checked"
  exit "$status"
fi

PART=$2 CASE=$3
for fn in "$CASE"/*.sh; do . "$fn"; done
for var in "$CASE"/*.var; do . "$var"; done
# The hook's setup, as the detector finds it: a run directory, the bundled
# scanner and the scan-directory helper it calls first.
mkdir "$CASE/run.$PART" "$CASE/scan.$PART"
AG_UMASK=077 AGENT_GUARD_RUNDIR=$CASE/run.$PART
GITLEAKS_READY_BIN=$ROOT/tests/fixtures/mock-gitleaks
GITLEAKS_CONFIG=$CASE/gitleaks.toml
: >"$GITLEAKS_CONFIG"
GITLEAKS_HOOK_INPUT_FLAG=--ignore-gitleaks-allow
output_scan_input_exceeds_cap() { return 1; }
gitleaks_hook_scan_dir() { GITLEAKS_HOOK_CWD=$CASE/scan.$PART GITLEAKS_HOOK_CONFIG=$GITLEAKS_CONFIG; }
gitleaks_hook_scan_refusal() { :; }
gitleaks_helper_selected() { return 1; }
known_value_redact_enabled() { return 1; }
AG_MASK_TAGS=
mask_measure_stage() { :; }
unset AGENT_GUARD_KEY_NAME_REDACT

# gen CLASS LENGTH SEED: the same string every run.
gen() {
  awk -v set="$1" -v n="$2" -v x="$3" 'BEGIN {
    m = length(set)
    for (i = 0; i < n; i++) { x = (x * 75 + 74) % 65537; printf "%s", substr(set, x % m + 1, 1) }
  }'
}
secret=$(gen 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789' 18 3)
digits=$(gen 0123456789 6 5)
rnd=q7$(gen abcdefghijklmnopqrstuvwxyz 12 7)
hex=$(gen abcdef0123456789 40 11)
vendor=$(printf '%s_%s' ghp "$(gen abcdefghijklmnopqrstuvwxyz0123456789 36 13)")
weak=$(printf '%s%s' hunter 2)
long=my$(printf '%s%s' Pass word)$(gen abcdefghijklmnopqrstuvwxyz 80 17)
marker=$(printf '%s_%s_%s_%s' AGENT GUARD TEST SECRET)
[ "${#secret}" -eq 18 ] && [ "${#rnd}" -eq 14 ] && [ "${#hex}" -eq 40 ] \
  && [ "${#vendor}" -eq 40 ] && [ "${#long}" -eq 90 ] \
  || { printf 'not ok - generated values have the wrong length\n'; exit 1; }

failed=0
# Each row, or group of checks on one text, belongs to one process.
row=0
mine() { row=$((row + 1)); [ $((row % PARTS)) -eq "$PART" ]; }
result() {
  if [ "$1" = ok ]; then printf 'ok - %s\n' "$2"
  else printf 'not ok - %s\n' "$2"; failed=1; fi
}

# $1 text. Status 0: the prompt guard's assignment probe finds a secret-like
# value; 1: it finds none.
prompt_verdict() {
  status=0
  prompt_has_secretish_assignment "$1" 2>/dev/null || status=$?
  [ "$status" -le 1 ] || return 2
  return "$status"
}
# $1 text. Prints the text the masker leaves in a Bash tool's stdout, or
# nothing when the text holds no secret. Status 2: the detector did not run.
masked_stdout() {
  response=$(jq -nc --arg t "$1" '{stdout:$t,stderr:"",interrupted:false}') || return 2
  bundle=$(detect_output_secret_bundle "$response") || return 2
  classify_secret_bundle "$bundle" && [ "$BUNDLE_MODE" = secrets ] || return 2
  [ "$BUNDLE_SECRETS" != '[]' ] || return 0
  redacted=$(redact_tool_response_json "$response" "$BUNDLE_SECRETS") || return 2
  printf '%s' "$redacted" | jq -j '.stdout'
}
# $1 text, $2 expected: block or pass, $3 name.
expect_prompt() {
  prompt_verdict "$1"
  case $?:$2 in
    0:block|1:pass) result ok "$3" ;;
    *) result bad "$3: prompt expected $2" ;;
  esac
}
# $1 text, $2 expected masked text (empty: left untouched), $3 name. The
# trailing x keeps a final newline through the substitution.
expect_masked() {
  got=$(masked_stdout "$1" && printf x) \
    || { result bad "$3: the detector did not run"; return; }
  if [ "${got%x}" = "$2" ]; then result ok "$3"
  else result bad "$3: masked text differs"; fi
}

# --- Hand-back reports -------------------------------------------------------
# A report that names a credential setting without its value passes the guard
# and the masker keeps it; one that carries a value is blocked and masked. A
# `gone` text must not survive the masking either.
for fixture in "$ROOT"/tests/fixtures/handback-*.json; do
  jq -e 'type == "array" and length > 0' "$fixture" >/dev/null \
    || { result bad "$fixture is not a non-empty array"; continue; }
  jq -c '.[]' "$fixture" >"$CASE/rows.$PART" || exit 1
  while IFS= read -r row_json; do
    mine || continue
    expected=$(printf '%s' "$row_json" | jq -r '.expected')
    name=$(printf '%s' "$row_json" | jq -r '.id + " (" + .classification + "): " + .description')
    text=$(printf '%s' "$row_json" | jq -r --arg s "$secret" --arg d "$digits" \
      '.text | gsub("\\{\\{SECRET\\}\\}"; $s) | gsub("\\{\\{DIGITS\\}\\}"; $d)')
    gone=$(printf '%s' "$row_json" | jq -r '.gone // empty')
    if [ "$expected" = pass ]; then
      expect_prompt "$text" pass "[prompt] $name"
      expect_masked "$text" '' "[agent result] $name is left unmasked"
    else
      expect_prompt "$text" block "[prompt] $name"
      out=$(masked_stdout "$text"; printf x)
      out=${out%x}
      if [ -n "$out" ] && [ "$out" != "$text" ] && ! printf '%s' "$out" | grep -Fq -- "$secret" \
        && { [ -z "$gone" ] || ! printf '%s' "$out" | grep -Fq -- "$gone"; }; then
        result ok "[agent result] $name is masked"
      else
        result bad "[agent result] $name is masked"
      fi
    fi
  done <"$CASE/rows.$PART"
done

# --- Credential-named fields that repeat their own name ----------------------
fill() {
  jq -r --arg r "$rnd" --arg h "$hex" --arg v "$vendor" --arg w "$weak" --arg g "$marker" \
    --arg l "$long" \
    "$1"' | gsub("%R%"; $r) | gsub("%H%"; $h) | gsub("%V%"; $v)
        | gsub("%W%"; $w) | gsub("%G%"; $g) | gsub("%L%"; $l)' "$KEY_NAMES"
}
count=$(jq '.pairs | length' "$KEY_NAMES") || exit 1
i=0
while [ "$i" -lt "$count" ]; do
  if mine; then
    label=$(jq -r ".pairs[$i].label" "$KEY_NAMES")
    pass=$(fill ".pairs[$i].pass")
    legacy=$(fill ".pairs[$i].legacy")
    mask=$(fill ".pairs[$i].mask")
    masked=$(fill ".pairs[$i].masked")
    expect_prompt "$pass" pass "$label (pass) prompt"
    expect_masked "$pass" '' "$label (pass) is left untouched"
    # The marker is shaped like a variable name, which the prompt guard, with
    # no scanner, reads as a name; `mask_prompt` says so for that pair.
    expect_prompt "$mask" "$(jq -r ".pairs[$i].mask_prompt // \"block\"" "$KEY_NAMES")" \
      "$label (mask) prompt"
    expect_masked "$mask" "$masked" "$label (mask) is masked"
    # The opt-in setting masks by key name alone again, and adds nothing to a
    # line that was already masked.
    AGENT_GUARD_KEY_NAME_REDACT=on
    export AGENT_GUARD_KEY_NAME_REDACT
    expect_prompt "$pass" block "$label (pass, key-name masking on) prompt"
    expect_masked "$pass" "$legacy" "$label (pass, key-name masking on) is masked"
    expect_masked "$mask" "$masked" "$label (mask, key-name masking on) is masked"
    unset AGENT_GUARD_KEY_NAME_REDACT
  fi
  i=$((i + 1))
done
count=$(jq '.still_masked | length' "$KEY_NAMES") || exit 1
i=0
while [ "$i" -lt "$count" ]; do
  if mine; then
    label=$(jq -r ".still_masked[$i].label" "$KEY_NAMES")
    text=$(fill ".still_masked[$i].stdout")
    masked=$(fill ".still_masked[$i].masked")
    expect_prompt "$text" block "$label prompt"
    expect_masked "$text" "$masked" "$label is masked"
  fi
  i=$((i + 1))
done

# The reported shape: a diff of schema code whose field is named credential.
# The whole diff stays readable; one literal added to it is still masked and
# the field lines around it are not.
diff_text=$(cat "$DIFF_FIXTURE")
leak_line="+  credential: \"$rnd\","
env_line=" PASSWORD=$weak"
if mine; then
  expect_prompt "$diff_text" pass "schema diff prompt"
  expect_masked "$diff_text" '' "schema diff is left untouched"
  expect_masked "$diff_text
$leak_line
$env_line" "$diff_text
+  credential: \"[REDACTED]\",
 PASSWORD=[REDACTED]" "schema diff with a literal masks only the literal"
  expect_prompt "$diff_text
$leak_line" block "schema diff with a literal prompt"
fi
# Only an unset, empty or exact `off` value keeps the default; a typo selects
# the stricter masking instead of silently keeping the looser one.
for value in '' off on ON true 1 onn; do
  if mine; then
    AGENT_GUARD_KEY_NAME_REDACT=$value
    export AGENT_GUARD_KEY_NAME_REDACT
    case $value in
      ''|off) expect_masked "$diff_text" '' "schema diff (setting '$value') is left untouched" ;;
      *) expect_prompt "$diff_text" block "schema diff (setting '$value') prompt" ;;
    esac
    unset AGENT_GUARD_KEY_NAME_REDACT
  fi
done

# A field far into its line is in mid-line, so the exemption stops when the
# key's delimiter ends more than 1024 bytes into the line.
if mine; then
  near=$(printf '%1000s' '')
  far=$(printf '%1100s' '')
  expect_masked "${near}credential: CredentialSchema," "" "field 1,000 bytes into its line is left untouched"
  expect_masked "${far}credential: CredentialSchema," "${far}credential: [REDACTED]," \
    "field 1,100 bytes into its line is masked"
fi

# --- Controls: a broken detector must fail the rows above --------------------
# A probe that finds nothing lets a value through the prompt guard and the
# masker; one that finds everything blocks a text with no value.
if [ "$PART" -eq 0 ]; then
  control_text="API_KEY=$rnd"
  (
    secretish_env_values() { :; }
    prompt_verdict "$control_text" && exit 1
    got=$(masked_stdout "$control_text") && [ -z "$got" ] || exit 1
  ) && result ok "control: a detector that finds nothing lets a secret through" \
    || result bad "control: a detector that finds nothing lets a secret through"
  (
    secretish_env_values() { printf '"x"\n'; }
    prompt_verdict "no secret here" || exit 1
  ) && result ok "control: a detector that finds everything blocks a clean text" \
    || result bad "control: a detector that finds everything blocks a clean text"
  (
    detect_output_secret_bundle() { return 1; }
    expect_masked "no secret here" '' row | grep -q '^not ok - '
  ) && result ok "control: a detector that cannot run fails a left-untouched row" \
    || result bad "control: a detector that cannot run fails a left-untouched row"
fi

[ "$failed" -eq 0 ]
