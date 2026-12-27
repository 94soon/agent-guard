# shellcheck shell=sh
# A code module of bin/agent-guard, which sources it before dispatch: the
# tool-output masking. secrets.sh finds the secrets; here are the known-value
# and live-probe handling, the conservative rewrites, PII masking, mask-file,
# masked views and the mask rules. Sourcing it defines functions and plain
# initial values only (tests/lib-files.sh). The last line names its release.

# Set output_bytes to the byte length of $1. Returns 1 when wc yields no
# well-formed count; each caller decides what a malformed count means. The count
# is returned in a variable, not on stdout, so callers spawn no extra subshell.
output_byte_count() {
  output_bytes=$(printf '%s' "$1" | LC_ALL=C wc -c | tr -d '[:space:]')
  case "$output_bytes" in
    ''|*[!0-9]*) return 1 ;;
  esac
}

# Bind the live post-tool probe's replacement to this invocation's diagnostic
# log record. A report of "the sentinel came back masked" is otherwise a
# constant that can be produced without running anything; with the run id the
# reader can look the same invocation up in `agent-guard logs export` and see
# `hook-post-tool` finish as `masked`. The id proves that a PostToolUse rewrite
# happened here, not which tool route carried it - the log schema is metadata
# only and records no tool name. Empty whenever no verifiable record exists, and
# the sentinel then masks to the bare placeholder.
#
# This is the one place in the redaction path whose output differs between two
# otherwise identical runs, and the unpredictability is the point: a constant
# expected value can be reported without running anything. Nothing about WHICH
# values get masked varies - only this one sentinel's replacement text.
live_probe_run_id() {
  [ -n "$AG_AUDIT_FILE" ] || return 0
  audit_run_id_valid "$AG_AUDIT_ID" || return 0
  printf '%s' "$AG_AUDIT_ID"
}

# Record only that this audit invocation handled the public harmless sentinel.
# The empty private directory carries no tool output or other user content, and
# mkdir is atomic: a pre-existing file, directory, or symlink makes the marker
# fail closed and the replacement stays the bare placeholder.
audit_mark_live_probe() {
  [ -n "$AG_AUDIT_FILE" ] || return 1
  audit_run_id_valid "$AG_AUDIT_ID" || return 1
  live_probe_dir=$(audit_directory) || return 1
  [ "$AG_AUDIT_FILE" = "$live_probe_dir/event-$AG_AUDIT_ID" ] || return 1
  live_probe_marker="$live_probe_dir/live-probe-$AG_AUDIT_ID"
  (umask 077; mkdir "$live_probe_marker") 2>/dev/null || return 1
  if live_probe_marker_valid "$AG_AUDIT_ID" "$live_probe_dir"; then
    AG_LIVE_PROBE_MARKER=$live_probe_marker
    return 0
  fi
  rmdir "$live_probe_marker" 2>/dev/null || :
  return 1
}

response_drops_live_probe() {
  printf '%s' "$1" | jq -e --arg probe "$LIVE_POST_TOOL_PROBE" \
    'any(.. | strings; contains($probe)) | not' >/dev/null 2>&1
}

# A prior live-probe replacement may pass through another PostToolUse event. It
# is trusted only when its exact generated id resolves to both the private
# sentinel sidecar and a bounded metadata record proving that a post-tool
# invocation finished masked. Prefixes, id shape, and an ordinary masked record
# are not provenance: forged lookalikes stay subject to PII.
live_probe_audit_record_exists() {
  live_probe_id=$1
  live_probe_dir=$2
  audit_run_id_valid "$live_probe_id" || return 1
  live_probe_file="$live_probe_dir/event-$live_probe_id"
  [ -f "$live_probe_file" ] && [ ! -L "$live_probe_file" ] || return 1
  [ "$(file_stat access -P "$live_probe_file")" = "$(id -u):600" ] || return 1
  live_probe_marker_valid "$live_probe_id" "$live_probe_dir" || return 1
  live_probe_bytes=$(wc -c <"$live_probe_file" | tr -d '[:space:]')
  case "$live_probe_bytes" in ''|*[!0-9]*) return 1 ;; esac
  [ "$live_probe_bytes" -le 2048 ] || return 1
  jq -e --arg id "$live_probe_id" '
      select(type == "object"
             and .schema == 1
             and .run_id == $id
             and .command == "hook-post-tool"
             and (.host == "claude" or .host == "codex")
             and .phase == "finished"
             and .outcome == "masked")
      | true
    ' "$live_probe_file" >/dev/null 2>&1
}

# Return at most sixteen provenance-verified, whole-leaf replacements. The
# response itself is already capped before this path; the tighter candidate cap
# bounds filesystem work even for adversarial output containing many lookalikes.
trusted_live_probe_replacements() {
  live_probe_response=$1
  case "$live_probe_response" in
    *"$LIVE_POST_TOOL_REPLACEMENT_PREFIX"*) ;;
    *) printf '%s' '[]'; return 0 ;;
  esac
  live_probe_dir=$(audit_directory) || {
    printf '%s' '[]'
    return 0
  }
  live_probe_candidates=$(printf '%s' "$live_probe_response" \
    | jq -c --arg prefix "$LIVE_POST_TOOL_REPLACEMENT_PREFIX" \
        --arg run_id_re "$AUDIT_RUN_ID_JQ_REGEX" '
        [.. | strings
         | select(startswith($prefix))
         | .[($prefix | length):] as $id
         | select($id | test($run_id_re))]
        | unique | .[:16][]
      ' 2>/dev/null) || {
    printf '%s' '[]'
    return 0
  }
  [ -n "$live_probe_candidates" ] || {
    printf '%s' '[]'
    return 0
  }
  printf '%s\n' "$live_probe_candidates" \
    | while IFS= read -r live_probe_candidate; do
        live_probe_id=$(printf '%s' "$live_probe_candidate" \
          | jq -r --arg prefix "$LIVE_POST_TOOL_REPLACEMENT_PREFIX" \
              '.[($prefix | length):]' 2>/dev/null) || continue
        if live_probe_audit_record_exists "$live_probe_id" "$live_probe_dir"; then
          printf '%s\n' "$live_probe_candidate"
        fi
      done \
    | jq -sc 'unique' 2>/dev/null
}

# --- Known values from the project's own dotenv files (#445) ------------------
# A secret under a generic key (APP_SEED=...) has no vendor prefix and no
# secret-like key name, so no rule can recognize it in output on its
# own. In AGENT_GUARD_DENY_READ_MODE=mask, where the user already lets Agent
# Guard's own process read protected files, the values of the root dotenv
# files are treated as known secrets: every exact occurrence in output becomes
# [REDACTED] like any other finding.
#
# The one switch point. In `block` mode (the default) no protected file is
# ever opened. AGENT_GUARD_KNOWN_VALUE_REDACT=off turns it off in mask mode;
# AGENT_GUARD_OUTPUT_REDACT=off never masks secrets at all.
known_value_redact_enabled() {
  # deny_read_mode's own values, without a command substitution per event:
  # only an exact `mask` opts in; unset, `block` and invalid values do not.
  [ "${AGENT_GUARD_DENY_READ_MODE:-block}" = mask ] || return 1
  case "${AGENT_GUARD_KNOWN_VALUE_REDACT:-on}" in
    off) return 1 ;;
  esac
  return 0
}

# Print, one per line, the values of the dotenv files directly in the project
# directory and in its Git top level (no recursion). A file counts when its
# basename is a deny-read rule (with that rule's template and source-module
# exemptions, so `.env.example` is skipped) and mask-file reads it as dotenv.
# Symlinks are skipped. A file mask-file cannot read or parse (unreadable,
# over 64 KiB, outside its dotenv subset) contributes no values; masking by
# every other rule continues. Values shorter than 8 bytes, booleans, numbers,
# empty values and values with fewer than two of letters, digits and other
# characters (a plain word) are dropped. Nothing is written to stderr.
known_env_values() (
  kv_base=$ag_known_value_base
  [ -n "$kv_base" ] && [ -d "$kv_base" ] || kv_base=.
  kv_base=$(CDPATH= cd -- "$kv_base" 2>/dev/null && pwd -P) || exit 0
  [ -f "$DENY_READ_PATHS" ] || exit 0
  kv_top=
  if command -v git >/dev/null 2>&1; then
    kv_top=$(CDPATH= cd -- "$kv_base" && git rev-parse --show-toplevel 2>/dev/null) \
      || kv_top=
    if [ -n "$kv_top" ]; then
      kv_top=$(CDPATH= cd -- "$kv_top" 2>/dev/null && pwd -P) || kv_top=
    fi
    [ "$kv_top" != "$kv_base" ] || kv_top=
  fi
  kv_raw=$(
  for kv_dir in "$kv_base" ${kv_top:+"$kv_top"}; do
    for kv_file in "$kv_dir"/.[!.]* "$kv_dir"/..?* "$kv_dir"/*; do
      kv_name=${kv_file##*/}
      # A cheap superset of the dotenv names; the deny rules and mask-file
      # below make the actual decision.
      # Each pattern opens with a parenthesis: bash 3.2 cannot read a bare
      # closing one inside a command substitution.
      case $kv_name in
        (*env*|.dev.vars*) ;;
        (*) continue ;;
      esac
      [ -f "$kv_file" ] && [ ! -L "$kv_file" ] || continue
      [ "$(mask_file_format "$kv_file" 2>/dev/null)" = dotenv ] || continue
      DENY_SCAN_FAILED=0
      candidate_matches_deny "$kv_name" || continue
      # A character match that did not run (DENY_SCAN_FAILED) did not show
      # whether the file is on the list. It is not opened, and the values are
      # not known: status 2.
      [ "$DENY_SCAN_FAILED" -eq 0 ] || exit 2
      mask_file "$kv_file" values 2>/dev/null || :
    done
  done
  )
  # Any other status is a collection cut short, which leaves them unknown too.
  [ "$?" -eq 0 ] || exit 2
  printf '%s\n' "$kv_raw" | LC_ALL=C awk '
    length($0) < 8 { next }
    tolower($0) ~ /^(true|false|yes|no|on|off)$/ { next }
    /^[-+]?[0-9]+([.][0-9]+)?$/ { next }
    {
      # At least two of letters, digits and other characters, so a plain
      # word such as `development` or `localhost` is not a known value.
      k = ($0 ~ /[A-Za-z]/) + ($0 ~ /[0-9]/) + ($0 ~ /[^A-Za-z0-9]/)
      if (k >= 2) print
    }
  '
)

# mktemp_files VAR...: assign each named variable its own mktemp_file path. If
# an allocation fails, remove the files this call already made (in one rm) and
# return 1, so the caller fails closed with nothing left behind. Each path is
# still allocated through $(...): rundir_temp_file changes umask and noclobber
# in the shell that runs it. The arguments are fixed variable names in code,
# never input, which is what makes the eval safe. Allocated paths rotate onto
# the end of the positional list, so a failure can drop the names not yet
# assigned and pass exactly the allocated paths to rm.
mktemp_files() {
  mktemp_files_left=$#
  while [ "$mktemp_files_left" -gt 0 ]; do
    mktemp_files_path=$(mktemp_file) || {
      shift "$mktemp_files_left"
      [ "$#" -eq 0 ] || rm -f "$@"
      return 1
    }
    eval "$1=\$mktemp_files_path"
    shift
    set -- "$@" "$mktemp_files_path"
    mktemp_files_left=$((mktemp_files_left - 1))
  done
}

# Masks the secrets in stdin with the program's command "$@", and with the
# known values of the project's dotenv files. When those cannot be told, it
# fails like a search that did not finish.
secrets_mask() {
  if known_value_redact_enabled; then
    mktemp_files sm_known && known_env_values >"$sm_known" || return 1
    set -- --known "$sm_known" "$@"
  fi
  secrets_run "$@" 2>/dev/null
}

# Prints tool response $1 with the secrets in its strings masked, except those
# that a personal exception lets through. Their use is recorded first; without
# the record they are masked too. With AGENT_GUARD_MASK_MEASURE=on the masked
# values go to $AG_MASK_VALUES. Empty here, so that an environment variable of
# that name is not a file they are written to.
AG_MASK_VALUES=''
redact_secrets_json() {
  set -- "$1" mask json
  [ -z "$AG_MASK_VALUES" ] || set -- "$1" --values "$AG_MASK_VALUES" mask json
  if [ -n "$AG_OUTPUT_EXCEPTIONS" ] && mktemp_files rs_exceptions rs_report \
      && printf '%s' "$AG_OUTPUT_EXCEPTIONS" >"$rs_exceptions"; then
    rs_response=$1
    shift
    rs_masked=$(printf '%s' "$rs_response" \
      | secrets_mask --exceptions "$rs_exceptions" --report "$rs_report" "$@") || return 1
    if secrets_exceptions_note output "$rs_report" 0; then
      printf '%s' "$rs_masked"
      return 0
    fi
    set -- "$rs_response" "$@"
  fi
  rs_response=$1
  shift
  printf '%s' "$rs_response" | secrets_mask "$@"
}

# Replace only the harmless live sentinel after ordinary secret and PII masking.
# The audit id is generated by this hook invocation, not taken from tool output,
# and is introduced only after the generic PII pass so its timestamp cannot be
# mistaken for a phone number. Attacker-controlled text receives no exemption.
redact_live_probe_response_json() {
  case "$1" in
    *"$LIVE_POST_TOOL_PROBE"*) ;;
    *) printf '%s' "$1"; return 0 ;;
  esac
  replacement='[REDACTED]'
  [ -z "${2:-}" ] || replacement=$LIVE_POST_TOOL_REPLACEMENT_PREFIX$2
  printf '%s' "$1" | jq -c --arg probe "$LIVE_POST_TOOL_PROBE" --arg new "$replacement" \
    "$JQ_SHAPE_SAFE_WALK"'
    shape_safe_walk(if type == "string" and contains($probe)
                    then split($probe) | join($new) else . end)
  ' 2>/dev/null
}

redact_nonempty_response_strings() {
  whole_leaf_response=$1
  { printf '%s' "$whole_leaf_response"; } 2>/dev/null \
    | jq -c "$JQ_SHAPE_SAFE_WALK"'
    shape_safe_walk(if type == "string" and length > 0
                    then "[REDACTED]" else . end)
  ' 2>/dev/null
}

redact_response_whole_leaf_fail_closed() {
  # rewrite_response_conservatively sets whole_leaf_response before forking this
  # command substitution; all transformations below keep their private output.
  whole_leaf_redacted=
  # A quote-free compact JSON value contains no strings. The primary string
  # transform would return it unchanged and then enter the same value fallback.
  # Avoid copying a large numeric array through that known identity transform.
  case "$whole_leaf_response" in
    *'"'*)
      if ! whole_leaf_redacted=$(redact_nonempty_response_strings "$whole_leaf_response"); then
        whole_leaf_redacted=
      fi
      ;;
  esac
  if [ -z "$whole_leaf_redacted" ] \
      || [ "$whole_leaf_redacted" = "$whole_leaf_response" ]; then
    whole_leaf_redacted=
    if ! whole_leaf_redacted=$(redact_response_values_awk_current); then
      whole_leaf_redacted=
    fi
  fi
  if [ -n "$whole_leaf_redacted" ] \
    && [ "$whole_leaf_redacted" != "$whole_leaf_response" ]; then
    printf '%s' "$whole_leaf_redacted"
    return 0
  fi
  return 1
}

rewrite_response_conservatively() {
  whole_leaf_response=$1
  rewrite_current_response_conservatively
}

rewrite_current_response_conservatively() {
  SAFE_REWRITE=
  if ! SAFE_REWRITE=$(redact_response_whole_leaf_fail_closed); then
    SAFE_REWRITE=
  fi
  if [ -z "$SAFE_REWRITE" ]; then
    # Some jq printers exit successfully after truncating deep JSON to a
    # non-JSON marker. The intermediate response then cannot be repaired.
    # Recover from the retained hook envelope, not the damaged serialization.
    # Recovery emits the complete host response; stop to avoid a second one.
    if recover_post_tool_validation_failure "${HOOK_INPUT:-}"; then
      finish_post_tool_output
    fi
    block_failed_output_rewrite
  fi
}

block_failed_output_rewrite() {
  audit_note error
  info "$PROGRAM: the tool output could not be serialized into a safe host replacement even with the conservative fallback"
  emit_secret_free_post_tool_replacement
  finish_post_tool_output
}

recover_post_tool_validation_failure() {
  recovery_input=$1
  recovery_response=
  if ! recovery_response=$(extract_post_tool_response_awk "$recovery_input"); then
    recovery_response=
    return 1
  fi

  # Primary JSON processing failed, so no scanner-dependent verdict is trustworthy.
  # Conservatively sanitize the entire response with the independent parser.
  recovery_output=
  if ! recovery_output=$(whole_leaf_response=$recovery_response; redact_response_values_awk_current); then
    recovery_output=
  fi
  if [ -z "$recovery_output" ]; then
    block_failed_output_rewrite
  fi

  audit_note masked
  [ -n "${WHOLE_MASK_REASON:-}" ] || WHOLE_MASK_REASON=error
  emit_post_tool_replacement "$recovery_output"
  info "$PROGRAM: replaced the complete tool output after the primary PostToolUse JSON processing failed"
  return 0
}

# Mask PII inside ANY string leaf of the tool_response JSON ($1), preserving the
# original shape. The regex patterns mirror pii_regex_adapter_filter (the CLI
# adapter) so the hook and `agent-guard pii-filter` mask the same things; Tier-2
# (credit card / KR resident reg. no. / SSN) is masked first so a Tier-1 pattern
# can't shadow it, and KR mobile before the generic phone pattern. Oniguruma
# lookaround stands in for the digit boundaries mask_re() checks by hand in awk,
# and the Luhn filter for cards is the same rule expressed as a conditional
# gsub replacement — both must change with PII_AWK_LIB. Like the
# secret redactor, this masks string VALUES only — object KEYS are left as-is
# (masking keys risks collapsing distinct keys onto one placeholder); PII in a
# JSON key is a documented limitation (README). Prints the masked JSON, or
# nothing on failure (e.g. a jq build without Oniguruma gsub, or one whose
# Oniguruma lacks the lookbehind the boundaries need) — the caller then leaves
# the response unmasked. Only masking degrades that way: the input hard-block
# gate is the awk path, which needs no regex features beyond POSIX ERE.
mask_pii_response_json() {
  resp=$1
  trusted=${2:-[]}
  pii_skip_set
  printf '%s' "$resp" \
    | jq -c --arg pii_skip "$PII_SKIP" --argjson trusted "$trusted" "$JQ_WALK"'
    def keep($type): ($pii_skip | contains(",\($type),")) | not;
    def luhn:
      ([gsub("[^0-9]"; "") | explode | .[] | . - 48] | reverse
       | to_entries
       | map(if .key % 2 == 1
             then (.value * 2 | if . > 9 then . - 9 else . end)
             else .value end)
       | add) as $sum
      | $sum != null and $sum % 10 == 0;
    def mask_card($re): gsub($re;
      if (.pan | luhn) then "[PII:CREDIT_CARD]" else .pan end);
    def mask_pii:
      mask_card("(?<![0-9])(?<pan>[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{3})(?![0-9])")
      | mask_card("(?<![0-9])(?<pan>[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4})(?![0-9])")
      | mask_card("(?<![0-9])(?<pan>3[47][0-9]{2}[ -]?[0-9]{6}[ -]?[0-9]{5})(?![0-9])")
      | gsub("(?<![0-9])[0-9]{6}-[0-9]{7}(?![0-9])"; "[PII:KR_RRN]")
      | gsub("(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])"; "[PII:SSN]")
      | (if keep("IP_ADDRESS")
         then gsub("(?<![0-9])(?<![0-9]\\.)(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}(?![0-9])(?!\\.[0-9])"; "[PII:IP_ADDRESS]")
         else . end)
      | (if keep("EMAIL")
         then gsub("[A-Za-z0-9_%+.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"; "[PII:EMAIL]")
         else . end)
      | (if keep("PHONE")
         then gsub("(?<![0-9])01[0-9][ -]?[0-9]{4}[ -]?[0-9]{4}(?![0-9])"; "[PII:PHONE]")
           | gsub("(?<![0-9])(\\+?[0-9][ .-]?)?(\\([0-9]{3}\\)|[0-9]{3})[ .-]?[0-9]{3}[ .-]?[0-9]{4}(?![0-9])"; "[PII:PHONE]")
         else . end);
    walk(if type == "string"
         then . as $value
              | if ($trusted | index($value)) == null then mask_pii else . end
         else . end)
  ' 2>/dev/null
}

# First match wins, so `.env.json` is json. npmrc is the ini dialect whose
# keys may contain ":".
mask_file_format() {
  mf_name=${1##*/}
  mf_parent=${1%/*}
  mf_parent=${mf_parent##*/}
  case $mf_name in
    *.json) printf json ;;
    *.yaml|*.yml) printf yaml ;;
    .npmrc) printf npmrc ;;
    *.ini|*.cfg|*.cnf|*.conf|.pypirc) printf ini ;;
    credentials|config)
      [ "$mf_parent" = .aws ] || return 1
      printf ini
      ;;
    # Only a shell reads these, and shell grammar is wider than the dotenv
    # subset in ways a line-wise check keeps missing.
    .envrc|*.envrc) return 1 ;;
    .env|.env.*|*.env|.flaskenv|.flaskenv.*|.dev.vars|.dev.vars.*) printf dotenv ;;
    *) return 1 ;;
  esac
}

# $1 = format, $2 = text|paths|reveal, $3 = the value marker, and for reveal
# $4 = the want file, $5 and $6 = the text around a shown value; reads the
# file on stdin.
mask_file_render() {
  case $1 in
    json)
      mr_want=
      [ "$2" != reveal ] || mr_want=$(cat "$4") || return 2
      if [ "$2" = paths ]; then
        jq -rs --arg mode paths --arg marker "$3" --arg reveal '' --arg open '' --arg close '' \
          "$JQ_WALK$MASK_FILE_JQ"
      else
        jq -s --arg mode "$2" --arg marker "$3" --arg reveal "$mr_want" --arg open "${5:-}" \
          --arg close "${6:-}" "$JQ_WALK$MASK_FILE_JQ"
      fi
      ;;
    dotenv|ini|npmrc|yaml)
      mr_colon=0
      [ "$1" != npmrc ] || mr_colon=1
      mr_prog=$MASK_FILE_AWK_INI
      case $1 in
        dotenv) mr_prog=$MASK_FILE_AWK_DOTENV ;;
        yaml) mr_prog=$MASK_FILE_AWK_YAML ;;
      esac
      LC_ALL=C awk -v mode="$2" -v marker="$3" -v colon_keys="$mr_colon" \
        -v want_file="${4:-}" -v show_open="${5:-}" -v show_close="${6:-}" "$MASK_FILE_AWK_LIB$mr_prog"
      ;;
    *) return 2 ;;
  esac
}

# Runs "$@" and prints a trailing x, keeping its exit status, so that
# v=$(capture_keep_newlines cmd) keeps cmd's final newlines once ${v%x} strips
# the x. Redirections on the call apply to cmd.
capture_keep_newlines() {
  "$@"
  ckn_status=$?
  printf x
  return "$ckn_status"
}

# Prints the masked view of file $1, or with $2 = paths the key path of every
# masked value, one per line: dotenv KEY, ini section.key (key outside a
# section), json and yaml keys joined by `.` with array indexes as numbers.
# Every failure exits non-zero with empty stdout and a fixed stderr line that
# names neither the path nor any content. $3 replaces the [MASKED] marker; it
# must not contain a backslash. $2 = reveal takes the arguments
# mask_file_render documents and is for masked_view only. $2 = values prints
# each dotenv value, one per line, and is for known_env_values only. A
# subshell, so its names and those resolve_path sets never reach the caller.
mask_file() (
  mf_mode=${2:-text}
  mf_marker=${3:-[MASKED]}
  case $mf_mode in text|paths|reveal|values) ;; *) die "mask-file: unsupported mode" ;; esac
  need_cmd awk
  need_cmd jq
  mf_path=$(resolve_path "$1")
  # resolve_path falls back to the name it was given; a symlink left over
  # means the name the format comes from is not the file's own.
  if [ -L "$mf_path" ] || [ ! -f "$mf_path" ] || [ ! -r "$mf_path" ]; then
    die_with_status 1 "mask-file: not a readable regular file"
  fi
  mf_format=$(mask_file_format "$mf_path") \
    || die_with_status 1 "mask-file: unsupported file format"
  [ "$mf_mode" != values ] || [ "$mf_format" = dotenv ] \
    || die_with_status 1 "mask-file: unsupported file format"
  mf_size=$(wc -c <"$mf_path" 2>/dev/null | tr -d ' \t')
  case $mf_size in
    ''|*[!0-9]*) die_with_status 1 "mask-file: cannot read the file size" ;;
  esac
  [ "$mf_size" -le "$MASK_FILE_MAX_BYTES" ] \
    || die_with_status 1 "mask-file: file is larger than 64 KiB"
  # Buffered so a failure partway through prints nothing; capture_keep_newlines
  # keeps $( ) from dropping final newlines. Parser stderr is dropped because jq
  # and awk may quote the input in their errors.
  mf_out=$(capture_keep_newlines \
    mask_file_render "$mf_format" "$mf_mode" "$mf_marker" "${4:-}" "${5:-}" "${6:-}" \
    2>/dev/null <"$mf_path") \
    || die_with_status 1 "mask-file: content is outside the supported $mf_format subset"
  printf '%s' "${mf_out%x}"
)

mask_file_usage() {
  cat >&2 <<'EOF'
Usage:
  agent-guard mask-file [--key-paths] [--] FILE

Prints FILE with every value replaced by [MASKED], keeping keys, comments and
structure. --key-paths prints the key path of each masked value instead.
Supported: json, yaml (block subset), ini and dotenv, chosen by file name.
Exits non-zero with no output when the file cannot be masked.
EOF
}

do_mask_file() {
  mf_cli_mode=text
  while [ $# -gt 0 ]; do
    case $1 in
      --key-paths) mf_cli_mode=paths; shift ;;
      -h|--help) mask_file_usage; exit 0 ;;
      --) shift; break ;;
      -*) mask_file_usage; exit 2 ;;
      *) break ;;
    esac
  done
  [ $# -eq 1 ] || { mask_file_usage; exit 2; }
  mask_file "$1" "$mf_cli_mode"
}

deny_read_mode() {
  case ${AGENT_GUARD_DENY_READ_MODE:-block} in
    block) printf block ;;
    mask) printf mask ;;
    *) return 1 ;;
  esac
}

deny_read_mode_notice() {
  case $1 in
    mask)
      case "${AGENT_GUARD_HOOK_HOST:-claude}" in
        codex) info "$PROGRAM: for a masked view, read the protected file alone with \`cat <path>\`" ;;
        *) info "$PROGRAM: for a masked view, read the protected file alone with the read tool or \`cat <path>\`" ;;
      esac
      ;;
    invalid) info "$PROGRAM: AGENT_GUARD_DENY_READ_MODE must be block or mask; no masked view" ;;
  esac
}

masked_view_scan() {
  ( scan_text_direct "masked view" "$1" ) >/dev/null 2>&1
}

masked_view_fits() {
  mv_size=$(printf '%s' "$1" | wc -c | tr -d ' \t')
  case $mv_size in ''|*[!0-9]*) return 2 ;; esac
  [ "$mv_size" -le "$MASKED_VIEW_MAX_BYTES" ]
}

# Prints the rules of file $2 labelled $1. With $3 = optional a missing file
# has no rules; any other file that cannot be read returns 1. Stops after one
# rule past the limit, which is enough for the check to refuse.
mask_rules_collect() {
  if [ "$3" = optional ] && [ ! -e "$2" ] && [ ! -L "$2" ]; then
    return 0
  fi
  [ -f "$2" ] && [ -r "$2" ] || return 1
  LC_ALL=C awk -v label="$1" -v max="$MASK_RULES_MAX" '
    { sub(/\r$/, "") }
    /^[ \t]*(#|$)/ { next }
    { print label "\t" FNR "\t" $0; if (++count > max) exit }
  ' "$2" 2>/dev/null
}

# Runs awk with stdout in file $1 under the rule timer. Returns awk's status,
# 137 when the timer killed it, or 125 when there is no timer.
mask_rules_awk() (
  mr_out=$1
  shift
  command -v sleep >/dev/null 2>&1 || exit 125
  LC_ALL=C awk "$@" >"$mr_out" 2>/dev/null &
  mr_pid=$!
  (
    mr_sleep=
    trap '[ -z "$mr_sleep" ] || kill -TERM "$mr_sleep" 2>/dev/null; exit 0' TERM
    sleep "$MASK_RULES_TIMEOUT_SECONDS" &
    mr_sleep=$!
    wait "$mr_sleep" 2>/dev/null || exit 0
    kill -KILL "$mr_pid" 2>/dev/null
  ) </dev/null >/dev/null 2>&1 &
  mr_dog=$!
  wait "$mr_pid"
  mr_status=$?
  kill -TERM "$mr_dog" 2>/dev/null
  wait "$mr_dog" 2>/dev/null
  exit "$mr_status"
)

# The last "label<TAB>line" announced in file $1, as "label line N".
mask_rules_culprit() {
  awk -F '\t' 'NF == 2 { c = $1 " line " $2 } END { if (c == "") exit 1; printf "%s", c }' "$1" 2>/dev/null
}

# Judges the rules in file $1 (mask_rules_collect output). Returns 0 when all
# are accepted, 1 with "label line N: reason" on stdout for the first refused
# one, or 2 when they could not be checked. Deciding what a refusal means is
# left to the caller.
mask_rules_check() (
  mc_out=$(LC_ALL=C awk -v max="$MASK_RULES_MAX" -v max_bytes="$MASK_RULES_MAX_BYTES" \
    "$MASK_RULES_AWK_LIB$MASK_RULES_AWK_SHAPE" "$1" 2>/dev/null) || exit 2
  [ -z "$mc_out" ] || { printf '%s' "$mc_out"; exit 1; }
  mc_log=$(mktemp_file) || exit 2
  mask_rules_awk "$mc_log" "$MASK_RULES_AWK_LIB$MASK_RULES_AWK_COMPILE" "$1"
  mc_status=$?
  mc_last=$(tail -n 1 "$mc_log" 2>/dev/null)
  mc_rule=$(mask_rules_culprit "$mc_log")
  rm -f "$mc_log"
  [ "$mc_status" -eq 0 ] && [ "$mc_last" = ok ] && exit 0
  [ -n "$mc_rule" ] || exit 2
  case $mc_status:$mc_last in
    0:empty) printf '%s: the rule matches empty text' "$mc_rule" ;;
    137:*) printf '%s: the rule took too long to check' "$mc_rule" ;;
    125:*) exit 2 ;;
    *) printf '%s: the rule is not a valid extended regular expression' "$mc_rule" ;;
  esac
  exit 1
)

# Applies checked rules in file $1 to the view in file $3 of format $2,
# rendered with marker $4 for each value. Prints the view with [MASKED], or
# returns 1 with "label line N: reason" when a rule matches outside values
# and comments or runs out of time, or 2.
mask_rules_apply() (
  ma_out=$(mktemp_file) || exit 2
  ma_log=$(mktemp_file) || { rm -f "$ma_out"; exit 2; }
  mask_rules_awk "$ma_out" -v format="$2" -v marker="$4" -v progress="$ma_log" \
    "$MASK_RULES_AWK_LIB$MASK_RULES_AWK_APPLY" "$1" "$3"
  ma_status=$?
  [ "$ma_status" -eq 0 ] && cat "$ma_out"
  ma_rule=$(mask_rules_culprit "$ma_log")
  rm -f "$ma_out" "$ma_log"
  [ "$ma_status" -eq 0 ] && exit 0
  [ -n "$ma_rule" ] || exit 2
  case $ma_status in
    3) printf '%s: the rule matches a key or other text outside values and comments' "$ma_rule" ;;
    137) printf '%s: the rule took too long to apply' "$ma_rule" ;;
    *) exit 2 ;;
  esac
  exit 1
)

# Prints the deny-value rules: the user file and the file
# AGENT_GUARD_MASK_DENY_VALUES names, together, so a repository setting can
# add rules but never empty the user's list. Returns 1 with a reason when one
# cannot be read.
mask_deny_rules() (
  md_list=
  if [ -n "${HOME:-}" ]; then
    md_list=$(mask_rules_collect mask-deny-values.txt \
      "$HOME/.config/agent-guard/mask-deny-values.txt" optional) \
      || { printf 'mask-deny-values.txt could not be read'; exit 1; }
  fi
  if [ -n "${AGENT_GUARD_MASK_DENY_VALUES:-}" ]; then
    md_env=$(mask_rules_collect AGENT_GUARD_MASK_DENY_VALUES \
      "$AGENT_GUARD_MASK_DENY_VALUES" required) \
      || { printf 'the file AGENT_GUARD_MASK_DENY_VALUES names could not be read'; exit 1; }
    [ -z "$md_env" ] || md_list=${md_list:+$md_list
}$md_env
  fi
  printf '%s' "$md_list"
)

# Sets mask_token to 24 hex digits from /dev/urandom, or returns 1. It sets a
# name rather than printing, so a caller needs no extra command substitution.
mask_random_token() {
  mask_token=$(od -An -N12 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
  case $mask_token in
    ????????????????????????) return 0 ;;
    *) return 1 ;;
  esac
}

# Applies the deny-value rules to masked view $2 of file $1. With rules, the
# file is masked again with a random marker so text in it that reads
# "[MASKED]" cannot pass for a value. Prints the view, or a reason with no
# rule text and returns 1; the caller blocks on either.
mask_deny_values() (
  md_list=$(mask_deny_rules) || { printf '%s' "$md_list"; exit 1; }
  [ -n "$md_list" ] || { printf '%s' "$2"; exit 0; }
  md_failed='the mask-deny-values rules could not be checked'
  md_rules=$(mktemp_file) || { printf '%s' "$md_failed"; exit 1; }
  md_view=$(mktemp_file) || { rm -f "$md_rules"; printf '%s' "$md_failed"; exit 1; }
  printf '%s\n' "$md_list" >"$md_rules"
  md_out=$(mask_rules_check "$md_rules")
  md_status=$?
  if [ "$md_status" -eq 0 ]; then
    mask_random_token && md_marker="[MASKED:$mask_token]" || md_status=2
  fi
  if [ "$md_status" -eq 0 ]; then
    mask_file "$1" text "$md_marker" >"$md_view" 2>/dev/null || md_status=2
  fi
  if [ "$md_status" -eq 0 ]; then
    md_out=$(capture_keep_newlines \
      mask_rules_apply "$md_rules" "$(mask_file_format "$1")" "$md_view" "$md_marker")
    md_status=$?
    md_out=${md_out%x}
  fi
  rm -f "$md_rules" "$md_view"
  case $md_status in
    0) printf '%s' "$md_out" ;;
    1) printf '%s' "$md_out"; exit 1 ;;
    *) printf '%s' "$md_failed"; exit 1 ;;
  esac
)

mask_allow_warn() {
  info "$PROGRAM: $1; every value stays masked"
}

# Returns 1 when an access control list on $1 may let someone other than the
# owner in: on macOS any allow entry (a home directory carries deny entries),
# elsewhere any POSIX ACL, which ls marks with "+". Returns 2 when ls fails.
mask_allow_acl() (
  case "$(uname -s)" in
    Darwin)
      ma_ls=$(LC_ALL=C ls -lde -- "$1" 2>/dev/null) || exit 2
      case $ma_ls in *'
'*' allow '*) exit 1 ;; esac
      ;;
    *)
      ma_ls=$(LC_ALL=C ls -ld -- "$1" 2>/dev/null) || exit 2
      case ${ma_ls%% *} in ??????????+*) exit 1 ;; esac
      ;;
  esac
  exit 0
)

# Prints the resolved path of allow file $1 when it may be used: outside every
# git work tree, outside workdir $2 (or the current directory) and its work
# tree, with the file and its directory owned by the current user and
# writable by no one else. Otherwise prints the reason and returns 1. $3 names
# the file in a reason (default mask-allow-keys.txt). With $4 = tree-only the
# workdir itself may hold the file; its work tree still may not.
mask_allow_source() (
  ma_label=${3:-mask-allow-keys.txt}
  ma_unchecked="$ma_label could not be checked"
  # Returns 0 when $1 or a directory above it holds a .git entry.
  ma_git_above() {
    ma_up=$1
    while :; do
      if [ -e "$ma_up/.git" ] || [ -L "$ma_up/.git" ]; then
        return 0
      fi
      [ -n "$ma_up" ] && [ "$ma_up" != / ] || return 1
      ma_up=${ma_up%/*}
    done
  }
  # Sets ma_owner and ma_perm for node $1 from one ls, after the ACL check of
  # mask_allow_acl on the same output, or prints the reason and returns 1.
  # Output that does not read as a numeric owner and a permission string is a
  # node that could not be checked. The owner and mode policy stays with each
  # caller.
  ma_node_facts() {
    case $ma_os in
      Darwin) ma_ls=$(LC_ALL=C ls -ldne -- "$1" 2>/dev/null) ;;
      *) ma_ls=$(LC_ALL=C ls -ldn -- "$1" 2>/dev/null) ;;
    esac || { printf '%s' "$ma_unchecked"; return 1; }
    ma_line=${ma_ls%%"$ma_nl"*}
    case $ma_os in
      Darwin) case $ma_ls in *"$ma_nl"*' allow '*) printf '%s' "$ma_acl"; return 1 ;; esac ;;
      *) case ${ma_line%% *} in ??????????+*) printf '%s' "$ma_acl"; return 1 ;; esac ;;
    esac
    # The fields before the name; a name cannot move them.
    set -f
    IFS=' '
    # shellcheck disable=SC2086
    set -- $ma_line
    [ "$#" -ge 3 ] || { printf '%s' "$ma_unchecked"; return 1; }
    ma_perm=$1 ma_owner=$3
    case $ma_perm in
      [-bcdlps][-r][-w][-xSs][-r][-w][-xSs][-r][-w][-xTt]) ;;
      [-bcdlps][-r][-w][-xSs][-r][-w][-xSs][-r][-w][-xTt][.+@]) ;;
      *) printf '%s' "$ma_unchecked"; return 1 ;;
    esac
    case $ma_owner in ''|*[!0-9]*) printf '%s' "$ma_unchecked"; return 1 ;; esac
  }
  # Succeeds when the group or others may write the node of ma_perm.
  ma_shared() {
    case $ma_perm in ?????w*|????????w*) return 0 ;; esac
    return 1
  }
  ma_real=$(resolve_path "$1")
  # resolve_path falls back to the name it was given; check that the path is
  # the physical one.
  ma_dir=${ma_real%/*}
  case $ma_real in /*) ;; *) printf '%s' "$ma_unchecked"; exit 1 ;; esac
  ma_dir=$(CDPATH= cd -P -- "${ma_dir:-/}" 2>/dev/null && pwd -P) \
    || { printf '%s' "$ma_unchecked"; exit 1; }
  if [ "${ma_dir%/}/${ma_real##*/}" != "$ma_real" ] || [ -L "$ma_real" ] || [ ! -f "$ma_real" ]; then
    printf '%s' "$ma_unchecked"
    exit 1
  fi
  ma_inside="$ma_label is inside the repository or the working directory"
  # The agent can run a tool from any directory, so the workdir alone cannot
  # tell a HOME that a project setting moved into a repository.
  if ma_git_above "$ma_dir"; then
    printf '%s' "$ma_inside"
    exit 1
  fi
  ma_work=${2:-.}
  ma_work=$(CDPATH= cd -P -- "$ma_work" 2>/dev/null && pwd -P) \
    || { printf '%s' "$ma_unchecked"; exit 1; }
  # Git variables are dropped so the work tree is the one on disk. When git
  # cannot answer inside what looks like a work tree, it is not guessed.
  ma_top=$(cd -- "$ma_work" && unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_CEILING_DIRECTORIES \
    GIT_DISCOVERY_ACROSS_FILESYSTEM && git rev-parse --show-toplevel 2>/dev/null) || ma_top=
  if [ -n "$ma_top" ]; then
    ma_top=$(CDPATH= cd -P -- "$ma_top" 2>/dev/null && pwd -P) \
      || { printf '%s' "$ma_unchecked"; exit 1; }
  elif ma_git_above "$ma_work"; then
    printf '%s' "$ma_unchecked"
    exit 1
  fi
  [ "${4:-}" != tree-only ] || ma_work=
  for ma_root in ${ma_work:+"$ma_work"} ${ma_top:+"$ma_top"}; do
    case $ma_real in
      "${ma_root%/}"/*)
        printf '%s' "$ma_inside"
        exit 1
        ;;
    esac
  done
  ma_uid=$(id -u 2>/dev/null) || { printf '%s' "$ma_unchecked"; exit 1; }
  ma_os=$(uname -s 2>/dev/null) || { printf '%s' "$ma_unchecked"; exit 1; }
  ma_nl='
'
  ma_acl="an access control list on $ma_label or a directory above it lets others write"
  for ma_node in "$ma_real" "$ma_dir"; do
    ma_node_facts "$ma_node" || exit 1
    [ "$ma_owner" = "$ma_uid" ] || {
      printf '%s or its directory is not owned by the current user' "$ma_label"
      exit 1
    }
    if ma_shared; then
      printf '%s or its directory is writable by group or others' "$ma_label"
      exit 1
    fi
  done
  # Whoever can rename a directory above could swap the file after this
  # check, so each one belongs to the user or root, and one that others can
  # write is sticky.
  ma_up=$ma_dir
  while [ -n "$ma_up" ] && [ "$ma_up" != / ]; do
    ma_up=${ma_up%/*}
    ma_node=${ma_up:-/}
    ma_node_facts "$ma_node" || exit 1
    if [ "$ma_owner" != "$ma_uid" ] && [ "$ma_owner" != 0 ]; then
      printf 'a directory above %s belongs to another user' "$ma_label"
      exit 1
    fi
    if ma_shared && [ ! -k "$ma_node" ]; then
      printf 'a directory above %s is writable by group or others' "$ma_label"
      exit 1
    fi
  done
  printf '%s' "$ma_real"
)

# Prints masked view $2 of file $1 with the values the allow list names shown,
# or returns 1 when it shows none. $3 is the hook workdir. Values are chosen
# by the key paths of one read and shown from another only where both agree,
# and a value whose key path is ambiguous is never shown.
mask_allow_keys() (
  [ -n "${HOME:-}" ] || exit 1
  ma_file="$HOME/.config/agent-guard/mask-allow-keys.txt"
  [ -e "$ma_file" ] || [ -L "$ma_file" ] || exit 1
  ma_src=$(mask_allow_source "$ma_file" "$3") || { mask_allow_warn "$ma_src"; exit 1; }
  ma_list=$(mask_rules_collect mask-allow-keys.txt "$ma_src" required) \
    || { mask_allow_warn 'mask-allow-keys.txt could not be read'; exit 1; }
  [ -n "$ma_list" ] || exit 1
  ma_failed='the mask-allow-keys.txt rules could not be applied'
  ma_deny_list=$(mask_deny_rules) || { mask_allow_warn "$ma_failed"; exit 1; }
  ma_tmp=
  trap 'rm -f $ma_tmp' 0
  for ma_name in rules paths want deny masked shows out; do
    ma_f=$(mktemp_file) || { mask_allow_warn "$ma_failed"; exit 1; }
    ma_tmp="$ma_tmp $ma_f"
    eval "ma_$ma_name=\$ma_f"
  done
  printf '%s\n' "$ma_list" >"$ma_rules"
  ma_why=$(mask_rules_check "$ma_rules")
  case $? in
    0) ;;
    1) mask_allow_warn "$ma_why"; exit 1 ;;
    *) mask_allow_warn 'the mask-allow-keys.txt rules could not be checked'; exit 1 ;;
  esac
  mask_file "$1" paths >"$ma_paths" 2>/dev/null || { mask_allow_warn "$ma_failed"; exit 1; }
  mask_rules_awk "$ma_want" -v rules_file="$ma_rules" -v probe="$MASK_ALLOW_PROBE_KEY" \
    "$MASK_RULES_AWK_LIB$MASK_ALLOW_AWK_SELECT" "$ma_rules" "$ma_paths"
  case $? in
    0) ;;
    3) mask_allow_warn "$(cat "$ma_want")"; exit 1 ;;
    *) mask_allow_warn "$ma_failed"; exit 1 ;;
  esac
  [ -s "$ma_want" ] || exit 1
  if [ -n "$ma_deny_list" ]; then
    printf '%s\n' "$ma_deny_list" >"$ma_deny"
    mask_rules_check "$ma_deny" >/dev/null || { mask_allow_warn "$ma_failed"; exit 1; }
  fi
  mask_random_token || { mask_allow_warn "$ma_failed"; exit 1; }
  ma_token=$mask_token
  ma_marker="[MASKED:$ma_token]"
  ma_open="[SHOW:$ma_token:"
  ma_close=":$ma_token:SHOW]"
  mask_file "$1" reveal "$ma_marker" "$ma_want" "$ma_open" "$ma_close" >"$ma_shows" 2>/dev/null \
    || { mask_allow_warn "$ma_failed"; exit 1; }
  printf '%s' "$2" >"$ma_masked"
  ma_json=0
  [ "$(mask_file_format "$1")" != json ] || ma_json=1
  mask_rules_awk "$ma_out" -v rules_file="$ma_deny" -v view_file="$ma_masked" \
    -v marker="$ma_marker" -v show_open="$ma_open" -v show_close="$ma_close" -v json="$ma_json" \
    "$MASK_RULES_AWK_LIB$MASK_ALLOW_AWK_MERGE" "$ma_deny" "$ma_masked" "$ma_shows" \
    || { mask_allow_warn "$ma_failed"; exit 1; }
  ! cmp -s "$ma_out" "$ma_masked" || exit 1
  cat "$ma_out"
)

# Rules that rewrite the view belong between the engine and the size cap, so
# the cap and the rescan always see the view that is returned. The cap also
# runs first: awk time on user rules grows with the view.
masked_view() (
  mv_view=$(capture_keep_newlines mask_file "$1" text 2>/dev/null) || exit 10
  mv_view=${mv_view%x}
  masked_view_fits "$mv_view"
  case $? in 0) ;; 1) exit 11 ;; *) exit 10 ;; esac
  mv_view=$(capture_keep_newlines mask_deny_values "$1" "$mv_view")
  mv_status=$?
  mv_view=${mv_view%x}
  [ "$mv_status" -eq 0 ] || { printf '%s' "$mv_view"; exit 14; }
  masked_view_fits "$mv_view"
  case $? in 0) ;; 1) exit 11 ;; *) exit 10 ;; esac
  # The view with allowed values shown gets the first of at most two scans;
  # the view with every value masked gets the second.
  if mv_shown=$(capture_keep_newlines mask_allow_keys "$1" "$mv_view" "${2:-}"); then
    mv_shown=${mv_shown%x}
    if ! masked_view_fits "$mv_shown"; then
      mask_allow_warn 'the view showing the mask-allow-keys.txt values is too large'
    elif ! masked_view_scan "$mv_shown"; then
      mask_allow_warn 'the view showing the mask-allow-keys.txt values contains secret-like text or could not be scanned'
    else
      printf '%s' "$mv_shown"
      exit 0
    fi
  fi
  masked_view_scan "$mv_view"
  case $? in
    0) ;;
    1) exit 12 ;;
    *) exit 13 ;;
  esac
  printf '%s' "$mv_view"
)

# $2 is the hook workdir; empty means the current directory.
deny_read_masked_block() {
  info "$PROGRAM: blocked sensitive file access: $1"
  dr_view=$(capture_keep_newlines masked_view "$1" "${2:-}")
  case $? in
    0)
      info "$PROGRAM: masked view follows (values replaced with [MASKED]; the file itself was not read by the tool)"
      printf '%s' "${dr_view%x}" >&2
      ;;
    11) info "$PROGRAM: no masked view: the file is too large for a masked view" ;;
    12) info "$PROGRAM: no masked view: the masked view still contains secret-like text" ;;
    13) info "$PROGRAM: no masked view: the secret scanner could not check the masked view" ;;
    14) info "$PROGRAM: no masked view: ${dr_view%x}" ;;
    *) info "$PROGRAM: no masked view: the file is not a readable json, yaml, ini or dotenv file within the supported subset and 64 KiB" ;;
  esac
  exit 2
}

# A relative file_path would resolve against the hook's cwd, which need not be
# the host's.
read_mask_target() (
  [ "$2" = Read ] || exit 1
  rt_path=$(json_value '.tool_input.file_path | strings' "$1")
  [ -n "$rt_path" ] || exit 1
  rt_path=$(normalize_path "$rt_path")
  case $rt_path in /*) ;; *) exit 1 ;; esac
  deny_path_match_is_confirmed "$rt_path" || exit 1
  rt_other=$(printf '%s' "$1" | jq -r '.tool_input | del(.file_path) | .. | strings') || exit 1
  printf '%s\n' "$rt_other" | {
    while IFS= read -r rt_value; do
      [ -n "$rt_value" ] || continue
      matches_deny_path "$rt_value" && exit 1
    done
    exit 0
  } || exit 1
  resolve_path "$rt_path"
)

CAT_MASK_PATH_CHARS='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/~+@-'
cat_mask_target() (
  ct_blank=$(printf ' \t')
  ct_cmd=$1
  case $ct_cmd in *'
'*) exit 1 ;; esac
  ct_cmd=${ct_cmd#"${ct_cmd%%[!$ct_blank]*}"}
  ct_cmd=${ct_cmd%"${ct_cmd##*[!$ct_blank]}"}
  case $ct_cmd in cat[$ct_blank]*) ;; *) exit 1 ;; esac
  ct_path=${ct_cmd#cat}
  ct_path=${ct_path#"${ct_path%%[!$ct_blank]*}"}
  ct_dashdash=0
  case $ct_path in
    --[$ct_blank]*)
      ct_dashdash=1
      ct_path=${ct_path#--}
      ct_path=${ct_path#"${ct_path%%[!$ct_blank]*}"}
      ;;
  esac
  case $ct_path in ''|*[!$CAT_MASK_PATH_CHARS]*) exit 1 ;; esac
  case $ct_path in
    -) exit 1 ;;
    -*) [ "$ct_dashdash" -eq 1 ] || exit 1 ;;
  esac
  # `~user`, `~+` and `~-` name other directories than HOME.
  case $ct_path in
    '~'|'~/'*) ;;
    '~'*) exit 1 ;;
  esac
  if [ -n "$2" ]; then
    CDPATH= cd -- "$2" 2>/dev/null || exit 1
  fi
  ct_path=$(normalize_path "$ct_path")
  deny_path_match_is_confirmed "$ct_path" || exit 1
  case $ct_path in
    /*) ;;
    *) ct_path=$(pwd -P)/$ct_path || exit 1 ;;
  esac
  resolve_path "$ct_path"
)

# Same shell, never $( ): the conservative rewrite may end the hook itself
# (recovery `exit 0` or block_failed_output_rewrite).
rewrite_out_conservatively() {
  rewrite_response_conservatively "$out"
  out=$SAFE_REWRITE
  conservative_done=1
}

# PostToolUse output guard. Applies, in one rewrite: secret-literal redaction
# (AGENT_GUARD_OUTPUT_REDACT, on by default) and PII masking
# (AGENT_GUARD_PII_HOOK_MODE=mask). Both transform the same tool_response and are
# emitted as a single updatedToolOutput, so they compose instead of racing for
# the one rewrite slot. Policy pack mask rules then apply to the result of
# both (policy_pack_mask_out). PostToolUse cannot retract a completed tool result with
# exit status alone, so mandatory masking has a dependency-independent,
# shape-preserving fallback and emits one host-valid replacement.
# $2 is the tool name the caller read from $1 with $JV_TOOL; there is no
# fallback read, because the only caller has it and re-reading costs a jq run
# on large outputs. $3 = late, failed, unsaved or unread masks all of it without a scan.
redact_tool_output() {
  input=$1
  REDACT_OUTPUT_EMITTED=0
  WHOLE_MASK_REASON=${3:-} WHOLE_MASK_BYTES=
  # Validate the skip set here too: the masker reads it inside $( ), where a
  # die would only leave the response unmasked.
  pii_hook_mode
  pii_skip_set
  secrets_on=0; pii_on=0
  output_redact_enabled && secrets_on=1
  [ "$PII_HOOK_MODE" = mask ] && pii_on=1
  # A policy pack's mask rules run whatever these switches say.
  [ "$secrets_on" -eq 1 ] || [ "$pii_on" -eq 1 ] || [ -n "${POLICY_PACK_MASK:-}" ] \
    || { hook_input_file_release; return 0; }
  # The backstops let the input file go; the output reads below use it again.
  [ -n "$HOOK_INPUT_FILE" ] || hook_input_file_write
  ag_known_value_base=
  if [ "$secrets_on" -eq 1 ] && known_value_redact_enabled; then
    # Without it the values would come from the hook's own directory.
    ag_known_value_base=$(hook_input_run jq -r '.cwd // empty' 2>/dev/null) || {
      hook_input_file_release
      block_failed_output_rewrite
    }
  fi
  [ "$secrets_on" -eq 0 ] || personal_output_scope

  resp=
  if ! resp=$(hook_input_run jq -c '.tool_response // empty' 2>/dev/null); then
    hook_input_file_release
    resp=
    if recover_post_tool_validation_failure "$input"; then
      REDACT_OUTPUT_EMITTED=1
      return 0
    fi
    block_failed_output_rewrite
  fi
  hook_input_file_release
  case "$resp" in
    ''|null) return 0 ;;
  esac

  # A quote-free JSON value is ASCII and has no string or binary payload. Its
  # character count is its byte count. Above the existing cap it must take the
  # conservative path anyway; do so before another large copy and NUL walk.
  # The same validated fallback and failure recovery remain authoritative.
  #
  # Only quote-free oversized JSON enters this scope. Such a value has no
  # strings or binary payload and is ASCII; byte and character semantics agree.
  # Older macOS shells otherwise spend substantial CPU expanding these large
  # ASCII variables in a multibyte locale. Assign in this shell, then restore
  # the exact prior set/unset state. The temporary function-call environment
  # alone did not resolve the measured older-shell regression.
  if [ "$secrets_on" -eq 1 ]; then
    case "$resp" in
      *'"'*) ;;
      *)
        if [ "${#resp}" -gt "$OUTPUT_SCAN_MAX_BYTES" ]; then
          ag_output_lc_all_set=${LC_ALL+x}
          ag_output_lc_all_saved=${LC_ALL-}
          LC_ALL=C
          export LC_ALL
          redact_tool_output_response conservative
          ag_output_response_status=$?
          if [ "$ag_output_lc_all_set" = x ]; then
            LC_ALL=$ag_output_lc_all_saved
          else
            unset LC_ALL
          fi
          return "$ag_output_response_status"
        fi
        ;;
    esac
  fi
  redact_tool_output_response
}

# $1 = conservative when the caller found $resp quote-free and over the scan cap.
redact_tool_output_response() {
  resp_full=''
  conservative_done=0
  # The mm_ variables only feed the record of scripts/mask-measure.sh.
  [ "${AGENT_GUARD_MASK_MEASURE:-}" != on ] \
    || { mm_masked=null mm_pii_in=null mm_pii_out=null; AG_MASK_VALUES=$(mktemp_file) || AG_MASK_VALUES=; }
  if [ "${1:-}" = conservative ]; then
    WHOLE_MASK_REASON=size WHOLE_MASK_BYTES=${#resp}
    whole_leaf_response=$resp
    rewrite_current_response_conservatively
    resp=$SAFE_REWRITE
    conservative_done=1
  fi
  # Image and PDF payloads are lifted out before every pass below and put back
  # afterwards: a text scanner cannot read pixels, the host forwards the bytes
  # rather than showing them to the model, and one screenshot alone crosses
  # the scan cap. Every pass preserves structure, so the paths collected here
  # are still valid on the rewritten result. The token gate spares large
  # high-cardinality output the path collection.
  case "$resp" in
    *base64*|*mimeType*)
      r=
      if r=$(printf '%s' "$resp" \
        | jq -c "$JQ_SHAPE_SAFE_WALK"'strip_binary_payloads' 2>/dev/null); then
        if [ -n "$r" ] && [ "$r" != "$resp" ]; then
          resp_full=$resp
          resp=$r
        fi
      else
        r=
        WHOLE_MASK_REASON=error
        rewrite_response_conservatively "$resp"
        resp=$SAFE_REWRITE
        conservative_done=1
      fi
      ;;
  esac

  out=$resp
  did_secret=0; did_pii=0

  case "$WHOLE_MASK_REASON" in late|failed|unsaved|unread) rewrite_out_conservatively ;; esac
  [ "$conservative_done" -eq 1 ] && did_secret=1

  if [ "$secrets_on" -eq 1 ] && [ "$conservative_done" -eq 0 ]; then
    r=
    if output_scan_input_exceeds_cap "$out"; then
      WHOLE_MASK_REASON=size WHOLE_MASK_BYTES=$output_bytes
      rewrite_out_conservatively; did_secret=1
    elif ! r=$(redact_secrets_json "$out") || [ -z "$r" ]; then
      WHOLE_MASK_REASON=error
      rewrite_out_conservatively; did_secret=1
    elif [ "$r" != "$out" ]; then
      [ -z "$AG_MASK_VALUES" ] || mm_masked=$r
      out=$r
      did_secret=1
    fi
  fi

  if [ "$pii_on" -eq 1 ] && [ "$conservative_done" -eq 0 ]; then
    trusted=
    if ! trusted=$(trusted_live_probe_replacements "$out"); then
      trusted='[]'
    fi
    case "$trusted" in ''|null) trusted='[]' ;; esac
    r=
    if ! r=$(mask_pii_response_json "$out" "$trusted"); then
      r=
      WHOLE_MASK_REASON=error
      rewrite_out_conservatively; did_pii=1
    elif [ -n "$r" ] && [ "$r" != "$out" ]; then
      [ -z "$AG_MASK_VALUES" ] || { mm_pii_in=$out; mm_pii_out=$r; }
      out=$r
      did_pii=1
    fi
  fi

  if [ "$secrets_on" -eq 1 ] && [ "$conservative_done" -eq 0 ]; then
    live_probe_id=
    if ! live_probe_id=$(live_probe_run_id); then
      live_probe_id=
    fi
    live_failed=0
    r=
    if ! r=$(redact_live_probe_response_json "$out" "$live_probe_id"); then
      r=
      live_failed=1
    elif [ -n "$r" ] && [ "$r" != "$out" ]; then
      if ! response_drops_live_probe "$r"; then
        r=''
        live_failed=1
      elif [ -n "$live_probe_id" ] && ! audit_mark_live_probe; then
        # Provenance could not be persisted. Recompute without an id so a failed
        # marker cannot produce a replacement that later appears trustworthy.
        r=
        if ! r=$(redact_live_probe_response_json "$out" ''); then
          r=
          live_failed=1
        elif [ -z "$r" ] || [ "$r" = "$out" ] \
            || ! response_drops_live_probe "$r"; then
          r=''
          live_failed=1
        fi
      fi
    fi
    if [ "$live_failed" -eq 1 ]; then
      WHOLE_MASK_REASON=error
      rewrite_out_conservatively; did_secret=1
    elif [ -n "$r" ] && [ "$r" != "$out" ]; then
      out=$r
      did_secret=1
    fi
  fi

  # Policy pack mask rules see only what every pass above left.
  did_pack=0
  if [ -n "${POLICY_PACK_MASK:-}" ] && [ "$conservative_done" -eq 0 ]; then
    [ -z "$AG_MASK_VALUES" ] || mm_pack_in=$out
    policy_pack_mask_out
  fi

  if [ -n "$AG_MASK_VALUES" ]; then
    # The run directory goes when the hook ends, so its file is read here. The
    # rest is not waited for, and holds none of the descriptors the host reads.
    mm_values=$(cat "$AG_MASK_VALUES" 2>/dev/null) || mm_values=
    (. "$ROOT_DIR/scripts/mask-measure.sh" && mask_measure_limited) </dev/null >/dev/null 2>&1 6>&- 7>&- &
  fi

  [ "$did_secret" -eq 1 ] || [ "$did_pii" -eq 1 ] || [ "$did_pack" -eq 1 ] || return 0
  audit_note masked

  if [ -n "$resp_full" ]; then
    # Both documents ride stdin because the payloads are exactly the strings
    # that exceed Linux's ~128 KiB exec-argument limit. A bare "[REDACTED]"
    # fallback has no block to restore into and stands as-is.
    r=
    if r=$({ printf '%s\n%s\n' "$resp_full" "$out"; } 2>/dev/null \
      | jq -sc "$JQ_SHAPE_SAFE_WALK"'
          .[0] as $orig | .[1] | restore_binary_payloads($orig)
        ' 2>/dev/null); then
      [ -n "$r" ] && out=$r
    else
      r=
    fi
  fi

  emit_post_tool_replacement "$out"

  tool=
  if ! tool=$(hook_input_run jq -r '.tool_name // "tool"'); then
    tool=tool
  fi
  if [ "${POST_TOOL_SHAPE_KEPT:-}" = 0 ]; then
    info "$PROGRAM: replaced $tool output to hide sensitive values, but the replacement changes a field the host checks; the host may reject it and pass the original output unchanged"
  elif [ -n "$WHOLE_MASK_REASON" ]; then
    whole_mask_cause
    info "$PROGRAM: masked the whole $tool output $wm_cause"
  elif [ "$did_secret" -eq 1 ] && [ "$did_pii" -eq 1 ]; then
    info "$PROGRAM: masked secret-like values and PII in $tool output"
  elif [ "$did_pii" -eq 1 ]; then
    info "$PROGRAM: masked PII in $tool output"
  elif [ "$did_secret" -eq 1 ]; then
    info "$PROGRAM: masked secret-like values in $tool output"
  else
    info "$PROGRAM: masked text that policy pack rules name in $tool output"
  fi
  REDACT_OUTPUT_EMITTED=1
  return 0
}

AG_LIB_VERSION=3.22.7
