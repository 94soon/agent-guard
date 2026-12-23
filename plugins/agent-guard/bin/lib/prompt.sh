# shellcheck shell=sh
# A code module of bin/agent-guard, which sources it before dispatch: the
# UserPromptSubmit hook. Sourcing it defines functions only
# (tests/lib-files.sh). The last line names its release.

# --- hook-user-prompt: keep pasted secrets out of the model context -----------
# The tool hooks never see the USER's own prompt, so a pasted `.env` or API key
# reaches the model API and the on-disk transcript unscanned. UserPromptSubmit
# fires before that happens on both hosts. Neither host documents a way for a
# hook to REWRITE the submitted prompt (Claude's UserPromptSubmit supports only
# block/deny and added context; Codex documents block + context), so `mask` is
# accepted as a mode but degrades to block everywhere today. It exists so a
# configured preference survives a future host that adds prompt rewriting.

prompt_guard_mode() {
  case "${AGENT_GUARD_PROMPT_GUARD_MODE:-block}" in
    block|mask|warn|off) printf '%s' "${AGENT_GUARD_PROMPT_GUARD_MODE:-block}" ;;
    *) die "unsupported prompt guard mode: ${AGENT_GUARD_PROMPT_GUARD_MODE} (expected off, block, mask, or warn)" ;;
  esac
}

# Detection = gitleaks (rule-based) OR the streaming secret-ish KEY=value
# assignment probe. The probe is what catches a pasted .env whose custom value
# formats gitleaks has no rule for — the single most common prompt-leak shape.
prompt_has_secretish_assignment() {
  # Check each stage before consuming its output: a POSIX pipeline otherwise
  # turns producer/detector failure into grep's ordinary no-match status.
  # Framing ends with RS, so command substitution preserves its trailing LFs.
  # A stage that fails is tried once more. On a stalled machine an awk can
  # fail to start in the same call in which the scanner does not answer, and
  # then this check is all that keeps a pasted value from the open policy.
  for prompt_assignment_try in 1 2; do
    prompt_assignment_framed=$(private_input "$1" frame_plaintext_leaf 2>/dev/null) || continue
    prompt_assignment_result=$(private_input "$prompt_assignment_framed" secretish_env_values probe) || continue
    [ -n "$prompt_assignment_result" ]
    return
  done
  return 2
}

# Claude Code also runs UserPromptSubmit on messages nobody typed: a background
# task's notification, a subagent's hand-back, another session's message. A
# block drops them before the model sees them, and the block reason reaches
# only the user, so the session that waited for the report never learns it was
# lost. The hook input has no origin field, so the frame is recognized from the
# prompt text alone. It labels the block and nothing else: the frame can be
# typed, so it must never relax the scan.
#
# Prints `<label>|<recovery hint>`, or nothing for an ordinary prompt. Ids
# and the output path are echoed only when they match a strict shape, because
# the hint is later shown to the model.
injected_prompt_frame() {
  printf '%s\n' "$1" | LC_ALL=C awk -v anon="${2:-}" '
    NR == 1 {
      if ($0 == "<task-notification>") { kind = "task"; next }
      if ($0 ~ /^<agent-message from="[A-Za-z0-9_-]+">$/) {
        kind = "message"; from = substr($0, 22, length($0) - 23)
        if (anon != "" || length(from) > 32) from = ""
        next
      }
      exit
    }
    kind == "message" && NR == 2 && /^\[Subagent hand-back\]/ { kind = "handback" }
    kind == "task" && /^<task-id>[A-Za-z0-9_-]+<\/task-id>$/ {
      id = substr($0, 10, length($0) - 19)
      if (anon != "" || length(id) > 32) id = ""
    }
    kind == "task" && anon == "" && /^<output-file>\/[A-Za-z0-9._\/-]+<\/output-file>$/ {
      path = substr($0, 14, length($0) - 27)
      if (length(path) > 512) path = ""
    }
    END {
      if (kind == "task") {
        if (id == "") { printf "a background task notification|check the task output file directly\n"; exit }
        suffix = "/tasks/" id ".output"
        target = "that task output file"
        if (path != "" && path !~ /\/\.\.?\// &&
            substr(path, length(path) - length(suffix) + 1) == suffix)
          target = path
        printf "a background task notification (task %s)|read %s with the Read tool, which masks secret-like values\n", id, target
      } else if (kind == "handback") {
        if (from == "") printf "a subagent hand-back|ask the agent that sent it to resend its report without the credential values\n"
        else printf "a subagent hand-back from agent %s|ask agent %s to resend its report without the credential values\n", from, from
      } else if (kind == "message") {
        if (from == "") printf "a message from another agent or session|ask its sender to resend it without the credential values\n"
        else printf "a message from agent or session %s|ask %s to resend it without the credential values\n", from, from
      }
    }'
}

# The single hook response, whatever combination of facts produced it. A hook
# may write at most one top-level JSON object, so every notice and the
# mode-specific message share one: additionalContext (the model-facing channel
# both hosts document) carries them all, and on Claude systemMessage carries
# what the user must see: the infrastructure notice ($3) and the mode-specific
# message. Claude Code shows neither exit-0 stderr nor additionalContext to the
# user, so this is the same user-facing channel handle_hook_infrastructure_failure
# uses; Codex keeps additionalContext only (see there). A queued blocked-
# injection notice is addressed to the model and stays out of systemMessage.
# Prints nothing when there is nothing to say.
emit_prompt_response() {
  notice=$1
  message=$2
  if [ -n "$notice" ] && [ -n "$message" ]; then
    context="$notice $message"
  else
    context="$notice$message"
  fi
  [ -n "$context" ] || return 0
  shown=${3:-}
  if [ -n "$shown" ] && [ -n "$message" ]; then
    shown="$shown $message"
  else
    shown="$shown$message"
  fi
  if [ -n "$shown" ] && [ "${AGENT_GUARD_HOOK_HOST:-claude}" != codex ]; then
    jq -nc --arg m "$shown" --arg c "$context" \
      '{systemMessage: $m,
        hookSpecificOutput: {hookEventName: "UserPromptSubmit",
                             additionalContext: $c}}'
  else
    jq -nc --arg c "$context" \
      '{hookSpecificOutput: {hookEventName: "UserPromptSubmit",
                             additionalContext: $c}}'
  fi
}

# Blocks a recognized injected message with a reason that names what was lost,
# and queues a notice for the model's next passing prompt. Returns for an
# ordinary prompt. `continue: false` would reach the model sooner, but Claude
# Code then keeps the blocked prompt text in the conversation.
block_injected_prompt() {
  case $2 in
    '<task-notification>'*|'<agent-message from="'*) ;;
    *) return 0 ;;
  esac
  frame=$(injected_prompt_frame "$2") || frame=
  [ -n "$frame" ] || return 0
  # Ids and the path are echoed to the model, so drop them if they themselves
  # look secret-like or the check cannot run.
  if ! injected_frame_is_clean "$frame"; then
    frame=$(injected_prompt_frame "$2" anon) || frame=
    [ -n "$frame" ] || return 0
  fi
  label=${frame%%'|'*}
  hint=${frame#*'|'}
  if state=$(private_warning_state_path blocked-injection "$1"); then
    (umask 077
     printf '%s: blocked %s earlier in this session because it contained %s, so its text never reached you. To recover it, %s.\n' \
       "$PROGRAM" "$label" "$3" "$hint" >>"$state") 2>/dev/null || :
  fi
  info "$PROGRAM: blocked $label before it reached the model: it contains $3. It is framed as a message the host injected, so nobody will resubmit it; to recover it, $hint."
  exit 2
}

injected_frame_is_clean() {
  scan_text_direct "injected message label" "$1" >/dev/null 2>&1 || return 1
  frame_probe_status=0
  prompt_has_secretish_assignment "$1" 2>/dev/null || frame_probe_status=$?
  [ "$frame_probe_status" -eq 1 ]
}

# Sets INJECTION_NOTICE to the queued notices (the last ten) and clears the
# queue. The glob keeps the common no-queue case free of a jq parse.
take_blocked_injection_notice() {
  INJECTION_NOTICE=
  set -- "$1" "$(warning_root)"/blocked-injection-*
  [ -e "$2" ] || return 0
  if state=$(private_warning_state_path blocked-injection "$1") && [ -s "$state" ]; then
    INJECTION_NOTICE=$(tail -n 10 "$state" 2>/dev/null | tr '\n' ' ') || INJECTION_NOTICE=
    INJECTION_NOTICE=${INJECTION_NOTICE% }
    rm -f "$state"
  fi
}

# Print the files the prompt on stdin mentions with @, once each: the name, a
# tab and the absolute path. A backslash, tab or line break in the name is a
# printf %b escape; so it is in a path with a tab or line break, which has a %
# before it. $1 is the directory of the event. The names are those
# Claude Code 2.1.355 attaches: after a blank, one of the marks U+3001, U+3002,
# U+FF01 and U+FF1F, or at the start; a "quoted" name whole, or a run of
# non-blanks up to its last ASCII word character. The blanks are those of a
# JavaScript \s, read as UTF-8 bytes. A #fragment is cut off, but some names
# hold a #, so the whole name is printed too. Like Claude Code, .. is taken by
# name, before any link. mentioned_paths in native/hook-core/src/main.rs reads
# the same.
prompt_mention_paths() {
  MENTION_DIR=$1 MENTION_HOME=${HOME:-} LC_ALL=C awk '
    # Where to halve a long text, never inside a character, or 0. In some awks
    # the time of a gsub grows with the square of the replacements it makes.
    function half(s,   h, i) {
      if (length(s) <= 2048) return 0
      h = int(length(s) / 2)
      for (i = 0; i < 3 && substr(s, h + 1, 1) ~ /[\200-\277]/; i++) h++
      return h
    }
    function escaped(s,   h) {
      if ((h = half(s))) return escaped(substr(s, 1, h)) escaped(substr(s, h + 1))
      gsub(/\\/, "\\0134", s); gsub(/\t/, "\\0011", s); gsub(/\n/, "\\0012", s)
      return s
    }
    function folded(path,   n, i, m, part, out) {
      n = split(path, part, "/")
      m = 0
      for (i = 1; i <= n; i++) {
        if (part[i] == "" || part[i] == ".") continue
        if (part[i] != "..") part[++m] = part[i]
        else if (m > 0) m--
      }
      out = ""
      # An escape is five bytes for one, so the rest of a longer path is not
      # needed to tell that it cannot be opened.
      for (i = 1; i <= m && length(out) <= 5 * 4096; i++) out = out "/" part[i]
      return out == "" ? "/" : out
    }
    # Each blank becomes as many spaces as it has bytes.
    function spaced(s,   h) {
      if ((h = half(s))) return spaced(substr(s, 1, h)) spaced(substr(s, h + 1))
      gsub(blank3, "   ", s); gsub(/\302\240/, "  ", s); gsub(/[\011-\015]/, " ", s)
      return s
    }
    function trimmed(n,   s) {
      s = spaced(n)
      if (!match(s, /[^ ]/)) return ""
      n = substr(n, RSTART); s = substr(s, RSTART)
      match(s, /^.*[^ ]/)
      return substr(n, 1, RLENGTH)
    }
    function file(n,   path, s, i, m, part) {
      if (n == "") return
      if (substr(n, 1, 1) == "/") path = n
      else if (n == "~" || substr(n, 1, 2) == "~/") path = ENVIRON["MENTION_HOME"] substr(n, 2)
      else path = ENVIRON["MENTION_DIR"] "/" n
      # Escaped first: a split on "/" also splits at a line break in some awks.
      path = s = folded(escaped(path))
      # No system opens a path of more than 4096 bytes.
      if (length(path) > 5 * 4096 || length(path) - 4 * gsub(/\\/, "", s) > 4096 || seen[path]++) return
      if (path ~ /\\001[12]/) path = "%" path
      else if ((m = split(path, part, /\\0134/)) > 1) {
        path = part[1]
        for (i = 2; i <= m; i++) path = path "\\" part[i]
      }
      print escaped(n) "\t" path
    }
    function mention(n,   i) {
      n = trimmed(n)
      file(n)
      if ((i = index(n, "#")) > 1) file(trimmed(substr(n, 1, i - 1)))
    }
    BEGIN {
      blank3 = "(\341\232\200|\342\200[\200-\212\250\251\257]|\342\201\237|\343\200\200|\357\273\277)"
      blank = "([\011-\015 ]|\302\240|" blank3 ")"
      mark = "(\343\200[\201\202]|\357\274[\201\237])"
    }
    # A quoted name may go on over lines; quoting is 1 while one is open.
    quoting || index($0, "@\"") {
      pieces = split($0, piece, "\"")
      if (pieces == 0) { pieces = 1; piece[1] = "" }
      for (p = 1; p <= pieces; p++) {
        if (p > 1) {
          if (quoting) mention(quote lines)
          quoting = piece[p - 1] ~ ("(" (p == 2 ? "^|" : "") blank "|" mark ")@$")
          quote = lines = ""
        }
        if (quoting) lines = (p == 1 ? lines "\n" : "") piece[p]
        # Added to a long quote together: one by one, each line copies it all.
        if (length(lines) > 1024) { quote = quote lines; lines = "" }
      }
    }
    index($0, "@") {
      words = split(spaced($0), word, " ")
      for (w = 1; w <= words; w++) {
        if (substr(word[w], 1, 1) == "@") at = 1
        else if (match(word[w], mark "@")) at = RSTART + RLENGTH - 1
        else continue
        name = substr(word[w], at + 1)
        if (match(name, /[A-Za-z0-9_][^A-Za-z0-9_]*$/)) mention(substr(name, 1, RSTART))
      }
    }
    END { if (quoting) mention(quote lines) }'
}

# $1 is empty or a colon and the names.
block_unchecked_mentions() {
  block_injected_prompt "$mention_event" "$mention_prompt" 'names with @ that could not be checked'
  info "$PROGRAM: blocked user prompt: the files it names with @ could not be checked$1. Remove the @ before their names and send it again."
  exit 2
}

# Claude Code adds the content of a file the prompt names with @ to the
# conversation without a tool call, so the prompt gets the decision a Read of
# that file would. This is the read policy: AGENT_GUARD_PROMPT_GUARD_MODE does
# not change it. Codex sends such a name as text.
check_prompt_mentions() {
  case $2 in *@*) ;; *) return 0 ;; esac
  [ "${AGENT_GUARD_HOOK_HOST:-claude}" != codex ] || return 0
  [ -f "$DENY_READ_PATHS" ] || die "deny read policy not found: $DENY_READ_PATHS"
  mention_event=$1
  mention_prompt=$2
  # An event that does not say where it was sent from places no name.
  mention_dir=$(json_value '.cwd | strings | select(startswith("/"))' "$1") || mention_dir=
  mention_paths=$(private_input "$2" prompt_mention_paths "$mention_dir") \
    || { mention_dir= mention_paths=unread; }
  [ -n "$mention_paths" ] || return 0
  [ -n "$mention_dir" ] || block_unchecked_mentions ''
  # The files that exist, as name and path pairs in $@: any other name
  # attaches nothing. Each takes time to check, and a hook that runs out of
  # time lets the prompt pass, so there is a limit (MENTION_LIMIT in
  # native/hook-core/src/main.rs is the same).
  set --
  mention_tab=$(printf '\t')
  while IFS=$mention_tab read -r mention_name mention_path; do
    case $mention_path in
      %*) mention_path=$(printf '%b.' "${mention_path#%}"); mention_path=${mention_path%.} ;;
    esac
    [ -e "$mention_path" ] || [ -L "$mention_path" ] || continue
    if [ $# -ge 100 ]; then
      block_injected_prompt "$mention_event" "$mention_prompt" 'more than 50 files named with @'
      info "$PROGRAM: blocked user prompt: it names more than 50 files with @, too many to check in the time a hook has. Name fewer files with @ and send it again."
      exit 2
    fi
    set -- "$@" "$mention_name" "$mention_path"
  done <<EOF
$mention_paths
EOF
  mention_blocked=
  mention_unchecked=
  [ $# -gt 0 ] || return 0
  # One event of the Read tool serves every path: the exceptions ask whether
  # the field they are given holds the path, and the field $v is the path.
  mention_input=$(jq -nc --arg d "$mention_dir" '{cwd: $d, tool_name: "Read", tool_input: {}}') \
    || block_unchecked_mentions ''
  personal_exceptions_load "$mention_input" PreToolUse || :
  while [ $# -gt 0 ]; do
    mention_name=$1
    mention_path=$2
    shift 2
    # The deny rules are matched line by line, so they cannot tell.
    case $mention_path in
      *'
'*) mention_unchecked=${mention_unchecked:+$mention_unchecked, }$mention_name; continue ;;
    esac
    # shellcheck disable=SC2016
    read_path_blocked "$mention_path" "$mention_input" '$v'
    case $? in
      0) mention_blocked=${mention_blocked:+$mention_blocked, }$mention_name ;;
      1) ;;
      *) mention_unchecked=${mention_unchecked:+$mention_unchecked, }$mention_name ;;
    esac
  done
  if [ -z "$mention_blocked" ]; then
    [ -z "$mention_unchecked" ] || block_unchecked_mentions ": $mention_unchecked"
    return 0
  fi
  block_injected_prompt "$mention_event" "$mention_prompt" 'an @ before the name of a protected file'
  info "$PROGRAM: blocked user prompt: the @ before the name of a protected file adds the content of that file to the prompt: $mention_blocked. Remove the @ and send it again; if Claude needs something from the file, write that part without the secret values."
  [ "$(deny_read_mode)" != mask ] || deny_read_mode_notice mask
  exit 2
}

hook_user_prompt() {
  # Validate the prompt mode in the main shell (die inside $() would only exit
  # the subshell and silently fail-open).
  prompt_guard_mode >/dev/null
  pii_hook_mode
  pii_skip_set
  prompt_mode=$(prompt_guard_mode)
  if ! hook_read_input UserPromptSubmit; then
    [ "$prompt_mode:$PII_HOOK_MODE" = off:off ] \
      || handle_hook_infrastructure_failure UserPromptSubmit '' "$HOOK_READ_LOST" scan
    return 0
  fi
  if ! hook_dependencies_ready; then
    # The assignment check below needs only jq and awk, so a scanner that
    # could not start must not skip it too (#617). As in hook_pre_tool, the
    # gitleaks scan then reports "could not run" and the open policy says so.
    if infrastructure_failure_mode scan; [ "$ifm_mode" = closed ] || [ -z "$input" ] \
      || ! command -v jq >/dev/null 2>&1 || ! command -v awk >/dev/null 2>&1; then
      emit_degraded_hook_warning UserPromptSubmit "$input"
      return 0
    fi
    HOOK_SCANNER_UNAVAILABLE=1
  fi
  need_cmd jq
  [ -n "$input" ] || return 0
  # A jq failure is an infrastructure failure, not an empty benign prompt.
  # Check the substitution in the parent shell so the closed policy can block;
  # the default open policy emits one host-shaped notice and returns.
  if ! prompt=$(json_value '.prompt // empty' "$input" 2>/dev/null); then
    begin_infrastructure_failure "$input" \
      "$PROGRAM: the prompt hook input could not be parsed;" scan
    notice=$INFRA_FAILURE_NOTICE
    emit_prompt_response "$notice" '' "$notice"
    return 0
  fi
  [ -n "$prompt" ] || { finish_pre_tool_scanner_unavailable; return 0; }
  check_prompt_mentions "$input" "$prompt"

  # The PII input gate is governed by AGENT_GUARD_PII_HOOK_MODE alone and stays
  # active even when the secret guard is off: block mode blocks any PII; mask
  # mode hard-blocks Tier-2. Tier-1 PII cannot be masked in a prompt (no host
  # rewrite exists), a documented limitation.
  block_on_pii_text "user prompt" "$prompt"
  pii_status=$?
  if [ "$prompt_mode" = off ]; then
    [ "$pii_status" -eq 0 ] \
      || handle_hook_infrastructure_failure UserPromptSubmit "$input" "$PII_CHECK_FAILED" scan
    finish_pre_tool_scanner_unavailable
    return 0
  fi

  # An infrastructure notice raised here is ACCUMULATED, not printed: warn mode
  # still has its own response to write, and two concatenated top-level objects
  # are not a valid hook response — a host that parses stdout as one document
  # drops the warning entirely, exactly when the scanner is already degraded.
  # emit_prompt_response folds both messages into the single allowed object.
  notice=
  found=0
  found_reason=
  # begin_infrastructure_failure leaves its reason in bif_detail. A check that
  # did not run says so on stderr in every call. Its notice goes out once per
  # interval, and a second failure in the same call gets none, so the reasons
  # no notice carried are kept in prompt_unsaid for the end.
  bif_detail=
  prompt_unsaid=
  if [ "$pii_status" -ne 0 ]; then
    begin_infrastructure_failure "$input" "$PII_CHECK_FAILED" scan
    notice=$INFRA_FAILURE_NOTICE
    [ -n "$notice" ] || prompt_unsaid=$bif_detail
    bif_detail=
  fi
  scan_text_direct "user prompt" "$prompt"
  case $? in
    0) ;;
    1) found=1; found_by='a value matching a gitleaks rule'; found_reason=secret-rule ;;
    "$SCAN_STATUS_UNAVAILABLE")
      if [ "$HOOK_SCANNER_UNAVAILABLE" = 1 ]; then
        begin_infrastructure_failure "$input" "$(degraded_hook_message scanner)" scan
      else
        begin_infrastructure_failure "$input" \
          "$PROGRAM: scanner infrastructure could not verify the prompt;" scan
      fi
      notice=${notice:-$INFRA_FAILURE_NOTICE}
      ;;
    *)
      begin_infrastructure_failure "$input" \
        "$PROGRAM: the prompt scanner failed;" scan
      notice=${notice:-$INFRA_FAILURE_NOTICE}
      ;;
  esac
  [ -z "$bif_detail" ] || [ -n "$INFRA_FAILURE_NOTICE" ] \
    || prompt_unsaid="${prompt_unsaid:+$prompt_unsaid }$bif_detail"
  bif_detail=
  if [ "$found" -eq 0 ]; then
    # The assignment probe is super-linear on one large leaf (measured ~0.6s at
    # 128KB but ~23s at 874KB), which would burn the 10s host timeout and make
    # the host kill the hook — a silent fail-open. Above the shared scan cap,
    # skip the probe and route through the infra-failure policy instead:
    # open warns (at most once per interval) and keeps the gitleaks verdict; closed blocks.
    if output_scan_input_exceeds_cap "$prompt"; then
      begin_infrastructure_failure "$input" \
        "$PROGRAM: the prompt is too large for the assignment check (over $OUTPUT_SCAN_MAX_BYTES bytes; gitleaks rules were still applied), so send it in smaller parts or point to a file instead of pasting it;" scan
      notice=${notice:-$INFRA_FAILURE_NOTICE}
    else
      prompt_probe_status=0
      prompt_has_secretish_assignment "$prompt" || prompt_probe_status=$?
      case "$prompt_probe_status" in
        0) found=1; found_by='a secret-like KEY=value or key: value assignment'; found_reason=secret-assignment ;;
        1) ;;
        *)
          begin_infrastructure_failure "$input" \
            "$PROGRAM: the prompt assignment probe failed;" scan
          notice=${notice:-$INFRA_FAILURE_NOTICE}
          ;;
      esac
    fi
  fi
  [ -z "$bif_detail" ] || [ -n "$INFRA_FAILURE_NOTICE" ] \
    || prompt_unsaid="${prompt_unsaid:+$prompt_unsaid }$bif_detail"
  infra_notice=$notice
  if [ "$found" -ne 1 ] || [ "$prompt_mode" = warn ]; then
    take_blocked_injection_notice "$input"
    notice=$INJECTION_NOTICE${INJECTION_NOTICE:+${notice:+ }}$notice
  fi
  if [ "$found" -ne 1 ]; then
    # The open notice repeats once per interval, and without it this pass
    # looks like a clean scan (#617). The notice already goes to stderr when
    # due, so every other pass that skipped a check says so there too.
    [ -z "$prompt_unsaid" ] \
      || info "$prompt_unsaid $bif_open"
    emit_prompt_response "$notice" '' "$infra_notice"
    return 0
  fi

  case "$prompt_mode" in
    warn)
      audit_note warned
      emit_prompt_response "$notice" \
        "$PROGRAM: the submitted prompt contains secret-like values; they were passed through because AGENT_GUARD_PROMPT_GUARD_MODE=warn" \
        "$infra_notice"
      return 0
      ;;
  esac
  audit_reason "$found_reason"
  block_injected_prompt "$input" "$prompt" "$found_by"
  case "$prompt_mode" in
    mask)
      info "$PROGRAM: no host supports rewriting a submitted prompt yet, so mask degrades to block; remove the secret-like values and resubmit"
      exit 2
      ;;
    *)
      info "$PROGRAM: blocked user prompt: it contains secret-like values; remove them and resubmit (AGENT_GUARD_PROMPT_GUARD_MODE controls this)"
      exit 2
      ;;
  esac
}

AG_LIB_VERSION=3.22.5
