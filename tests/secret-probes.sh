#!/bin/sh
# Which secret shapes are masked, on a base revision and on the working tree.
#
#   sh tests/secret-probes.sh [--base REF] [--accept FILE] [--only ID...]
#
# Every row of tests/fixtures/secret-probe-shapes.tsv gets a fresh value from
# /dev/urandom, and each hook path answers M (masked or blocked), V (visible or
# passed) or E (the path could not judge it). Only ids and these letters are
# printed. A row fails when the base masks it and the working tree does not
# (unless its expectation is show), or when a row expected to be masked shows
# on an output path; "block" rows must also be blocked before the tool runs.
# --accept names a file of ids whose failures are accepted; CTL never is.
# Exit: 0 clean, 1 failed rows, 2 usage, 3 could not run.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
SHAPES=$ROOT/tests/fixtures/secret-probe-shapes.tsv
HEAD_PLUGIN=${AGENT_GUARD_PROBE_HEAD:-$ROOT/plugins/agent-guard}
TAB=$(printf '\t')

usage() {
  echo 'usage: tests/secret-probes.sh [--base REF] [--accept FILE] [--only ID...]' >&2
  exit 2
}
could_not_run() {
  printf 'could not run: %s\n' "$1" >&2
  exit 3
}

base='' accept='' only=''
while [ "$#" -gt 0 ]; do
  case $1 in
    --base) [ "$#" -ge 2 ] || usage; base=$2; shift 2 ;;
    --accept) [ "$#" -ge 2 ] || usage; accept=$2; shift 2 ;;
    --only)
      shift
      while [ "$#" -gt 0 ] && [ "${1#--}" = "$1" ]; do only="$only $1"; shift; done
      ;;
    *) usage ;;
  esac
done

GITLEAKS=${AGENT_GUARD_TEST_REAL_GITLEAKS-$(command -v gitleaks 2>/dev/null || :)}
if [ -z "$GITLEAKS" ] || [ ! -x "$GITLEAKS" ]; then
  # The line starting with "skip - " is what tests/real-gitleaks-rules.sh reads.
  echo 'skip - could not run: real gitleaks is not installed'
  exit 3
fi
rust=${AGENT_GUARD_RUST_CORE_BIN:-}
if [ -n "$rust" ]; then
  # A helper that does not answer would fall back to jq and pass as Rust.
  echo '{"protocol":1,"response":{},"secrets":[]}' | "$rust" redact-v1 >/dev/null 2>&1 \
    || could_not_run 'AGENT_GUARD_RUST_CORE_BIN does not answer redact-v1'
fi

# Short, so that a socket path under it stays within the system limit.
T=$(mktemp -d /tmp/agp.XXXX) || could_not_run 'no temporary directory'
cleanup() {
  if [ -e "$T/base" ] && ! git -C "$ROOT" worktree remove "$T/base" >/dev/null 2>&1; then
    printf 'left the base worktree at %s\n' "$T/base" >&2
    return
  fi
  rm -rf "$T"
}
trap cleanup 0
trap 'exit 130' INT
trap 'exit 143' TERM

if [ -n "$rust" ]; then
  # The CLI falls back to jq without a word when the core fails or prints
  # anything but one JSON value, so each call goes through a wrapper that
  # records whether the CLI could use the answer.
  ln -s "$rust" "$T/core" && cat >"$T/core.sh" <<EOF && chmod +x "$T/core.sh" || could_not_run 'cannot wrap the Rust core'
#!/bin/sh
if out=\$("$T/core" "\$@") && printf '%s\n' "\$out" | jq -e -s 'length == 1' >/dev/null 2>&1; then
  echo ok >>"$T/core.log"
  printf '%s\n' "\$out"
else
  echo failed >>"$T/core.log"
  exit 1
fi
EOF
  : >"$T/core.log"
fi

sides=head
if [ -n "$base" ]; then
  git -C "$ROOT" worktree add -q --detach "$T/base" "$base" >/dev/null 2>&1 \
    || could_not_run "cannot check out $base"
  sides='base head'
fi
paths='claude-post codex-post claude-pre codex-pre awk'
[ -z "$rust" ] || paths="$paths rust"

# One HOME and state directory per side; the scanner and the Rust core are
# settings only the personal settings file may name.
for side in $sides; do
  home=$T/$side.home
  (umask 077 && mkdir -p "$home/.config/agent-guard" "$T/$side.state" "$T/repo" "$T/r" \
    && { printf 'AGENT_GUARD_GITLEAKS_BIN=%s\n' "$GITLEAKS"
         [ -z "$rust" ] || printf 'AGENT_GUARD_RUST_CORE_BIN=%s\n' "$T/core.sh"
       } >"$home/.config/agent-guard/settings") || could_not_run 'cannot set up a temporary HOME'
done
git -C "$T/repo" init -q || could_not_run 'cannot create a temporary repository'

# gitleaks' generic rule passes over a value without a digit, with low entropy
# or with a stopword, which a few random values are: a row would then answer by
# chance. Its default stopwords are some 1,400 words, so random_value keeps
# letters apart in values that have digits instead of listing them here.
steady() {
  printf '%s' "$1" | awk '{
    if ($0 !~ /[0-9]/ || $0 !~ /[A-Za-z]/) exit 1
    if (tolower($0) ~ /dead|feed|add-|aaaaaa|000000/) exit 1
    for (i = 1; i <= length($0); i++) seen[substr($0, i, 1)]++
    for (c in seen) { p = seen[c] / length($0); bits -= p * log(p) / log(2) }
    exit bits < 3.6 }'
}

# $1 characters of the set $2. A bounded read, cut in the shell: where SIGPIPE is
# ignored, as on GitHub runners, `tr </dev/urandom | head` prints errors or
# never ends.
run_of() {
  printf "%.${1}s" "$(head -c 4096 /dev/urandom | LC_ALL=C tr -dc "$2")"
}

# $1 charset:lengths[:separator], one run of random characters per length.
random_value() {
  IFS=: read -r charset lengths separator <<EOF
$1
EOF
  case $charset in
    upper) charset='A-Z' ;;
    lower) charset='a-z' ;;
    mixed) charset='A-Za-z' ;;
    alnum) charset='A-Za-z' ;;
    upnum) charset='A-Z' ;;
    hex) charset='0-9a-f' ;;
    HEX) charset='0-9A-F' ;;
    *) return 1 ;;
  esac
  value='' joint=''
  for length in $(printf '%s' "$lengths" | tr ',' ' '); do
    piece=$(run_of "$length" "$charset")
    # Every second character a digit, so no two letters can spell a stopword.
    case $1 in
      alnum:*|upnum:*)
        piece=$(printf '%s\n%s\n' "$piece" "$(run_of "$length" 0-9)" |
          awk 'NR == 1 { a = $0 } NR == 2 { for (i = 1; i <= length($0); i++) printf "%s", substr(i % 2 ? a : $0, i, 1) }') ;;
    esac
    [ "${#piece}" -eq "$length" ] || return 1
    value=$value$joint$piece
    joint=$separator
  done
  printf '%s' "$value"
}

generate() {
  # Redraws are capped: a spec too short to ever be steady must not loop.
  draws=0
  while [ "$draws" -lt 100 ]; do
    draws=$((draws + 1))
    g=$(random_value "$1") || return 1
    case $1 in hex:*|HEX:*|alnum:*|upnum:*) steady "$g" || continue ;; esac
    printf '%s' "$g"
    return
  done
  return 1
}

# The values live in this variable only. Each text ends with a marker line: an
# output without it was masked whole, so its row says nothing about the shape.
cases=$(
  while IFS=$TAB read -r id spec template expect _; do
    # Opening parentheses: bash 3.2 ends $( ) at a bare case pattern.
    case $id in (''|'#'*) continue ;; esac
    [ -z "$only" ] || case " $only CTL " in (*" $id "*) ;; (*) continue ;; esac
    case $expect in (mask|block|show|same) ;; (*) exit 1 ;; esac
    v=$(generate "$spec") && w=$(generate "$spec") || exit 1
    jq -nc --arg id "$id" --arg e "$expect" --arg t "$template" --arg v "$v" --arg w "$w" \
      '{id: $id, expect: $e, v: $v,
        text: (($t | split("\\n") | join("\n") | split("{v}") | join($v) | split("{w}") | join($w))
               + "\nprobe-row-end")}' || exit 1
  done <"$SHAPES"
) || could_not_run 'a shape row could not be read'
for id in $only; do
  printf '%s\n' "$cases" | jq -e -s --arg id "$id" 'any(.[]; .id == $id)' >/dev/null \
    || could_not_run "no shape row $id"
done

# A value is visible when any 8 characters of it are.
JQ_SHOWS='def shows($v): . as $t
  | any(range(0; [($v | length) - 7, 1] | max); $v[.:. + 8] as $part | $t | contains($part));'
JQ_JUDGE='if contains("probe-row-end") | not then "E" elif shows($v) then "V" else "M" end'

# Runs "$@" as a host would, with nothing of the caller's agent-guard settings.
run() {
  env -i PATH="$PATH" LANG="${LANG:-}" HOME="$T/$side.home" XDG_STATE_HOME="$T/$side.state" \
    AGENT_GUARD_WARNING_DIR="$T/$side.state/warnings" AGENT_GUARD_LOG_MODE=off \
    AGENT_GUARD_SCAN_CACHE=on AGENT_GUARD_RELEASE_CHECK=off AGENT_GUARD_INFRA_FAILURE_MODE=closed \
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null "$@"
}

post() { # $1 host, $2 redactor
  out=$(printf '%s' "$row" | jq -c --arg d "$T/repo" \
    '{session_id: ("probe-" + .id), hook_event_name: "PostToolUse", tool_name: "Bash", cwd: $d,
      tool_input: {command: "cat notes.txt"},
      tool_response: {stdout: .text, stderr: "", interrupted: false}}' \
    | run AGENT_GUARD_EXPERIMENTAL_REDACTOR="$2" sh "$plugin/hooks/launch.sh" "$1" hook-post-tool "$plugin" 2>/dev/null) \
    || { echo E; return; }
  # No output leaves the tool output as it was.
  [ -n "$out" ] || { echo V; return; }
  if [ "$1" = claude ]; then
    printf '%s' "$out" | jq -r --arg v "$v" \
      "$JQ_SHOWS"'.hookSpecificOutput.updatedToolOutput.stdout // "" | '"$JQ_JUDGE"
  else
    printf '%s' "$out" | jq -r --arg v "$v" \
      "$JQ_SHOWS"'.hookSpecificOutput.additionalContext // ""
        | (ltrimstr("Agent Guard sanitized tool output:\n") | fromjson? | .stdout) // "" | '"$JQ_JUDGE"
  fi
}

pre() { # $1 host
  out=$(printf '%s' "$row" | jq -c --arg d "$T/repo" --arg host "$1" \
    '{session_id: ("probe-" + .id), hook_event_name: "PreToolUse", cwd: $d}
     + if $host == "claude"
       then {tool_name: "Write", tool_input: {file_path: ($d + "/notes.txt"), content: .text}}
       else {tool_name: "apply_patch", tool_input: {command:
         ("*** Begin Patch\n*** Add File: notes.txt\n+" + (.text | split("\n") | join("\n+"))
          + "\n*** End Patch\n")}}
       end' \
    | run sh "$plugin/hooks/launch.sh" "$1" hook-pre-tool "$plugin" 2>&1)
  case $?:$out in
    0:) echo V ;;
    2:*'contains secret-like values'*) echo M ;;
    *) echo E ;;
  esac
}

# The awk replacer: the shell integration's exec.
exec_path() {
  out=$(printf '%s' "$row" | jq -j .text \
    | (cd "$T/repo" && run "$plugin/bin/agent-guard" exec -- cat 2>/dev/null)) || { echo E; return; }
  printf '%s' "$out" | jq -Rrs --arg v "$v" "$JQ_SHOWS$JQ_JUDGE"
}

probe() { # $1 path
  case $1 in
    claude-post) post claude shell ;;
    codex-post) post codex shell ;;
    rust) post claude rust ;;
    claude-pre) pre claude ;;
    codex-pre) pre codex ;;
    awk) exec_path ;;
  esac
}

# One call alone stores the gitleaks version in the side's scan cache. Without it
# a row's calls all check it at once, and on a busy machine some pass the
# product's 2 s limit.
for side in $sides; do
  plugin=$HEAD_PLUGIN
  [ "$side" = head ] || plugin=$T/base/plugins/agent-guard
  run "$plugin/bin/agent-guard" exec -- true >/dev/null 2>&1
done

count=$(printf '%s\n' "$cases" | grep -c .)
n=1
while [ "$n" -le "$count" ]; do
  row=$(printf '%s\n' "$cases" | sed -n "${n}p")
  v=$(printf '%s' "$row" | jq -r .v)
  for side in $sides; do
    plugin=$HEAD_PLUGIN
    [ "$side" = head ] || plugin=$T/base/plugins/agent-guard
    for path in $paths; do
      probe "$path" >"$T/r/$n.$side.$path" &
    done
  done
  wait
  n=$((n + 1))
done

report="id expect $paths result"
failed=0 accepted=0 unjudged=0
n=1
while [ "$n" -le "$count" ]; do
  IFS=$TAB read -r id expect <<EOF
$(printf '%s\n' "$cases" | sed -n "${n}p" | jq -r '[.id, .expect] | @tsv')
EOF
  line="$id $expect" regressed='' shown='' error=''
  for path in $paths; do
    h=$(cat "$T/r/$n.head.$path")
    case $h in M|V) ;; *) h=E error=1 ;; esac
    cell=$h
    if [ -n "$base" ]; then
      b=$(cat "$T/r/$n.base.$path")
      case $b in M|V) ;; *) b=E error=1 ;; esac
      cell="$b>$h"
      [ "$cell" != 'M>V' ] || [ "$expect" = show ] || regressed=1
    fi
    case $expect:$path:$h in
      mask:*-pre:V) ;;
      mask:*:V|block:*:V) shown=1 ;;
    esac
    line="$line $cell"
  done
  if [ -n "$regressed$shown" ]; then
    # A failing control row means the run proves nothing: never accepted.
    if [ "$id" != CTL ] && [ -n "$accept" ] && grep -Fxq -- "$id" "$accept"; then
      verdict=accepted accepted=$((accepted + 1))
    else
      verdict=FAIL failed=$((failed + 1))
      [ -z "$regressed" ] || verdict="$verdict regression"
      [ -z "$shown" ] || verdict="$verdict shown"
    fi
  elif [ -n "$error" ]; then
    verdict='could not run' unjudged=$((unjudged + 1))
  else
    verdict=ok
  fi
  report="$report
$line $verdict"
  n=$((n + 1))
done
[ -n "$rust" ] || report="$report
rust: not run (AGENT_GUARD_RUST_CORE_BIN is not set)"
report="$report
summary: $count rows, $failed failed, $accepted accepted, $unjudged could not run"

# Last guard: the report never carries a generated value.
printf '%s\n' "$cases" | jq -e -s --arg report "$report" \
  "$JQ_SHOWS"'any(.[]; .v as $v | $report | shows($v)) | not' >/dev/null \
  || could_not_run 'a generated value reached the report, which is withheld'
printf '%s\n' "$report"
if [ -n "$rust" ]; then
  # A row that jq answered says nothing about the Rust core.
  ! grep -qx failed "$T/core.log" || could_not_run 'the Rust core failed a call and jq answered instead'
  [ -s "$T/core.log" ] || could_not_run 'the Rust core was never called'
fi
[ "$failed" -eq 0 ] || exit 1
[ "$unjudged" -eq 0 ] || exit 3
