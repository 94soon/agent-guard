#!/bin/sh
# In a deny-read rule, a "?" and a bracket expression stand for one whole
# character of a name, whichever shell runs the CLI and whatever the locale
# is. tests/unit-deny-rule-characters.sh calls the matching functions for every
# row in dash, bash and bash started as sh; this file keeps the hook path: the
# rows tests/fixtures/deny-rule-characters-rows.txt marks, a block row and a
# pass row under each shell, one row under each locale, and the failed scans
# of the match. Every name is synthetic and no file content is read.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
GUARD=${AGENT_GUARD_TEST_BINARY:-$ROOT/plugins/agent-guard/bin/agent-guard}
RULES=$ROOT/tests/fixtures/deny-rule-characters-rules.txt
ROWS=$ROOT/tests/fixtures/deny-rule-characters-rows.txt

ok() { printf 'ok - %s\n' "$*"; }
bad() { printf 'not ok - %s\n' "$*"; : >"$CASE/failed"; }

# No bundled rule holds a bracket expression: the CLI relies on that to leave
# a plain path under the bundled list to the shell's own matching.
if LC_ALL=C grep -v '^#' "$ROOT/plugins/agent-guard/config/deny-read-paths.txt" | LC_ALL=C grep -q '\['; then
  printf 'not ok - a bundled deny-read rule holds a bracket expression\n'
  exit 1
fi
printf 'ok - no bundled deny-read rule holds a bracket expression\n'

CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-deny-characters.XXXXXX") || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P)
trap 'rm -rf "$CASE"' 0 HUP INT TERM
REPO=$CASE/repo BOX=$CASE/box-é
mkdir -p "$CASE/home" "$REPO" "$BOX"
export HOME="$CASE/home" XDG_STATE_HOME="$CASE/state" AGENT_GUARD_WARNING_DIR="$CASE/warnings"
# A looser setting reaches agent-facing commands only from the personal
# settings file; the shim writes each call's settings under this HOME.
export AG_TEST_CLI="$GUARD" AG_TEST_HOME_ROOT="$CASE"
GUARD="$ROOT/tests/helpers/agent-guard-personal"
export AGENT_GUARD_LOG_MODE=off AGENT_GUARD_RELEASE_CHECK=off AGENT_GUARD_PII_HOOK_MODE=off
export AGENT_GUARD_GITLEAKS_BIN="$ROOT/tests/fixtures/mock-gitleaks" AGENT_GUARD_HOOK_HOST=claude
unset AI_AGENT AGENT_GUARD_DENY_READ_MODE AGENT_GUARD_TRACKED_FILE_EXCEPTION

# shellcheck source=helpers/char-shells.sh
. "$ROOT/tests/helpers/char-shells.sh"
lead=${shells# }
lead=${lead%% *}

cp "$RULES" "$CASE/deny"
export AGENT_GUARD_DENY_READ_PATHS="$CASE/deny"
# A repository whose own directory has a two-byte character in its name,
# with two committed files.
printf 'placeholder\n' >"$BOX/list.txt"
printf 'placeholder\n' >"$BOX/stamp.seal"
(
  cd "$BOX" && git init -q . >/dev/null 2>&1 && git add . >/dev/null 2>&1 \
    && git -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false \
      -c core.hooksPath=/dev/null commit -q -m fixture >/dev/null 2>&1
) || { printf 'not ok - could not build the fixture repository\n'; exit 1; }
# A name with a byte that is not UTF-8, behind plain links, where the
# filesystem takes one.
raw_names=0
mkdir "$REPO/raw"
if (cd "$REPO/raw" && : >"$(printf 'notes-\351.txt')" && : >"$(printf 'notes-\351x.txt')") 2>/dev/null; then
  ln -s "$(printf 'raw/notes-\351.txt')" "$REPO/first-link"
  ln -s "$(printf 'raw/notes-\351x.txt')" "$REPO/second-link"
  raw_names=1
fi

# $1 shell, $2 locale (none: no locale variable), $3 expected status,
# $4 tool, $5 path or command, $6 working directory.
row() {
  case "$4" in
    Bash) jq -nc --arg v "$5" --arg d "$6" \
      '{hook_event_name:"PreToolUse",session_id:"rows",cwd:$d,tool_name:"Bash",tool_input:{command:$v}}' ;;
    *) jq -nc --arg t "$4" --arg v "$5" --arg d "$6" \
      '{hook_event_name:"PreToolUse",session_id:"rows",cwd:$d,tool_name:$t,tool_input:{file_path:$v}}' ;;
  esac >"$CASE/input"
  (
    unset LC_ALL LC_CTYPE LC_COLLATE LC_MESSAGES LANG LANGUAGE
    [ "$2" = none ] || { LC_ALL=$2; export LC_ALL; }
    cd "$6" && PATH="$CASE/sh-$1:$PATH" "$GUARD" hook-pre-tool <"$CASE/input" >/dev/null 2>"$CASE/err"
  )
  got=$?
  if [ "$got" -eq "$3" ]; then
    ok "$1 $2: $4 $5 exits $3"
  else
    bad "$1 $2: $4 $5 exits $got, expected $3"
  fi
}

# The marked rows: h under each shell in the C locale, l under each shell and
# locale, o under the leading shell in the C locale.
for shell in $shells; do
  for locale in C $utf8 none; do
    while IFS='|' read -r expected tool value dir hook; do
      case "$expected" in ''|\#*) continue ;; esac
      case "$hook:$locale:$shell" in
        l:*|h:C:*|o:C:"$lead") ;;
        *) continue ;;
      esac
      case "$dir" in
        box) dir=$BOX ;;
        *) dir=$REPO; [ "$tool" = Bash ] || value=$REPO/$value ;;
      esac
      row "$shell" "$locale" "$expected" "$tool" "$value" "$dir"
    done <"$ROWS"
    if [ "$raw_names" -eq 1 ] && [ "$locale:$shell" = "C:$lead" ]; then
      row "$shell" "$locale" 2 Read "$REPO/first-link" "$REPO"
      row "$shell" "$locale" 0 Read "$REPO/second-link" "$REPO"
    fi
  done
done

# While an entry cannot be split into characters the command is refused, and
# no regex built in that state is stored: the next command is read afresh.
mkdir "$CASE/awk-shim"
real_awk=$(command -v awk)
cat >"$CASE/awk-shim/awk" <<SHIM
#!/bin/sh
case " \$* " in
  *" mode=chars "*) [ ! -e "$CASE/no-split" ] || exit 3 ;;
  *" mode=path "*) [ ! -e "$CASE/no-match" ] || exit 3 ;;
esac
exec "$real_awk" "\$@"
SHIM
chmod +x "$CASE/awk-shim/awk"
set -- $shells
for split in no-split split; do
  [ "$split" = split ] || : >"$CASE/no-split"
  (
    PATH="$CASE/awk-shim:$PATH" AGENT_GUARD_LOG_MODE=on
    export PATH AGENT_GUARD_LOG_MODE
    row "$1" C 2 Bash 'cat 메?-1.md' "$REPO"
  )
  rm -f "$CASE/no-split"
done
# With the regex file stored, an operand put together from a variable is
# read afresh, also inside a command substitution, and a split that fails
# there refuses the command as well.
for split in split no-split; do
  [ "$split" = split ] || : >"$CASE/no-split"
  (
    PATH="$CASE/awk-shim:$PATH" AGENT_GUARD_LOG_MODE=on
    export PATH AGENT_GUARD_LOG_MODE
    row "$1" C 2 Bash 'd=메; cat "$d"?-1.md' "$REPO"
    row "$1" C 2 Bash 'echo "$(d=메; cat "$d"?-1.md)"' "$REPO"
  )
  rm -f "$CASE/no-split"
done
# A match that cannot run refuses the read as a failed scan, not as a
# protected file.
: >"$CASE/no-match"
(
  PATH="$CASE/awk-shim:$PATH"
  export PATH
  row "$1" C 2 Read "$REPO/인증-한.txt" "$REPO"
)
if grep -q 'deny-read-paths scan failed' "$CASE/err" && ! grep -q 'blocked sensitive file access' "$CASE/err"; then
  ok "a match that cannot run is reported as a failed scan"
else
  bad "a match that cannot run is reported as a failed scan"
fi
# Nor does a committed file pass on the strength of such a scan.
(
  PATH="$CASE/awk-shim:$PATH"
  export PATH
  row "$1" C 2 Read stamp.seal "$BOX"
)
rm -f "$CASE/no-match"
# Nor does it earn a masked view. A protected file gets one; a file no rule
# names gets none from a match that cannot run.
printf '{"label":"placeholder"}\n' >"$REPO/crate.json"
printf '{"label":"placeholder"}\n' >"$REPO/list+crate.json"
(
  AGENT_GUARD_DENY_READ_MODE=mask
  export AGENT_GUARD_DENY_READ_MODE
  row "$1" C 2 Bash 'cat crate.json' "$REPO"
)
if grep -q 'masked view follows' "$CASE/err"; then
  ok "a protected file is shown as a masked view"
else
  bad "a protected file is shown as a masked view"
fi
: >"$CASE/no-match"
(
  PATH="$CASE/awk-shim:$PATH" AGENT_GUARD_DENY_READ_MODE=mask
  export PATH AGENT_GUARD_DENY_READ_MODE
  row "$1" C 2 Bash 'cat list+crate.json' "$REPO"
)
if grep -q 'masked view follows' "$CASE/err"; then
  bad "a match that cannot run earns no masked view"
else
  ok "a match that cannot run earns no masked view"
fi
rm -f "$CASE/no-match"
# The values of a listed file are masked in output. A match that cannot run
# does not say which files are listed: no file is opened, and the whole
# output is masked. The two file names and the two values are put together
# here.
listed=$(printf '%s%s' .en v.listed) other=$(printf '%s%s' .en v.other)
first=$(printf '%s%s' first-fake -Kd52mQ) second=$(printf '%s%s' second-fake -Wp81nT)
mkdir "$CASE/values"
printf 'ONE=%s\n' "$first" >"$CASE/values/$listed"
printf 'TWO=%s\n' "$second" >"$CASE/values/$other"
{ cat "$CASE/deny"; printf '%s\n' "$listed"; } >"$CASE/deny-values"
for match in match no-match; do
  [ "$match" = match ] || : >"$CASE/no-match"
  shown=$(
    PATH="$CASE/awk-shim:$PATH" AGENT_GUARD_DENY_READ_MODE=mask AGENT_GUARD_DENY_READ_PATHS="$CASE/deny-values"
    export PATH AGENT_GUARD_DENY_READ_MODE AGENT_GUARD_DENY_READ_PATHS
    cd "$CASE/values" && printf 'plain-text %s %s\n' "$first" "$second" | "$GUARD" exec -- cat 2>/dev/null
  )
  rm -f "$CASE/no-match"
  case "$match:$shown" in
    *"$first"*|no-match:*plain-text*) verdict=bad ;;
    match:plain-text*"$second"*|no-match:*) verdict=ok ;;
    *) verdict=bad ;;
  esac
  case "$match" in
    match) "$verdict" "the values of a listed file are masked in output, and no others" ;;
    *) "$verdict" "a match that cannot run masks the whole output" ;;
  esac
done
if ls "$XDG_STATE_HOME/agent-guard" 2>/dev/null | grep -q '^deny-path-regex-'; then
  ok "the regex file of the list is stored once the entries can be split"
else
  bad "the regex file of the list is stored once the entries can be split"
fi

if [ -e "$CASE/failed" ]; then
  printf 'FAIL deny-rule-characters\n'
  exit 1
fi
printf 'PASS deny-rule-characters\n'
