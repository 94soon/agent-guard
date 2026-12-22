# shellcheck shell=sh
# Sourced by tests/hook-launcher.sh and tests/hook-launcher-native.sh after
# tests/helpers/hook-launcher-setup.sh: the timing record checks and the fixed
# clock (section 18).
# shellcheck disable=SC2034 # read by the suites that source it
# shellcheck disable=SC2016 # expanded by the fake binary, not here
timing_body='p=$(cat); printf "got=%s\n" "$p"; sleep "${FAKE_SLEEP:-0}"; exit "${FAKE_STATUS:-0}"'
# timing_last FILE HOST HOOK PATH STATUS [TOOL]: the last record is format 2
# with these fields, a Unix time and a millisecond count, and nothing else.
# Without TOOL the record names no tool (-).
# Without a millisecond clock (no date +%N and no perl) the duration is -.
have_ms=0
case $(date +%s%N 2>/dev/null) in
  ""|*[!0-9]*) ;;
  ????????????????*) have_ms=1 ;;
esac
command -v perl >/dev/null 2>&1 && have_ms=1
timing_last() {
  [ -f "$1" ] && awk -F '\t' -v h="$2" -v k="$3" -v p="$4" -v s="$5" -v t="${6:--}" -v m="$have_ms" '
    { n = NF; a = $1; b = $2; c = $3; d = $4; e = $5; f = $6; g = $7; i = $8 }
    END { exit !(n == 8 && a == "2" && b ~ /^[0-9]+$/ && c == h && d == k \
      && e == p && f == s && (g ~ /^[0-9]+$/ || (m == 0 && g == "-")) && i == t) }' "$1"
}
# timing_last3 FILE HOST HOOK PATH STATUS TOOL ARM REASON: the same for a
# format 3 record (AGENT_GUARD_NATIVE_HOOKS=ab).
timing_last3() {
  [ -f "$1" ] && awk -F '\t' -v h="$2" -v k="$3" -v p="$4" -v s="$5" -v t="$6" -v r="$7" -v q="$8" -v m="$have_ms" '
    { n = NF; a = $1; b = $2; c = $3; d = $4; e = $5; f = $6; g = $7; i = $8; j = $9; l = $10 }
    END { exit !(n == 10 && a == "3" && b ~ /^[0-9]+$/ && c == h && d == k \
      && e == p && f == s && (g ~ /^[0-9]+$/ || (m == 0 && g == "-")) && i == t && j == r && l == q) }' "$1"
}
# timed CMD...: runs a launcher with stdout and stderr in OUT and ERR, and
# returns its status only once a timing writer it left in the background has
# exited: the writer inherits fd 9, the write end of the pipe cat reads.
timed() {
  ( "$@" 9>&1 >"$OUT" 2>"$ERR"; echo "$?" >"$CASE/timed-status" ) | cat >/dev/null
  return "$(cat "$CASE/timed-status")"
}
lines_of() { # lines_of FILE
  if [ -f "$1" ]; then wc -l <"$1" | tr -d ' '; else echo 0; fi
}
# A fixed clock: with FAKE_NOW set, date answers it for +%s and +%s%N (the
# launcher's samples), so every record lands in one known day file; without
# it the real date runs. FAKE_MS (three digits) sets the millisecond.
CK="$CASE/timing-clock"
mkdir -p "$CK"
{
  printf '#!/bin/sh\nreal=%s\n' "$(command -v date)"
  cat <<'EOF'
[ -n "${FAKE_NOW:-}" ] || exec "$real" "$@"
case "$*" in
  *%N*) printf '%s%s000000\n' "$FAKE_NOW" "${FAKE_MS:-000}" ;;
  *%s*) printf '%s\n' "$FAKE_NOW" ;;
  *) exec "$real" "$@" ;;
esac
EOF
} >"$CK/date"
chmod 755 "$CK/date"
timing_path=$PATH
PATH="$CK:$PATH"
FAKE_NOW=1796558400 # 2026-12-06 12:00:00 UTC
export FAKE_NOW
TDAY=2026-12-06
# timing_fill FILE SIZE START KEPT: a sparse private day file of SIZE bytes
# whose W line holds START and KEPT and whose last line is short.
timing_fill() {
  printf 'W\t%s\t%s\n' "$3" "$4" >"$1" && chmod 600 "$1" \
    && printf '\n-\n' | dd of="$1" bs=1 seek=$(($2 - 3)) conv=notrunc 2>/dev/null
}
timing_w() { # timing_w FILE START KEPT: the file starts with that W line
  [ "$(sed -n 1p "$1" 2>/dev/null)" = "$(printf 'W\t%s\t%s' "$2" "$3")" ]
}
timing_newest() { # timing_newest STATE: the newest day file, on the real clock
  for tn_f in "$1"/agent-guard/hook-timing-*.log; do :; done
  printf '%s' "$tn_f"
}
