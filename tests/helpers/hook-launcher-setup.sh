# shellcheck shell=sh
# Sourced first by tests/hook-launcher.sh and tests/hook-launcher-native.sh:
# the case directory, the fake plugin cache builders and the shells to run.
# shellcheck disable=SC2034 # read by the suites that source it
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
LAUNCHER="$ROOT/plugins/agent-guard/hooks/launch.sh"
GUARD="$ROOT/plugins/agent-guard/bin/agent-guard"
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-hook-launcher.XXXXXX") || exit 1
[ -n "$CASE" ] || exit 1
CASE=$(CDPATH= cd -- "$CASE" && pwd -P) || exit 1
trap 'chmod -R u+w "$CASE" 2>/dev/null; rm -rf "$CASE"' EXIT HUP INT TERM
# The launcher takes AGENT_GUARD_INFRA_FAILURE_MODE=open only from the personal
# settings file: each launcher call runs through the shim, which writes the
# policy a call sets there under this HOME, and removes the file for one that
# sets none.
export HOME="$CASE/home" AG_TEST_HOME_ROOT="$CASE"
mkdir -p "$HOME"
PERSONAL="$ROOT/tests/helpers/agent-guard-personal"
OUT="$CASE/out"
ERR="$CASE/err"
unset AGENT_GUARD_SESSION_ID AGENT_GUARD_INFRA_FAILURE_MODE AGENT_GUARD_WARNING_DIR AGENT_GUARD_HOOK_TIMING \
  AGENT_GUARD_NATIVE_HOOKS

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() {
  fail=$((fail + 1))
  printf 'not ok - %s\n' "$1"
  [ ! -s "$OUT" ] || sed 's/^/  stdout: /' "$OUT"
  [ ! -s "$ERR" ] || sed 's/^/  stderr: /' "$ERR"
}

# fake_version CACHE VERSION [EMBEDDED_VERSION [complete|binary-only [BODY]]]
fake_version() {
  fv_dir="$1/$2"
  mkdir -p "$fv_dir/bin" "$fv_dir/hooks"
  # shellcheck disable=SC2016 # expanded by the fake binary, not here
  fv_default='printf "selected-%s host=%s argc=%s args=%s\n" "$FV" "${AGENT_GUARD_HOOK_HOST-}" "$#" "$*"'
  {
    printf '#!/usr/bin/env sh\nVERSION=%s\nFV=%s\n' "${3:-$2}" "$2"
    printf '%s\n' "${5:-$fv_default}"
  } >"$fv_dir/bin/agent-guard"
  chmod +x "$fv_dir/bin/agent-guard"
  cp "$LAUNCHER" "$fv_dir/hooks/launch.sh"
  if [ "${4:-complete}" = complete ]; then
    mkdir -p "$fv_dir/config"
    : >"$fv_dir/config/gitleaks.toml"
    : >"$fv_dir/config/deny-read-paths.txt"
    : >"$fv_dir/config/deny-bash-patterns.txt"
  fi
}

# The matrix: two complete semver versions, a complete non-semver directory
# that sorts highest, a higher binary-only (interrupted) version, and a
# complete directory whose binary embeds a different version.
make_cache() {
  rm -rf "$1"
  mkdir -p "$1"
  fake_version "$1" 3.0.9
  fake_version "$1" 3.0.10
  fake_version "$1" 99.0.0beta
  fake_version "$1" 4.0.0 4.0.0 binary-only
  fake_version "$1" 5.0.0 5.0.1
}

count() { # count PATTERN FILE
  c=$(grep -c "$1" "$2" 2>/dev/null) || c=0
  printf '%s\n' "$c"
}

if grep -Fq 'interface v1 (frozen)' "$LAUNCHER" && [ -f "$LAUNCHER" ] && [ ! -L "$LAUNCHER" ]; then
  ok "launcher is a regular file that declares the frozen v1 interface"
else
  bad "launcher is a regular file that declares the frozen v1 interface"
fi

DEFAULT_BLOCK='blocking because the secret scan did not run (the default when AGENT_GUARD_INFRA_FAILURE_MODE is unset)'
TEXT_SUBS='hook-pre-tool hook-user-prompt hook-post-tool hook-post-tool-failure'
# A stand-in binary that records its PID, then waits until a TERM arrives.
term_body=$(cat <<'EOF'
trap 'echo stopped >"$0.term"; kill "$nap" 2>/dev/null; exit 143' TERM
echo "$$" >"$0.pid"
sleep 30 &
nap=$!
wait "$nap"
EOF
)

shells=sh
sh_path=$(command -v sh)
dash_path=$(command -v dash || :)
# On systems where sh is dash, both names run the same launcher contracts.
if [ -n "$dash_path" ] && ! [ "$dash_path" -ef "$sh_path" ]; then
  shells="$shells dash"
fi
# Bash invoked as sh uses POSIX mode even when the executable is identical.
command -v bash >/dev/null 2>&1 && shells="$shells bash"

NO_JQ_PATH="$CASE/no-jq-path"
mkdir -p "$NO_JQ_PATH"
for utility in sh dash bash awk sort tail cut cksum mkdir readlink id env; do
  utility_path=$(command -v "$utility" 2>/dev/null) || continue
  ln -s "$utility_path" "$NO_JQ_PATH/$utility"
done
if [ -e "$NO_JQ_PATH/jq" ] || PATH="$NO_JQ_PATH" command -v jq >/dev/null 2>&1; then
  printf 'Bail out! no-jq PATH still finds jq\n'
  exit 1
fi
