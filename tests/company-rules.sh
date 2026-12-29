#!/bin/sh
# The rules of a company count when only the administrator can change them, and
# they can turn the exceptions of the users off. The files stand in a fixed
# folder of the system, so this runs on the disposable machines of GitHub only.
# It needs the program in the plugin's libexec (scripts/build-program.sh).
set -eu
if [ "${GITHUB_ACTIONS:-}:${RUNNER_ENVIRONMENT:-}" != true:github-hosted ]; then
  echo 'skip - the rules of a company: only a GitHub-hosted runner gets files for the whole system'
  exit 0
fi
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-company.XXXXXX")
case_dir=$(CDPATH= cd -- "$case_dir" && pwd -P)
company=/etc/agent-guard
[ "$(uname -s)" != Darwin ] || company='/Library/Application Support/agent-guard'
[ ! -e "$company" ] || { echo "$company is there already" >&2; exit 1; }
trap 'sudo rm -rf "$company"; rm -rf "$case_dir"' EXIT INT TERM
fail() { printf 'not ok - %s\n' "$1"; exit 1; }
ok() { printf 'ok - %s\n' "$1"; }

mkdir -p "$case_dir/home/.config/agent-guard" "$case_dir/work"
git init -q "$case_dir/work"
# hook INPUT: prints the reason of a block, or "pass".
hook() {
  if printf '%s' "$1" | (cd "$case_dir/work" && env -i HOME="$case_dir/home" PATH=/usr/bin:/bin \
    "$ROOT/plugins/agent-guard/bin/agent-guard" hook claude hook-pre-tool) >/dev/null 2>"$case_dir/err"; then
    echo pass
  else
    sed -n 's/.*blocked; reason=\([a-z_]*\);.*/\1/p' "$case_dir/err"
  fi
}
make_call='{"tool_name":"Bash","tool_input":{"command":"make"}}'
# is WANTED NAME INPUT
is() {
  found=$(hook "$3")
  [ "$found" = "$1" ] || fail "$2: $found, not $1: $(cat "$case_dir/err")"
}
# rules TEXT: the rules of the company.
rules() { printf 'version = 1\n%s\n' "$1" | sudo tee "$company/rules.toml" >/dev/null; }

is pass 'no rules' "$make_call"
sudo mkdir -m 755 "$company"
rules "[[rule]]
id = 'no-make'
command = 'make'
effect = 'deny'"
is added_rule 'a rule of the company' "$make_call"
ok 'a rule of the company counts for each user'

sudo chown "$(id -u)" "$company/rules.toml"
is check_failed 'rules that a user owns' "$make_call"
sudo chown 0 "$company/rules.toml"
sudo chmod 666 "$company/rules.toml"
is check_failed 'rules that each user can change' "$make_call"
sudo chmod 644 "$company/rules.toml"
sudo mv "$company/rules.toml" "$company/real.toml"
sudo ln -s real.toml "$company/rules.toml"
is check_failed 'rules behind a link' "$make_call"
sudo rm "$company/rules.toml"
ok 'rules of a company that somebody else could change block every call'

# A value that only the text around it shows, so that an exception can let it
# pass. It is long so that the test does not depend on chance.
value=$(openssl rand -hex 48)
hash=$(printf '%s' "$value" | shasum -a 256 | cut -d ' ' -f 1)
cat >"$case_dir/home/.config/agent-guard/rules.toml" <<EOF
version = 1
[[allow]]
id = "fixture"
value_sha256 = "$hash"
repository = "$case_dir/work"
path = "a.txt"
EOF
write_call=$(jq -nc --arg value "$value" '{tool_name: "Write", tool_input: {file_path: "a.txt", content: "api_key = \"\($value)\""}}')
is pass 'an exception of the user' "$write_call"
rules 'personal_exceptions = "forbid"'
is secret_value 'an exception that the company forbids' "$write_call"
ok 'a company can turn the exceptions of its users off'
