#!/bin/sh
# What bootstrap.sh takes from the environment and from an earlier setup, and
# what the Git hook and the marketplace files name. The release is a small
# archive whose program writes down how it was called.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-choices.XXXXXX")
case_dir=$(CDPATH= cd -- "$case_dir" && pwd -P)
trap 'rm -rf "$case_dir"' EXIT INT TERM
fail() { printf 'not ok - %s\n' "$1"; exit 1; }
ok() { printf 'ok - %s\n' "$1"; }

mkdir -p "$case_dir/release/bin" "$case_dir/bin" "$case_dir/home"
cat >"$case_dir/release/bin/agent-guard" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$CASE/calls"
case $* in *--print-command-wrapping) printf '%s\n' "$RECORDED" ;; esac
STUB
printf '#!/bin/sh\n' >"$case_dir/release/install.sh"
cat >"$case_dir/bin/curl" <<'STUB'
#!/bin/sh
for arg do case $arg in https:*) printf '%s\n' "$arg" >>"$CASE/urls" ;; esac; done
while [ "$1" != -o ]; do shift; done
cp "$CASE/${2##*/}" "$2"
STUB
chmod 755 "$case_dir/release/bin/agent-guard" "$case_dir/release/install.sh" "$case_dir/bin/curl"
tar -C "$case_dir/release" -czf "$case_dir/agent-guard-2.0.0.tar.gz" .
(cd "$case_dir" && shasum -a 256 agent-guard-2.0.0.tar.gz >agent-guard-2.0.0.tar.gz.sha256)

# bootstrap RECORDED [NAME=VALUE...]: the installation, where an earlier setup
# recorded RECORDED.
bootstrap() {
  recorded=$1
  shift
  rm -f "$case_dir/calls" "$case_dir/urls"
  env -i CASE="$case_dir" HOME="$case_dir/home" PATH="$case_dir/bin:/usr/bin:/bin" \
    AGENT_GUARD_VERSION=2.0.0 RECORDED="$recorded" "$@" sh "$ROOT/bootstrap.sh" 2>"$case_dir/err" \
    || fail "bootstrap.sh: $(cat "$case_dir/err")"
}
# from REPOSITORY: every download came from it.
from() { [ "$(grep -c "^https://github.com/$1/releases/" "$case_dir/urls")" = 2 ]; }

bootstrap on AGENT_GUARD_REPO=example/other
from 94soon/agent-guard || fail 'AGENT_GUARD_REPO chooses where the program comes from'
bootstrap on AGENT_GUARD_REPO=example/other AG_PLUGIN_TEST_MODE=1
from example/other || fail 'control: a download from another repository is not seen'
ok 'the program comes from the repository of Agent Guard alone'

# RECORDED, AGENT_GUARD_COMMAND_WRAPPING, and the last call of the program.
while read -r recorded variable last; do
  bootstrap "$recorded" AGENT_GUARD_COMMAND_WRAPPING="${variable#-}"
  [ "$(tail -n 1 "$case_dir/calls")" = "$last" ] \
    || fail "recorded $recorded, AGENT_GUARD_COMMAND_WRAPPING $variable: $(tail -n 1 "$case_dir/calls")"
done <<'EOF'
on - setup-shell
unknown - setup-shell
off - setup-shell --no-command-wrapping
off on setup-shell
on off setup-shell --no-command-wrapping
on false setup-shell --no-command-wrapping
on no setup-shell --no-command-wrapping
on 0 setup-shell --no-command-wrapping
EOF
ok 'the output of commands is masked unless the user chose otherwise, also after an update'

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
repo="$case_dir/repo"
git init -q "$repo"
git_hooks() { (cd "$repo" && umask 077 && sh "$ROOT/install.sh" git-hooks) >"$case_dir/out" 2>&1; }
for run in first second; do
  git_hooks || fail "install.sh git-hooks: $(cat "$case_dir/out")"
  [ -n "$(find "$repo/githooks/pre-commit" -perm 755)" ] || fail "the $run installation makes a hook that others cannot run"
done
git -C "$repo" config --unset core.hooksPath
: >"$repo/.git/config.lock"
if git_hooks; then fail 'a hook that Git was not told about counts as installed'; fi
grep -Fq 'failed to set core.hooksPath' "$case_dir/out" || fail "a failed git config: $(cat "$case_dir/out")"
status=0
sh "$ROOT/install.sh" hooks 2>/dev/null || status=$?
[ "$status" = 2 ] || fail "an unknown command of install.sh ends with $status"
ok 'the Git hook runs for every user, and a failed setting is told'

jq -e '.extraKnownMarketplaces["agent-guard"] as $own
  | .strictKnownMarketplaces == [$own.source] and $own.autoUpdate == false
    and $own.source.repo == "94soon/agent-guard" and .enabledPlugins == {"agent-guard@agent-guard": true}' \
  "$ROOT/deployment/claude-managed-settings.example.json" >/dev/null \
  || fail 'the managed settings allow another source or another version'
ok 'the managed settings allow one version of one marketplace'

# marketplace-entry.sh in a repository with a release commit and its tag commit.
market="$case_dir/market"
git init -q "$market"
g() { git -C "$market" "$@"; }
mkdir -p "$market/scripts" "$market/plugins/agent-guard/libexec"
cp -R "$ROOT/.claude-plugin" "$market/"
cp -R "$ROOT/plugins/agent-guard/.claude-plugin" "$market/plugins/agent-guard/"
cp "$ROOT/scripts/marketplace-entry.sh" "$market/scripts/"
g add . && g commit -q -m release && g tag v1.0.0
: >"$market/plugins/agent-guard/libexec/agent-guard"
g add . && g commit -q -m programs && g tag v1.1.0
printf '{}\n' >"$market/.claude-plugin/marketplace.json"
g add . && g commit -q -m later
entry() { sh "$market/scripts/marketplace-entry.sh" "$1" 2>"$case_dir/err"; }
entry v1.1.0 | jq -e --arg commit "$(g rev-parse v1.1.0)" '.name == "agent-guard" and .source.sha == $commit
  and .source.url == "https://github.com/94soon/agent-guard.git" and .source.path == "plugins/agent-guard"' >/dev/null \
  || fail 'the entry for a marketplace names another commit or place'
for tag in v1.0.0 v9.9.9; do
  if entry "$tag"; then fail "$tag: a tag without programs gets an entry"; fi
done
ok 'the entry for a marketplace names the commit that holds the programs'
