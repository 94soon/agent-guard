#!/bin/sh
# A release tag is a commit beside main that adds the program of each platform
# and nothing else; the release workflow still finds the release commit on main
# behind it. Real Git trees, stand-in programs.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
case_dir=$(mktemp -d)
trap 'rm -rf "$case_dir"' 0
pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok - %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'not ok - %s\n' "$1"; }
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
repo="$case_dir/head"
mkdir -p "$repo/scripts" "$repo/plugins/agent-guard/bin" "$case_dir/bin"
cp "$ROOT/scripts/commit-release-programs.sh" "$repo/scripts/"
cp "$ROOT/.gitignore" "$repo/"
cp "$ROOT/plugins/agent-guard/bin/agent-guard" "$repo/plugins/agent-guard/bin/"
g() { git -C "$repo" "$@"; }
g init -q -b main
commit() { printf '%s\n' "$1" >> "$repo/notes"; g add -A; g commit -q -m "$1"; g rev-parse HEAD; }

# The run of native-platforms.yml: "ID HEAD_SHA CONCLUSION" in $RUN, and its
# programs, which GitHub hands out without their executable bit.
cat > "$case_dir/bin/gh" <<'STUB'
#!/bin/sh
case " $* " in
  *actions/workflows/native-platforms.yml/runs*)
    set -- $RUN
    printf '{"workflow_runs":[{"id":%s,"head_sha":"%s","event":"workflow_dispatch","status":"completed","conclusion":"%s"}]}\n' "$1" "$2" "$3" ;;
  *' run download '*)
    while [ "$#" -gt 0 ]; do
      case $1 in --name) name=$2 ;; --dir) dir=$2 ;; esac
      shift
    done
    mkdir -p "$dir"
    printf '#!/bin/sh\necho "%s"\n[ "$*" != is-whole ] || exit 10\n' "${name#program }" > "$dir/agent-guard" ;;
  *) exit 2 ;;
esac
STUB
chmod 755 "$case_dir/bin/gh"
export PATH="$case_dir/bin:$PATH" RUN
# add_programs SHA: what release.yml does with the reviewed source SHA.
add_programs() { sh "$repo/scripts/commit-release-programs.sh" "$1"; }
lib=plugins/agent-guard/libexec

c1=$(commit one)
g tag v1.0.0
c2=$(commit two)
g checkout -q --detach "$c2"
RUN="7 $c2 success"
tag_commit=$(add_programs "$c2")
g tag v1.1.0 "$tag_commit"
if [ "$(g rev-parse "$tag_commit^")" = "$c2" ] \
    && [ "$(g diff --name-status "$c2" "$tag_commit")" = "A	$lib/Darwin arm64/agent-guard
A	$lib/Darwin x86_64/agent-guard
A	$lib/Linux aarch64/agent-guard
A	$lib/Linux x86_64/agent-guard" ] \
    && [ "$(g ls-tree -r v1.1.0 "$lib" | awk '{ print $1 }' | sort -u)" = 100755 ]; then
  ok 'the tag commit adds the four executable programs to the release commit alone'
else
  bad 'the tag commit adds the four executable programs to the release commit alone'
fi
checkout="$case_dir/tag-tree"
g worktree add -q --detach "$checkout" v1.1.0
if [ "$("$checkout/plugins/agent-guard/bin/agent-guard")" = "$(uname -sm)" ]; then
  ok 'the command in a checkout of the tag starts the program of this platform'
else
  bad 'the command in a checkout of the tag starts the program of this platform'
fi
g worktree remove "$checkout"
g checkout -q main
if [ -z "$(g ls-tree -r --name-only main -- "$lib")" ] && ! g merge-base --is-ancestor v1.1.0 main; then
  ok 'main holds no program and the tag commit is not on it'
else
  bad 'main holds no program and the tag commit is not on it'
fi

# refused NAME MESSAGE SHA: no commit is made, and MESSAGE says why.
refused() {
  if add_programs "$3" > /dev/null 2> "$case_dir/err"; then
    bad "$1"
  elif [ "$(g rev-parse HEAD)" = "$c2" ] && grep -Fq "$2" "$case_dir/err"; then
    ok "$1"
  else
    bad "$1"
  fi
}
g checkout -q --detach "$c2"
RUN="7 $c2 failure"
refused 'programs of a failed run are refused' 'no successful native-platforms.yml run' "$c2"
RUN="7 $c1 success"
refused 'programs of a run at another commit are refused' 'no successful native-platforms.yml run' "$c2"
refused 'programs of another tree are refused' 'the release commit and the commit of the programs differ' "$c1"
RUN="7 $c2 success"
# Any other staged change would ride along in the tag commit.
printf 'stray\n' > "$repo/stray"
g add stray
refused 'a staged change is refused before the programs are committed' 'the index already holds changes' "$c2"
g rm -q --cached stray
rm "$repo/stray"
g checkout -q main

# release.yml's tag step: run it as written, with the push left out.
release_yml="$ROOT/.github/workflows/release.yml"
awk '/# Idempotent tag create\./ { on = 1 } on { print substr($0, 11) } on && /git tag -f "\$\{maj\}" "\$tag_commit"/ { exit }' \
  "$release_yml" > "$case_dir/tag-step.sh"
printf 'printf "%%s\\n" "$tag_commit"\n' >> "$case_dir/tag-step.sh"
real_git=$(command -v git)
mkdir "$case_dir/no-push"
printf '#!/bin/sh\n[ "$1" = push ] && exit 0\nexec "%s" "$@"\n' "$real_git" > "$case_dir/no-push/git"
chmod 755 "$case_dir/no-push/git"
tag_step() { (cd "$repo" && PATH="$case_dir/no-push:$PATH" v=$1 maj=$2 head_sha=$3 tag_commit=$4 sh -eu "$case_dir/tag-step.sh"); }
c3=$(commit three)
RUN="8 $c3 success"
add_at() { (g checkout -q --detach "$c3"; export GIT_COMMITTER_DATE="$1"; add_programs "$c3"); }
first=$(add_at '2026-12-10T00:00:00Z')
retry=$(add_at '2026-12-10T01:00:00Z')
g checkout -q main
if [ "$first" != "$retry" ] && [ "$(tag_step 1.2.0 v1 "$c3" "$first" | tail -n 1)" = "$first" ] \
    && [ "$(g rev-parse 'v1.2.0^{commit}')" = "$first" ] && [ "$(g rev-parse 'v1^{commit}')" = "$first" ]; then
  ok 'the release and major tags name the tag commit'
else
  bad 'the release and major tags name the tag commit'
fi
if out=$(tag_step 1.2.0 v1 "$c3" "$retry") && [ "$(printf '%s\n' "$out" | tail -n 1)" = "$first" ] \
    && printf '%s\n' "$out" | grep -Fq 'skip create' && [ "$(g rev-parse 'v1^{commit}')" = "$first" ]; then
  ok 'a retry keeps an existing tag on the same programs and the same release commit'
else
  bad 'a retry keeps an existing tag on the same programs and the same release commit'
fi
g tag v1.3.0 "$c3"
if tag_step 1.3.0 v1 "$c3" "$retry" > /dev/null 2>&1; then
  bad 'a tag on the release commit without the programs aborts'
else
  ok 'a tag on the release commit without the programs aborts'
fi
if tag_step 1.2.0 v1 "$c2" "$tag_commit" > /dev/null 2>&1; then
  bad 'a tag beside another release commit aborts'
else
  ok 'a tag beside another release commit aborts'
fi
g tag -d v1.3.0 > /dev/null

c4=$(commit four)
[ -n "$c4" ]
# release.yml's CHANGELOG range starts at the previous release commit.
changelog_last=$(grep -F 'last=$(git merge-base "v$PREVIOUS_VERSION" HEAD' "$release_yml" | sed 's/^ *//')
if [ "$(cd "$repo" && PREVIOUS_VERSION=1.2.0 sh -c "$changelog_last"' && printf "%s\n" "$last"')" = "$c3" ] \
    && [ "$(cd "$repo" && PREVIOUS_VERSION=1.0.0 sh -c "$changelog_last"' && printf "%s\n" "$last"')" = "$c1" ]; then
  ok 'the CHANGELOG range starts at the previous release commit, beside-main tag or not'
else
  bad 'the CHANGELOG range starts at the previous release commit, beside-main tag or not'
fi

# release.yml's CHANGELOG step and the publish step that cuts the release notes
# from its result, both run as written. The version is 1.3.0, after v1.2.0.
awk '/- name: Build CHANGELOG entry$/ { on = 1; next } on && /^      - name:/ { exit }
  on && /^        run: \|$/ { body = 1; next } body { print substr($0, 11) }' "$release_yml" > "$case_dir/changelog-step.sh"
awk '/^          awk -v version="v\$\{v\}"/ { on = 1 } on { print substr($0, 11) } on && /CHANGELOG\.md > "\$release_notes"$/ { exit }' \
  "$release_yml" > "$case_dir/notes-step.sh"
released='## v1.2.0 - 2026-12-01

- three

## Unreleased

- left under an old release

## v1.1.0 - 2026-11-01

- two'
# $1 names the case, $2 is the text above the newest version, $3 the text
# expected above the commit list. The notes must hold the same text.
changelog_case() {
  printf '%s%s\n' "$2" "$released" > "$repo/CHANGELOG.md"
  entry="$3- four"
  printf '## v1.3.0 - %s\n\n%s\n\n%s\n' "$(date -u +%F)" "$entry" "$released" > "$case_dir/want"
  printf '\n%s\n\n' "$entry" > "$case_dir/want-notes"
  if (cd "$repo" && RELEASE_VERSION=1.3.0 PREVIOUS_VERSION=1.2.0 bash "$case_dir/changelog-step.sh" \
        && v=1.3.0 release_notes="$case_dir/notes" sh -eu "$case_dir/notes-step.sh") \
      && cmp "$case_dir/want" "$repo/CHANGELOG.md" && cmp "$case_dir/want-notes" "$case_dir/notes"; then
    ok "$1"
  else
    bad "$1"
  fi
}
changelog_case 'without an Unreleased section the entry holds the commits alone' '' ''
changelog_case 'the Unreleased text moves into the entry and the release notes, above the commits' \
  '## Unreleased

- removes open

### Details

  indented

' '- removes open

### Details

  indented

'
changelog_case 'an empty Unreleased section adds nothing' '## Unreleased

' ''
printf 'passed: %s\nfailed: %s\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
