#!/bin/sh
# commit-release-core.sh DIR: commit the qualified programs in DIR onto the
# checked-out release commit and print the new commit. release.yml tags it
# vX.Y.Z beside main: libexec is ignored so that no branch holds a binary, and
# the marketplace entry names that tag, so a marketplace install carries the
# program the CLI and the launcher look for in $plugin_root/libexec.
set -eu
# The shell lists the programs in the order git does.
export LC_ALL=C
from=${1:?directory with agent-guard-hook-PLATFORM and its .sha256 required}
CDPATH= cd -- "$(dirname -- "$0")/.."
dest=plugins/agent-guard/libexec
base=$(git rev-parse --verify HEAD)
[ -z "$(git diff --cached --name-only)" ] || { echo 'the index already holds changes' >&2; exit 2; }
mkdir -p "$dest"
expected=
for sum in "$from"/agent-guard-hook-*.sha256; do
  program=${sum%.sha256}
  name=${program##*/}
  cp "$program" "$sum" "$dest/"
  chmod 755 "$dest/$name"
  chmod 644 "$dest/$name.sha256"
  (CDPATH= cd -- "$dest" && shasum -a 256 -c "$name.sha256" >/dev/null) \
    || { echo "program checksum mismatch: $name" >&2; exit 2; }
  git add -f "$dest/$name" "$dest/$name.sha256"
  expected="$expected
100755 A $dest/$name
100644 A $dest/$name.sha256"
done
git commit -q -m "chore(release): add the programs beside $base"
# The tag commit differs from the release commit by the programs alone.
changes=$(git diff-tree --no-commit-id -r --raw HEAD | awk '{ print $2, $5, $6 }')
[ "
$changes" = "$expected" ] && [ "$(git rev-parse HEAD^)" = "$base" ] \
  || { echo 'the tag commit changes more than the programs' >&2; exit 2; }
git rev-parse HEAD
