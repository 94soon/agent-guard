#!/bin/sh
# Builds the program that finds secrets and answers the macOS arm64 hooks.
#
#   sh scripts/build-hook-core.sh [PLATFORM [FOLDER]]
#   sh scripts/build-hook-core.sh --check-reviewed-cli
#
# PLATFORM is the system and machine as `uname -s` and `uname -m` print them,
# joined by a hyphen, and this computer's when it is missing. FOLDER is where
# agent-guard-hook-PLATFORM and its .sha256 go: the plugin's libexec, where the
# CLI looks for it, when it is missing. For a platform that is not in the list
# below, build on that computer.
#
# The program embeds bin/agent-guard and bin/lib and answers hooks only beside
# those exact files. Its checks were reviewed against the CLI that
# native/hook-core/reviewed-cli.sha256 names. --check-reviewed-cli fails after a
# CLI change: compare the change with native/hook-core/src/main.rs, then write
# the new sums to that file.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)

if [ "${1:-}" = --check-reviewed-cli ]; then
  current=$(cd "$ROOT" && shasum -a 256 plugins/agent-guard/bin/agent-guard plugins/agent-guard/bin/lib/*)
  [ "$current" != "$(cat "$ROOT/native/hook-core/reviewed-cli.sha256")" ] || exit 0
  echo 'bin/agent-guard or bin/lib changed since the hook program was reviewed against it: review native/hook-core/src/main.rs against the change, then update native/hook-core/reviewed-cli.sha256 (shasum -a 256 plugins/agent-guard/bin/agent-guard plugins/agent-guard/bin/lib/*)' >&2
  exit 3
fi

here=$(uname -s)-$(uname -m)
platform=${1:-$here}
out=${2:-$ROOT/plugins/agent-guard/libexec}
case $platform in
  Darwin-arm64) target=aarch64-apple-darwin ;;
  Darwin-x86_64) target=x86_64-apple-darwin ;;
  Linux-x86_64) target=x86_64-unknown-linux-musl ;;
  Linux-aarch64) target=aarch64-unknown-linux-musl ;;
  Linux-armv7l) target=armv7-unknown-linux-musleabihf ;;
  Linux-armv6l) target=arm-unknown-linux-musleabihf ;;
  Linux-i686) target=i686-unknown-linux-musl ;;
  "$here") target=$(rustc +1.85.1 -vV | sed -n 's/^host: //p') ;;
  *) echo "cannot build for $platform on $here" >&2; exit 2 ;;
esac
case $platform in
  Darwin-*) export MACOSX_DEPLOYMENT_TARGET=14.0 ;;
  # The linker that comes with Rust: no compiler for the other machine is needed.
  Linux-*) [ "$platform" = "$here" ] || export RUSTFLAGS='-C linker=rust-lld' ;;
esac

# The short commit the program names itself by in its trace lines.
core_id=$(git -C "$ROOT" rev-parse --short=7 HEAD 2>/dev/null) || core_id=
case "$core_id" in ''|*[!0-9a-f]*) core_id=unknown ;; esac
AGENT_GUARD_CORE_ID=$core_id cargo +1.85.1 build --release --locked --target "$target" \
  --manifest-path "$ROOT/native/hook-core/Cargo.toml"

mkdir -p "$out"
name=agent-guard-hook-$platform
# Not over the old file: a program that macOS has checked must not change.
rm -f "$out/$name"
cp "$ROOT/native/hook-core/target/$target/release/agent-guard-hook" "$out/$name"
chmod 755 "$out/$name"
(cd "$out" && { sha256sum "$name" 2>/dev/null || shasum -a 256 "$name"; } >"$name.sha256")

# The file that was written has to find a secret, if this computer can run it.
if [ "$("$out/$name" secrets names API_TOKEN 2>/dev/null)" != API_TOKEN ]; then
  [ "$platform" != "$here" ] || { echo "$name does not run" >&2; exit 1; }
  echo "$name is built, but this computer cannot run it" >&2
  exit 0
fi
sh "$ROOT/tests/helpers/sample-secret.sh" github-token 1 | "$out/$name" secrets find input | grep -q github-pat \
  || { echo "$name does not find a secret" >&2; exit 1; }
