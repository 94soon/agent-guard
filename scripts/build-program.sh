#!/bin/sh
# build-program.sh [PLATFORM [FOLDER]]: builds the agent-guard program.
#
# PLATFORM is what `uname -sm` prints on the computer that is to run it, and
# this computer's when it is missing. The program goes to FOLDER/PLATFORM/,
# where FOLDER is the plugin's libexec, in which bin/agent-guard and the hooks
# look. For a platform that is not in the list below, run this on such a
# computer.
set -eu
CDPATH= cd -- "$(dirname -- "$0")/.."

here=$(uname -sm)
platform=${1:-$here}
folder=${2:-plugins/agent-guard/libexec}/$platform
case $platform in
  'Darwin arm64') target=aarch64-apple-darwin ;;
  'Darwin x86_64') target=x86_64-apple-darwin ;;
  'Linux x86_64') target=x86_64-unknown-linux-musl ;;
  'Linux aarch64') target=aarch64-unknown-linux-musl ;;
  "$here") target=$(rustc +1.85.1 -vV | sed -n 's/^host: //p') ;;
  *) echo "a program for $platform cannot be built on $here" >&2; exit 2 ;;
esac
case $platform in
  Darwin*) export MACOSX_DEPLOYMENT_TARGET=14.0 ;;
  # The linker that comes with Rust needs no compiler for the other machine.
  Linux*) [ "$platform" = "$here" ] || export RUSTFLAGS='-C linker=rust-lld' ;;
esac

rustup target add --toolchain 1.85.1 "$target"
cargo +1.85.1 build --release --locked --package agent-guard --target "$target"
mkdir -p "$folder"
# Not over the old file: macOS stops a program that changes after its check.
rm -f "$folder/agent-guard"
cp "${CARGO_TARGET_DIR:-target}/$target/release/agent-guard" "$folder/agent-guard"
if "$folder/agent-guard" smoke-test >&2; then
  exit
fi
[ "$platform" != "$here" ] || exit 1
echo "built for $platform, which this computer cannot run" >&2
