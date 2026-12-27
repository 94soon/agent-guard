#!/bin/sh
# install-native-test-tools.sh DIR: put the pinned jq that the native test jobs
# compare with into DIR.
set -eu
out=${1:?output directory required}
case "$(uname -s):$(uname -m)" in
  Linux:x86_64)
    asset=jq-linux-amd64
    sha=5942c9b0934e510ee61eb3e30273f1b3fe2590df93933a93d7c58b81d19c8ff5 ;;
  Linux:aarch64)
    asset=jq-linux-arm64
    sha=4dd2d8a0661df0b22f1bb9a1f9830f06b6f3b8f7d91211a1ef5d7c4f06a8b4a5 ;;
  Darwin:arm64)
    asset=jq-macos-arm64
    sha=0bbe619e663e0de2c550be2fe0d240d076799d6f8a652b70fa04aea8a8362e8a ;;
  Darwin:x86_64)
    asset=jq-macos-amd64
    sha=4155822bbf5ea90f5c79cf254665975eb4274d426d0709770c21774de5407443 ;;
  *) echo 'unsupported native test platform' >&2; exit 2 ;;
esac
mkdir -p "$out"
curl -fsSL "https://github.com/jqlang/jq/releases/download/jq-1.7.1/$asset" -o "$out/jq"
printf '%s  %s\n' "$sha" "$out/jq" | shasum -a 256 -c -
chmod 755 "$out/jq"
