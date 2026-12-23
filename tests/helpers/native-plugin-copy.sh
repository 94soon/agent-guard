#!/bin/sh
# Usage: sh native-plugin-copy.sh DEST
# Copies the plugin to DEST for a native differential. A case installs a helper
# stand-in as setup --install-gitleaks-helper installs the warm helper, so both
# sides run a copy of the plugin that also pins the checksums such an install
# records.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
DEST=${1:?destination required}
cp -R "$ROOT/plugins/agent-guard" "$DEST"
cat "$ROOT/tests/fixtures/native-hook-helper-pins.sha256" >>"$DEST/config/gitleaks-helper.sha256"
