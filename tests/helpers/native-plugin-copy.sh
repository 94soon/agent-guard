#!/bin/sh
# Usage: sh native-plugin-copy.sh DEST
# Copies the plugin to DEST for a native differential. A case installs a helper
# stand-in as setup --install-gitleaks-helper installs the warm helper, so both
# sides run a copy of the plugin that also pins the checksums such an install
# records. Until the launcher offers PreToolUse Bash to the core under on as it
# does under ab, the copy does, so Bash calls reach the core.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
DEST=${1:?destination required}
cp -R "$ROOT/plugins/agent-guard" "$DEST"
cat "$ROOT/tests/fixtures/native-hook-helper-pins.sha256" >>"$DEST/config/gitleaks-helper.sha256"
sed -e 's/^    if \[ -n "\$nk" \] && \[ "\${AGENT_GUARD_NATIVE_HOOKS:-}" = ab \] \\$/    if [ -n "$nk" ] \\/' \
  "$ROOT/plugins/agent-guard/hooks/launch.sh" >"$DEST/hooks/launch.sh"
if [ "$(diff "$ROOT/plugins/agent-guard/hooks/launch.sh" "$DEST/hooks/launch.sh" | grep -c '^[<>]')" -ne 2 ]; then
  echo '::error::the launcher no longer has the ab-only Bash offer this step widens'
  exit 1
fi
