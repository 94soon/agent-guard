#!/bin/sh
# Usage: sh bash-parity-sources.sh ROOT
# One line per piece of the Bash check's shell code the Rust core ports: the
# checksum of each file of it, and of each Bash function of bin/agent-guard and
# bin/lib/masking.sh. tests/fixtures/bash-fn/SOURCES holds the lines the golden
# tables were made from; tests/repo-rules.sh fails when they differ.
set -eu
LC_ALL=C
export LC_ALL
ROOT=${1:?repository root required}
PLUGIN=$ROOT/plugins/agent-guard
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-parity.XXXXXX")
trap 'rm -rf "$CASE"' 0 HUP INT TERM
FUNCTIONS='bash_file_write_env_names bash_personal_config_write block_on_scan_status check_bash_command
  container_session_boundary scan_shell_command_text cat_mask_target deny_read_masked_block deny_read_mode
  deny_read_mode_notice env_names_include_secretish'
# shellcheck disable=SC2086
sh "$ROOT/tests/helpers/extract-functions.sh" "$PLUGIN/bin/agent-guard" "$CASE" $FUNCTIONS
(cd "$PLUGIN" && shasum -a 256 bin/lib/bash-paths.sh bin/lib/git-gate.sh bin/lib/shell-words.sh \
  config/deny-bash-patterns.txt config/deny-read-paths.txt)
(cd "$CASE" && shasum -a 256 -- *.sh)
