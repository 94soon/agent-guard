#!/bin/sh
# Usage: sh bash-parity-sources.sh ROOT
# One line per piece of the Bash check's shell code the Rust core ports: the
# checksum of each file of it, and of each Bash function of bin/agent-guard and
# bin/lib/masking.sh; then those of the seed commands the tables and the
# differential start from. tests/fixtures/bash-fn/SOURCES holds the lines the
# golden tables were made from; tests/repo-rules.sh fails when they differ.
set -eu
LC_ALL=C
export LC_ALL
ROOT=${1:?repository root required}
PLUGIN=$ROOT/plugins/agent-guard
CASE=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-parity.XXXXXX")
trap 'rm -rf "$CASE"' 0 HUP INT TERM
FUNCTIONS='bash_file_write_env_names bash_personal_config_write block_on_scan_status check_bash_command
  command_text_as_bytes container_session_boundary scan_shell_command_text cat_mask_target deny_read_masked_block deny_read_mode
  deny_read_mode_notice env_names_include_secretish frame_plaintext_leaf producer_signal_mark sh_squote
  begin_infrastructure_failure infrastructure_failure_mode capture_keep_newlines hook_warning_due warning_state_path
  warning_root mask_file_format mask_file_render mask_file masked_view masked_view_fits masked_view_scan gh_cache_builtin
  deny_path_cache_file text_pipe producer_signal_seen normalize_path resolve_path
  mask_rules_collect mask_rules_awk mask_rules_culprit mask_rules_check mask_rules_apply mask_deny_rules
  mask_random_token mask_deny_values mask_allow_source mask_allow_warn mask_allow_keys scan_text_direct'
# shellcheck disable=SC2086
sh "$ROOT/tests/helpers/extract-functions.sh" "$PLUGIN/bin/agent-guard" "$CASE" $FUNCTIONS
sh "$ROOT/tests/helpers/extract-assignments.sh" "$PLUGIN/bin/agent-guard" "$CASE" AWK_READ_OPERAND_RECORDS \
  CAT_MASK_PATH_CHARS JQ_WALK MASK_FILE_AWK_LIB MASK_FILE_AWK_DOTENV MASK_FILE_AWK_INI MASK_FILE_AWK_YAML \
  MASK_FILE_JQ MASK_FILE_MAX_BYTES MASKED_VIEW_MAX_BYTES HOOK_WARNING_INTERVAL_SECONDS AWK_INERT_COMMAND \
  AWK_PLAIN_WORD AWK_RECORD_SEPARATOR DEFAULT_WORD_MARK HEREDOC_WRITER_MARK \
  MASK_RULES_MAX MASK_RULES_MAX_BYTES MASK_RULES_TIMEOUT_SECONDS MASK_RULES_AWK_LIB MASK_RULES_AWK_SHAPE \
  MASK_RULES_AWK_COMPILE MASK_RULES_AWK_APPLY MASK_ALLOW_PROBE_KEY MASK_ALLOW_AWK_SELECT MASK_ALLOW_AWK_MERGE
# Without the release version line, which every release rewrites.
mkdir -p "$CASE/bin/lib"
for f in bash-paths data-inert-commands data-shell-names git-gate shell-words; do
  sed '/^AG_LIB_VERSION=/d' "$PLUGIN/bin/lib/$f.sh" >"$CASE/bin/lib/$f.sh"
done
(cd "$CASE" && shasum -a 256 bin/lib/*.sh)
(cd "$PLUGIN" && shasum -a 256 config/deny-bash-patterns.txt config/deny-read-paths.txt)
(cd "$CASE" && shasum -a 256 -- *.sh)
# The key-name rules of secretish_env_values, which decide whether a variable
# name is secret-bearing; the rest of its awk program is about values.
grep -E '^      (core|qualifier|key_stem|key|equals_assignment) = ' "$PLUGIN/bin/lib/masking.sh" >"$CASE/key-names"
(cd "$CASE" && shasum -a 256 key-names)
# The seeds of the golden inputs (native/hook-core/bash_parity.py) and of the
# differential: the commands of tests/fixtures/*.json and of the Bash payloads
# of tests/run.sh, not the files, so an edit that leaves them alone leaves the
# tables alone.
(cd "$ROOT" && shasum -a 256 native/hook-core/bash_parity.py)
python3 -I -B -c '
import hashlib, sys
root = sys.argv[1]
sys.path.insert(0, root + "/native/hook-core")
import bash_parity
for name, commands in (("seeds:tests/fixtures/*.json", bash_parity.fixture_commands(root)),
                       ("seeds:tests/run.sh", bash_parity.run_sh_commands(root))):
    data = "\0".join(sorted(commands)).encode("utf-8", "surrogatepass")
    print("%s  %s" % (hashlib.sha256(data).hexdigest(), name))
' "$ROOT"
