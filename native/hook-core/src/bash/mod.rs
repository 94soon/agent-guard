//! The Bash engine (cargo feature `bash-engine`): `check_bash_command`
//! (plugins/agent-guard/bin/agent-guard) ported step by step, in its order and
//! with its output. A step answers with a `Verdict`, or leaves the call to the
//! CLI by deferring. Release builds do not contain this module.
//!
//! One Rust function for each shell function; this table is the map the
//! function-level comparisons read.
//!
//! | shell                                 | Rust                  |
//! |---------------------------------------|-----------------------|
//! | `check_bash_command`, the live probe  | `live_probe_block`    |
//! | `scan_shell_command_text` (a miss), `gitleaks_scan`'s finding | `scan::miss`, `scan::finding_text` |
//! | `gitleaks_clean_cache_store`          | `scan::store_clean`   |
//! | `gitleaks_clean_cache_key`, `_hit`    | `clean_cache_key`, `clean_cache_entry_hit` (main.rs) |
//! | `plain_absolute_path`                 | `scan::plain_absolute_path` |
//! | `shell_words_marker`, `shell_command_words` | `words::shell_words_marker`, `words::shell_command_words` |
//! | `git_command_records`                 | `words::git_command_records` |
//! | `shell_quoting_unmodelled`            | `words::shell_quoting_unmodelled` |
//! | `bash_quoting_may_hide_name`          | `words::bash_quoting_may_hide_name` |
//! | `bash_join_quoted_words`              | `words::bash_join_quoted_words` |
//! | `bash_pattern_copies`                 | `words::bash_pattern_copies` |
//! | `deny_path_regex_fragment`, `deny_path_command_regex` | `deny_path::command_regex` |
//! | `deny_path_cache_store`, `_rules_out` (build) | `deny_path::store_cache`, `deny_path::build_caches` |
//! | `deny_path_sx_reads_as_literal`       | `deny_path::sx_reads_as_literal` |
//! | `bash_matches_deny_path_mode`         | `deny_path::matching_entry` |
//! | `bash_shell_expanded_match_is_pinned` | `deny_path::pinned`   |
//! | `bash_command_sources_script`         | `cwd::sources_script` |
//! | `bash_cwd_change`, `cwd_inert_argument` | `cwd::change`, `cwd::Inert` |
//! | `bash_command_may_rebase_relative_paths` | `cwd::may_rebase`  |
//! | `bash_command_rebase_target`          | `cwd::rebase_target`  |
//! | `candidate_matches_deny` and its `candidate_*` helpers | `allow::matches_deny` |
//! | `normalize_path`, `resolve_path` with `bash_env_exception_path_is_safe` | `allow::normalize`, `allow::is_safe` |
//! | `env_exception_literal_shell_token`, `env_exception_pathspec_token` | `allow::literal_token`, `allow::pathspec_token` |
//! | `bash_strip_allowed_tokens`           | `allow::strip_allowed_tokens` |
//! | `shell_expand_braces_for_policy`      | `braces::expand` |
//! | `shell_join_line_continuations`       | `quote::join_lines` |
//! | `shell_decode_ansi_c_for_policy`      | `quote::decode_ansi` |
//! | `shell_dequote_for_policy`            | `quote::dequote` |
//! | `shell_dequote_escaped_globs_for_policy` | `quote::escaped_globs` |
//! | `bash_read_operand_heredoc_view` | `operand::heredoc_view` |
//! | `bash_unresolved_read_operand`, `bash_unresolved_read_operand_scan` | `operand::scan` |
//! | `AWK_READ_OPERAND_RECORDS` | `operand::records::Reader` |
//! | `check_bash_command`, protected path result, `deny_read_mode`, `deny_read_mode_notice` | `protected::outcome` |
//! | `deny_read_masked_block` | `protected::masked_block` |
//! | `cat_mask_target`, `mask_file_format`, `mask_file_render`, `masked_view` | `mask::target`, `mask::format`, `mask::render`, `mask::view` |
//! | `hook_warning_due`, `warning_state_path` | `warning::due`, `warning::unresolved_due` |
//! | `bash_strip_echo_literal_text`, `bash_strip_exclusion_operands`, `bash_strip_source_module_prose` | `exceptions::echo_text`, `exceptions::exclusions`, `exceptions::prose` |
//! | `search_operand_spans`, `bash_strip_non_read_operands`, `bash_strip_tracked_file_operands`, `tracked_file_exception_applies` | `search::Search::{spans,strip_operands,tracked}` |
//! | `bash_strip_program_text`, `program_text_bare_suffixes`, `program_text_residual`, `program_text_literals`, `bash_strip_empty_calls` | `search::Search::{strip_program,suffixes,residual,literals,empty_calls}` |
//! | `bash_neutralize_jq_env_members`, `bash_neutralize_runtime_globals`, `shell_neutralize_quoted_brackets_for_policy` | `search::Search::{jq_members,runtime_globals,brackets}` |
//! | `bash_neutralize_jq_field_names`, `bash_neutralize_first_pipeline` | `search::Search::{fields,pipeline}` |
//! | `gh_cache_builtin` | `search::gh_cache_builtin` |
//! | `bash_file_mover_segments`, `bash_file_mover_swap` | `search::Search::mover_segments`, `search::swap` |
//! | `is_git_commit_or_push` and the functions of bin/lib/git-gate.sh it calls | `git_gate` (the same names) |
//! | `default_word_mark`                   | `git_gate::records::default_word_mark` |
//! | `check_git_command`, a command with no commit or push | `git_gate::clear` |
//! | `check_bash_command`, the secret variable write check | `env_write::secret_write_block` |
//! | `bash_shell_program_texts`            | `env_write::bash_shell_program_texts` |
//! | `bash_file_write_env_names`           | `env_write::bash_file_write_env_names` |
//! | `env_names_include_secretish`         | `env_write::env_name_is_secretish` |

pub(crate) mod allow;
#[allow(dead_code)]
pub(crate) mod braces;
pub(crate) mod cwd;
pub(crate) mod deny_path;
pub(crate) mod env_write;
#[allow(dead_code)]
pub(crate) mod exceptions;
// Step 7 is not wired into the call yet: the steps before it are not ported.
#[allow(dead_code)]
pub(crate) mod git_gate;
#[allow(dead_code)]
pub(crate) mod mask;
#[allow(dead_code)]
pub(crate) mod operand;
#[allow(dead_code)]
pub(crate) mod protected;
#[allow(dead_code)]
pub(crate) mod quote;
pub(crate) mod scan;
#[allow(dead_code)]
pub(crate) mod search;
#[allow(dead_code)]
pub(crate) mod warning;
pub(crate) mod words;

// The CLI's `info "$PROGRAM: blocked the live PreToolUse probe"; exit 2` for a
// command that holds the sentinel setup uses to prove PreToolUse is dispatched.
// The text is `check_bash_command`'s `cmd`, searched as the shell's case does.
pub(crate) fn live_probe_block(text: &str, probe: &[u8]) -> Option<String> {
    super::holds(text.as_bytes(), probe)
        .then(|| "agent-guard: blocked the live PreToolUse probe\n".to_string())
}

#[cfg(test)]
mod tests {
    use crate::*;

    fn parsed(command: &str) -> Step<Call> {
        let event = serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/r"});
        parse_call(event.to_string().as_bytes())
    }

    #[test]
    fn the_live_probe_is_blocked_by_the_engine() {
        let probe = std::str::from_utf8(live_probe_in(CLI_BIN, b"\nLIVE_PRE_TOOL_PROBE=").unwrap())
            .unwrap();
        // Quoted, in a longer word or followed by newlines: the shell's case
        // pattern matches the text anywhere.
        for command in [
            format!("echo {probe}"),
            format!("echo 'x{probe}y' && ls\n\n"),
            probe.to_string(),
        ] {
            assert!(
                matches!(parsed(&command), Ok(Call::Block(text)) if text == "agent-guard: blocked the live PreToolUse probe\n"),
                "{command:?}"
            );
        }
        // Another command, or the probe split by a quote, is not this block.
        for command in ["ls -la".to_string(), probe.replacen('_', "'_'", 1)] {
            assert!(
                !matches!(parsed(&command), Ok(Call::Block(_))),
                "{command:?}"
            );
        }
    }
}
