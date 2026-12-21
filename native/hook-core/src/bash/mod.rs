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
//! | `is_git_commit_or_push` and the functions of bin/lib/git-gate.sh it calls | `git_gate` (the same names) |
//! | `default_word_mark`                   | `git_gate::records::default_word_mark` |
//! | `check_git_command`                   | `git_gate::check` |
//! | `is_git_hook_bypass`                  | `git_gate::staged::is_git_hook_bypass` |
//! | `scan_git_command_group`, `scan_commit_candidate`, `scan_untracked_files` | `git_gate::staged::scan_group`, `untracked_blob` (main.rs) |
//! | `scan_text_direct` on repository content | `scan::repo` |
//! | `check_bash_command`, the secret variable write check | `env_write::secret_write_block` |
//! | `bash_shell_program_texts`            | `env_write::bash_shell_program_texts` |
//! | `bash_file_write_env_names`           | `env_write::bash_file_write_env_names` |
//! | `env_names_include_secretish`         | `env_write::env_name_is_secretish` |

pub(crate) mod env_write;
// Step 7 is not wired into the call yet: the steps before it are not ported.
#[allow(dead_code)]
pub(crate) mod git_gate;
pub(crate) mod scan;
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
