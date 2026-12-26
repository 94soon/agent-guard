//! The Bash engine follows check_bash_command in shell order. Only an
//! infrastructure failure may leave the call to the CLI.
//!
//! One Rust function for each shell function; this table is the map the
//! function-level comparisons read.
//!
//! | shell                                 | Rust                  |
//! |---------------------------------------|-----------------------|
//! | `check_bash_command`, the live probe  | `Check::run`    |
//! | `check_bash_command`, up to the variable write check | `patterns::Step3::check` |
//! | `scan_shell_command_text` (a miss), `gitleaks_scan`'s finding | `scan::miss`, `scan::finding_text` |
//! | `gitleaks_clean_cache_store`          | `scan::store_clean`   |
//! | `gitleaks_clean_cache_key`, `_hit`    | `clean_cache_key`, `clean_cache_entry_hit` (main.rs) |
//! | `plain_absolute_path`                 | `scan::plain_absolute_path` |
//! | `shell_command_words`                 | `words::shell_command_words` |
//! | `git_command_records`                 | `words::git_command_records` |
//! | `shell_quoting_unmodelled`            | `words::shell_quoting_unmodelled` |
//! | `bash_quoting_may_hide_name`          | `words::bash_quoting_may_hide_name` |
//! | `bash_join_quoted_words`              | `words::bash_join_quoted_words` |
//! | `bash_pattern_copies`                 | `words::bash_pattern_copies` |
//! | `deny_path_regex_fragment`, `deny_path_command_regex` | `deny_path::command_regex` |
//! | `bash_cwd_change`, `cwd_inert_argument` | `cwd::change`, `cwd::Inert` |
//! | `bash_command_may_rebase_relative_paths` | `cwd::may_rebase`  |
//! | `bash_command_rebase_target`          | `cwd::rebase_target`  |
//! | `candidate_matches_deny` and its `candidate_*` helpers | `allow::matches_deny` |
//! | `normalize_path`, `resolve_path` with `bash_env_exception_path_is_safe` | `allow::normalize`, `allow::is_safe` |
//! | `shell_expand_braces_for_policy`      | `braces::expand` |
//! | `shell_join_line_continuations`       | `quote::join_lines` |
//! | `shell_decode_ansi_c_for_policy`      | `quote::decode_ansi` |
//! | `shell_dequote_for_policy`            | `quote::dequote` |
//! | `bash_read_operand_heredoc_view` | `operand::heredoc_view` |
//! | `bash_unresolved_read_operand`, `bash_unresolved_read_operand_scan` | `operand::scan` |
//! | `AWK_READ_OPERAND_RECORDS` | `operand::records::Reader` |
//! | `check_bash_command`, protected path result, `deny_read_mode`, `deny_read_mode_notice` | `protected::outcome` |
//! | `deny_read_masked_block` | `protected::masked_block` |
//! | `mask_rules_collect`, `mask_rules_check`, `mask_deny_values`, `mask_allow_keys` | `mask::rules::collect`, `mask::rules::Rules::{check,deny,allow}` |
//! | `cat_mask_target`, `mask_file_format`, `mask_file_render`, `masked_view` | `mask::target`, `mask::format`, `mask::render`, `mask::view` |
//! | `hook_warning_due`, `warning_state_path` | `warning::due`, `warning::notice_due` |
//! | `bash_strip_source_module_prose`      | `exceptions::prose` |
//! | `bash_strip_request_sentence_end`     | `exceptions::request_sentence_end` |
//! | `search_operand_spans`, `bash_strip_tracked_file_operands`, `tracked_file_exception_applies` | `search::Search::{spans,strip_tracked,tracked}` |
//! | `bash_strip_program_text`, `program_text_bare_suffixes`, `program_text_residual`, `program_text_literals`, `bash_strip_empty_calls` | `search::Search::{strip_program,suffixes,residual,literals,empty_calls}` |
//! | `jq_filter_without_field_names`, the awk readers of a jq call | `search::jq` |
//! | `bash_neutralize_jq_env_members`, `bash_neutralize_runtime_globals`, `shell_neutralize_quoted_brackets_for_policy` | `search::Search::{jq_members,runtime_globals,brackets}` |
//! | `gh_cache_builtin` | `search::gh_cache_builtin` |
//! | `bash_matches_deny_path` | `paths::Paths::report`, which asks `tree::judge` instead of the text passes |
//! | `deny_path_report_print` | `paths::Paths::message` |
//! | `bash_personal_config_write`          | `guard::writes_personal_config` |
//! | `container_session_boundary`          | `guard::container_refusal` |
//! | `bash_reads_as_written`               | `message::reads_as_written` |
//! | `bash_command_sources_script`         | `message::command_sources_script` |
//! | `message_command_has_glob`            | `message::command_has_glob` |
//! | `message_value_records`, without `gate` | `message::value_records` |
//! | `message_heredoc_placeholders`        | `message::heredoc_placeholders` |
//! | `bash_strip_literal_message_values`, `bash_strip_message_values` | `message::strip_literal_values`, `message::strip_message_values` |
//! | `heredoc_body_rewrite`                | `heredoc::rewrite`    |
//! | `literal_consumers_inert`             | `heredoc::consumers_inert` |
//! | `bash_strip_heredoc_bodies`, `bash_neutralize_literal_substitutions` | `heredoc::Heredocs` |
//! | `bash_strip_safe_env_lookups`         | `code::strip_safe_env_lookups` |
//! | `bash_neutralize_search_words`        | `code::neutralize_search_words` |
//! | `bash_shell_code_texts`               | `code::shell_code_texts` |
//! | `deny_patterns_match`, `bash_match_words` | `patterns::Step3` |
//! | `bash_network_command_scope`          | `patterns::network_command_holds` |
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

use crate::{Env, Step, Verdict};
use serde_json::Value;
use std::ffi::OsStr;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use tree::folders::Answer;

pub(crate) mod allow;
pub(crate) mod braces;
pub(crate) mod code;
pub(crate) mod cwd;
pub(crate) mod deny_path;
pub(crate) mod env_write;
pub(crate) mod exceptions;
pub(crate) mod git_gate;
pub(crate) mod guard;
pub(crate) mod heredoc;
pub(crate) mod lines;
pub(crate) mod mask;
pub(crate) mod message;
pub(crate) mod operand;
pub(crate) mod paths;
pub(crate) mod patterns;
pub(crate) mod protected;
pub(crate) mod quote;
pub(crate) mod recheck;
pub(crate) mod scan;
pub(crate) mod search;
#[cfg(test)]
mod step_tests;
pub(crate) mod text;
pub(crate) mod tree;
pub(crate) mod warning;
pub(crate) mod words;

pub(crate) struct Check<'a> {
    pub env: &'a Env,
    pub root: &'a Path,
    pub input: &'a [u8],
    pub host: &'a str,
    /// None where the state directory cannot be written, and the shell has
    /// the last word on what the core lets pass.
    pub scanner: Option<Scanner<'a>>,
    pub start: u64,
    pub uid: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Scanner<'a> {
    pub gitleaks: &'a str,
    pub version: &'a str,
    pub probe: &'a str,
}

fn variable(name: &[u8]) -> Vec<u8> {
    let value = std::env::var_os(OsStr::from_bytes(name)).map_or(Vec::new(), OsStringExt::into_vec);
    // The host fixture also exercises both modes after trusted settings apply.
    #[cfg(test)]
    if let Ok(setting) = std::env::var("FIXTURE_TRUSTED_SETTING") {
        if let Some((key, trusted)) = setting.split_once('=') {
            if key.as_bytes() == name {
                return trusted.as_bytes().to_vec();
            }
        }
    }
    // personal_settings_apply: without a settings file the environment
    // cannot relax either default. Calls with such a file stay with the CLI.
    match (name, value.as_slice()) {
        (b"AGENT_GUARD_DENY_READ_MODE", b"mask") | (b"AGENT_GUARD_INFRA_FAILURE_MODE", b"open") => {
            Vec::new()
        }
        _ => value,
    }
}

impl Check<'_> {
    pub(crate) fn run(&self, text: &str, workdir: &str, workdir_here: bool) -> Step<Verdict> {
        if text.is_empty() {
            return Ok(Verdict::Allow);
        }
        let block = |stderr| Verdict::Block {
            stderr,
            reason: None,
        };
        let probe = crate::live_probe_in(crate::CLI_BIN, b"\nLIVE_PRE_TOOL_PROBE=")?;
        if crate::holds(text.as_bytes(), probe) {
            return Ok(block(
                "agent-guard: blocked the live PreToolUse probe\n".into(),
            ));
        }
        let (env, root, host) = (self.env, self.root, self.host);
        let (cmd, dir) = (text.as_bytes(), workdir.as_bytes());
        if lines::locale_may_not_read(&[cmd, dir]) {
            return Err("bash-locale");
        }
        let step = patterns::Step3 {
            shell: text::Shell {
                path: &env.path,
                home: env.home.as_bytes(),
            },
            input: self.input,
            role: &variable(b"AGENT_GUARD_SESSION_ROLE"),
            compose_project: &variable(b"COMPOSE_PROJECT_NAME"),
            root,
            host,
            grep: crate::path_lookup(&env.path, "grep")?,
        };
        let refusal = step.check(cmd, dir)?;
        if let Some(patterns::Refusal { stderr, reason }) =
            refusal.or_else(|| env_write::secret_write_block(cmd, host))
        {
            return Ok(Verdict::Block { stderr, reason });
        }
        let here = crate::shell_pwd()?;
        let cwd = git_gate::git::enter(&here, dir, b"")
            .filter(|d| crate::executable(d))
            .ok_or("bash-workdir")?;
        let paths = paths::Paths {
            step: &step,
            cwd: &cwd,
            dir: &crate::rundir()?,
            workdir_here,
            tracked: std::env::var_os("AGENT_GUARD_TRACKED_FILE_EXCEPTION")
                .is_none_or(|v| v == "on"),
            names: Default::default(),
        };
        let mode = variable(b"AGENT_GUARD_DENY_READ_MODE");
        let infra = variable(b"AGENT_GUARD_INFRA_FAILURE_MODE");
        let finding = paths.finding(cmd)?;
        let mut pending = protected::outcome(
            finding,
            host,
            std::str::from_utf8(&mode).unwrap_or("invalid"),
            std::str::from_utf8(&infra).unwrap_or_default(),
            || match self.scanner {
                Some(s) => mask::block(text, &cwd, env, root, s.gitleaks, s.version),
                None => Ok(None),
            },
        )?;
        if matches!(pending, Verdict::Block { .. }) {
            return Ok(pending);
        }
        let world = tree::judge::World::new(step.shell, &cwd);
        let Some(Scanner {
            gitleaks,
            version,
            probe,
        }) = self.scanner
        else {
            return match tree::folders::plan(cmd, &world, paths.tracked) {
                Answer::Unchanged => Ok(Verdict::Allow),
                Answer::Blocked(name) => Ok(protected::folder_search(name, host)),
                Answer::Rewritten(_) => Ok(protected::state_not_written(&env.state_dir)),
            };
        };
        let key = crate::clean_cache_key(env, root, text, self.start, self.uid, probe, version)?;
        if !crate::clean_cache_entry_hit(&key) {
            if let Some(stderr) = scan::miss(env, root, gitleaks, version, text, &key)? {
                return Ok(block(stderr));
            }
        }
        let git = git_gate::Host {
            cwd: here,
            path: OsStr::from_bytes(&env.path).to_owned(),
            env: variable,
        };
        let mut notice = None;
        let refusal = git_gate::check(&git, cmd, dir, &mut notice, &mut |label, bytes, from| {
            scan::repo(env, root, gitleaks, version, label, bytes, from)
        })?;
        if let Some(detail) = notice {
            if matches!(pending, Verdict::AllowWithNotice { .. }) {
                return Err("bash-git-unresolved");
            }
            let default = if infra == b"open" {
                ""
            } else {
                " (the default for this check)"
            };
            pending = Verdict::AllowWithNotice {
                marker: "infrastructure",
                notice: format!(
                    "{detail} continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open{default}."
                ),
            };
        } else if let Some(stderr) = refusal {
            return Ok(block(stderr));
        }
        match tree::folders::plan(cmd, &world, paths.tracked) {
            Answer::Unchanged => Ok(pending),
            Answer::Blocked(name) => Ok(protected::folder_search(name, host)),
            Answer::Rewritten(new) => {
                let input: Value = serde_json::from_slice(self.input).map_err(|_| "json")?;
                let mut input = input["tool_input"].clone();
                input["command"] = String::from_utf8(new.text)
                    .map_err(|_| "bash-bytes")?
                    .into();
                Ok(Verdict::Rewrite {
                    input,
                    note: protected::left_out(new.names),
                    added: new.added,
                    notice: match pending {
                        Verdict::AllowWithNotice { marker, notice } => Some((marker, notice)),
                        _ => None,
                    },
                })
            }
        }
    }
}
