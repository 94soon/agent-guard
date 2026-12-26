//! What a hook call ends with, and how the core says it: the output and the
//! audit event the CLI's EXIT trap leaves (`claude_block_capture_finish`,
//! `audit_finish`).
//!
//! A call the core cannot answer is not a verdict. It is the `Err(reason)` of
//! a `Step`, and the launcher hands the call to the CLI.
use super::*;

pub(crate) enum Verdict {
    // No output; one finished pass event.
    Allow,
    // The call passes and the CLI says why it could not be fully checked:
    // handle_hook_infrastructure_failure prints the notice on stderr (info)
    // and as a JSON object on stdout. The notice is embedded unescaped, as
    // the CLI's printf does, so it holds fixed text only.
    AllowWithNotice {
        marker: &'static str,
        notice: String,
    },
    // Exit 2 with the reason on stderr, as `info` and `exit 2` leave it.
    // `reason` is the audit_reason word, when the CLI records one.
    Block {
        stderr: String,
        reason: Option<&'static str>,
    },
    // The call passes with `input` in place of its tool input. `added` is what
    // the command that runs must still hold.
    Rewrite {
        input: Value,
        note: String,
        added: Vec<String>,
        notice: Option<(&'static str, String)>,
    },
    // PostToolUse: `output` in place of what the tool printed.
    Withhold {
        output: Value,
    },
}

const WITHHELD: &str = "agent-guard: withheld the output of a folder search: another hook changed the command after agent-guard left the protected files out of it, so the output may hold their content. Ask the user to check the hooks that rewrite Bash commands.";

// The hook event name the host's JSON output names.
fn event_name(hook: Hook) -> &'static str {
    match hook.command {
        "hook-pre-tool" => "PreToolUse",
        "hook-post-tool" => "PostToolUse",
        _ => "UserPromptSubmit",
    }
}

// claude_block_json_supported: Claude Code 2.1.214 or newer, which AI_AGENT
// (claude-code_2-1-289_harness) names as three dash-separated numbers.
pub(crate) fn block_json_supported(host: &str, ai_agent: &[u8]) -> bool {
    let Some(rest) = ai_agent.strip_prefix(b"claude-code_") else {
        return false;
    };
    let version = &rest[..rest.iter().position(|b| *b == b'_').unwrap_or(rest.len())];
    // A run of six digits is out for the CLI's shell comparison, and one
    // trailing dash ends the last field instead of adding an empty one.
    if host != "claude"
        || version.is_empty()
        || !version.iter().all(|b| b.is_ascii_digit() || *b == b'-')
        || version.windows(6).any(|w| w.iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let version = version.strip_suffix(b"-").unwrap_or(version);
    let fields: Vec<&[u8]> = version.split(|b| *b == b'-').collect();
    let [major, minor, patch] = fields[..] else {
        return false;
    };
    // Digits only, at most five each, so the parse cannot fail but on empty.
    let number = |f: &[u8]| std::str::from_utf8(f).ok()?.parse::<u32>().ok();
    matches!((number(major), number(minor), number(patch)), (Some(a), Some(b), Some(c)) if (a, b, c) >= (2, 1, 214))
}

// jq's string output (the same in jq 1.7.1 and 1.8.2): quote, backslash and C0
// controls escaped, DEL as \u007f, anything else as it is.
fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if c < ' ' || c == '\u{7f}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Verdict {
    // The word of the trace line.
    pub(crate) fn word(&self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::AllowWithNotice { .. } => "notice",
            Verdict::Block { .. } => "block",
            Verdict::Rewrite { .. } => "rewrite",
            Verdict::Withhold { .. } => "withhold",
        }
    }

    pub(crate) fn exit(&self) -> i32 {
        match self {
            Verdict::Block { .. } | Verdict::Withhold { .. } => 2,
            _ => 0,
        }
    }

    // The outcome, exit code and reason audit_finish records. A notice leaves
    // the `degraded` note begin_infrastructure_failure sets; the reason is
    // recorded beside a nonzero exit only.
    pub(crate) fn audit(&self) -> (&'static str, i32, Option<&'static str>) {
        match self {
            Verdict::Allow | Verdict::Rewrite { notice: None, .. } => ("pass", 0, None),
            Verdict::AllowWithNotice { .. } | Verdict::Rewrite { .. } => ("degraded", 0, None),
            Verdict::Block { reason, .. } => ("blocked", 2, *reason),
            Verdict::Withhold { .. } => ("blocked", 2, None),
        }
    }

    // The standard output and standard error of the call. A block is the
    // stderr text itself plus, for a Claude Code PreToolUse new enough to
    // take it, the deny object that carries the same text as its reason
    // (`jq -Rsc` over stderr, one trailing newline removed). The deny object
    // of the other events is not built: they get the stderr text alone.
    pub(crate) fn render(&self, hook: Hook, ai_agent: &[u8]) -> (String, String) {
        match self {
            Verdict::Allow => Default::default(),
            Verdict::AllowWithNotice { notice, .. } => {
                let event = event_name(hook);
                let context = format!(
                    "\"hookSpecificOutput\":{{\"hookEventName\":\"{event}\",\"additionalContext\":\"{notice}\"}}"
                );
                let stdout = if hook.host == "codex" {
                    format!("{{{context}}}\n")
                } else {
                    format!("{{\"systemMessage\":\"{notice}\",{context}}}\n")
                };
                (stdout, format!("{notice}\n"))
            }
            Verdict::Block { stderr, .. } => {
                let json = hook.command == "hook-pre-tool"
                    && !stderr.is_empty()
                    && block_json_supported(hook.host, ai_agent);
                let stdout = if json {
                    let reason = stderr.strip_suffix('\n').unwrap_or(stderr);
                    format!(
                        "{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":{}}}}}\n",
                        json_string(reason)
                    )
                } else {
                    String::new()
                };
                (stdout, stderr.clone())
            }
            Verdict::Rewrite {
                input,
                note,
                notice,
                ..
            } => {
                let mut said = serde_json::json!({"hookEventName": "PreToolUse"});
                // Codex takes the new input only with this. In Claude Code it
                // would skip the user's own approval.
                if hook.host == "codex" {
                    said["permissionDecision"] = "allow".into();
                }
                said["updatedInput"] = input.clone();
                let notice = notice.as_ref().map(|(_, notice)| notice);
                said["additionalContext"] = match notice {
                    Some(notice) => format!("{note}\n{notice}").into(),
                    None => note.as_str().into(),
                };
                let mut out = serde_json::json!({});
                if let Some(notice) = notice.filter(|_| hook.host != "codex") {
                    out["systemMessage"] = notice.as_str().into();
                }
                out["hookSpecificOutput"] = said;
                let stderr = notice.map(|notice| format!("{notice}\n"));
                (format!("{out}\n"), stderr.unwrap_or_default())
            }
            // Claude Code takes a replacement beside exit 2.
            Verdict::Withhold { output } => {
                let out = serde_json::json!({"hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "updatedToolOutput": output,
                }});
                (format!("{out}\n"), format!("{WITHHELD}\n"))
            }
        }
    }

    pub(crate) fn emit(&self, hook: Hook) {
        let ai_agent = std::env::var_os("AI_AGENT").unwrap_or_default();
        let (stdout, stderr) = self.render(hook, ai_agent.as_bytes());
        let _ = std::io::stderr().write_all(stderr.as_bytes());
        let mut out = std::io::stdout();
        let _ = out.write_all(stdout.as_bytes());
        let _ = out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLAUDE: Hook = Hook {
        host: "claude",
        command: "hook-pre-tool",
    };
    const NEW: &[u8] = b"claude-code_2-1-289_harness";

    // Strings and the objects around them as `jq -Rsc` printed them (jq 1.8.2)
    // for the CLI's PreToolUse filter.
    #[test]
    fn a_block_is_stderr_and_the_deny_object_jq_prints() {
        let block = |stderr: &str| Verdict::Block {
            stderr: stderr.into(),
            reason: None,
        };
        let deny = |reason: &str| {
            format!("{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":{reason}}}}}\n")
        };
        let (out, err) = block("agent-guard: blocked\n").render(CLAUDE, NEW);
        assert_eq!(
            (out, err),
            (
                deny("\"agent-guard: blocked\""),
                "agent-guard: blocked\n".into()
            )
        );
        // One newline goes, not all; quotes, backslash, controls and other
        // characters as jq writes them.
        let (out, _) =
            block("a \"q\" \\ b\tc\nd\u{1}e\u{1b}\u{8}\u{c}\r \u{d55c}\u{ae00} \u{2028} /x\n\n")
                .render(CLAUDE, NEW);
        assert_eq!(
            out,
            deny("\"a \\\"q\\\" \\\\ b\\tc\\nd\\u0001e\\u001b\\b\\f\\r \u{d55c}\u{ae00} \u{2028} /x\\n\"")
        );
        assert_eq!(block("\n").render(CLAUDE, NEW).0, deny("\"\""));
    }

    #[test]
    fn the_deny_object_is_for_a_claude_pre_tool_that_takes_it() {
        let block = Verdict::Block {
            stderr: "x\n".into(),
            reason: None,
        };
        // Stderr alone: no version signal, an older one, Codex, and an event
        // whose deny object is not built. The gate itself is compared with the
        // CLI's in main.rs (the_deny_object_gate_is_the_clis).
        for ai_agent in [&b""[..], b"claude-code_2-1-213_h"] {
            assert_eq!(
                block.render(CLAUDE, ai_agent),
                (String::new(), "x\n".into()),
                "{ai_agent:?}"
            );
        }
        let codex = Hook {
            host: "codex",
            command: "hook-pre-tool",
        };
        let prompt = Hook {
            host: "claude",
            command: "hook-user-prompt",
        };
        assert_eq!(block.render(codex, NEW), (String::new(), "x\n".into()));
        assert_eq!(block.render(prompt, NEW), (String::new(), "x\n".into()));
        // An empty stderr has no reason to carry: the CLI sends stdout as is.
        let empty = Verdict::Block {
            stderr: String::new(),
            reason: None,
        };
        assert_eq!(empty.render(CLAUDE, NEW), (String::new(), String::new()));
    }

    #[test]
    fn a_notice_is_the_two_outputs_the_cli_prints() {
        let notice = Verdict::AllowWithNotice {
            marker: "infrastructure",
            notice: "agent-guard: x; continuing.".into(),
        };
        let context = "\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"additionalContext\":\"agent-guard: x; continuing.\"}";
        let (out, err) = notice.render(CLAUDE, NEW);
        assert_eq!(
            out,
            format!("{{\"systemMessage\":\"agent-guard: x; continuing.\",{context}}}\n")
        );
        assert_eq!(err, "agent-guard: x; continuing.\n");
        let codex = Hook {
            host: "codex",
            command: "hook-pre-tool",
        };
        assert_eq!(notice.render(codex, NEW).0, format!("{{{context}}}\n"));
        assert_eq!(
            Verdict::Allow.render(CLAUDE, NEW),
            (String::new(), String::new())
        );
    }
}
