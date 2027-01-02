//! What a hook answers, in the form that each host reads.

use guard::added::{Effect, Rule};
use guard::mask;
use guard::{Block, Change, Host, Reason};
use serde_json::{Value, json};

use crate::event::{Event, Head, Input};
use crate::state::Outcome;

/// The first Claude Code that reads the reason to block from the standard
/// output of a hook.
const READS_REASON: [u32; 3] = [2, 1, 214];

/// What a hook prints and how it ends.
#[derive(Clone, Debug, Default)]
pub struct Answer {
    pub stdout: String,
    pub stderr: String,
    pub code: u8,
    pub outcome: Outcome,
    /// The code of the rule that blocked.
    pub rule: Option<&'static str>,
    /// The added rules that fit, each as `effect:id`.
    pub added: Vec<String>,
    /// Whether only the values of variables were found in the output.
    pub only_variables: bool,
}

impl Answer {
    /// Stops the call, the prompt or the end of the session.
    pub fn blocked(host: Host, event: Event, block: &Block) -> Self {
        let reason = block.to_string();
        let mut answer = Answer {
            code: 2,
            outcome: Outcome::Blocked,
            rule: Some(block.reason.code()),
            ..Answer::default()
        };
        if host == Host::Claude && reads_reason() {
            answer.say(match event {
                Event::PreTool => json!({"hookSpecificOutput": {
                    "hookEventName": event.name(),
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }}),
                // Claude Code would show the prompt again, with what is secret in it.
                Event::Prompt => json!({
                    "decision": "block",
                    "reason": reason,
                    "hookSpecificOutput": {
                        "hookEventName": event.name(),
                        "suppressOriginalPrompt": true,
                    },
                }),
                _ => json!({"decision": "block", "reason": reason}),
            });
        }
        answer.stderr = reason + "\n";
        answer
    }

    /// Lets a folder search run in another form. `input` has it already.
    pub fn changed(host: Host, input: &Value, change: &Change) -> Self {
        let mut output = json!({
            "hookEventName": Event::PreTool.name(),
            "updatedInput": input,
            "additionalContext": change.note,
        });
        // Codex takes a new input only from a hook that also allows the call.
        if host == Host::Codex {
            output["permissionDecision"] = "allow".into();
        }
        let mut answer = Answer::default();
        answer.say(json!({"hookSpecificOutput": output}));
        answer
    }

    /// Adds what the rules of a company or the user do with a call that passes.
    /// `may_ask` tells whether the user sees a question.
    pub fn apply(&mut self, host: Host, rules: &[&Rule], may_ask: Result<(), &str>) {
        let event = Event::PreTool;
        self.added = (rules.iter())
            .map(|rule| {
                let effect = match rule.effect {
                    _ if rule.counts_only => "count",
                    Effect::Warn => "warn",
                    Effect::Ask => "ask",
                    Effect::Deny => "deny",
                };
                format!("{effect}:{}", rule.id)
            })
            .collect();
        let active = || rules.iter().filter(|rule| !rule.counts_only);
        let Some(effect) = active().map(|rule| rule.effect).max() else {
            return;
        };
        let strictest = active().filter(|rule| rule.effect == effect);
        let named: Vec<String> = strictest.map(ToString::to_string).collect();
        let named = named.join(", and ");
        let denied = match (effect, may_ask) {
            (Effect::Deny, _) => Some(format!("{named}, blocks this call.")),
            (Effect::Ask, Err(why)) => Some(format!(
                "{named}, asks the user about this call, and nobody can answer here: {why}."
            )),
            _ => None,
        };
        if let Some(why) = denied {
            let text = format!("{why}\nDo not try another way. Tell the user about it.");
            *self = Answer {
                added: std::mem::take(&mut self.added),
                ..Answer::blocked(host, event, &Block::new(Reason::AddedRule, text))
            };
            return;
        }
        let mut output = self
            .stdout
            .parse()
            .unwrap_or_else(|_| json!({"hookSpecificOutput": {"hookEventName": event.name()}}));
        let fields = &mut output["hookSpecificOutput"];
        if effect == Effect::Ask {
            fields["permissionDecision"] = "ask".into();
            fields["permissionDecisionReason"] =
                format!("agent-guard: {named}, asks for your decision.").into();
        } else {
            let text = format!("agent-guard: {named}, warns about this call.");
            fields["additionalContext"] = match fields["additionalContext"].as_str() {
                Some(note) => format!("{note}\n{text}").into(),
                None => text.as_str().into(),
            };
            if host == Host::Claude {
                output["systemMessage"] = text.into();
            }
        }
        self.outcome = Outcome::Warned;
        self.say(output);
    }

    /// Puts another result in the place of the one a tool gave. `why` is for the
    /// agent, where the mark in the result does not tell enough.
    pub fn replaced(host: Host, result: &Value, outcome: mask::Outcome, why: Option<&str>) -> Self {
        let mut answer = Answer {
            outcome: Outcome::Masked,
            ..Answer::default()
        };
        let said =
            why.unwrap_or("agent-guard: masked the secret values in the output of this tool");
        let mut output = json!({"hookEventName": Event::PostTool.name()});
        match host {
            Host::Claude => {
                output["updatedToolOutput"] = result.clone();
                if let Some(why) = why {
                    output["additionalContext"] = why.into();
                }
                answer.say(json!({"hookSpecificOutput": output}));
            }
            // Codex shows the feedback of the hook and not the result.
            Host::Codex => {
                output["additionalContext"] =
                    format!("Agent Guard sanitized tool output:\n{result}").into();
                let reason = format!("{said}. The text that may be shown is in additionalContext.");
                answer.say(json!({
                    "decision": "block",
                    "reason": reason,
                    "hookSpecificOutput": output,
                }));
            }
        }
        answer.stderr = match outcome {
            mask::Outcome::Refusable => format!(
                "{said}. The new output changes a field that the host checks, so the host may \
                 drop it and show the old one.\n"
            ),
            _ => format!("{said}\n"),
        };
        answer
    }

    /// Adds a text for the agent and lets the event pass.
    pub fn told(event: Event, text: &str) -> Self {
        let mut answer = Answer::default();
        if !text.is_empty() {
            answer.say(json!({"hookSpecificOutput": {
                "hookEventName": event.name(),
                "additionalContext": text,
            }}));
        }
        answer
    }

    /// Shows a text to the user, and to the agent as far as `for_agent` goes.
    pub fn shown(host: Host, event: Event, text: &str, for_agent: Option<&str>) -> Self {
        let mut answer = Answer::told(event, for_agent.unwrap_or_default());
        let mut output: Value = answer.stdout.parse().unwrap_or_else(|_| json!({}));
        // Codex shows the user a message at the start of a session only.
        if host == Host::Claude || event == Event::SessionStart {
            output["systemMessage"] = text.into();
        }
        answer.say(output);
        answer.stderr = format!("{text}\n");
        answer
    }

    fn say(&mut self, output: Value) {
        self.stdout = format!("{output}\n");
    }
}

/// Why a check did not finish when its time ran out.
pub const LATE: &str = "it took too long";

/// The answer to an event whose check did not finish. `input` is what the host
/// sent, as far as it was read.
pub fn unfinished(host: Host, event: Event, why: &str, input: &[u8]) -> Answer {
    let block = match why {
        LATE => Block::check_late(),
        _ => Block::check_failed(why),
    };
    let failed = |answer: Answer| Answer {
        outcome: Outcome::Degraded,
        rule: Some(Reason::CheckFailed.code()),
        ..answer
    };
    match event {
        Event::PreTool | Event::Prompt => Answer::blocked(host, event, &block),
        Event::PostTool => {
            let read = Input::read(input, event).map(|mut input| input.take("tool_response"));
            let mut result = match read {
                Ok(result) if !result.is_null() => result,
                _ => stand_in(input),
            };
            let outcome = mask::withhold(&mut result);
            let why = format!(
                "agent-guard: masked the whole output of this tool, because the check of it did \
                 not finish: {why}. This does not mean that it held a secret. The tool did run. \
                 Ask for less at a time, such as a part of a file, or run it again"
            );
            Answer {
                code: 2,
                ..failed(Answer::replaced(host, &result, outcome, Some(&why)))
            }
        }
        Event::PostToolFailure => failed(Answer::told(
            event,
            &format!(
                "agent-guard: the output of this failed call was not checked for secret values \
                 and is shown as it is: {why}. Do not repeat a secret value that it holds, and \
                 tell the user about it."
            ),
        )),
        Event::Stop | Event::SessionStart => {
            let text = format!("agent-guard: {}", block.text.replace('\n', " "));
            failed(Answer::shown(host, event, &text, None))
        }
    }
}

// A result in the form of the tool, where the one it gave cannot be read. The
// host keeps the old one if the form is another.
fn stand_in(input: &[u8]) -> Value {
    let input = String::from_utf8_lossy(input);
    let call: Head = serde_json::from_str(&input).unwrap_or_default();
    match &*call.tool_name {
        "Read" => json!({"type": "text", "file": {
            "filePath": call.tool_input["file_path"], "content": "?",
            "numLines": 1, "startLine": 1, "totalLines": 1,
        }}),
        "Agent" | "Task" => json!({
            "status": "completed", "prompt": "?", "agentId": "?",
            "content": [{"type": "text", "text": "?"}],
            "totalToolUseCount": 0, "totalDurationMs": 0, "totalTokens": 0,
            "usage": {"input_tokens": 0, "output_tokens": 0},
        }),
        "WebFetch" => json!({
            "bytes": 0, "code": 200, "codeText": "?", "result": "?",
            "durationMs": 0, "url": "?",
        }),
        tool if tool.starts_with("mcp__") => json!([{"type": "text", "text": "?"}]),
        // Most calls are shell commands.
        _ => json!({
            "stdout": "?", "stderr": "", "interrupted": false,
            "isImage": false, "noOutputExpected": false,
        }),
    }
}

/// Whether a hook can have the user asked about a call, or why not. Codex goes
/// on with a call that a hook asks about, and so does a Claude Code without a
/// terminal.
pub fn may_ask(host: Host, permission_mode: &str) -> Result<(), &'static str> {
    // In each of these, Claude Code 2.1.337 showed the question of a hook.
    const MODES: [&str; 6] = [
        "default",
        "plan",
        "acceptEdits",
        "auto",
        "dontAsk",
        "bypassPermissions",
    ];
    if host == Host::Codex {
        Err("Codex shows no question of a hook")
    } else if !reads_reason() {
        Err("this Claude Code is older than 2.1.214, or its version is not known")
    } else if std::env::var_os("CLAUDE_CODE_ENTRYPOINT").is_none_or(|entry| entry != "cli") {
        Err("this is no Claude Code session in a terminal")
    } else if !MODES.contains(&permission_mode) {
        Err("it is not known whether this permission mode shows a question")
    } else {
        Ok(())
    }
}

// Claude Code names its version in `AI_AGENT`: claude-code_2-1-289_harness.
fn reads_reason() -> bool {
    let agent = std::env::var("AI_AGENT").unwrap_or_default();
    is_new_enough(&agent)
}

fn is_new_enough(agent: &str) -> bool {
    let version = agent.strip_prefix("claude-code_");
    let version = version.and_then(|rest| rest.split('_').next());
    let numbers = version.map(|version| version.split('-').map(str::parse).collect());
    matches!(numbers, Some(Ok::<Vec<u32>, _>(numbers)) if numbers.len() == 3 && numbers >= READS_REASON.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_goes_to_the_versions_that_read_it() {
        for (agent, reads) in [
            ("claude-code_2-1-214_harness", true),
            ("claude-code_3-0-0", true),
            ("claude-code_2-1-99_harness", false),
            ("claude-code_2-1_harness", false),
            ("claude-code_2-1-x_harness", false),
            ("codex_9-9-9", false),
            ("", false),
        ] {
            assert_eq!(is_new_enough(agent), reads, "{agent}");
        }
    }

    #[test]
    fn an_unfinished_check_never_reads_as_a_clean_one() {
        let input = json!({"tool_response": {"stdout": "a", "isImage": false}}).to_string();
        for host in [Host::Claude, Host::Codex] {
            for (event, code, said) in [
                (Event::PreTool, 2, "did not finish: x"),
                (Event::Prompt, 2, "did not finish: x"),
                (Event::PostTool, 2, "not finish: x"),
                (Event::PostToolFailure, 0, "not checked"),
                (Event::Stop, 0, "did not finish: x"),
                (Event::SessionStart, 0, "did not finish: x"),
            ] {
                let answer = unfinished(host, event, "x", input.as_bytes());
                assert_eq!(answer.code, code, "{event:?}");
                assert_eq!(answer.rule, Some("check_failed"), "{event:?}");
                let all = answer.stdout.clone() + &answer.stderr;
                assert!(all.contains(said), "{event:?} {all}");
            }
        }
        let answer = unfinished(Host::Claude, Event::PostTool, "x", input.as_bytes());
        let output: Value = answer.stdout.parse().unwrap();
        assert_eq!(
            output["hookSpecificOutput"]["updatedToolOutput"],
            json!({"stdout": "[REDACTED]", "isImage": false})
        );
        // Only a check that ran out of time can end otherwise the next time.
        for event in [Event::PreTool, Event::Prompt] {
            let retry = |why| {
                let answer = unfinished(Host::Claude, event, why, b"");
                let line = answer.stderr.lines().next().unwrap().to_owned();
                (answer.code, line)
            };
            let line = |retry| format!("agent-guard: blocked; reason=check_failed; retry={retry}");
            assert_eq!(retry(LATE), (2, line("same-call")));
            assert_eq!(retry("x"), (2, line("no")));
        }
        // Also when the event itself cannot be read.
        let answer = unfinished(Host::Claude, Event::PostTool, "x", b"{");
        assert!(answer.stdout.contains(r#""stdout":"[REDACTED]""#));
    }

    #[test]
    fn a_result_that_cannot_be_read_is_replaced_in_the_form_of_its_tool() {
        let deep = [&"[".repeat(200)[..], "\"value\"", &"]".repeat(200)].concat();
        for (tool, form) in [
            ("Bash", "/stdout"),
            ("Read", "/file/content"),
            ("Agent", "/content/0/text"),
            ("WebFetch", "/result"),
            ("mcp__docs__read", "/0/text"),
        ] {
            let input = format!(
                r#"{{"tool_name": "{tool}", "tool_input": {{"file_path": "/a"}}, "tool_response": {deep}}}"#
            );
            let answer = unfinished(Host::Claude, Event::PostTool, "x", input.as_bytes());
            let output: Value = answer.stdout.parse().unwrap();
            let new = &output["hookSpecificOutput"]["updatedToolOutput"];
            assert_eq!(new.pointer(form), Some(&json!("[REDACTED]")), "{tool}");
            assert!(!answer.stdout.contains("value\""), "{tool}");
        }
    }
}
