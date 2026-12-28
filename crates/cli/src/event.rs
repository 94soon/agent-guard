//! Reads what a host sends to a hook.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Event {
    PreTool,
    PostTool,
    PostToolFailure,
    Prompt,
    Stop,
    SessionStart,
}

const EVENTS: [Event; 6] = [
    Event::PreTool,
    Event::PostTool,
    Event::PostToolFailure,
    Event::Prompt,
    Event::Stop,
    Event::SessionStart,
];

impl Event {
    /// The event that the word of a hook command stands for.
    pub fn of(command: &str) -> Option<Self> {
        EVENTS.into_iter().find(|event| event.command() == command)
    }

    pub fn command(self) -> &'static str {
        match self {
            Event::PreTool => "hook-pre-tool",
            Event::PostTool => "hook-post-tool",
            Event::PostToolFailure => "hook-post-tool-failure",
            Event::Prompt => "hook-user-prompt",
            Event::Stop => "hook-stop",
            Event::SessionStart => "hook-session-start",
        }
    }

    /// The name that the hosts have for it.
    pub fn name(self) -> &'static str {
        match self {
            Event::PreTool => "PreToolUse",
            Event::PostTool => "PostToolUse",
            Event::PostToolFailure => "PostToolUseFailure",
            Event::Prompt => "UserPromptSubmit",
            Event::Stop => "Stop",
            Event::SessionStart => "SessionStart",
        }
    }

    /// When a check that goes on is given up. The hosts stop a hook some seconds
    /// after this, and then go on as if it had said nothing.
    pub fn limit(self) -> Duration {
        Duration::from_secs(match self {
            Event::PreTool => 40,
            Event::PostTool | Event::PostToolFailure | Event::Stop => 14,
            Event::Prompt => 7,
            Event::SessionStart => 3,
        })
    }
}

/// What the host sent.
#[derive(Debug)]
pub struct Input {
    all: Value,
    pub tool: String,
    pub tool_input: Value,
    /// The field with the command, if the tool is a shell.
    pub command: Option<&'static str>,
    /// Where the call runs.
    pub folder: PathBuf,
}

// Text that was cut in the middle of an emoji holds the escape of one half of
// it. A host writes U+FFFD for such a half wherever it goes, and so does this.
fn without_halves(text: &[u8]) -> Vec<u8> {
    let unit = |at: usize| {
        let digits = text.get(at..at + 6)?.strip_prefix(b"\\u")?;
        u16::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    };
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let len = match (unit(at), unit(at + 6)) {
            (Some(0xd800..=0xdbff), Some(0xdc00..=0xdfff)) => 12,
            (Some(0xd800..=0xdfff), _) => {
                out.extend(br"\ufffd");
                at += 6;
                continue;
            }
            _ if text[at] == b'\\' => 2,
            _ => 1,
        };
        let end = text.len().min(at + len);
        out.extend(&text[at..end]);
        at = end;
    }
    out
}

/// What of a call can be read where its result cannot.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Head {
    pub tool_name: String,
    pub tool_input: Value,
}

fn is_shell(tool: &str) -> bool {
    matches!(tool, "Bash" | "shell" | "local_shell")
}

impl Input {
    pub fn read(text: &[u8], event: Event) -> Result<Self, String> {
        let is_over = matches!(event, Event::PostTool | Event::PostToolFailure);
        let text = match is_over {
            // What the tool printed is judged also where bytes in it are wrong.
            true => String::from_utf8_lossy(text).into_owned().into_bytes(),
            false => text.to_vec(),
        };
        let all: Value = serde_json::from_slice(&text)
            .or_else(|e| serde_json::from_slice(&without_halves(&text)).map_err(|_| e))
            .map_err(|e| format!("the input is not valid JSON: {e}"))?;
        match all.is_object() {
            true => Ok(Input::of(all)),
            false => Err("the input is not a JSON object".to_owned()),
        }
    }

    fn of(mut all: Value) -> Self {
        let mut tool_input = all["tool_input"].take();
        // Some versions of Codex give the input as text.
        if let Some(Ok(object @ Value::Object(_))) = tool_input.as_str().map(serde_json::from_str) {
            tool_input = object;
        }
        let tool = first(&all, &["tool_name", "tool", "name"]);
        let is_given = |field: &&str| !first(&tool_input, &[field]).is_empty();
        let command = ["command", "cmd"].into_iter().find(is_given);
        let here = std::env::current_dir().unwrap_or_default();
        let folder = here
            .join(first(&all, &["cwd"]))
            .join(first(&tool_input, &["workdir", "cwd"]));
        Input {
            tool: tool.to_owned(),
            command: command.filter(|_| is_shell(tool)),
            folder: Path::new(&folder).components().collect(),
            tool_input,
            all,
        }
    }

    pub fn command(&self) -> Option<&str> {
        self.command.map(|field| first(&self.tool_input, &[field]))
    }

    /// Whether a shell gets something that is not the text of a command.
    pub fn is_unknown_command(&self) -> bool {
        let is_text = |field: &str| self.tool_input[field].is_string();
        is_shell(&self.tool) && !is_text("command") && !is_text("cmd")
    }

    /// Whether the user wrote something that is not text.
    pub fn is_unknown_prompt(&self) -> bool {
        !self.all["prompt"].is_string()
    }

    /// A text beside the input of the tool, empty if there is none.
    pub fn text(&self, name: &str) -> &str {
        first(&self.all, &[name])
    }

    pub fn is_set(&self, name: &str) -> bool {
        self.all[name] == true
    }

    pub fn take(&mut self, name: &str) -> Value {
        self.all[name].take()
    }
}

// The first of the fields that holds a text.
fn first<'a>(value: &'a Value, names: &[&str]) -> &'a str {
    let mut texts = names.iter().filter_map(|name| value.get(name)?.as_str());
    texts.find(|text| !text.is_empty()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_call_is_read_in_the_forms_of_both_hosts() {
        let call = Input::of(json!({
            "tool_name": "Bash", "cwd": "/w", "tool_input": {"command": "ls", "workdir": "a"},
        }));
        assert_eq!(call.command(), Some("ls"));
        assert_eq!(call.folder, Path::new("/w/a"));
        let call = Input::of(json!({"name": "shell", "tool_input": r#"{"cmd": "ls"}"#}));
        assert_eq!(call.command, Some("cmd"));
        assert_eq!(call.folder, std::env::current_dir().unwrap());
        let call = Input::of(json!({"tool_name": "Write", "tool_input": {"command": "ls"}}));
        assert_eq!((call.tool.as_str(), call.command), ("Write", None));
        assert!(!call.is_unknown_command());
    }

    #[test]
    fn a_shell_without_the_text_of_a_command_is_known() {
        for (input, is_unknown) in [
            (json!({"command": ["cat", "a"]}), true),
            (json!({"command": null}), true),
            (json!({}), true),
            (json!({"command": ""}), false),
            (json!({"cmd": "ls"}), false),
        ] {
            for tool in ["Bash", "shell", "local_shell"] {
                let call = Input::of(json!({"tool_name": tool, "tool_input": input}));
                assert_eq!(call.is_unknown_command(), is_unknown, "{tool} {input}");
            }
        }
    }

    #[test]
    fn an_input_that_is_no_object_is_an_error() {
        for text in ["", "[]", "{", "{} {}", "null", r#"{"a": "\ud83"}"#] {
            assert!(
                Input::read(text.as_bytes(), Event::PreTool).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn a_cut_emoji_is_read_as_the_host_writes_it() {
        for (text, read) in [
            (r"a \ud83d b", "a \u{fffd} b"),
            (r"\ude00", "\u{fffd}"),
            (r"\ud83d\ude00 \ud83d", "\u{1f600} \u{fffd}"),
            (r"\ud83d\ud83d\ude00", "\u{fffd}\u{1f600}"),
            (r"\\ud83d \ud83d", "\\ud83d \u{fffd}"),
        ] {
            let text = format!(r#"{{"prompt": "{text}"}}"#);
            let input = Input::read(text.as_bytes(), Event::Prompt).unwrap();
            assert_eq!(input.text("prompt"), read, "{text}");
        }
        let text = b"{\"error\": \"a \xff b\"}";
        assert!(Input::read(text, Event::PreTool).is_err());
        let input = Input::read(text, Event::PostToolFailure).unwrap();
        assert_eq!(input.text("error"), "a \u{fffd} b");
    }
}
