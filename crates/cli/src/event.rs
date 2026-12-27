//! Reads what a host sends to a hook.

use std::path::{Path, PathBuf};
use std::time::Duration;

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

impl Input {
    pub fn read(text: &[u8]) -> Result<Self, String> {
        let all: Value = serde_json::from_slice(text)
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
        let is_shell = matches!(tool, "Bash" | "shell" | "local_shell");
        let is_given = |field: &&str| !first(&tool_input, &[field]).is_empty();
        let command = ["command", "cmd"].into_iter().find(is_given);
        let here = std::env::current_dir().unwrap_or_default();
        let folder = here
            .join(first(&all, &["cwd"]))
            .join(first(&tool_input, &["workdir", "cwd"]));
        Input {
            tool: tool.to_owned(),
            command: command.filter(|_| is_shell),
            folder: Path::new(&folder).components().collect(),
            tool_input,
            all,
        }
    }

    pub fn command(&self) -> Option<&str> {
        self.command.map(|field| first(&self.tool_input, &[field]))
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
    }

    #[test]
    fn an_input_that_is_no_object_is_an_error() {
        for text in ["", "[]", "{", "{} {}", "null"] {
            assert!(Input::read(text.as_bytes()).is_err(), "{text}");
        }
    }
}
