//! Answers one hook of Claude Code or Codex.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use guard::secrets::Scanner;
use guard::{Block, Guard, Host, Lists, Patterns, World};
use serde_json::{Value, json};

/// The first Claude Code that reads the reason to block from the standard
/// output of a hook.
const READS_REASON: [u32; 3] = [2, 1, 214];

/// What a hook prints and how it ends.
#[derive(Default)]
struct Answer {
    stdout: String,
    stderr: String,
    code: u8,
}

pub fn run(host: &str, event: &str) -> ExitCode {
    let host = match host {
        "claude" => Host::Claude,
        "codex" => Host::Codex,
        _ => return ExitCode::SUCCESS,
    };
    let answer = match event {
        "hook-pre-tool" => pre_tool(host).unwrap_or_else(|block| blocked(host, &block)),
        _ => Answer::default(),
    };
    _ = io::stderr().write_all(answer.stderr.as_bytes());
    _ = io::stdout().write_all(answer.stdout.as_bytes());
    ExitCode::from(answer.code)
}

fn pre_tool(host: Host) -> Result<Answer, Block> {
    let mut call = Call::read()?;
    let variable = |name: &str| std::env::var_os(name).unwrap_or_default().into_vec();
    let (home, path) = (variable("HOME"), variable("PATH"));
    let world = World {
        home: &home,
        cwd: call.folder.as_os_str().as_bytes(),
        path: &path,
        is_set: &|name| std::env::var_os(OsStr::from_bytes(name)).is_some(),
    };
    let guard = Guard {
        host,
        lists: Lists::default(),
        patterns: Patterns::default(),
        scanner: Scanner::default(),
    };
    let change = match call.command {
        Some(field) => {
            let command = call.input[field].as_str().unwrap_or_default();
            guard.check_command(command, &world)?
        }
        None => guard.check_call(&call.tool, &call.input, &world)?,
    };
    let Some(change) = change else {
        return Ok(Answer::default());
    };
    call.input[call.command.unwrap_or("glob")] = Value::String(change.text);
    let mut output = json!({
        "hookEventName": "PreToolUse",
        "updatedInput": call.input,
        "additionalContext": change.note,
    });
    // Codex takes a new input only from a hook that also allows the call.
    if host == Host::Codex {
        output["permissionDecision"] = "allow".into();
    }
    Ok(Answer {
        stdout: format!("{}\n", json!({"hookSpecificOutput": output})),
        ..Answer::default()
    })
}

/// A call of a tool.
struct Call {
    tool: String,
    input: Value,
    /// The field with the command, if the tool is a shell.
    command: Option<&'static str>,
    /// Where the call runs.
    folder: PathBuf,
}

impl Call {
    fn read() -> Result<Self, Block> {
        let mut text = Vec::new();
        let read = io::stdin().lock().read_to_end(&mut text);
        read.map_err(|e| Block::check_failed(format!("the input cannot be read: {e}")))?;
        let event: Value = serde_json::from_slice(&text)
            .map_err(|e| Block::check_failed(format!("the input is not valid JSON: {e}")))?;
        Ok(Call::of(event))
    }

    fn of(mut event: Value) -> Self {
        let mut input = event["tool_input"].take();
        // Some versions of Codex give the input as text.
        if let Some(Ok(object @ Value::Object(_))) = input.as_str().map(serde_json::from_str) {
            input = object;
        }
        let first = |value: &Value, names: &[&str]| {
            let mut texts = names.iter().filter_map(|name| value[*name].as_str());
            texts.find(|text| !text.is_empty()).map(str::to_owned)
        };
        let tool = first(&event, &["tool_name", "tool", "name"]).unwrap_or_default();
        let is_shell = matches!(tool.as_str(), "Bash" | "shell" | "local_shell");
        let is_given = |field: &&str| input[*field].as_str().is_some_and(|text| !text.is_empty());
        let command = ["command", "cmd"].into_iter().find(is_given);
        let command = command.filter(|_| is_shell);
        let here = std::env::current_dir().unwrap_or_default();
        let folder = here.join(first(&event, &["cwd"]).unwrap_or_default());
        let folder = folder.join(first(&input, &["workdir", "cwd"]).unwrap_or_default());
        Call {
            tool,
            input,
            command,
            folder: Path::new(&folder).components().collect(),
        }
    }
}

fn blocked(host: Host, block: &Block) -> Answer {
    let reason = block.to_string();
    let stdout = if host == Host::Claude && reads_reason() {
        let output = json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }});
        format!("{output}\n")
    } else {
        String::new()
    };
    Answer {
        stdout,
        stderr: reason + "\n",
        code: 2,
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
    fn a_call_is_read_in_the_forms_of_both_hosts() {
        let call = Call::of(json!({
            "tool_name": "Bash", "cwd": "/w", "tool_input": {"command": "ls", "workdir": "a"},
        }));
        assert_eq!(call.command, Some("command"));
        assert_eq!(call.folder, Path::new("/w/a"));
        let call = Call::of(json!({"name": "shell", "tool_input": r#"{"cmd": "ls"}"#}));
        assert_eq!(call.command, Some("cmd"));
        assert_eq!(call.folder, std::env::current_dir().unwrap());
        let call = Call::of(json!({"tool_name": "Write", "tool_input": {"command": "ls"}}));
        assert_eq!((call.tool.as_str(), call.command), ("Write", None));
    }
}
