//! The agent-guard program behind every hook and command.

use std::io::{self, Read};
use std::process::ExitCode;

use secret_filter::{Filter, FindOptions};
use serde_json::Value;

/// Collects every text of a tool call, one per line.
fn texts(value: &Value, out: &mut String) {
    match value {
        Value::String(text) => {
            out.push_str(text);
            out.push('\n');
        }
        Value::Array(items) => items.iter().for_each(|item| texts(item, out)),
        Value::Object(fields) => fields.values().for_each(|field| texts(field, out)),
        _ => {}
    }
}

fn check() -> Result<bool, Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    io::stdin().lock().read_to_end(&mut input)?;
    let event: Value = serde_json::from_slice(&input)?;
    let mut text = String::new();
    for field in ["prompt", "tool_input", "tool_response"] {
        texts(&event[field], &mut text);
    }
    let found = Filter::builtin().find(&text, &FindOptions::default())?;
    Ok(found.is_empty())
}

fn main() -> ExitCode {
    match check() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("agent-guard: secret value found");
            ExitCode::from(2)
        }
        Err(error) => {
            eprintln!("agent-guard: the check could not run: {error}");
            ExitCode::from(2)
        }
    }
}
