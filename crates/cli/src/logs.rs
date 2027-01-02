//! Shows the log to the user.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

use serde_json::Value;

use crate::state::{self, State};

/// What an export holds of a record. A log that somebody changed can have more.
const FIELDS: [&str; 15] = [
    "added",
    "only_variables",
    "schema",
    "run_id",
    "time",
    "version",
    "command",
    "host",
    "phase",
    "outcome",
    "exit_code",
    "duration_seconds",
    "duration_ms",
    "reason",
    "rule",
];

/// `logs [status|export [--output FILE]]`
pub fn run(args: &[&str]) -> Option<ExitCode> {
    let state = State::of_user();
    let done = match args {
        [] | ["status"] => status(&state),
        ["export"] => {
            export(&state).and_then(|text| io::stdout().lock().write_all(text.as_bytes()))
        }
        ["export", "--output", file] => export_to(&state, Path::new(file)),
        _ => return None,
    };
    Some(match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("agent-guard: the log cannot be read or exported: {error}");
            ExitCode::FAILURE
        }
    })
}

fn status(state: &State) -> io::Result<()> {
    let Some(folder) = state.folder()? else {
        println!("The log is empty.");
        return Ok(());
    };
    println!(
        "The log is in {} and keeps a week or {} runs.",
        folder.display(),
        state::MOST_RECORDS
    );
    let mut blocks = BTreeMap::new();
    for record in lines(state)? {
        if record["phase"] == "finished" && record["outcome"] == "blocked" {
            // Releases before 4.0 wrote the reason into another field.
            let named = ["rule", "reason"].iter().find_map(|f| record[*f].as_str());
            *blocks
                .entry(named.unwrap_or("other").to_owned())
                .or_insert(0) += 1;
        }
    }
    let mut blocks: Vec<(String, usize)> = blocks.into_iter().collect();
    blocks.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    println!("Blocked calls, by reason:");
    if blocks.is_empty() {
        println!("  none");
    }
    for (reason, count) in blocks {
        println!("  {count} {reason}");
    }
    Ok(())
}

fn export(state: &State) -> io::Result<String> {
    let lines = lines(state)?;
    Ok(lines
        .iter()
        .flat_map(|l| [l.to_string(), "\n".into()])
        .collect())
}

/// Never writes over a file, and nobody else can read the new one.
fn export_to(state: &State, file: &Path) -> io::Result<()> {
    let text = export(state)?;
    let mut options = OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)?;
    file.write_all(text.as_bytes())
}

/// The lines of the log, from the oldest run to the newest.
fn lines(state: &State) -> io::Result<Vec<Value>> {
    let mut lines = Vec::new();
    let Some(folder) = state.folder()? else {
        return Ok(lines);
    };
    fs::read_dir(folder)?;
    let mut records = state::records(folder);
    records.sort_unstable();
    for (_, name) in records {
        match fs::read_to_string(folder.join(name)) {
            Ok(text) => lines.extend(text.lines().filter_map(checked)),
            // Another run removed it just now.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(lines)
}

/// The known fields of a line, all of them numbers, short words or yes and no.
fn checked(line: &str) -> Option<Value> {
    let Ok(Value::Object(mut line)) = line.parse() else {
        return None;
    };
    line.retain(|name, _| FIELDS.contains(&name.as_str()));
    let version = line.get("schema").and_then(Value::as_u64);
    (version == Some(1) && line.values().all(is_plain)).then(|| line.into())
}

fn is_plain(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
        Value::String(word) => {
            let mut bytes = word.bytes();
            word.len() <= 64 && bytes.all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b))
        }
        Value::Array(words) => words.iter().all(is_plain),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_with_other_text_is_no_record() {
        let line = r#"{"schema":1,"rule":"secret_value","more":"a b"}"#;
        let kept = checked(line).unwrap();
        assert_eq!(kept.to_string(), r#"{"schema":1,"rule":"secret_value"}"#);
        for line in [
            r#"{"schema":1,"rule":"a b"}"#,
            r#"{"schema":1,"added":["a b"]}"#,
            r#"{"schema":2}"#,
            "{}",
            "a",
        ] {
            assert_eq!(checked(line), None, "{line}");
        }
    }
}
