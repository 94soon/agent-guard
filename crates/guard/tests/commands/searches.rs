//! The searches that `tests/verdict/answers_test.py` runs on GitHub's runners,
//! as the guard writes them.

use serde_json::{Value, json};

use super::*;

/// The files that `answers.py` makes for each command, where a search of the
/// table looks.
const FILES: [&str; 14] = [
    "w/.env",
    "w/.env.local",
    "w/state.env",
    "w/tls.key",
    "w/g/.env",
    "w/README.md",
    "w/list.txt",
    "w/names.txt",
    "w/notes.txt",
    "w/src/a.ts",
    "w/sub/.env.example",
    "w/g/src/a.ts",
    "h/logs/tls.key",
    "h/logs/app.log",
];

#[test]
fn the_stored_searches_are_the_ones_that_the_guard_writes() {
    let place = Place::new("searches");
    for file in FILES {
        place.0.write(file);
    }
    let rows = include_str!("../../../../tests/verdict/searches.jsonl");
    let mut others = Vec::new();
    for row in rows.lines() {
        let row: Value = row.parse().unwrap();
        let command = row["command"].as_str().unwrap();
        let answer = place.ask(&Guard::new(Host::Claude), command, "");
        let runs_as = match &answer {
            Ok(Some(change)) => &change.text,
            Ok(None) => "passes as it is",
            Err(block) => block.reason.code(),
        };
        if row["runs_as"] != runs_as {
            others.push(json!({"command": command, "runs_as": runs_as}).to_string());
        }
    }
    assert!(others.is_empty(), "\n{}", others.join("\n"));
}
