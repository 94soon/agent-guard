//! Reads the golden tables of tests/fixtures/bash-fn: what each shell function
//! the core ports gave for each input under each locale, made by
//! tests/bash-fn-golden.sh from the shell code. The unit test of a Rust port
//! compares its result with every `Case` of `cases("<shell function name>")`.
//! Nothing outside the tests uses it, and the ports of the Bash check read it
//! from their first function on.
#![allow(dead_code)]

use serde_json::Value;
use std::path::PathBuf;

pub const LOCALES: [&str; 4] = ["unset", "C", "en_US.UTF-8", "ko_KR.UTF-8"];

/// What one call gave: its exit status, output and the globals it left.
#[derive(Debug, PartialEq)]
pub struct Outcome {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub globals: Vec<(String, Vec<u8>)>,
}

/// One input (with the mode argument of the function that takes one), and the
/// outcome in each of `LOCALES`, in that order.
pub struct Case {
    pub input: String,
    pub mode: String,
    pub outcomes: Vec<(&'static str, Outcome)>,
}

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bash-fn")
}

/// A text field of a result, or the bytes of its `_hex` form.
fn bytes(object: &Value, name: &str) -> Vec<u8> {
    if let Some(text) = object[name].as_str() {
        return text.as_bytes().to_vec();
    }
    let hex = object[format!("{name}_hex")].as_str().unwrap_or("");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

fn outcome(object: &Value) -> Outcome {
    let globals = object["globals"].as_object().map_or(Vec::new(), |map| {
        map.keys()
            .map(|key| {
                let name = key.trim_end_matches("_hex");
                (name.to_owned(), bytes(&object["globals"], name))
            })
            .collect()
    });
    Outcome {
        status: object["status"].as_i64().expect("status") as i32,
        stdout: bytes(object, "stdout"),
        stderr: bytes(object, "stderr"),
        globals,
    }
}

fn case(line: &str) -> Case {
    let row: Value = serde_json::from_str(line).expect("a table line is JSON");
    let outcomes = LOCALES
        .iter()
        .map(|&locale| {
            let one = if row["out"].is_object() {
                &row["out"]
            } else {
                &row["by_locale"][locale]
            };
            (locale, outcome(one))
        })
        .collect();
    Case {
        input: row["input"].as_str().expect("input").to_owned(),
        mode: row["mode"].as_str().unwrap_or("").to_owned(),
        outcomes,
    }
}

pub fn cases(function: &str) -> Vec<Case> {
    let path = directory().join(format!("{function}.jsonl"));
    let table =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    table.lines().map(case).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_reads_and_gives_each_locale_an_outcome() {
        let mut tables = 0;
        for entry in std::fs::read_dir(directory()).expect("the tables directory") {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|e| e == "jsonl") {
                let cases = cases(path.file_stem().unwrap().to_str().unwrap());
                // A step function's table holds only the inputs it reads.
                assert!(cases.len() > 20, "{} has too few cases", path.display());
                assert!(cases.iter().all(|c| c.outcomes.len() == LOCALES.len()));
                tables += 1;
            }
        }
        assert!(tables > 0);
    }

    #[test]
    fn a_line_with_one_result_gives_it_to_every_locale_and_one_without_gives_each_its_own() {
        let same = case(r#"{"input":"ls","mode":"gate","out":{"status":0,"stdout":"x"}}"#);
        assert_eq!((same.input.as_str(), same.mode.as_str()), ("ls", "gate"));
        assert!(same.outcomes.iter().all(|(_, o)| o.stdout == b"x"));
        let by_locale = case(
            r#"{"input":"ls","by_locale":{"unset":{"status":0,"stdout":"a"},"C":{"status":1,"stdout":"b"},
            "en_US.UTF-8":{"status":0,"stdout":"c","globals":{"pc_text":"g"}},"ko_KR.UTF-8":{"status":0,"stdout":"d"}}}"#
                .replace('\n', "")
                .as_str(),
        );
        let got: Vec<_> = by_locale
            .outcomes
            .iter()
            .map(|(l, o)| (*l, o.status, o.stdout.clone()))
            .collect();
        assert_eq!(got[1], ("C", 1, b"b".to_vec()));
        assert_eq!(
            by_locale.outcomes[2].1.globals,
            vec![("pc_text".to_owned(), b"g".to_vec())]
        );
    }

    #[test]
    fn a_result_keeps_the_bytes_of_the_text_it_was_written_from() {
        let row: Value =
            serde_json::from_str(r#"{"stdout":"a\nb","stderr_hex":"ff00","status":3}"#).unwrap();
        let got = outcome(&row);
        assert_eq!(
            (got.status, got.stdout, got.stderr),
            (3, b"a\nb".to_vec(), vec![0xff, 0])
        );
    }
}
