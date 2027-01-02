//! Counts how many commands of a list block, for each choice of the settings.
//!
//! Each line of the list is a JSON object with a `command` and, if known, the
//! `cwd` it ran in. No command is run. The answer holds counts and line
//! numbers, never a command.
//!
//! ```sh
//! cargo run --release -p guard --example count -- commands.jsonl
//! ```

use std::collections::BTreeMap;
use std::error::Error;
use std::os::unix::ffi::OsStringExt;
use std::{env, fs};

use guard::{Guard, Host, World};
use serde_json::Value;

const CHOICES: [(&str, bool, bool); 4] = [
    ("both off", false, false),
    ("names in any case", true, false),
    ("reads that name no file", false, true),
    ("both, as it is", true, true),
];

fn main() -> Result<(), Box<dyn Error>> {
    let file = env::args_os().nth(1).ok_or("usage: count COMMANDS.jsonl")?;
    let text = fs::read_to_string(file)?;
    let commands = text
        .lines()
        .enumerate()
        .map(|(at, line)| {
            let line: Value =
                serde_json::from_str(line).map_err(|why| format!("line {}: {why}", at + 1))?;
            let command = line["command"].as_str();
            let command = command.ok_or_else(|| format!("line {}: no command", at + 1))?;
            Ok((
                command.to_owned(),
                line["cwd"].as_str().unwrap_or("/").to_owned(),
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let in_braces = commands.iter().filter(|(text, _)| text.contains("{}"));
    println!("commands: {}", commands.len());
    println!("commands with {{}}: {}", in_braces.count());

    let home = env::var_os("HOME").unwrap_or_default().into_vec();
    let path = env::var_os("PATH").unwrap_or_default().into_vec();
    let mut first = Vec::new();
    for (name, in_any_case, also_unnamed) in CHOICES {
        let mut guard = Guard::new(Host::Claude);
        guard.lists.in_any_case = in_any_case;
        guard.lists.also_unnamed = also_unnamed;
        let mut reasons = BTreeMap::new();
        let mut braces = Vec::new();
        let mut blocks = Vec::new();
        let mut changed = 0;
        for (at, (command, cwd)) in commands.iter().enumerate() {
            let world = World {
                home: &home,
                cwd: cwd.as_bytes(),
                path: &path,
                variable: &|_| None,
            };
            let verdict = guard.check_command(command, &world);
            changed += usize::from(matches!(verdict, Ok(Some(_))));
            if let Err(block) = &verdict {
                *reasons.entry(block.reason.code()).or_insert(0) += 1;
                if command.contains("{}") {
                    braces.push(at + 1);
                }
            }
            blocks.push(verdict.is_err());
        }
        println!("\n{name}");
        println!("  blocked: {}", blocks.iter().filter(|b| **b).count());
        for (reason, count) in reasons {
            println!("    {reason}: {count}");
        }
        println!("  searches run without the protected files: {changed}");
        println!("  blocked with {{}}: {} {braces:?}", braces.len());
        if first.is_empty() {
            first = blocks;
        } else {
            let both = first.iter().zip(&blocks).enumerate();
            let more = both.filter(|(_, (before, now))| !**before && **now);
            let more: Vec<usize> = more.map(|(at, _)| at + 1).collect();
            println!("  blocked by this alone: {} {more:?}", more.len());
        }
    }
    Ok(())
}
