//! The commands that look for secrets in a repository or in files. The hook of
//! git and the GitHub Action run them.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;

use guard::secrets::{Scanner, Secret};
use guard::{Memory, in_changes, in_files, in_index};

use crate::hook::scanner;
use crate::settings::{self, Settings};
use crate::state::{Outcome, Record, State};

/// The status of a check that found a secret.
const FOUND: u8 = 1;
/// The status of a check that did not finish.
const UNFINISHED: u8 = 3;

/// `scan-staged`, `scan-working-tree` and `scan-path PATH...`
pub fn run(command: &'static str, paths: &[&Path]) -> Option<ExitCode> {
    let paths = match paths {
        [first, paths @ ..] if first.as_os_str() == "--" => paths,
        paths => paths,
    };
    if paths.is_empty() == (command == "scan-path") {
        return None;
    }
    let start = SystemTime::now();
    let variable = |name| std::env::var_os(name).unwrap_or_default();
    let home = variable("HOME");
    let settings = Settings::of_command(Path::new(&home));
    let logs = !settings
        .as_ref()
        .is_ok_and(|s| s.is_off(settings::LOG_MODE));
    let found = settings.and_then(|settings| {
        let scanner = scanner(Path::new(&home), &settings, true)?;
        match command {
            "scan-path" => {
                let config = settings.path(settings::GITLEAKS_CONFIG);
                in_paths(&scanner, paths, config)
            }
            command => in_repository(&scanner, command, variable("PATH")),
        }
    });
    let (outcome, rule, code) = match found {
        Ok(found) if found.is_empty() => (Outcome::Pass, None, 0),
        Ok(found) => {
            let entries: Vec<String> = found.iter().map(Secret::to_string).collect();
            eprintln!(
                "agent-guard: secret values found, as file:rule:line\n  {}\n\
                 agent-guard: take them out. A line of .gitleaksignore with the entry lets a \
                 harmless one pass.",
                entries.join("\n  ")
            );
            (Outcome::Blocked, Some("secret_value"), FOUND)
        }
        Err(why) => {
            eprintln!("agent-guard: the check did not finish: {why}");
            (Outcome::Blocked, Some("check_failed"), UNFINISHED)
        }
    };
    if logs {
        // The log is no part of the check.
        _ = State::of_user().record(&Record {
            host: "cli",
            command,
            outcome,
            rule,
            added: &[],
            only_variables: false,
            exit_code: code,
            start,
        });
    }
    Some(code.into())
}

fn in_repository(
    scanner: &Scanner,
    command: &str,
    programs: OsString,
) -> Result<Vec<Secret>, String> {
    let here = std::env::current_dir().map_err(|e| e.to_string())?;
    let programs = programs.into_vec();
    let found = match command {
        "scan-staged" => in_index(&here, &programs, scanner),
        _ => in_changes(&here, &programs, scanner, &Memory::default(), &[]),
    };
    found?.ok_or_else(|| format!("{} is in no Git repository", here.display()))
}

fn in_paths(
    scanner: &Scanner,
    paths: &[&Path],
    config: Option<&Path>,
) -> Result<Vec<Secret>, String> {
    let mut found = Vec::new();
    for path in paths {
        if !path.exists() {
            return Err(format!("there is no {}", path.display()));
        }
        let searched = in_files(scanner, path, config).map_err(|e| e.to_string())?;
        for skipped in searched.skipped {
            eprintln!("agent-guard: not looked through: {skipped}");
        }
        found.extend(searched.secrets);
    }
    Ok(found)
}
