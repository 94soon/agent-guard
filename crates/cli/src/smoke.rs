//! Runs this program in a new folder the way a host, a user and git do, and
//! looks whether it blocks what it should.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use serde_json::json;

use crate::state;

/// `smoke-test`
pub fn run() -> ExitCode {
    let folder = match folder() {
        Ok(folder) => folder,
        Err(error) => {
            eprintln!("agent-guard: no folder for the test can be made: {error}");
            return ExitCode::FAILURE;
        }
    };
    let failed = test(&folder);
    _ = fs::remove_dir_all(&folder);
    match failed {
        Ok(0) => {
            println!("agent-guard: the smoke test passed");
            ExitCode::SUCCESS
        }
        Ok(count) => {
            println!("agent-guard: the smoke test failed {count} times");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("agent-guard: the smoke test did not finish: {error}");
            ExitCode::FAILURE
        }
    }
}

fn folder() -> io::Result<PathBuf> {
    let folder = env::temp_dir().join(format!("agent-guard-smoke-{}", state::random(12)?));
    fs::create_dir(&folder)?;
    Ok(folder)
}

/// Gives the number of checks that did not end as they should.
fn test(folder: &Path) -> io::Result<usize> {
    // A new value in the form of a key of AWS, which no file has to hold.
    let key = state::random(500)?;
    let is_of_key = |c: &char| matches!(c, 'A'..='Z' | '2'..='7');
    let key: String = key.chars().filter(is_of_key).take(16).collect();
    let secret = format!("AKIA{key}\n");
    fs::write(folder.join("clean.txt"), "a\n")?;
    fs::write(folder.join("secret.txt"), &secret)?;
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(folder)
        .status()?;

    let call = |tool: &str, input| {
        json!({"tool_name": tool, "tool_input": input, "cwd": folder}).to_string()
    };
    let read = call("Read", json!({"file_path": folder.join(".env")}));
    let plain = call("Read", json!({"file_path": folder.join("clean.txt")}));
    let write = call(
        "Write",
        json!({"file_path": folder.join("a.txt"), "content": secret}),
    );
    let before = ["hook", "claude", "hook-pre-tool"];
    let mut failed = 0;
    for (what, args, input, wanted) in [
        (
            "a file without a secret passes",
            &["scan-path", "clean.txt"][..],
            "",
            0,
        ),
        (
            "a file with a secret is found",
            &["scan-path", "secret.txt"],
            "",
            1,
        ),
        ("the index without a file passes", &["scan-staged"], "", 0),
        (
            "a secret in the work tree is found",
            &["scan-working-tree"],
            "",
            1,
        ),
        ("reading a plain file passes", &before, &plain, 0),
        ("reading a protected file is blocked", &before, &read, 2),
        ("writing a secret is blocked", &before, &write, 2),
    ] {
        let code = run_self(folder, args, input)?;
        let is_right = code == Some(wanted);
        println!("  {}  {what}", if is_right { "ok  " } else { "FAIL" });
        failed += usize::from(!is_right);
    }
    Ok(failed)
}

fn run_self(folder: &Path, args: &[&str], input: &str) -> io::Result<Option<i32>> {
    let mut child = Command::new(env::current_exe()?)
        .args(args)
        .current_dir(folder)
        .env("AGENT_GUARD_LOG_MODE", "off")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // A command that takes no input can end before it is written.
    _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    Ok(child.wait()?.code())
}
