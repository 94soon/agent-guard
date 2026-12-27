//! Runs `hooks/run`, which each host starts, with programs that end in every way.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

#[path = "../src/tests.rs"]
mod common;

const EVENTS: [&str; 6] = [
    "hook-pre-tool",
    "hook-post-tool",
    "hook-post-tool-failure",
    "hook-stop",
    "hook-session-start",
    "hook-user-prompt",
];

/// A plugin folder whose program is this shell script, or is missing.
fn plugin(name: &str, program: Option<&str>) -> common::Folder {
    let folder = common::Folder::new(name);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/agent-guard/hooks/run");
    fs::create_dir(folder.path().join("hooks")).unwrap();
    fs::copy(source, folder.path().join("hooks/run")).unwrap();
    if let Some(program) = program {
        let system = Command::new("uname").arg("-sm").output().unwrap().stdout;
        let system = String::from_utf8(system).unwrap();
        let place = folder.path().join("libexec").join(system.trim_end());
        fs::create_dir_all(&place).unwrap();
        let place = place.join("agent-guard");
        fs::write(&place, format!("#!/bin/sh\n{program}\n")).unwrap();
        fs::set_permissions(&place, fs::Permissions::from_mode(0o755)).unwrap();
    }
    folder
}

fn run(plugin: &common::Folder, host: &str, event: &str) -> Output {
    let mut child = Command::new("sh")
        .arg(plugin.path().join("hooks/run"))
        .args([host, event])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A program that ends early leaves the input unread.
    _ = child.stdin.take().unwrap().write_all(b"the input");
    child.wait_with_output().unwrap()
}

#[test]
fn an_answer_of_the_program_goes_to_the_host_as_it_is() {
    for code in [0, 2] {
        let script = format!("echo \"$@: $(cat)\"; echo note >&2; exit {code}");
        let plugin = plugin(&format!("answer-{code}"), Some(&script));
        let output = run(&plugin, "codex", "hook-stop");
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(output.stdout, b"hook codex hook-stop: the input\n");
        assert_eq!(output.stderr, b"note\n");
    }
}

#[test]
fn a_check_that_did_not_finish_never_looks_clean() {
    let programs = [
        ("missing", None, "there is no program for"),
        ("killed", Some("kill -9 $$"), "ended with status 137"),
        (
            "failed",
            Some("cat >/dev/null; exit 1"),
            "ended with status 1",
        ),
    ];
    for (name, program, why) in programs {
        let plugin = plugin(name, program);
        for host in ["claude", "codex"] {
            for event in EVENTS {
                let output = run(&plugin, host, event);
                let row = format!("{name} {host} {event}: {output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains(why),
                    "{row}"
                );
                let goes_on = ["hook-post-tool-failure", "hook-stop", "hook-session-start"];
                let code = if goes_on.contains(&event) { 0 } else { 2 };
                assert_eq!(output.status.code(), Some(code), "{row}");
                if ["hook-pre-tool", "hook-user-prompt"].contains(&event) {
                    assert!(output.stdout.is_empty(), "{row}");
                    continue;
                }
                let answer: Value = serde_json::from_slice(&output.stdout).expect(&row);
                let said = match (host, event) {
                    (_, "hook-stop" | "hook-session-start") => &answer["systemMessage"],
                    (_, "hook-post-tool-failure") | ("claude", _) => {
                        &answer["hookSpecificOutput"]["additionalContext"]
                    }
                    _ => &answer["reason"],
                };
                assert!(said.as_str().unwrap().contains(why), "{row}");
                if event == "hook-post-tool" {
                    let result = &answer["hookSpecificOutput"]["updatedToolOutput"]["stdout"];
                    let withheld = result == "[REDACTED]" || answer["decision"] == "block";
                    assert!(withheld, "{row}");
                }
            }
        }
    }
}
