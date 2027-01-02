//! Runs what a host and a user start, with programs that end in every way.

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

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

const PLUGIN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../plugins/agent-guard");

/// A plugin folder whose program is this shell script, or is missing.
fn plugin(name: &str, program: Option<&str>) -> common::Folder {
    let folder = common::Folder::new(name);
    for file in ["bin/agent-guard", "hooks/launch.sh", "hooks/run"] {
        let place = folder.path().join(file);
        fs::create_dir_all(place.parent().unwrap()).unwrap();
        common::copy_program(&Path::new(PLUGIN).join(file), &place);
    }
    if let Some(program) = program {
        let system = Command::new("uname").arg("-sm").output().unwrap().stdout;
        let system = String::from_utf8(system).unwrap();
        let place = folder.path().join("libexec").join(system.trim_end());
        fs::create_dir_all(&place).unwrap();
        let text = format!("#!/bin/sh\n{program}\n");
        common::write_program(&place.join("agent-guard"), &text);
    }
    folder
}

fn run(plugin: &common::Folder, host: &str, event: &str) -> Output {
    let run = plugin.path().join("hooks/run");
    answer(Command::new("sh").arg(run).args([host, event]))
}

fn answer(command: &mut Command) -> Output {
    answer_to("the input", command)
}

fn answer_to(input: &str, command: &mut Command) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A program that ends early leaves the input unread.
    _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

#[test]
fn an_answer_of_the_program_goes_to_the_host_as_it_is() {
    // Only the program knows the status that means a pass.
    for (ends, code) in [(10, 0), (2, 2)] {
        let script = format!("echo \"$@: $(cat)\"; echo note >&2; exit {ends}");
        let plugin = plugin(&format!("answer-{code}"), Some(&script));
        let output = run(&plugin, "codex", "hook-stop");
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(output.stdout, b"hook codex hook-stop 10: the input\n");
        assert_eq!(output.stderr, b"note\n");
    }
}

#[test]
fn each_hook_of_a_host_starts_the_program_of_its_plugin() {
    for (host, manifest, variable) in [
        ("claude", "hooks/hooks.json", "CLAUDE_PLUGIN_ROOT"),
        ("codex", "hooks.json", "PLUGIN_ROOT"),
    ] {
        let echo = "echo \"$@: $(cat)\"; exit 10";
        let versions = plugin(&format!("versions-{host}"), Some(echo));
        symlink(".", versions.path().join("current")).unwrap();
        let empty = common::Folder::new(&format!("empty-{host}"));
        let manifest = fs::read(Path::new(PLUGIN).join(manifest)).unwrap();
        let manifest: Value = serde_json::from_slice(&manifest).unwrap();
        let mut events = 0;
        for groups in manifest["hooks"].as_object().unwrap().values() {
            events += 1;
            let command = groups[0]["hooks"][0]["command"].as_str().unwrap();
            let start_in = |shell: &str, root: &Path| {
                answer(
                    Command::new(shell)
                        .args(["-c", command])
                        .env(variable, root),
                )
            };
            let start = |root: &Path| start_in("sh", root);
            // An update removed the folder of the version that the session knows.
            let removed = versions.path().join("1.0.0");
            let mut outputs = vec![start(versions.path()), start(&removed)];
            // A host may start its hooks with the shell of the user.
            let shells = ["/bin/bash", "/bin/dash", "/bin/zsh"];
            let shells = shells.iter().filter(|shell| Path::new(shell).exists());
            outputs.extend(shells.map(|shell| start_in(shell, versions.path())));
            for output in outputs {
                let said = String::from_utf8(output.stdout).unwrap();
                let event = said.strip_prefix(&format!("hook {host} ")).expect(&said);
                let event = event.strip_suffix(" 10: the input\n").expect(&said);
                assert!(EVENTS.contains(&event) && command.contains(event), "{said}");
            }
            let output = start(&empty.path().join("1.0.0"));
            let blocks = ["hook-pre-tool ", "hook-post-tool ", "hook-user-prompt "];
            let blocks = blocks.iter().any(|event| command.contains(event));
            let code = if blocks { 2 } else { 0 };
            assert_eq!(output.status.code(), Some(code), "{command}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("nothing was checked"));
        }
        assert_eq!(events, if host == "claude" { 6 } else { 5 });
    }
}

#[test]
fn a_uname_of_a_project_does_not_choose_the_program() {
    let plugin = plugin("uname", Some("cat; exit 10"));
    // The command asks whether the program is whole, without an input.
    let tools = common::Folder::new("uname-tools");
    let fake = "#!/bin/sh\necho ../../elsewhere\n";
    common::write_program(&tools.path().join("uname"), fake);
    let path = std::env::var("PATH").unwrap();
    let path = format!("{}:{path}", tools.path().display());
    let run = plugin.path().join("hooks/run");
    let shells = ["/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh"];
    for shell in shells.iter().filter(|shell| Path::new(shell).exists()) {
        let mut hook = Command::new(shell);
        hook.arg(&run).args(["claude", "hook-pre-tool"]);
        let output = answer(hook.env("PATH", &path));
        assert_eq!(output.stdout, b"the input", "{shell}: {output:?}");
    }
    let command = plugin.path().join("bin/agent-guard");
    let output = answer(Command::new(command).env("PATH", &path));
    assert_eq!(output.stdout, b"the input");
}

#[test]
fn a_session_of_an_older_release_starts_the_program() {
    let plugin = plugin("older-session", Some("echo \"$@\""));
    let launcher = plugin.path().join("hooks/launch.sh");
    let args = ["claude", "hook-pre-tool", "/x/3.23.0"];
    let output = answer(Command::new("sh").arg(launcher).args(args));
    assert_eq!(output.stdout, b"hook claude hook-pre-tool 10\n");
}

#[test]
fn the_command_starts_the_program_through_links() {
    let program = "[ \"$1\" = is-whole ] && exit 10\nprintf '%s|' \"$@\"; exit 7";
    let with = plugin("command", Some(program));
    let folder = common::Folder::new("command-links");
    let [first, second] = ["first", "second"].map(|name| folder.path().join(name));
    symlink(with.path().join("bin/agent-guard"), &first).unwrap();
    symlink("first", &second).unwrap();
    let output = answer(Command::new(&second).args(["exec", "a b", ""]));
    assert_eq!(output.stdout, b"exec|a b||");
    assert_eq!(output.status.code(), Some(7));

    let without = plugin("command-missing", None);
    let output = answer(Command::new(without.path().join("bin/agent-guard")).arg("check"));
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("there is no program for"));
}

#[test]
fn a_damaged_program_never_looks_like_a_clean_check() {
    let plugin = plugin("command-damaged", Some(""));
    let libexec = fs::read_dir(plugin.path().join("libexec")).unwrap();
    let program = libexec.last().unwrap().unwrap().path().join("agent-guard");
    let command = plugin.path().join("bin/agent-guard");
    for text in [
        "",
        "# a comment\n",
        "exit 0\n",
        "#!/bin/sh\nexit 0\n",
        "\0\0",
    ] {
        common::write_program(&program, text);
        let shells = ["/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh"];
        for shell in shells.iter().filter(|shell| Path::new(shell).exists()) {
            for words in [
                "scan-staged",
                "scan-path .",
                "check",
                "exec true",
                "version",
            ] {
                let mut start = Command::new(shell);
                let output = answer(start.arg(&command).args(words.split(' ')));
                assert_eq!(output.status.code(), Some(2), "{shell} {words}: {text:?}");
                let said = String::from_utf8_lossy(&output.stderr);
                assert!(
                    said.contains("is damaged, so nothing was checked"),
                    "{said}"
                );
            }
        }
    }
}

#[test]
fn a_withheld_output_has_the_form_of_its_tool() {
    for (name, program) in [
        ("no-program", None),
        ("empty-program", Some("")),
        ("dead-program", Some("kill -9 $$")),
    ] {
        let plugin = plugin(name, program);
        for (tool, form) in [
            ("Bash", "/stdout"),
            ("Read", "/file/content"),
            ("Write", "/content"),
            ("Edit", "/newString"),
            ("Grep", "/content"),
            ("Glob", "/filenames/0"),
            ("mcp__docs__read", "/0/text"),
        ] {
            let input = serde_json::json!({
                "tool_name": tool, "tool_response": "\"tool_name\":\"Bash\"\n",
            });
            let run = plugin.path().join("hooks/run");
            let mut command = Command::new("sh");
            command.arg(run).args(["claude", "hook-post-tool"]);
            let output = answer_to(&input.to_string(), &mut command);
            let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
            let result = &answer["hookSpecificOutput"]["updatedToolOutput"];
            assert_eq!(result.pointer(form).unwrap(), "[REDACTED]", "{tool}");
        }
    }
}

#[test]
fn the_answer_of_a_dead_program_does_not_depend_on_the_input() {
    // A shell may add the number of the process that died.
    let said = |output: &Output| {
        let errors = String::from_utf8_lossy(&output.stderr);
        let why = errors.lines().last().unwrap_or_default().to_string();
        (output.status.code(), output.stdout.clone(), why)
    };
    let large = "x".repeat(300_000);
    for (name, program) in [("large-none", None), ("large-dead", Some("kill -9 $$"))] {
        let plugin = plugin(name, program);
        let shells = ["/bin/sh", "/bin/dash", "/bin/bash", "/bin/zsh"];
        for shell in shells.iter().filter(|shell| Path::new(shell).exists()) {
            for (host, event) in ["claude", "codex"]
                .iter()
                .flat_map(|host| EVENTS.map(|event| (*host, event)))
            {
                let row = format!("{name} {shell} {host} {event}");
                let start = || {
                    let mut command = Command::new(shell);
                    command
                        .arg(plugin.path().join("hooks/run"))
                        .args([host, event])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    command
                };
                let expected = said(&answer(&mut start()));
                assert!(expected.2.contains("the check did not finish"), "{row}");

                // The host can write all of it.
                let mut child = start().spawn().unwrap();
                let written = child.stdin.take().unwrap().write_all(large.as_bytes());
                let output = child.wait_with_output().unwrap();
                assert!(written.is_ok(), "{row}: {written:?}");
                assert_eq!(said(&output), expected, "{row}");

                // Only the form of a withheld output needs the whole input.
                if (host, event) == ("claude", "hook-post-tool") {
                    continue;
                }
                let mut child = start().spawn().unwrap();
                let input = child.stdin.take();
                let begin = Instant::now();
                let ended = loop {
                    let ended = child.try_wait().unwrap();
                    if ended.is_some() || begin.elapsed() > Duration::from_secs(20) {
                        break ended;
                    }
                    sleep(Duration::from_millis(5));
                };
                assert!(ended.is_some(), "{row}: waits for the end of the input");
                // Nothing that is left keeps the output open.
                let output = child.wait_with_output().unwrap();
                assert_eq!(said(&output), expected, "{row}");
                drop(input);
            }
        }
    }
}

#[test]
fn a_check_that_did_not_finish_never_looks_clean() {
    let programs = [
        ("missing", None, "there is no program for"),
        ("damaged", Some(""), "is damaged"),
        ("other-text", Some("true"), "is damaged"),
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
