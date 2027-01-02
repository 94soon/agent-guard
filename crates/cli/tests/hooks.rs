//! Runs the program the way each host does: one JSON object on the standard
//! input, and an answer in the output and the exit status.

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use secret_filter_fake::{fake, seed};
use serde_json::{Value, json};

#[path = "../src/tests.rs"]
mod common;

/// A home folder with a repository in it.
struct Session {
    folder: common::Folder,
    host: &'static str,
}

struct Answer {
    code: i32,
    stdout: Value,
    stderr: String,
}

impl Answer {
    fn output(&self, name: &str) -> &Value {
        &self.stdout["hookSpecificOutput"][name]
    }
}

impl Session {
    fn new(name: &str, host: &'static str) -> Self {
        let session = Session {
            folder: common::Folder::new(&format!("{name}-{host}")),
            host,
        };
        fs::create_dir(session.repository()).unwrap();
        session.git(&["init", "-q"]);
        session
    }

    fn repository(&self) -> PathBuf {
        self.folder.path().join("work")
    }

    fn git(&self, args: &[&str]) {
        let mut git = self.command("git");
        assert!(git.args(args).status().unwrap().success(), "{args:?}");
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("HOME", self.folder.path())
            .env("PATH", "/usr/bin:/bin")
            .env("AI_AGENT", "claude-code_2-1-300_harness")
            .current_dir(self.repository());
        command
    }

    fn set(&self, line: &str) {
        let folder = self.folder.path().join(".config/agent-guard");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("settings"), line).unwrap();
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.repository().join(name), text).unwrap();
    }

    fn hook(&self, event: &str, input: Value) -> Answer {
        self.send(event, &input.to_string(), &[])
    }

    fn send(&self, event: &str, input: &str, variables: &[(&str, &str)]) -> Answer {
        let mut child = self
            .command(env!("CARGO_BIN_EXE_agent-guard"))
            .args(["hook", self.host, event])
            .envs(variables.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // A program that answers without the input closes it.
        _ = stdin.write_all(input.as_bytes());
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        Answer {
            code: output.status.code().unwrap(),
            stdout: match stdout.as_str() {
                "" => Value::Null,
                text => text.parse().unwrap(),
            },
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }
}

fn bash(command: &str) -> Value {
    json!({"tool_name": "Bash", "tool_use_id": "t1", "tool_input": {"command": command}})
}

fn token() -> String {
    fake("github-pat", seed()).value().to_owned()
}

const HOSTS: [&str; 2] = ["claude", "codex"];

#[test]
fn a_call_blocks_in_the_form_of_the_host() {
    for host in HOSTS {
        let session = Session::new("pre", host);
        let passed = session.hook("hook-pre-tool", bash("ls"));
        assert_eq!((passed.code, passed.stdout), (0, Value::Null));

        let blocked = session.hook("hook-pre-tool", bash("cat .env"));
        let first = "agent-guard: blocked; reason=protected_file; retry=";
        assert_eq!(blocked.code, 2);
        assert!(blocked.stderr.starts_with(first), "{}", blocked.stderr);
        match host {
            "claude" => {
                assert_eq!(blocked.output("permissionDecision"), "deny");
                let reason = blocked.output("permissionDecisionReason");
                assert_eq!(reason.as_str().unwrap(), blocked.stderr.trim_end());
            }
            _ => assert_eq!(blocked.stdout, Value::Null),
        }
    }
}

#[test]
fn an_input_that_cannot_be_read_blocks_a_call_and_a_prompt() {
    for host in HOSTS {
        let session = Session::new("broken", host);
        for event in ["hook-pre-tool", "hook-user-prompt"] {
            let answer = session.send(event, "{", &[]);
            assert_eq!(answer.code, 2, "{event}");
            assert!(answer.stderr.contains("reason=check_failed"), "{event}");
        }
        let answer = session.send("hook-of-a-later-version", "{", &[]);
        assert_eq!((answer.code, answer.stdout), (0, Value::Null));
    }
}

#[test]
fn a_changed_search_must_run_as_it_was_changed() {
    for host in HOSTS {
        let session = Session::new("search", host);
        session.write(".env", "A=1\n");
        let ran = |command: &str| {
            let mut input = bash(command);
            input["tool_response"] = json!({"stdout": "a line"});
            session.hook("hook-post-tool", input)
        };
        let search = || {
            let answer = session.hook("hook-pre-tool", bash("rg x"));
            assert_eq!(answer.code, 0, "{}", answer.stderr);
            let command = &answer.output("updatedInput")["command"];
            command.as_str().unwrap().to_owned()
        };
        let command = search();
        assert_ne!(command, "rg x");
        assert_eq!(ran(&command).code, 0);

        search();
        let withheld = ran("rg x");
        assert_eq!(withheld.code, 2);
        assert!(!withheld.stdout.to_string().contains("a line"));
        // The note is gone, and a search of nobody is not looked at.
        assert_eq!(ran("rg x").code, 0);
    }
}

#[test]
fn a_search_that_cannot_be_checked_afterwards_does_not_run() {
    for host in HOSTS {
        let session = Session::new("no-note", host);
        session.write(".env", "A=1\n");
        let state = session.folder.path().join(".local/state/agent-guard");
        fs::create_dir_all(&state).unwrap();
        fs::write(state.join("notes"), "").unwrap();
        let answer = session.hook("hook-pre-tool", bash("rg x"));
        assert_eq!(answer.code, 2);
        assert!(
            answer.stderr.contains("reason=check_failed"),
            "{}",
            answer.stderr
        );
    }
}

#[test]
fn a_text_for_another_agent_is_checked_before_and_after_the_call() {
    let token = token();
    // The names and the fields of Codex 0.180.0.
    for (host, tool, input) in [
        (
            "claude",
            "Agent",
            json!({"description": "look", "prompt": "TEXT"}),
        ),
        (
            "claude",
            "Task",
            json!({"description": "look", "prompt": "TEXT"}),
        ),
        (
            "codex",
            "spawn_agent",
            json!({"message": "TEXT", "agent_type": "worker"}),
        ),
        (
            "codex",
            "spawn_agent",
            json!({"items": [{"type": "text", "text": "TEXT"}]}),
        ),
        (
            "codex",
            "collaborationspawn_agent",
            json!({"task_name": "look", "message": "TEXT", "fork_turns": "none"}),
        ),
        (
            "codex",
            "multi_agent_v1send_input",
            json!({"target": "a1", "message": "TEXT", "interrupt": false}),
        ),
        (
            "codex",
            "collaborationsend_message",
            json!({"target": "look", "message": "TEXT"}),
        ),
        (
            "codex",
            "collaborationfollowup_task",
            json!({"target": "look", "message": "TEXT"}),
        ),
    ] {
        let session = Session::new("for-an-agent", host);
        let call = |text: &str| {
            let input = input.to_string().replace("TEXT", text);
            let input: Value = input.parse().unwrap();
            json!({"tool_name": tool, "tool_use_id": "t1", "tool_input": input})
        };
        let passed = session.hook("hook-pre-tool", call("read src/a.ts and .env.example"));
        assert_eq!((passed.code, passed.stdout), (0, Value::Null), "{tool}");
        let blocked = session.hook("hook-pre-tool", call(&format!("use {token}")));
        assert_eq!(blocked.code, 2, "{tool}, seed {}", seed());
        let reason = "reason=secret_value";
        assert!(blocked.stderr.contains(reason), "{tool} {}", blocked.stderr);

        let mut done = call("look");
        done["tool_response"] = json!({"agent_id": "a1", "nickname": token});
        let masked = session.hook("hook-post-tool", done);
        let said = masked.stdout.to_string();
        assert!(said.contains("[REDACTED]"), "{tool}, seed {}", seed());
        assert!(!said.contains(&token), "{tool}, seed {}", seed());
    }
}

#[test]
fn an_output_is_masked_in_the_form_of_the_host() {
    let token = token();
    for host in HOSTS {
        let session = Session::new("post", host);
        let mut input = bash("cat notes");
        input["tool_response"] = json!({"stdout": format!("a {token}\n"), "stderr": ""});
        let masked = session.hook("hook-post-tool", input.clone());
        assert_eq!(masked.code, 0, "seed {}: {}", seed(), masked.stderr);
        assert!(!masked.stdout.to_string().contains(&token));
        match host {
            "claude" => {
                let expected = json!({"stdout": "a [REDACTED]\n", "stderr": ""});
                assert_eq!(*masked.output("updatedToolOutput"), expected);
            }
            _ => {
                assert_eq!(masked.stdout["decision"], "block");
                let text = masked.output("additionalContext").as_str().unwrap();
                assert!(text.contains(r#"{"stdout":"a [REDACTED]\n","stderr":""}"#));
            }
        }
        session.set("AGENT_GUARD_OUTPUT_REDACT=off\n");
        assert_eq!(session.hook("hook-post-tool", input).stdout, Value::Null);
    }
}

#[test]
fn an_output_with_a_cut_emoji_is_masked_in_the_form_of_its_tool() {
    let token = token();
    let session = Session::new("cut", "claude");
    for (tool, result, place) in [
        (
            "Read",
            r#"{"type": "text", "file": {"filePath": "/a", "content": "TEXT"}}"#,
            "/file/content",
        ),
        (
            "mcp__docs__read",
            r#"[{"type": "text", "text": "TEXT"}]"#,
            "/0/text",
        ),
    ] {
        let result = result.replace("TEXT", &format!(r"a {token} \ud83d"));
        let input = format!(r#"{{"tool_name": "{tool}", "tool_response": {result}}}"#);
        let masked = session.send("hook-post-tool", &input, &[]);
        assert_eq!(masked.code, 0, "{}", masked.stderr);
        let new = masked.output("updatedToolOutput").pointer(place);
        assert_eq!(new, Some(&json!("a [REDACTED] \u{fffd}")), "{tool}");
    }
}

#[test]
fn a_shell_call_without_the_text_of_a_command_blocks() {
    for host in HOSTS {
        let session = Session::new("no-text", host);
        for tool in ["Bash", "shell"] {
            for command in [json!(["cat", "a"]), Value::Null] {
                let input = json!({"tool_name": tool, "tool_input": {"command": command}});
                let answer = session.hook("hook-pre-tool", input);
                assert_eq!(answer.code, 2, "{tool} {command}");
                assert!(answer.stderr.contains("reason=check_failed"), "{tool}");
            }
        }
    }
}

#[test]
fn a_protected_file_shows_its_keys_when_the_user_wants_it() {
    for host in HOSTS {
        let session = Session::new("view", host);
        session.write(".env", "# notes\nSEED=quiet-harbor-7\nPORT=8080\n");
        let read = |command: &str| {
            let answer = session.hook("hook-pre-tool", bash(command));
            assert_eq!(answer.code, 2);
            assert!(!answer.stderr.contains("quiet-harbor"), "{}", answer.stderr);
            answer.stderr
        };
        assert!(!read("cat .env").contains("SEED"));

        session.set("AGENT_GUARD_DENY_READ_MODE=mask\n");
        let shown = read("cat .env");
        let view = "\n# notes\nSEED=[REDACTED]\nPORT=[REDACTED]\n";
        assert!(shown.ends_with(view), "{shown}");
        assert!(read("head .env").contains("`cat FILE`"));

        let folder = session.folder.path().join(".config/agent-guard");
        fs::write(folder.join("mask-allow-keys.txt"), "PORT\n").unwrap();
        assert!(read("cat .env").ends_with("\nPORT=8080\n"));
        fs::write(folder.join("mask-allow-keys.txt"), ".*\n").unwrap();
        assert!(read("cat .env").contains("mask-allow-keys.txt line 1"));
        fs::write(folder.join("mask-deny-values.txt"), "SEED\n").unwrap();
        assert!(read("cat .env").contains("line 1 of mask-deny-values.txt"));

        let mut input = bash("make");
        input["tool_response"] = json!({"stdout": "seed quiet-harbor-7"});
        let masked = session.hook("hook-post-tool", input);
        assert!(masked.stdout.to_string().contains("seed [REDACTED]"));

        // Neither the working folder nor a link to nothing gives rules.
        fs::remove_file(folder.join("mask-deny-values.txt")).unwrap();
        fs::remove_file(folder.join("mask-allow-keys.txt")).unwrap();
        fs::remove_dir_all(session.repository().join(".git")).unwrap();
        session.write("keys", "PORT\n");
        let keys = session.repository().join("keys");
        symlink(keys, folder.join("mask-allow-keys.txt")).unwrap();
        let shown = read("cat .env");
        assert!(shown.contains("it is in the working folder"), "{shown}");
        assert!(!shown.contains("8080"), "{shown}");
        symlink("nowhere", folder.join("mask-deny-values.txt")).unwrap();
        let shown = read("cat .env");
        assert!(shown.contains("mask-deny-values.txt cannot"), "{shown}");
    }
}

#[test]
fn a_secret_in_a_changed_file_is_told_after_the_call_and_at_the_end() {
    let token = token();
    for host in HOSTS {
        let session = Session::new("disk", host);
        let after = |command: &str| {
            let mut input = bash(command);
            input["tool_response"] = json!({"stdout": token});
            session.hook("hook-post-tool", input)
        };
        assert_eq!(after("make").code, 0);
        assert_eq!(session.hook("hook-stop", json!({})).code, 0);

        session.write("made", &format!("x\n{token}\n"));
        let told = after("make");
        assert_eq!(told.code, 2);
        assert!(told.stderr.contains("made, line 2"), "{}", told.stderr);
        assert!(!(told.stderr + &told.stdout.to_string()).contains(&token));
        assert_eq!(after("ls").code, 0);

        assert_eq!(session.hook("hook-stop", json!({})).code, 2);
        let again = json!({"stop_hook_active": true});
        assert_eq!(session.hook("hook-stop", again).code, 0);
    }
}

#[test]
fn a_commit_is_looked_at_in_the_repository_that_git_uses() {
    let session = Session::new("led", "claude");
    let other = session.folder.path().join("other");
    let other = other.to_str().unwrap();
    session.git(&["init", "-q", "--bare", other]);
    session.write("notes", &token());
    session.git(&["add", "notes"]);
    let led = [("GIT_DIR", other)];
    for (command, code) in [
        ("git commit -m x", 0),
        ("env -u GIT_DIR git commit -m x", 2),
        ("env -uGIT_DIR git commit -m x", 2),
        ("env -u GIT_DIR git -c alias.ci=commit ci -m x", 2),
    ] {
        let answer = session.send("hook-pre-tool", &bash(command).to_string(), &led);
        assert_eq!(answer.code, code, "{command}: {}", answer.stderr);
        assert_eq!(answer.stderr.contains("notes"), code == 2, "{command}");
    }
}

#[test]
fn a_repository_that_git_does_not_find_is_told() {
    for host in HOSTS {
        let session = Session::new("lost", host);
        let answers = || {
            let mut call = bash("make");
            call["tool_response"] = json!({"stdout": "x"});
            [
                session.hook("hook-post-tool", call),
                session.hook("hook-stop", json!({})),
                session.hook("hook-pre-tool", bash("git commit -m x")),
                session.hook("hook-pre-tool", bash("git push")),
            ]
        };
        let git = session.repository().join(".git");
        fs::remove_dir_all(&git).unwrap();
        assert_eq!(answers().map(|answer| answer.code), [0; 4]);

        fs::create_dir(git).unwrap();
        let [after, stop, commit, push] = answers();
        let why = "git finds no repository in";
        for answer in [after, commit, push] {
            assert_eq!(answer.code, 2);
            assert!(answer.stderr.contains("reason=check_failed"));
            assert!(answer.stderr.contains(why), "{}", answer.stderr);
        }
        // The end of a turn does not wait for a check that fails.
        assert_eq!(stop.code, 0);
        assert!(stop.stderr.contains(why), "{}", stop.stderr);
        assert_eq!(stop.stderr.lines().count(), 1);
        if host == "claude" {
            assert_eq!(stop.stdout["systemMessage"], stop.stderr.trim_end());
        }
    }
}

#[test]
fn what_a_check_remembers_tells_nothing_and_hides_no_secret() {
    let token = token();
    for host in HOSTS {
        let session = Session::new("remembered", host);
        let place = ".local/state/agent-guard/checked-files";
        let place = session.folder.path().join(place);
        let kept = || -> Vec<(String, Vec<u8>)> {
            let files = fs::read_dir(&place).unwrap().map(|file| file.unwrap());
            let files = files.filter(|file| file.file_name() != "key");
            files
                .map(|file| {
                    let name = file.file_name().into_string().unwrap();
                    (name, fs::read(file.path()).unwrap())
                })
                .collect()
        };
        let look = |named: &str| {
            let input = json!({
                "tool_name": "Edit",
                "tool_input": {"file_path": named},
                "tool_response": {"success": true},
            });
            session.hook("hook-post-tool", input).code
        };
        session.write("plain-name", &"plain words\n".repeat(10_000));
        session.write("small", "x\n");
        session.git(&["add", "small"]);
        for _ in 0..3 {
            assert_eq!(look("small"), 0);
        }
        let [(name, hashes)] = &kept()[..] else {
            panic!("one repository")
        };
        // The mark that much is new, and the two files.
        assert_eq!((name.len(), hashes.len()), (64, 3 * 32));
        let text = String::from_utf8_lossy(hashes);
        assert!(!text.contains("plain") && !text.contains("small"));

        for name in ["small", "plain-name", "new"] {
            session.write(name, &format!("{token}\n"));
            for _ in 0..3 {
                assert_eq!(look("small"), 2, "{name}");
                assert_eq!(session.hook("hook-stop", json!({})).code, 2);
            }
            session.write(name, &"other words\n".repeat(10_000));
            assert_eq!(look(name), 0);
        }
        // A look after damage is a full one.
        let (name, hashes) = &kept()[0];
        for damaged in [&hashes[..hashes.len() / 2 + 1], b"", &[0; 99]] {
            fs::write(place.join(name), damaged).unwrap();
            assert_eq!(look("small"), 0);
            session.write("small", &format!("{token}\n"));
            assert_eq!(look("small"), 2);
            session.write("small", "x\n");
        }
        assert_eq!(look("small"), 0);
        // A new rule counts from the next call on.
        let rules = "version = 1\nrules = [{ id = 'own', regex = 'other words' }]\n";
        let folder = session.folder.path().join(".config/agent-guard");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("secrets.toml"), rules).unwrap();
        assert_eq!(look("small"), 2);
        fs::remove_file(folder.join("secrets.toml")).unwrap();
        assert_eq!(look("small"), 0);
    }
}

#[test]
fn a_file_that_a_tool_named_is_checked_wherever_it_is() {
    let token = token();
    for host in HOSTS {
        let session = Session::new("written", host);
        let home = session.folder.path().display().to_string();
        fs::create_dir(session.repository().join("inner")).unwrap();
        session.git(&["init", "-q", "inner"]);
        session.write(".gitignore", "ignored*\n");
        session.write("ignored link", "");
        for name in ["passed-over", "same"] {
            session.write(name, "x\n");
            session.git(&["add", name]);
        }
        session.git(&["update-index", "--skip-worktree", "passed-over"]);
        session.git(&["update-index", "--assume-unchanged", "same"]);
        symlink("ignored", session.repository().join("link")).unwrap();
        let after = |tool: &str, input: Value| {
            let result = json!({"success": true});
            session.hook(
                "hook-post-tool",
                json!({"tool_name": tool, "tool_input": input, "tool_response": result}),
            )
        };
        for name in [
            "ignored".to_owned(),
            "./ignored".to_owned(),
            "link".to_owned(),
            "passed-over".to_owned(),
            "same".to_owned(),
            "inner/a".to_owned(),
            "../outside".to_owned(),
            "~/outside".to_owned(),
            format!("{home}/outside"),
        ] {
            let file = session.repository().join(name.replace('~', &home));
            let write = |text: &str| {
                fs::write(&file, text).unwrap();
                after("Write", json!({"file_path": name, "content": "x"}))
            };
            assert_eq!(write("x\n").code, 0, "{name}");
            let told = write(&format!("x\n{token}\n"));
            assert_eq!(told.code, 2, "{name}");
            let place = format!("{name}, line 2");
            assert!(told.stderr.contains(&place), "{}", told.stderr);
            // Only the file that this call named counts.
            let other = json!({"file_path": ".gitignore"});
            assert_eq!(after("Edit", other).code, 0, "{name}");
            let patch = format!("*** Begin Patch\n*** Update File: {name}\n@@\n+x\n");
            assert_eq!(after("apply_patch", json!({"command": patch})).code, 2);
            let allowed = format!("x\n{token} # gitleaks:allow\n");
            assert_eq!(write(&allowed).code, 0, "{name}");
            fs::remove_file(&file).unwrap();
            let gone = after("Edit", json!({"file_path": name}));
            assert_eq!(gone.code, 0, "{name}");
        }
        let long = fs::File::create(session.repository().join("ignored")).unwrap();
        long.set_len(1 << 40).unwrap();
        let answer = after("Write", json!({"file_path": "ignored"}));
        assert_eq!(answer.code, 2);
        assert!(
            answer.stderr.contains("is larger than"),
            "{}",
            answer.stderr
        );
    }
}

#[test]
fn a_blocked_prompt_is_not_shown_again() {
    let prompt = json!({"prompt": format!("use {}", token())}).to_string();
    let session = Session::new("shown", "claude");
    let blocked = session.send("hook-user-prompt", &prompt, &[]);
    assert_eq!(blocked.code, 2, "seed {}", seed());
    assert_eq!(blocked.output("suppressOriginalPrompt"), true);
    assert_eq!(blocked.stdout["decision"], "block");
    let reason = blocked.stdout["reason"].as_str().unwrap();
    assert_eq!(reason, blocked.stderr.trim_end());
    // An older one may not block if it cannot read the answer.
    let older = [("AI_AGENT", "claude-code_2-1-100_harness")];
    let blocked = session.send("hook-user-prompt", &prompt, &older);
    assert_eq!((blocked.code, blocked.stdout), (2, Value::Null));
}

#[test]
fn a_list_without_a_name_blocks_instead_of_protecting_nothing() {
    for host in HOSTS {
        let session = Session::new("empty-list", host);
        let list = session.folder.path().join("list");
        session.set(&format!("AGENT_GUARD_DENY_READ_PATHS={}\n", list.display()));
        for (text, code) in [("", 2), ("# none\n\n  \n", 2), ("# one\nown\n", 0)] {
            fs::write(&list, text).unwrap();
            let answer = session.hook("hook-pre-tool", bash("ls"));
            assert_eq!(answer.code, code, "{text}");
            assert_eq!(answer.stderr.contains("names no file"), code == 2);
        }
    }
}

#[test]
fn a_failed_call_that_shows_a_secret_is_told() {
    let session = Session::new("failure", "claude");
    let failed = |error: &str| {
        let mut input = bash("make");
        input["error"] = error.into();
        session.hook("hook-post-tool-failure", input)
    };
    assert_eq!(failed("Exit code 1").stdout, Value::Null);
    let told = failed(&format!("Exit code 1\n{}", token()));
    assert_eq!(told.code, 0);
    let text = told.output("additionalContext").as_str().unwrap();
    assert!(text.contains("holds a secret value"), "seed {}", seed());
}

#[test]
fn a_prompt_passes_by_the_mode_of_the_user() {
    let secret = json!({"prompt": format!("use {}", token()), "session_id": "s1"});
    for host in HOSTS {
        let session = Session::new("prompt", host);
        let send = || session.hook("hook-user-prompt", secret.clone());
        assert_eq!(
            session
                .hook("hook-user-prompt", json!({"prompt": "hi"}))
                .code,
            0
        );
        assert_eq!(send().code, 2, "seed {}", seed());
        for unread in [json!({"prompt": ["hi"]}), json!({})] {
            assert_eq!(session.hook("hook-user-prompt", unread).code, 2);
        }
        session.set("AGENT_GUARD_PROMPT_GUARD_MODE=warn\n");
        let warned = send();
        assert_eq!(warned.code, 0);
        let text = warned.output("additionalContext").as_str().unwrap();
        assert!(text.contains("went through"), "{text}");
        session.set("AGENT_GUARD_PROMPT_GUARD_MODE=off\n");
        assert_eq!(send().stdout, Value::Null);
        // A variable cannot make it looser.
        session.set("");
        let off = [("AGENT_GUARD_PROMPT_GUARD_MODE", "off")];
        let answer = session.send("hook-user-prompt", &secret.to_string(), &off);
        assert_eq!(answer.code, 2);
    }
}

#[test]
fn a_mention_of_a_protected_file_blocks_in_claude_code_only() {
    for (host, code) in [("claude", 2), ("codex", 0)] {
        let session = Session::new("mention", host);
        session.write(".env", "A=1\n");
        session.set("AGENT_GUARD_PROMPT_GUARD_MODE=off\n");
        let answer = session.hook("hook-user-prompt", json!({"prompt": "see @.env"}));
        assert_eq!(answer.code, code, "{host}");
        // Nothing tells which file it is.
        let prompt = json!({"prompt": "see @a", "cwd": "gone"});
        assert_eq!(session.hook("hook-user-prompt", prompt).code, code);
        let prompt = json!({"prompt": "to a@example.com", "cwd": "gone"});
        assert_eq!(session.hook("hook-user-prompt", prompt).code, 0);
    }
}

#[test]
fn a_blocked_message_that_nobody_typed_is_told_with_the_next_prompt() {
    let session = Session::new("injected", "claude");
    let send = |prompt: &str| {
        let input = json!({"prompt": prompt, "session_id": "s1"});
        session.hook("hook-user-prompt", input)
    };
    let message = format!("<agent-message from=\"a1\">\n{}\n</agent-message>", token());
    let blocked = send(&message);
    assert_eq!(blocked.code, 2, "seed {}", seed());
    assert!(blocked.stderr.contains("a message from a1"));
    let next = send("go on");
    let text = next.output("additionalContext").as_str().unwrap();
    assert!(text.contains("ask a1 to send it again"), "{text}");
    assert_eq!(send("go on").stdout, Value::Null);
}

#[test]
fn a_session_starts_with_what_the_settings_do_not_do() {
    for host in HOSTS {
        let session = Session::new("start", host);
        let start = |variables: &[(&str, &str)]| {
            let answer = session.send("hook-session-start", "{}", variables);
            assert_eq!(answer.code, 0);
            answer.stdout["systemMessage"].to_string()
        };
        // Codex takes no copy of a shell.
        let without_shell = start(&[]);
        let is_told = without_shell.contains("/agent-guard:setup-shell");
        assert_eq!(is_told, host == "claude", "{without_shell}");
        let setup = session
            .command(env!("CARGO_BIN_EXE_agent-guard"))
            .args(["setup-shell", "--zsh"])
            .output();
        assert!(setup.unwrap().status.success());
        assert_eq!(start(&[]), "null");
        let loose = start(&[("AGENT_GUARD_OUTPUT_REDACT", "off")]);
        assert!(loose.contains("AGENT_GUARD_OUTPUT_REDACT"), "{loose}");
        let retired = start(&[("AGENT_GUARD_NATIVE_HOOKS", "0")]);
        assert!(retired.contains("does nothing"), "{retired}");
    }
}

const RULES: &str = r#"
version = 1

[[rule]]
id = "publish-asks"
tool = "mcp__docs__publish_page"
input = { visibility = "public" }
effect = "ask"
message = "This page can be read outside."

[[rule]]
id = "no-prod-apply"
command = "terraform apply"
args = ["-var-file=prod*"]
effect = "deny"
mode = "count"

[[rule]]
id = "no-destroy"
command = "terraform destroy"
effect = "deny"

[[rule]]
id = "searches"
command = "rg"
effect = "warn"

[[rule]]
id = "customer-exports"
file = "**/exports/customers/**"
effect = "deny"
"#;

#[test]
fn an_added_rule_answers_in_the_form_of_the_host() {
    for host in ["claude", "codex"] {
        let session = Session::new("rules", host);
        session.set("");
        let folder = session.folder.path().join(".config/agent-guard");
        fs::write(folder.join("rules.toml"), RULES).unwrap();
        let publish = json!({
            "tool_name": "mcp__docs__publish_page", "permission_mode": "default",
            "tool_input": {"visibility": "public"},
        });
        let terminal = [("CLAUDE_CODE_ENTRYPOINT", "cli")];
        let answer = session.send("hook-pre-tool", &publish.to_string(), &terminal);
        let asked = answer.output("permissionDecision") == "ask";
        assert_eq!(asked, host == "claude", "{}", answer.stdout);
        assert_eq!(answer.code, if asked { 0 } else { 2 });
        // Nobody can answer here.
        let answer = session.hook("hook-pre-tool", publish);
        assert_eq!(answer.code, 2);
        assert!(answer.stderr.contains("reason=added_rule"));
        assert!(answer.stderr.contains("This page can be read outside."));

        for (command, code) in [
            ("terraform apply -var-file=prod.json", 0),
            ("terraform destroy", 2),
            ("cat exports/customers/a.csv", 2),
            ("git log --grep 'terraform destroy'", 0),
        ] {
            let answer = session.hook("hook-pre-tool", bash(command));
            assert_eq!(answer.code, code, "{command}\n{}", answer.stderr);
        }
        session.write(".env", "A=1\n");
        let answer = session.hook("hook-pre-tool", bash("rg x"));
        assert_eq!(
            answer.output("updatedInput")["command"],
            "rg x --iglob='!.env'"
        );
        let note = answer.output("additionalContext").as_str().unwrap();
        assert!(
            note.contains(".env") && note.contains("`searches`"),
            "{note}"
        );

        let log = session.command(env!("CARGO_BIN_EXE_agent-guard"));
        let log = { log }.args(["logs", "export"]).output().unwrap().stdout;
        let log = String::from_utf8(log).unwrap();
        for id in [
            "ask:publish-asks",
            "count:no-prod-apply",
            "deny:no-destroy",
            "warn:searches",
        ] {
            assert!(log.contains(&format!(r#""added":["{id}"]"#)), "{id}\n{log}");
        }
        assert!(log.contains(&format!(r#""host":"{host}""#)), "{log}");
    }
}

#[test]
fn an_added_class_decides_what_a_found_value_does() {
    for host in HOSTS {
        let session = Session::new("secrets", host);
        session.set("");
        let file = session
            .folder
            .path()
            .join(".config/agent-guard/secrets.toml");
        let rules = "version = 1\nrules = [\n\
                     { id = 'key', regex = 'acme-[0-9]{4}' },\n\
                     { id = 'customer', regex = 'CUST-[0-9]{4}', class = 'personal' },\n]\n";
        fs::write(&file, rules).unwrap();
        for (value, code) in [("acme-1234", 2), ("CUST-1234", 0)] {
            let answer = session.hook("hook-pre-tool", bash(&format!("echo {value}")));
            assert_eq!(answer.code, code, "{value}\n{}", answer.stderr);
            let answer = session.hook("hook-user-prompt", json!({"prompt": value}));
            assert_eq!(answer.code, code, "{value}\n{}", answer.stderr);
            let mut input = bash("cat a");
            input["tool_response"] = json!({"stdout": format!("a {value} b"), "stderr": ""});
            let answer = session.hook("hook-post-tool", input);
            let shown = answer.stdout.to_string();
            assert!(
                shown.contains("a [REDACTED] b") && !shown.contains(value),
                "{shown}"
            );
        }

        fs::write(&file, "version = 1\nallowlist = 1\n").unwrap();
        let answer = session.hook("hook-pre-tool", bash("ls"));
        assert_eq!(answer.code, 2);
        assert!(
            answer.stderr.contains("secrets.toml: line 2: "),
            "{}",
            answer.stderr
        );
        let start = session.hook("hook-session-start", json!({}));
        let message = start.stdout["systemMessage"].as_str().unwrap();
        assert!(message.contains("secrets.toml: line 2: "), "{message}");
    }
}

#[test]
fn an_exception_lets_an_edit_pass_and_is_logged() {
    let session = Session::new("allow", "claude");
    let guess = fake("generic-api-key", seed());
    let hash = session
        .command("sh")
        .args([
            "-c",
            "printf %s \"$1\" | shasum -a 256",
            "sh",
            guess.value(),
        ])
        .output();
    let hash = String::from_utf8(hash.unwrap().stdout).unwrap();
    let hash = hash.split(' ').next().unwrap();
    let top = session.repository().canonicalize().unwrap();
    let folder = session.folder.path().join(".config/agent-guard");
    let file = format!(
        "version = 1\n[[allow]]\nid = \"fixture\"\nvalue_sha256 = \"{hash}\"\n\
         repository = \"{}\"\npath = \"tests/*\"\n",
        top.display()
    );
    let write = |path: &str| {
        let input = json!({"file_path": path, "content": guess.text});
        let answer = session.hook(
            "hook-pre-tool",
            json!({"tool_name": "Write", "tool_input": input}),
        );
        answer.code
    };
    session.set("");
    assert_eq!(write("tests/a.txt"), 2, "seed {}", seed());
    fs::write(folder.join("rules.toml"), &file).unwrap();
    assert_eq!(write("tests/a.txt"), 0, "seed {}", seed());
    assert_eq!(write("a.txt"), 2);
    let run = |command: &str| {
        let mut program = session.command(env!("CARGO_BIN_EXE_agent-guard"));
        let output = program.args(command.split(' ')).output().unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    let log = run("logs export");
    assert_eq!(log.matches("allow:fixture").count(), 1, "{log}");
    assert!(run("doctor").contains("an exception of you, fixture, lets"));
    // Without a log there is no exception.
    session.set("AGENT_GUARD_LOG_MODE=off");
    assert_eq!(write("tests/a.txt"), 2);
    // Only a company can forbid the exceptions of others.
    session.set("");
    fs::write(
        folder.join("rules.toml"),
        "version = 1\npersonal_exceptions = \"forbid\"\n",
    )
    .unwrap();
    let answer = session.hook("hook-pre-tool", bash("ls"));
    assert!(
        answer.stderr.contains("only the file of a company"),
        "{}",
        answer.stderr
    );
}

#[test]
fn what_an_older_release_checked_blocks_until_it_is_moved() {
    let session = Session::new("left-behind", "claude");
    let blocks = |events: [bool; 4]| {
        let names = [
            "hook-pre-tool",
            "hook-post-tool",
            "hook-user-prompt",
            "hook-stop",
        ];
        for (event, expected) in names.into_iter().zip(events) {
            let answer = session.hook(event, json!({"prompt": "hi", "tool_name": "Agent"}));
            assert_eq!(answer.code == 2, expected, "{event} {}", answer.stderr);
        }
        let start = session.hook("hook-session-start", json!({}));
        let message = start.stdout["systemMessage"].as_str().unwrap_or_default();
        assert_eq!(message.contains("Every call is blocked"), events[0]);
        // A setting that blocks is not one that does nothing.
        assert!(!events[2] || !message.contains("does nothing"), "{message}");
    };
    session.set("AGENT_GUARD_PII_HOOK_MODE=mask");
    blocks([true, true, true, false]);
    session.set("AGENT_GUARD_PII_HOOK_MODE=off");
    blocks([false; 4]);
    let packs = session.folder.path().join(".config/agent-guard/policies");
    fs::create_dir(&packs).unwrap();
    fs::write(packs.join("a.json"), "{}").unwrap();
    blocks([true, true, false, false]);
}

#[test]
fn settings_that_cannot_be_used_block_calls_and_prompts() {
    let session = Session::new("settings", "claude");
    session.set("nonsense\n");
    for event in ["hook-pre-tool", "hook-user-prompt"] {
        let answer = session.hook(event, bash("ls"));
        assert_eq!(answer.code, 2, "{event}");
        assert!(
            answer.stderr.contains("settings: line 1"),
            "{}",
            answer.stderr
        );
    }
    let start = session.hook("hook-session-start", json!({}));
    assert_eq!(start.code, 0);
    let text = start.stdout["systemMessage"].as_str().unwrap();
    assert!(text.contains("settings: line 1"), "{text}");
}

#[test]
fn each_run_is_logged_unless_the_log_is_off() {
    let session = Session::new("log", "claude");
    let folder = session.folder.path().join(".local/state/agent-guard");
    let count = |folder: &Path| {
        let entries = fs::read_dir(folder).unwrap();
        let names = entries.map(|entry| entry.unwrap().file_name());
        names
            .filter(|name| name.to_string_lossy().starts_with("event-"))
            .count()
    };
    session.hook("hook-pre-tool", bash("ls"));
    session.hook("hook-pre-tool", bash("cat .env"));
    assert_eq!(count(&folder), 2);
    let off = [("AGENT_GUARD_LOG_MODE", "off")];
    session.send("hook-pre-tool", &bash("ls").to_string(), &off);
    assert_eq!(count(&folder), 2);
}

#[test]
fn no_other_variable_turns_the_log_or_a_check_off() {
    let compare = [("AGENT_GUARD_COMPARE", "1")];
    for host in HOSTS {
        let session = Session::new("compare", host);
        session.write(".env", "A=1\n");
        let send =
            |command: &str| session.send("hook-pre-tool", &bash(command).to_string(), &compare);
        assert_eq!(send("cat .env").code, 2);
        assert_eq!(send("rg x").code, 0);
        let folder = session.folder.path().join(".local/state/agent-guard");
        let names = |folder: &Path| -> Vec<String> {
            let entries = fs::read_dir(folder).unwrap();
            let name = |entry: std::io::Result<fs::DirEntry>| entry.unwrap().file_name();
            entries
                .map(|entry| name(entry).to_string_lossy().into_owned())
                .collect()
        };
        let runs = names(&folder);
        let runs = runs.iter().filter(|name| name.starts_with("event-"));
        assert_eq!(runs.count(), 2, "{host}");
        // What the search left out, for the check after it.
        assert_eq!(names(&folder.join("notes")).len(), 1, "{host}");
    }
}
