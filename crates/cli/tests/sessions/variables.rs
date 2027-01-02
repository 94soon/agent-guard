use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

use super::*;

/// Lowercase letters, which no rule takes for a secret.
fn value() -> String {
    fake("word", seed()).value().to_owned()
}

/// A session of the host in which `EXAMPLE_TOKEN` has the value.
fn session(host: &'static str, name: &str, value: &str) -> Session {
    let mut session = Session::of(host, name);
    session.variables.push(("EXAMPLE_TOKEN", value.to_owned()));
    session
}

/// Whether any file below the folder holds the text.
fn is_in_files(folder: &Path, text: &str) -> bool {
    fs::read_dir(folder).unwrap().any(|entry| {
        let entry = entry.unwrap();
        let path = entry.path();
        match entry.file_type().unwrap().is_dir() {
            true => is_in_files(&path, text),
            false => String::from_utf8_lossy(&fs::read(path).unwrap()).contains(text),
        }
    })
}

#[test]
fn the_value_of_a_secret_variable_is_masked_where_nothing_else_stands() {
    let value = value();
    for host in ["claude", "codex"] {
        let shows = |session: &Session| {
            let page = json!({
                "tool_name": "mcp__docs__read", "tool_input": {},
                "tool_response": [{"type": "text", "text": value}],
            });
            let mut errors = bash("cat a");
            errors["tool_response"] = json!({"stdout": "a", "stderr": value});
            let answers = [
                session.ran("cat a", &value),
                session.hook(POST, errors),
                session.hook(POST, page),
            ];
            answers.map(|answer| match &*answer.stdout {
                "" => true,
                shown => {
                    assert!(!shown.contains(&value), "seed {}", seed());
                    assert!(shown.contains("[REDACTED]"), "{shown}");
                    false
                }
            })
        };
        assert_eq!(shows(&Session::of(host, "no-variable")), [true; 3]);
        let mut session = session(host, "variable", &value);
        assert_eq!(shows(&session), [false; 3], "seed {}", seed());

        // Only the settings of the user turn it off.
        let off = ("AGENT_GUARD_KNOWN_VALUE_REDACT", "off".to_owned());
        session.variables.push(off);
        assert_eq!(shows(&session), [false; 3]);
        session.set("settings", "AGENT_GUARD_KNOWN_VALUE_REDACT=off\n");
        assert_eq!(shows(&session), [true; 3]);
    }
}

#[test]
fn a_value_that_a_program_prints_by_the_name_of_its_variable_is_masked() {
    let value = value();
    for host in ["claude", "codex"] {
        let session = session(host, "variable-program", &value);
        for code in [
            "console.log(process.env.EXAMPLE_TOKEN)",
            "console.log(`a ${process.env.EXAMPLE_TOKEN} b`)",
        ] {
            let command = format!("node -e '{code}'");
            let before = session.hook("hook-pre-tool", bash(&command));
            assert_eq!(before.code, 0, "{}", before.stderr);
            // The runner may have no node, and a shell prints the same.
            let line = code.contains('`');
            let script = match line {
                true => "echo \"a $EXAMPLE_TOKEN b\"",
                false => "echo \"$EXAMPLE_TOKEN\"",
            };
            let printed = session.command("sh").args(["-c", script]).output();
            let printed = String::from_utf8(printed.unwrap().stdout).unwrap();
            assert!(printed.contains(&value), "seed {}", seed());
            let shown = session.ran(&command, &printed).stdout;
            assert!(!shown.contains(&value), "seed {}", seed());
            let left = if line { "a [REDACTED] b" } else { "[REDACTED]" };
            assert!(shown.contains(left), "{shown}");
        }
    }
}

#[test]
fn exec_masks_the_value_of_a_secret_variable() {
    let value = value();
    let session = session("claude", "variable-exec", &value);
    let script = "echo \"$EXAMPLE_TOKEN\"; echo \"$EXAMPLE_TOKEN\" >&2; exit 3";
    let output = session
        .command(PROGRAM)
        .args(["exec", "sh", "-c", script])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    // What comes behind it in the errors tells about the pipe.
    for shown in [output.stdout, output.stderr] {
        assert!(shown.starts_with(b"[REDACTED]\n"), "seed {}", seed());
    }
}

#[test]
fn a_failed_call_names_the_variable_or_else_the_rule() {
    let (value, token) = (value(), token());
    let session = session("claude", "variable-failed", &value);
    let known = "the value of the variable EXAMPLE_TOKEN";
    // Two rules find it.
    let other = "a secret value (github-pat, vendor-token)";
    for (shown, expected) in [
        (&value, known),
        (&token, other),
        (&format!("{token} {value}"), &format!("{known} and {other}")),
        (&"a\0b".to_owned(), "text that could not be checked"),
    ] {
        let mut input = bash("make");
        input["error"] = format!("Exit code 1\n{shown}").into();
        let answer = session.hook("hook-post-tool-failure", input);
        assert_eq!(answer.code, 0);
        let said = answer.output("additionalContext").to_string();
        let held = format!("holds {expected}, and");
        assert!(said.contains(&held), "{said}, seed {}", seed());
        assert!(said.contains("to change the key"), "{said}");
        let all = answer.stdout + &answer.stderr;
        assert!(
            !all.contains(&value) && !all.contains(&token),
            "seed {}",
            seed()
        );
    }
}

#[test]
fn the_log_marks_what_only_a_variable_has_masked() {
    let (value, token) = (value(), token());
    let mut session = session("claude", "variable-log", &value);
    session.variables.push(("APP_TOKEN", token.clone()));
    let is_marked = |run: &dyn Fn()| {
        _ = fs::remove_dir_all(session.path(".local/state"));
        run();
        let log = session.command(PROGRAM).args(["logs", "export"]).output();
        let log = String::from_utf8(log.unwrap().stdout).unwrap();
        assert_eq!(log.lines().count(), 2, "{log}");
        assert!(!log.contains("_TOKEN"), "{log}");
        log.contains(r#""only_variables":true"#)
    };
    let failed = |text: &str| {
        let mut input = bash("make");
        input["error"] = text.into();
        session.hook("hook-post-tool-failure", input);
    };
    let exec = |script: &str| {
        let mut exec = session.command(PROGRAM);
        exec.args(["exec", "sh", "-c", script]).output().unwrap();
    };
    let both = format!("{value} {token}");
    for (text, is_only) in [
        ("a", false),
        (&value, true),
        (&token, false),
        (&both, false),
    ] {
        assert_eq!(is_marked(&|| _ = session.ran("ls", text)), is_only);
        assert_eq!(is_marked(&|| failed(text)), is_only);
    }
    for (script, is_only) in [
        ("echo a", false),
        ("echo a; echo $EXAMPLE_TOKEN >&2", true),
        ("echo $APP_TOKEN; echo $EXAMPLE_TOKEN >&2", false),
    ] {
        assert_eq!(is_marked(&|| exec(script)), is_only, "{script}");
    }
}

#[test]
fn a_short_or_common_value_and_what_looks_like_a_path_stay() {
    // About one of a hundred random keys in Base64.
    let mut keys = (seed()..).map(|seed| fake("private-key-start", seed).value().to_owned());
    let key = keys
        .find(|key| key.starts_with('/') && !key.contains(['+', '=']))
        .unwrap();
    for value in ["zq8-xw", "disabled", "/srv/keys/deploy", &key] {
        for host in ["claude", "codex"] {
            let answer = session(host, "ordinary", value).ran("cat a", value);
            assert!(answer.stdout.is_empty(), "seed {}", seed());
        }
    }
}

#[test]
fn a_variable_that_is_no_unicode_is_masked_by_a_hook_and_stays_in_exec() {
    const OTHER: &[u8] = b"\xff\xfe quiet \xc3";
    let value = value();
    let session = session("claude", "no-unicode", &value);
    let mut input = bash("cat a");
    // A host puts the output into JSON, which has no other bytes.
    input["tool_response"] = json!({"stdout": value, "stderr": String::from_utf8_lossy(OTHER)});
    session.write("input", input.to_string());
    let run = |args: &[&str]| {
        let mut command = session.command(PROGRAM);
        command
            .args(args)
            .env("OTHER_TOKEN", OsString::from_vec(OTHER.into()))
            .env(OsString::from_vec(b"\xff".into()), "a")
            .stdin(fs::File::open(session.path("input")).unwrap());
        let output = command.output().unwrap();
        assert!(output.status.success(), "seed {}", seed());
        output.stdout
    };
    let shown = String::from_utf8(run(&["hook", "claude", POST])).unwrap();
    for field in ["stdout", "stderr"] {
        let masked = format!(r#""{field}":"[REDACTED]""#);
        assert!(shown.contains(&masked), "seed {}", seed());
    }
    let script = r#"printf %s "$EXAMPLE_TOKEN$OTHER_TOKEN""#;
    let shown = run(&["exec", "sh", "-c", script]);
    assert_eq!(shown, [b"[REDACTED]", OTHER].concat());
}

#[test]
fn the_value_of_a_variable_is_in_no_file_argument_or_answer() {
    let value = value();
    for host in ["claude", "codex"] {
        let mut session = session(host, "kept", &value);
        let bin = session.path("bin");
        fs::create_dir(&bin).unwrap();
        let git = "#!/bin/sh\necho \"$@\" >> \"$HOME/arguments\"\nexec /usr/bin/git \"$@\"\n";
        common::write_program(&bin.join("git"), git);
        let path = format!("{}:/usr/bin:/bin", bin.display());
        session.variables.push(("PATH", path));

        // More places than one check can list.
        let many = format!("{value} ").repeat(100_001);
        for (text, code) in [(&value, 0), (&many, 2)] {
            let answer = session.ran("make", text);
            assert_eq!(answer.code, code);
            assert!(answer.stdout.contains("[REDACTED]"));
            let said = answer.stdout + &answer.stderr;
            assert!(!said.contains(&value), "seed {}", seed());
        }
        assert!(session.path("arguments").exists());
        assert!(!is_in_files(session.folder.path(), &value));
    }
}

#[test]
fn a_check_that_runs_out_of_time_does_not_show_the_value() {
    let value = value();
    let running = ["claude", "codex"].map(|host| {
        let session = session(host, "variable-late", &value);
        let mut child = session.start(POST);
        let mut stdin = child.stdin.take().unwrap();
        let mut input = bash("make");
        input["tool_response"] = json!({"stdout": value});
        // Without the end of the input, the check waits for it.
        stdin.write_all(input.to_string().as_bytes()).unwrap();
        (session, child, stdin)
    });
    for (session, child, stdin) in running {
        let answer = answer(child);
        drop(stdin);
        assert_eq!(answer.code, 2);
        let said = answer.stdout + &answer.stderr;
        assert!(said.contains("it took too long"), "{said}");
        assert!(!said.contains(&value), "seed {}", seed());
        assert!(!is_in_files(session.folder.path(), &value));
    }
}
