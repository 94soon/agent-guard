use super::*;

/// What `exec` prints for a command that ends well.
fn exec(session: &Session, args: &[&str]) -> Vec<u8> {
    let output = session.command(PROGRAM).arg("exec").args(args).output();
    let output = output.unwrap();
    assert!(output.status.success(), "{args:?}: {output:?}");
    output.stdout
}

#[test]
fn bytes_that_are_no_text_stay_as_they_are_around_a_mask() {
    let session = Session::new("bytes");
    let token = token();
    let text = |value: &str| [b"\xff\xfe a\0b ", value.as_bytes(), b" \xc3\n\n"].concat();
    session.write("work/a", text(&token));
    session.write("work/b", text("nothing"));
    assert_eq!(exec(&session, &["cat", "a"]), text("[REDACTED]"));
    assert_eq!(exec(&session, &["--", "cat", "b"]), text("nothing"));
    session.write("work/empty", "");
    assert_eq!(exec(&session, &["cat", "empty"]), b"");
}

#[test]
fn a_value_that_a_variable_names_as_secret_is_masked_without_its_name() {
    let mut session = Session::new("printenv");
    session.variables.extend([
        ("APP_TOKEN", "short".to_owned()),
        // As a whole, a value that starts like a path is not looked for.
        ("APP_SECRET", "/line one\nab\nline two\n".to_owned()),
        ("APP_PASSWORD", String::new()),
        ("APP_NAME", "a name".to_owned()),
    ]);
    for (args, printed) in [
        (&["printenv", "APP_TOKEN"][..], "[REDACTED]\n"),
        (&["--", "/usr/bin/printenv", "APP_TOKEN"], "[REDACTED]\n"),
        // A short line stands in too many other words.
        (
            &["printenv", "APP_SECRET"],
            "[REDACTED]\nab\n[REDACTED]\n\n",
        ),
        (&["printenv", "APP_PASSWORD"], "\n"),
        (&["printenv", "APP_NAME"], "a name\n"),
    ] {
        let shown = String::from_utf8(exec(&session, args)).unwrap();
        assert_eq!(shown, printed, "{args:?}");
    }
}

#[test]
fn a_view_of_what_is_no_file_fails_and_does_not_wait() {
    let session = Session::new("fifo");
    fs::create_dir(session.path("work/folder.env")).unwrap();
    let made = session.command("mkfifo").arg("pipe.env").status();
    assert!(made.unwrap().success());
    for name in ["folder.env", "pipe.env"] {
        let output = session.command(PROGRAM).args(["mask-file", name]).output();
        let output = output.unwrap();
        assert_eq!(output.status.code(), Some(1), "{name}");
        assert_eq!(output.stdout, b"", "{name}");
    }
}
