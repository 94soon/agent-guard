//! Runs the commands that a user or a build server runs.

use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};

use secret_filter_fake::{fake, seed};

#[path = "../src/tests.rs"]
mod common;

use common::{Folder, copy_program, write_program};

/// The status and the two outputs of a command that runs in `folder`.
fn run(folder: &Folder, args: &[&str], variables: &[(&str, &str)]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_agent-guard"))
        .args(args)
        .env_clear()
        .env("HOME", folder.path().join("home"))
        .env("PATH", "/usr/bin:/bin")
        .envs(variables.iter().copied())
        .current_dir(folder.path())
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn git(folder: &Folder, args: &[&str]) {
    let mut git = Command::new("git");
    let git = git.args(args).current_dir(folder.path());
    let git = git.env("HOME", folder.path().join("home"));
    assert!(git.status().unwrap().success(), "{args:?}");
}

#[test]
fn added_rules_are_told_before_they_are_used() {
    let folder = Folder::new("rules-check");
    let rules = folder.path().join("company");
    fs::create_dir(&rules).unwrap();
    let write = |name: &str, text: &str| fs::write(rules.join(name), text).unwrap();
    let check = |more: &[&str]| {
        let (code, said, _) = run(
            &folder,
            &[&["rules", "check", "company"], more].concat(),
            &[],
        );
        (code, said)
    };
    assert_eq!(check(&[]), (0, "company\n  it has no rules\n".to_owned()));
    write(
        "rules.toml",
        "version = 1\n\
         [[rule]]\nid = \"a\"\ncommand = \"terraform apply\"\neffect = \"deny\"\n\
         [[rule]]\nid = \"b\"\nfile = \"exports\"\neffect = \"deny\"\n",
    );
    write(
        "secrets.toml",
        "version = 1\nrules = [\n{ id = 'c', regex = 'CUST-[0-9]+', class = 'personal' },\n\
         { id = 'd', regex = 'ITEM-[0-9]+', class = 'guess' },\n]",
    );
    let (code, said) = check(&["--try", "terraform apply -auto-approve"]);
    assert_eq!(code, 0, "{said}");
    for line in [
        "ok    rules.toml: a blocks the command `terraform apply`",
        "ok    rules.toml: b blocks what opens or sends the files exports",
        "ok    secrets.toml: c masks in output, and lets pass everywhere else",
        "ok    secrets.toml: d blocks in commands, prompts, edits and commits",
        "terraform apply -auto-approve\n  a blocks the command",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    let (_, said) = check(&["--try", "cat exports/a"]);
    assert!(said.contains("reason=protected_file"), "{said}");
    let (_, said) = check(&["--try", "ls"]);
    assert!(said.contains("no added rule fits"), "{said}");

    // One file tells what is wrong with it, and the other is told all the same.
    write("rules.toml", "version = 1\nrule = 2\n");
    write(
        "secrets.toml",
        "version = 1\nrules = [{ id = 'slow', regex = '[a-z0-9].{0,400}#' }]",
    );
    fs::create_dir(rules.join("policies")).unwrap();
    write(
        "policies/old.json",
        r#"{"rules": [{"id": "d", "effect": "allow", "check": "read"}]}"#,
    );
    let (code, said) = check(&[]);
    assert_eq!(code, 1);
    for line in [
        "FIX   rules.toml: line 2: ",
        "FIX   secrets.toml: slow is too slow",
        "old.json is a policy pack",
        "d: it cannot be moved, so remove it with the pack",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
}

#[test]
fn a_scan_names_every_secret_and_its_status_tells_the_result() {
    let folder = Folder::new("scan");
    let secret = fake("jwt", seed());
    let write = |name: &str, text: &str| fs::write(folder.path().join(name), text).unwrap();
    write("clean", "a\n");
    assert_eq!(run(&folder, &["scan-path", "."], &[]).0, 0);
    write("a", &format!("\n{0}\n{0}\n", secret.value()));
    let (code, _, said) = run(&folder, &["scan-path", "--", "clean", "a"], &[]);
    assert_eq!(code, 1, "seed {}", seed());
    assert!(said.contains("  a:jwt:2\n  a:jwt:3\n"), "{said}");
    assert!(!said.contains(secret.value()));
    assert_eq!(run(&folder, &["scan-path", "none"], &[]).0, 3);

    assert_eq!(run(&folder, &["scan-staged"], &[]).0, 3);
    git(&folder, &["init", "-q"]);
    assert_eq!(run(&folder, &["scan-staged"], &[]).0, 0);
    assert_eq!(run(&folder, &["scan-working-tree"], &[]).0, 1);
    git(&folder, &["add", "a"]);
    assert_eq!(run(&folder, &["scan-staged"], &[]).0, 1);

    write(
        "rules.toml",
        "[[rules]]\nid = \"own\"\nregex = 'ORG-[0-9]+'\n",
    );
    write("b", "ORG-12\n");
    let own = [("AGENT_GUARD_GITLEAKS_CONFIG", "rules.toml")];
    let (code, _, said) = run(&folder, &["scan-path", "b", "rules.toml"], &own);
    assert_eq!(code, 1);
    assert!(said.contains("  b:own:1\n"), "{said}");
    let missing = [("AGENT_GUARD_GITLEAKS_CONFIG", "none.toml")];
    assert_eq!(run(&folder, &["scan-path", "b"], &missing).0, 3);
}

#[test]
fn a_view_prints_the_keys_or_their_paths() {
    let folder = Folder::new("mask-file");
    fs::write(folder.path().join(".env"), "# a\nB=x\n").unwrap();
    let done = |code, text: &str| (code, text.to_owned(), String::new());
    let view = run(&folder, &["mask-file", ".env"], &[]);
    assert_eq!(view, done(0, "# a\nB=[REDACTED]\n"));
    let paths = run(&folder, &["mask-file", "--key-paths", "--", ".env"], &[]);
    assert_eq!(paths, done(0, "B\n"));
    let (code, printed, _) = run(&folder, &["mask-file", "none.env"], &[]);
    assert_eq!((code, &*printed), (1, ""));
}

#[test]
fn the_smoke_test_passes_and_leaves_no_record() {
    let folder = Folder::new("smoke");
    let (code, said, errors) = run(&folder, &["smoke-test"], &[]);
    assert_eq!((code, &*errors), (0, ""), "{said}");
    assert_eq!(run(&folder, &["logs"], &[]).1, "The log is empty.\n");
}

#[test]
fn the_doctor_fails_for_what_has_to_be_changed() {
    let folder = Folder::new("doctor");
    let home = folder.path().join("home");
    let settings = home.join(".config/agent-guard");
    fs::create_dir_all(&settings).unwrap();
    let doctor = |path: &str| {
        let (code, said, errors) = run(&folder, &["doctor"], &[("PATH", path)]);
        assert_eq!(errors, "");
        (code, said)
    };
    let usual = "/usr/bin:/bin";
    let (code, said) = doctor(usual);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("  AGENT_GUARD_OUTPUT_REDACT=on\n"), "{said}");
    assert_eq!(run(&folder, &["check", "--record-unmasked"], &[]).0, 0);
    let value = fake("jwt", seed());
    let given = [
        ("AGENT_GUARD_LOG_MODE", value.value()),
        ("AGENT_GUARD_SCAN_INPUT_MAX_BYTES", value.value()),
        ("AGENT_GUARD_MASK_DENY_VALUES", value.value()),
    ];
    let (_, said, _) = run(&folder, &["doctor"], &given);
    assert!(said.contains("AGENT_GUARD_LOG_MODE="), "{said}");
    assert!(!said.contains(value.value()), "a value of a setting");
    let (code, said) = doctor("/nowhere");
    assert_eq!(code, 1);
    assert!(said.contains("  FIX   git"), "{said}");

    fs::write(settings.join("settings"), "nonsense\n").unwrap();
    let (code, said) = doctor(usual);
    assert_eq!(code, 1);
    assert!(said.contains("  FIX   every call is blocked"), "{said}");
    let (code, _, why) = run(&folder, &["check"], &[]);
    assert_eq!(code, 1);
    assert!(why.contains("line 1"), "{why}");
    fs::remove_file(settings.join("settings")).unwrap();

    // Codex in PATH answers as the real one does.
    let bin = folder.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let codex = bin.join("codex");
    let answers = |status: &str| {
        let events = ["postToolUse", "preToolUse", "sessionStart", "stop"];
        let hooks: Vec<String> = events
            .iter()
            .chain(&["userPromptSubmit"])
            .map(|name| {
                format!(
                    r#"{{"pluginId":"agent-guard@agent-guard","eventName":"{name}","trustStatus":"{status}","enabled":true}}"#
                )
            })
            .collect();
        let script = format!(
            "#!/bin/sh\nread -r line\necho '{{\"id\":1,\"result\":{{}}}}'\nread -r line\n\
             read -r line\necho '{{\"id\":2,\"result\":{{\"data\":[{{\"hooks\":[{}],\
             \"errors\":[]}}]}}}}'\nsleep 60\n",
            hooks.join(",")
        );
        write_program(&codex, &script);
        doctor(&format!("{}:{usual}", bin.display()))
    };
    let (code, said) = answers("trusted");
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("Codex trusts the hooks"), "{said}");
    let (code, said) = answers("modified");
    assert_eq!(code, 1);
    assert!(said.contains("Codex skips these hooks"), "{said}");
}

#[test]
fn the_log_is_exported_to_a_new_file_that_only_the_user_reads() {
    let folder = Folder::new("logs");
    fs::write(folder.path().join("a"), "a\n").unwrap();
    assert_eq!(run(&folder, &["scan-path", "a"], &[]).0, 0);
    let (_, exported, _) = run(&folder, &["logs", "export"], &[]);
    assert_eq!(exported.lines().count(), 2, "{exported}");
    assert!(exported.contains(r#""command":"scan-path""#));
    let to = ["logs", "export", "--output", "out"];
    assert_eq!(run(&folder, &to, &[]).0, 0);
    let out = folder.path().join("out");
    assert_eq!(fs::read_to_string(&out).unwrap(), exported);
    assert_eq!(fs::metadata(&out).unwrap().mode() & 0o777, 0o600);
    assert_eq!(run(&folder, &to, &[]).0, 1);

    let kept = folder.path().join("home/.local/state/agent-guard");
    fs::set_permissions(&kept, Permissions::from_mode(0o755)).unwrap();
    for args in [&["logs"][..], &["logs", "export"]] {
        let (code, said, why) = run(&folder, args, &[]);
        assert_eq!((code, &*said), (1, ""), "{why}");
    }
}

#[test]
fn a_log_that_is_off_makes_no_folder() {
    let folder = Folder::new("no-log");
    fs::write(folder.path().join("a"), "a\n").unwrap();
    let off = [("AGENT_GUARD_LOG_MODE", "off")];
    assert_eq!(run(&folder, &["scan-path", "a"], &off).0, 0);
    assert_eq!(run(&folder, &["logs"], &off).0, 0);
    assert!(!folder.path().join("home/.local").exists());
}

#[test]
fn a_new_session_makes_the_link_name_the_version_of_its_plugin() {
    let folder = Folder::new("candidate");
    fs::create_dir(folder.path().join("home")).unwrap();
    let current = folder.path().join("current");
    symlink("3.22.7", &current).unwrap();
    for version in ["4.0.0-rc.1", "4.0.0-rc.2", "4.0.0"] {
        let program = folder
            .path()
            .join(version)
            .join("libexec/system/agent-guard");
        fs::create_dir_all(program.parent().unwrap()).unwrap();
        copy_program(Path::new(env!("CARGO_BIN_EXE_agent-guard")), &program);
        let mut hook = Command::new(&program)
            .args(["hook", "claude", "hook-session-start"])
            .env_clear()
            .env("HOME", folder.path().join("home"))
            .env("PATH", "/usr/bin:/bin")
            .current_dir(folder.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let input = r#"{"source": "startup"}"#;
        hook.stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        hook.wait().unwrap();
        assert_eq!(fs::read_link(&current).unwrap(), Path::new(version));
    }
}

#[test]
fn a_command_that_does_not_exist_is_told() {
    let folder = Folder::new("usage");
    for args in [
        &[][..],
        &["scan"],
        &["scan-path"],
        &["scan-staged", "x"],
        &["mask-file", "-x"],
        &["mask-file", "a", "b"],
    ] {
        let (code, _, said) = run(&folder, args, &[]);
        assert_eq!(code, 2, "{args:?}");
        assert!(said.starts_with("usage: "), "{args:?}");
    }
}
