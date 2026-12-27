//! Runs the commands that a user or a build server runs.

use std::fs;
use std::process::Command;

use secret_filter_fake::{fake, seed};

#[path = "../src/tests.rs"]
mod common;

use common::Folder;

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
