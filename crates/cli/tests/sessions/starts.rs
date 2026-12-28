use std::os::unix::process::CommandExt;
use std::thread;
use std::time::{Duration, Instant};

use super::*;

/// What `doctor` says of a Codex that is this shell script, and what it sent to
/// it.
fn ask_codex(name: &str, script: &str) -> (Session, String, String) {
    let mut session = Session::new(name);
    let bin = session.path("bin");
    fs::create_dir(&bin).unwrap();
    let head = "#!/bin/sh\nhear() { read -r line; echo \"$line\" >>\"$HOME/heard\"; }\n";
    common::write_program(&bin.join("codex"), &format!("{head}{script}\n"));
    let path = format!("{}:/usr/bin:/bin", bin.display());
    session.variables.push(("PATH", path));
    let output = session.command(PROGRAM).arg("doctor").output().unwrap();
    let said = String::from_utf8(output.stdout).unwrap();
    let said = said.lines().filter(|line| line.contains("Codex"));
    let said = said.collect();
    let heard = fs::read_to_string(session.path("heard")).unwrap_or_default();
    (session, said, heard)
}

/// A Codex that lists the hooks of the plugin, `change` with each.
fn listing(errors: Value, change: impl Fn(&mut Value)) -> String {
    let manifest = fs::read_to_string(Path::new(PLUGIN).join("hooks.json")).unwrap();
    let manifest: Value = manifest.parse().unwrap();
    let hook = |name: &String| {
        let name = name[..1].to_lowercase() + &name[1..];
        let mut hook = json!({
            "pluginId": "agent-guard@agent-guard", "eventName": name,
            "trustStatus": "trusted", "enabled": true,
        });
        change(&mut hook);
        hook
    };
    let hooks: Vec<Value> = { manifest["hooks"].as_object().unwrap() }
        .keys()
        .map(hook)
        .collect();
    let list = json!({"id": 2, "result": {"data": [{"hooks": hooks, "errors": errors}]}});
    format!("hear; echo '{{\"id\":1,\"result\":{{}}}}'; hear; hear; echo '{list}'")
}

#[test]
fn codex_is_asked_about_the_hooks_that_the_plugin_has() {
    let (session, said, heard) = ask_codex("codex-trusts", &listing(json!([]), |_| ()));
    assert!(said.contains("Codex trusts the hooks"), "{said}");
    let heard: Vec<Value> = heard.lines().map(|line| line.parse().unwrap()).collect();
    let methods: Vec<_> = heard.iter().map(|call| &call["method"]).collect();
    assert_eq!(methods, ["initialize", "initialized", "hooks/list"]);
    let folder = session.path("work").canonicalize().unwrap();
    assert_eq!(heard[2]["params"]["cwds"], json!([folder]));

    // A hook that does not run counts more than an error.
    let modified = listing(json!(["an error"]), |hook| {
        if hook["eventName"] == "stop" {
            hook["trustStatus"] = "modified".into();
        }
    });
    let (_, said, _) = ask_codex("codex-modified", &modified);
    assert!(said.contains("Codex skips these hooks"), "{said}");
    assert!(said.contains(": stop."), "{said}");
}

#[test]
fn a_codex_that_does_not_answer_is_never_said_to_trust_the_hooks() {
    let hello = "hear; echo '{\"id\":1,\"result\":{}}'; hear; hear";
    for (name, script, why) in [
        ("ends", "exit 1", "it did not answer initialize"),
        (
            "broken",
            "hear; echo '{\"id\":1'",
            "it did not answer initialize",
        ),
        (
            "other",
            "hear; echo '{\"id\":7,\"result\":{}}'",
            "it did not answer initialize",
        ),
        (
            "refuses",
            "hear; echo '{\"id\":1,\"error\":{}}'",
            "it refused initialize",
        ),
        ("no-list", hello, "it did not answer hooks/list"),
    ] {
        let (_, said, _) = ask_codex(&format!("codex-{name}"), script);
        assert!(said.contains("is not known: "), "{name}: {said}");
        // The pipe can close before or after the question is written.
        let is_closed = said.contains("Broken pipe");
        assert!(said.contains(why) || is_closed, "{name}: {said}");
    }
}

#[test]
fn a_codex_that_hangs_is_ended_with_the_programs_it_started() {
    let start = Instant::now();
    let hangs = "sleep 60 & echo $! >\"$HOME/pid\"; wait";
    let (session, said, _) = ask_codex("codex-hangs", hangs);
    assert!(start.elapsed() < Duration::from_secs(20));
    assert!(said.contains("it did not answer initialize"), "{said}");
    let pid = fs::read_to_string(session.path("pid")).unwrap();
    let is_there = || {
        let mut ps = Command::new("ps");
        let ps = ps.args(["-o", "stat=", "-p", pid.trim()]).output().unwrap();
        let state = String::from_utf8(ps.stdout).unwrap();
        // What ended can wait for its parent to notice.
        !state.trim().is_empty() && !state.starts_with('Z')
    };
    while is_there() {
        assert!(start.elapsed() < Duration::from_secs(20), "{pid}");
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_user_can_keep_the_doctor_from_starting_codex() {
    let session = Session::new("codex-off");
    session.set("settings", "AGENT_GUARD_CODEX_TRUST_CHECK=off\n");
    fs::create_dir(session.path("bin")).unwrap();
    let codex = "#!/bin/sh\n: >\"$HOME/started\"\n";
    common::write_program(&session.path("bin/codex"), codex);
    let path = format!("{}:/usr/bin:/bin", session.path("bin").display());
    let mut doctor = session.command(PROGRAM);
    let doctor = doctor.arg("doctor").env("PATH", path).output().unwrap();
    assert!(doctor.status.success(), "{doctor:?}");
    assert!(!session.path("started").exists());
}

/// Blocks a signal the way a host with threads of its own can leave it.
fn block_sigchld() -> std::io::Result<()> {
    // SAFETY: the set is made before it is used, and all three calls may run
    // between the fork and the start of the program.
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGCHLD);
        match libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        }
    }
}

#[test]
fn a_host_that_blocks_sigchld_gets_every_answer() {
    let session = Session::new("sigchld");
    let run = session.install().join("hooks/run");
    session.write("work/a", token());
    session.git("add a");
    let shells = ["/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh"];
    for shell in shells.iter().filter(|shell| Path::new(shell).exists()) {
        // The check of a commit starts git.
        for (command, code) in [("git commit -m x", 2), ("ls", 0)] {
            let mut hook = session.command(shell);
            hook.arg(&run)
                .args(["claude", PRE])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            // SAFETY: see `block_sigchld`.
            unsafe { hook.pre_exec(block_sigchld) };
            let mut child = hook.spawn().unwrap();
            let mut stdin = child.stdin.take().unwrap();
            write!(stdin, "{}", bash(command)).unwrap();
            drop(stdin);
            let answer = answer(child);
            assert_eq!(answer.code, code, "{shell} {command}: {}", answer.stderr);
        }
    }
}
