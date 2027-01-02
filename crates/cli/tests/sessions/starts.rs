use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::thread;
use std::time::{Duration, Instant};

use super::*;

/// What `doctor` says of a Codex that is this shell script, which can keep what
/// it hears.
fn ask_codex(session: &mut Session, script: &str) -> String {
    let output = doctor(session, script).output().unwrap();
    let said = String::from_utf8(output.stdout).unwrap();
    said.lines().filter(|line| line.contains("Codex")).collect()
}

fn doctor(session: &mut Session, script: &str) -> Command {
    let bin = session.path("bin");
    fs::create_dir(&bin).unwrap();
    let head = "#!/bin/sh\nhear() { read -r line; echo \"$line\" >>\"$HOME/heard\"; }\n";
    common::write_program(&bin.join("codex"), &format!("{head}{script}\n"));
    let path = format!("{}:/usr/bin:/bin", bin.display());
    session.variables.push(("PATH", path));
    let mut doctor = session.command(PROGRAM);
    doctor.arg("doctor");
    doctor
}

/// A Codex that never answers, and tells the id of a program that it started.
const HANGS: &str = "sleep 60 & echo $! >\"$HOME/draft\"; mv \"$HOME/draft\" \"$HOME/pid\"; wait";

/// Waits for the end of the program that `HANGS` started.
fn wait_for_its_end(session: &Session) {
    let start = Instant::now();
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

fn send(signal: i32, child: &Child) {
    // SAFETY: the call takes no pointers, and nobody waited for the child yet.
    assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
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
    let mut session = Session::new("codex-trusts");
    let said = ask_codex(&mut session, &listing(json!([]), |_| ()));
    assert!(said.contains("Codex trusts the hooks"), "{said}");
    let heard = fs::read_to_string(session.path("heard")).unwrap();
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
    let said = ask_codex(&mut Session::new("codex-modified"), &modified);
    assert!(said.contains("Codex skips these hooks"), "{said}");
    assert!(said.contains(": stop."), "{said}");
}

#[test]
fn a_codex_that_does_not_answer_is_never_said_to_trust_the_hooks() {
    let hello = "hear; echo '{\"id\":1,\"result\":{}}'; hear; hear";
    let silent = "it did not answer initialize";
    for (script, why) in [
        ("exit 1", silent),
        ("hear; echo '{\"id\":1'", silent),
        ("hear; echo '{\"id\":7,\"result\":{}}'", silent),
        (
            "hear; echo '{\"id\":1,\"error\":{}}'",
            "it refused initialize",
        ),
        (hello, "it did not answer hooks/list"),
    ] {
        let said = ask_codex(&mut Session::new("codex-silent"), script);
        assert!(said.contains("is not known: "), "{script}: {said}");
        // The pipe can close before or after the question is written.
        let is_closed = said.contains("Broken pipe");
        assert!(said.contains(why) || is_closed, "{script}: {said}");
    }
}

#[test]
fn a_codex_that_hangs_is_ended_with_the_programs_it_started() {
    let start = Instant::now();
    let mut session = Session::new("codex-hangs");
    let said = ask_codex(&mut session, HANGS);
    assert!(start.elapsed() < Duration::from_secs(20));
    assert!(said.contains("it did not answer initialize"), "{said}");
    wait_for_its_end(&session);
}

#[test]
fn a_doctor_that_is_ended_leaves_no_codex() {
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
        let mut session = Session::new(&format!("codex-ended-{signal}"));
        let mut doctor = doctor(&mut session, HANGS);
        let mut doctor = doctor.stdout(Stdio::null()).spawn().unwrap();
        while !session.path("pid").exists() {
            // It gives Codex 10 seconds.
            assert_eq!(doctor.try_wait().unwrap(), None);
            thread::sleep(Duration::from_millis(20));
        }
        send(signal, &doctor);
        assert_eq!(doctor.wait().unwrap().signal(), Some(signal));
        wait_for_its_end(&session);
    }
}

#[test]
fn a_hook_that_the_host_stops_leaves_no_program() {
    let session = Session::new("stopped");
    let run = session.install().join("hooks/run");
    for shell in ["/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh"] {
        if !Path::new(shell).exists() {
            continue;
        }
        let mut hook = session.command(shell);
        hook.arg(&run)
            .args(["claude", PRE])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = hook.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // More than a pipe holds, so the program reads when this is written. The
        // input has no end, and the program waits for it.
        stdin.write_all(&[b' '; 1 << 18]).unwrap();
        let start = Instant::now();
        send(libc::SIGTERM, &child);
        // The output is open for as long as one of them runs.
        let status = child.wait_with_output().unwrap().status;
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{shell}");
        assert!(start.elapsed() < Duration::from_secs(20), "{shell}");
        drop(stdin);
    }
}

/// In a container a host that still waits can look the same.
#[cfg(target_os = "macos")]
#[test]
fn a_hook_whose_host_is_gone_when_it_starts_ends() {
    let session = Session::new("left");
    let mut shell = session.command("/bin/sh");
    let left = "{ sleep 1; exec \"$0\" hook claude \"$1\"; } <&0 & exit 0";
    shell
        .args(["-c", left, PROGRAM, PRE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let start = Instant::now();
    let mut child = shell.spawn().unwrap();
    let stdin = child.stdin.take().unwrap();
    // The output is open for as long as the program runs.
    child.wait_with_output().unwrap();
    assert!(start.elapsed() < Duration::from_secs(20));
    drop(stdin);
}

#[test]
fn the_user_can_keep_the_doctor_from_starting_codex() {
    let mut session = Session::new("codex-off");
    session.set("settings", "AGENT_GUARD_CODEX_TRUST_CHECK=off\n");
    assert_eq!(ask_codex(&mut session, "echo >\"$HOME/heard\""), "");
    assert!(!session.path("heard").exists());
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
