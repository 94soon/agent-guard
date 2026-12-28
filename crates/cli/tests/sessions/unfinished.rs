use std::time::{Duration, Instant};

use super::*;

/// More values than one check can list, for a rule that finds each `x`.
const GREEDY: &str = "version = 1\nrules = [{ id = 'greedy', regex = 'x' }]\n";
const MANY: usize = 100_001;

#[test]
fn a_check_that_gets_no_input_ends_in_time() {
    let session = Session::new("late");
    // The host stops these hooks after 5 and after 10 seconds.
    let events = [("hook-session-start", 5), (PROMPT, 10)];
    let running = events.map(|(event, limit)| (Instant::now(), session.start(event), limit));
    for (start, mut child, limit) in running {
        let stdin = child.stdin.take();
        let answer = answer(child);
        assert!(start.elapsed() < Duration::from_secs(limit));
        drop(stdin);
        let said = answer.stdout.clone() + &answer.stderr;
        assert!(said.contains("did not finish"), "{said}");
        if limit == 10 {
            assert_eq!(answer.reason(), "check_failed");
            assert!(answer.stderr.contains("retry=same-call"), "{said}");
        }
    }
}

#[test]
fn an_answer_that_nobody_can_read_still_blocks() {
    let session = Session::new("unread");
    for event in [PRE, POST] {
        let mut child = session.start(event);
        drop(child.stdout.take());
        let mut input = bash("cat .env");
        input["tool_response"] = json!({"stdout": token()});
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.to_string().as_bytes()).unwrap();
        drop(stdin);
        assert_eq!(child.wait().unwrap().code(), Some(2), "{event}");
    }
}

#[test]
fn a_search_for_secrets_that_fails_is_told_on_every_event() {
    for host in ["claude", "codex"] {
        let session = Session::of(host, "greedy");
        session.set("secrets.toml", GREEDY);
        let many = "x".repeat(MANY);
        for answer in [
            session.bash(&format!("echo {many}")),
            session.hook(PROMPT, json!({"prompt": many})),
            session.hook(
                PRE,
                json!({"tool_name": "Write", "tool_input": {"file_path": "a", "content": many}}),
            ),
        ] {
            assert_eq!(answer.reason(), "check_failed");
        }
        let withheld = session.ran("ls", &many);
        assert_eq!(withheld.code, 2);
        assert!(withheld.stdout.len() < 1000 && withheld.stdout.contains("[REDACTED]"));

        session.write("work/a", &many);
        assert_eq!(session.ran("make", "").reason(), "check_failed");
        let stop = session.hook(STOP, json!({}));
        assert_eq!(stop.code, 0);
        assert!(stop.stderr.contains("did not finish"), "{}", stop.stderr);
    }
}

#[test]
fn changes_that_cannot_be_read_never_look_clean() {
    type Break = fn(&mut Session);
    let states: [(&str, Break); 3] = [
        ("index", |session| {
            session.write("work/.git/index", "broken")
        }),
        ("new-file", |session| {
            session.write("work/new", "a");
            allow(&session.path("work/new"), 0);
        }),
        ("diff", |session| {
            let git = "#!/bin/sh\ncase \" $* \" in *' diff '*) exit 1 ;; esac\nexec /usr/bin/git \"$@\"\n";
            let bin = session.path("bin");
            fs::create_dir(&bin).unwrap();
            common::write_program(&bin.join("git"), git);
            let path = format!("{}:/usr/bin:/bin", bin.display());
            session.variables.push(("PATH", path));
        }),
    ];
    for (name, damage) in states {
        let mut session = Session::new(name);
        session.write("work/a", "a\n");
        session.git("add a");
        damage(&mut session);
        let commit = session.bash("git add . && git commit -m x");
        assert_eq!(commit.reason(), "check_failed", "{name}");
        let after = session.ran("make", "");
        assert_eq!(after.reason(), "check_failed", "{name}");
        let stop = session.hook(STOP, json!({}));
        assert_eq!(stop.code, 0, "{name}");
        assert!(stop.stderr.contains("did not finish"), "{}", stop.stderr);
    }
}
