use std::time::{Duration, Instant};

use super::*;

fn sees(session: &Session, prompt: &str) -> bool {
    let cwd = session.path("work");
    let answer = session.hook(PROMPT, json!({"prompt": prompt, "cwd": cwd}));
    answer.reason() == "protected_file"
}

#[test]
fn a_mention_is_found_after_every_blank_and_in_every_name() {
    let session = Session::new("mentions");
    for name in [
        "tls.key",
        "tab\there.key",
        "line\nbreak.key",
        "a#b.key",
        "back\\slash.key",
        "notes.md",
    ] {
        session.write(&format!("work/{name}"), "");
    }
    symlink("tls.key", session.path("work/linked.md")).unwrap();
    for blank in ["\u{a0}", "\u{3000}", "\u{feff}", "\u{b}", "\r", "\n", "\t"] {
        assert!(sees(&session, &format!("see{blank}@tls.key")), "{blank:?}");
        assert!(
            sees(&session, &format!("@tls.key{blank}please")),
            "{blank:?}"
        );
    }
    for prompt in [
        "@\"tab\there.key\"",
        "@\"line\nbreak.key\"",
        "@a#b.key",
        "@tls.key#L1-2",
        "@back\\slash.key",
        "@linked.md",
        "@none/../tls.key",
    ] {
        assert!(sees(&session, prompt), "{prompt:?}");
    }
    for prompt in ["@notes.md", "@none.key", "mail me@tls.key", "tls.key"] {
        assert!(!sees(&session, prompt), "{prompt:?}");
    }
}

#[test]
fn a_mention_blocks_where_the_host_names_no_folder() {
    let session = Session::new("no-folder");
    for cwd in [Value::Null, json!(""), json!(3), json!(["x"])] {
        for (prompt, reason) in [("see @notes.md", "check_failed"), ("mail me@a.b", "")] {
            let answer = session.hook(PROMPT, json!({"prompt": prompt, "cwd": cwd}));
            assert_eq!(answer.reason(), reason, "{prompt} in {cwd}");
        }
    }
}

#[test]
fn a_mention_of_a_committed_file_passes_while_it_is_unchanged() {
    let session = Session::new("committed");
    session.write("work/tls.key", "a\n");
    session.git("add .");
    session.git("commit -qm one");
    assert!(!sees(&session, "@tls.key"));
    session.write("work/tls.key", "b\n");
    assert!(sees(&session, "@tls.key"));
}

#[test]
fn a_long_prompt_is_checked_in_time() {
    let session = Session::new("long");
    session.write("work/tls.key", "");
    let start = Instant::now();
    let names = "@a/b.key ".repeat(100_000);
    assert!(sees(&session, &(names + "@tls.key")));
    let blanks = "@\"".repeat(400_000);
    assert!(sees(&session, &(blanks + " @tls.key")));
    // The check gives up after 7 seconds.
    assert!(start.elapsed() < Duration::from_secs(7));
}
