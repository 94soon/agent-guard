use std::time::{SystemTime, UNIX_EPOCH};

use super::*;

const STATE: &str = ".local/state/agent-guard";

fn names(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).unwrap();
    let name = |entry: std::io::Result<fs::DirEntry>| entry.unwrap().file_name();
    let mut names: Vec<_> = entries
        .map(|entry| name(entry).into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn logs(session: &Session, args: &[&str]) -> String {
    let output = session.command(PROGRAM).arg("logs").args(args).output();
    String::from_utf8(output.unwrap().stdout).unwrap()
}

#[test]
fn the_log_holds_no_text_of_a_call_and_only_the_user_reads_it() {
    let session = Session::new("private");
    let secret = token();
    session.bash("cat private-name/.env");
    session.bash("frobnicate private-name");
    session.ran("private-name", &secret);
    session.hook(
        PROMPT,
        json!({"prompt": "private-name", "session_id": "private-name"}),
    );
    let folder = session.path(STATE);
    let mut records = names(&folder);
    records.retain(|name| name.starts_with("event-"));
    assert_eq!(records.len(), 4);
    for name in &records {
        let file = folder.join(name);
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let text = fs::read_to_string(file).unwrap();
        for word in [
            "private-name",
            "frobnicate",
            &secret,
            "s1",
            session.path("").to_str().unwrap(),
        ] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }
}

#[test]
fn the_log_counts_the_blocks_by_their_reason_and_names_each_outcome() {
    let session = Session::new("counts");
    session.bash("ls");
    session.bash("cat .env");
    session.bash("cat a.key");
    session.bash("printenv");
    session.ran("ls", &token());
    session.write("work/.git/index", "broken");
    session.hook(STOP, json!({}));
    let shown = logs(&session, &[]);
    assert!(
        shown.contains("  2 protected_file\n  1 secret_command\n"),
        "{shown}"
    );
    let exported = logs(&session, &["export"]);
    for (outcome, count) in [("pass", 1), ("blocked", 3), ("masked", 1), ("degraded", 1)] {
        let field = format!(r#""outcome":"{outcome}""#);
        assert_eq!(
            exported.matches(&field).count(),
            count,
            "{field}\n{exported}"
        );
    }
}

#[test]
fn old_records_go_and_every_other_file_stays() {
    let session = Session::new("prune");
    session.bash("ls");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let old = now - 8 * 24 * 60 * 60;
    let others = [
        "notes.md".to_owned(),
        format!("event-{old}-abc"),
        format!("event-{old}-abcdef.txt"),
        format!("other-{old}-abcdef"),
    ];
    let gone = format!("event-{old}-abcdef");
    for name in others.iter().chain([&gone]) {
        session.write(&format!("{STATE}/{name}"), "");
    }
    session.bash("ls");
    let left = names(&session.path(STATE));
    assert!(!left.contains(&gone));
    assert!(others.iter().all(|name| left.contains(name)), "{left:?}");
}

#[test]
fn a_link_in_place_of_a_private_folder_is_not_followed() {
    for linked in [STATE, &format!("{STATE}/notes")] {
        let session = Session::new("linked");
        fs::create_dir(session.path("elsewhere")).unwrap();
        allow(&session.path("elsewhere"), 0o700);
        let link = session.path(linked);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        allow(link.parent().unwrap(), 0o700);
        symlink(session.path("elsewhere"), link).unwrap();
        session.write("work/.env", "x\n");
        assert_eq!(session.bash("ls").reason(), "");
        // What this search leaves out has to be kept somewhere.
        assert_eq!(session.bash("rg x").reason(), "check_failed");
        assert_eq!(names(&session.path("elsewhere")), [""; 0], "{linked}");
    }
}
