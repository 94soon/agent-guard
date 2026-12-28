use super::*;

fn grep(glob: &Value) -> Value {
    json!({
        "tool_name": "Grep", "tool_use_id": "t1",
        "tool_input": {"pattern": "x", "glob": glob, "output_mode": "content"},
    })
}

#[test]
fn a_grep_that_ran_without_its_exclusions_is_withheld() {
    for setting in ["", "AGENT_GUARD_OUTPUT_REDACT=off\n"] {
        let session = Session::new("grep");
        session.set("settings", setting);
        for name in [".env", "tls.key", "a.ts"] {
            session.write(&format!("work/{name}"), "x\n");
        }
        let changed = session.hook(PRE, grep(&"*".into())).output("updatedInput");
        let glob = changed["glob"].as_str().unwrap();
        assert_eq!(changed["pattern"], "x");
        let (first, _) = glob.rsplit_once(' ').unwrap();
        for (ran, is_shown) in [(glob, true), ("*", false), (first, false), ("", false)] {
            session.hook(PRE, grep(&"*".into()));
            let mut input = grep(&ran.into());
            input["tool_response"] = json!({"mode": "content", "content": "a line"});
            let answer = session.hook(POST, input);
            assert_eq!(answer.code, if is_shown { 0 } else { 2 }, "{ran}");
            let result = answer.output("updatedToolOutput");
            assert_eq!(
                result["content"] == "[REDACTED]",
                !is_shown,
                "{ran}: {result}"
            );
        }
    }
}

#[test]
fn a_search_whose_note_is_damaged_is_withheld() {
    let session = Session::new("note");
    session.write("work/.env", "x\n");
    let note = session.path(".local/state/agent-guard/notes/search-t1");
    type Damage = fn(&Path);
    let damages: [Damage; 3] = [
        |note| fs::write(note, "").unwrap(),
        |note| fs::write(note, [0xff, 0xfe]).unwrap(),
        |note| allow(note, 0),
    ];
    for damage in damages {
        let changed = session.bash("rg x").output("updatedInput");
        damage(&note);
        let answer = session.ran(changed["command"].as_str().unwrap(), "a line");
        assert_eq!(answer.code, 2);
        assert!(!answer.stdout.contains("a line"));
        _ = fs::remove_file(&note);
    }
}

#[test]
fn a_secret_is_found_wherever_a_call_holds_it() {
    let token = token();
    let patch = format!("*** Begin Patch\n*** Add File: a\n+{token}\n*** End Patch\n");
    for (host, tool, input) in [
        ("codex", "apply_patch", json!({"command": patch})),
        (
            "claude",
            "Write",
            json!({"file_path": "a", "content": format!("a\0b\n{token}")}),
        ),
        ("claude", "mcp__x__send", json!(token)),
        ("claude", "mcp__x__send", json!(["a", [token]])),
        (
            "claude",
            "mcp__x__send",
            json!({"a": {"b": [{"c": token}]}}),
        ),
    ] {
        let session = Session::of(host, "calls");
        let call =
            |input: Value| session.hook(PRE, json!({"tool_name": tool, "tool_input": input}));
        assert_eq!(call(input.clone()).reason(), "secret_value", "{tool}");
        let clean = input.to_string().replace(&token, "a");
        assert_eq!(call(clean.parse().unwrap()).reason(), "", "{tool}");
    }
}

#[test]
fn an_edit_that_has_no_fields_blocks() {
    let patch = "*** Begin Patch\n*** Add File: a\n+b\n*** End Patch\n";
    let session = Session::of("codex", "no-fields");
    for tool in ["apply_patch", "Write"] {
        for input in [json!(patch), json!(["a", patch]), json!(3)] {
            let call = json!({"tool_name": tool, "tool_input": input});
            let answer = session.hook(PRE, call);
            assert_eq!(answer.reason(), "check_failed", "{tool} {input}");
        }
        // The text can be the fields.
        let fields = json!({"command": patch, "file_path": "a", "content": "b"});
        for input in [json!(fields.to_string()), fields] {
            let call = json!({"tool_name": tool, "tool_input": input});
            assert_eq!(session.hook(PRE, call).reason(), "", "{tool} {input}");
        }
    }
}

#[test]
fn a_key_of_a_figma_file_is_told_by_its_length() {
    let session = Session::new("figma");
    let passes = |server: &str, key: &str| {
        let tool = format!("mcp__{server}__get_file");
        let call = json!({"tool_name": tool, "tool_input": {"fileKey": key}});
        session.hook(PRE, call).reason().is_empty()
    };
    for (length, is_key) in [(21, false), (22, true), (23, false)] {
        // Not every part of a value is random enough to be found.
        let key = (seed()..)
            .map(|seed| fake("generic-api-key", seed).value().repeat(2)[..length].to_owned())
            .take(20)
            .find(|key| !passes("other", key))
            .expect("a part that is found");
        assert_eq!(passes("figma", &key), is_key, "{length}: seed {}", seed());
    }
}

#[test]
fn a_result_too_deep_to_be_read_is_withheld() {
    let session = Session::new("deep");
    let mut result = json!(token());
    for _ in 0..200 {
        result = json!([result]);
    }
    let input = json!({"tool_name": "mcp__x__get", "tool_input": {}, "tool_response": result});
    let answer = session.hook(POST, input);
    assert_eq!(answer.code, 2);
    assert!(!(answer.stdout + &answer.stderr).contains(&token()));
}

#[test]
fn a_new_secret_is_found_in_every_file_of_the_repository() {
    let names = [
        "plain",
        "비밀 파일",
        "tab\there",
        "quote\"d",
        "line\nbreak",
        "sub/deep/a",
    ];
    for name in names {
        let session = Session::new("names");
        session.write("work/sub/keep", "");
        session.git("add .");
        session.git("commit -qm one");
        session.write(&format!("work/{name}"), token());
        // A call in another folder of the repository.
        let folder = session.path("work/sub");
        let mut input = bash("make");
        input["cwd"] = folder.to_str().into();
        input["tool_response"] = json!({"stdout": ""});
        assert_eq!(
            session.hook(POST, input).reason(),
            "secret_value",
            "{name:?}"
        );
        let stop = || session.hook(STOP, json!({"cwd": folder}));
        assert_eq!(stop().reason(), "secret_value", "{name:?}");
        // The index alone holds it now.
        session.git("add .");
        session.write(&format!("work/{name}"), "");
        assert_eq!(stop().reason(), "secret_value", "{name:?}");
    }
}

#[test]
fn a_folder_without_a_repository_is_not_looked_through() {
    let session = Session::new("outside");
    session.write("plain/a", token());
    let folder = session.path("plain");
    let mut input = bash("make");
    input["cwd"] = folder.to_str().into();
    input["tool_response"] = json!({"stdout": ""});
    for answer in [
        session.hook(POST, input),
        session.hook(STOP, json!({"cwd": folder})),
    ] {
        assert_eq!((answer.code, &*answer.stdout, &*answer.stderr), (0, "", ""));
    }
}

#[test]
fn a_tool_that_reads_a_link_reads_the_file_behind_it() {
    let session = Session::new("links");
    session.write("work/.env", "A=1\n");
    session.write("work/notes.md", "");
    for (to, name) in [(".env", ".env.example"), ("notes.md", ".env.sample")] {
        symlink(to, session.path("work").join(name)).unwrap();
    }
    for (path, reason) in [(".env.example", "protected_file"), (".env.sample", "")] {
        let path = session.path("work").join(path);
        let read = json!({"tool_name": "Read", "tool_input": {"file_path": path}});
        assert_eq!(session.hook(PRE, read).reason(), reason, "{path:?}");
    }
}

#[test]
fn an_alias_of_the_user_is_followed_to_a_commit() {
    let session = Session::new("alias");
    session.write(".gitconfig", "[alias]\n\tci = commit\n");
    session.write("work/a", token());
    session.git("add a");
    assert_eq!(session.bash("git ci -m x").reason(), "secret_value");
    assert_eq!(session.bash("git st").reason(), "");
}
