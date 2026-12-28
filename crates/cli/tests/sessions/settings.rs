use super::*;

const ACME: &str = "[[rules]]\nid = 'acme'\nregex = 'acme-[0-9]{4}'\n";

#[test]
fn only_the_personal_settings_choose_the_rules_for_secrets() {
    for host in ["claude", "codex"] {
        let mut session = Session::of(host, "gitleaks");
        session.set("own.toml", ACME);
        let own = session.path(".config/agent-guard/own.toml");
        let own = own.to_str().unwrap().to_owned();
        let secret = format!("echo {}", token());

        session
            .variables
            .push(("AGENT_GUARD_GITLEAKS_CONFIG", own.clone()));
        assert_eq!(session.bash("echo acme-1234").reason(), "");
        assert_eq!(session.bash(&secret).reason(), "secret_value");
        session.variables.pop();

        session.set("settings", &format!("AGENT_GUARD_GITLEAKS_CONFIG={own}\n"));
        assert_eq!(session.bash("echo acme-1234").reason(), "secret_value");
        assert_eq!(session.bash(&secret).reason(), "");
        assert!(!session.ran("ls", "acme-1234").stdout.contains("acme-1234"));

        // The agent can write a file into the folder that this would come from.
        session.write("work/base.toml", ACME);
        for config in ["[[rules", "[extend]\npath = 'base.toml'\n"] {
            session.set("own.toml", config);
            assert_eq!(session.bash("ls").reason(), "check_failed", "{config}");
            let prompt = session.hook(PROMPT, json!({"prompt": "hi"}));
            assert_eq!(prompt.reason(), "check_failed", "{config}");
        }
    }
}

#[test]
fn a_gitleaksignore_of_the_repository_counts_for_files_of_it_only() {
    let session = Session::new("ignore");
    let token = token();
    let mut entries = String::new();
    for path in ["", "-", "stdin", "a", "/w/a"] {
        for rule in ["github-pat", "vendor-token"] {
            entries += &format!("{path}:{rule}:1\n:{path}:{rule}:1\n");
        }
    }
    let write = json!({
        "tool_name": "Write", "tool_input": {"file_path": "a", "content": token},
    });
    let check = |session: &Session| {
        assert_eq!(
            session.bash(&format!("echo {token}")).reason(),
            "secret_value"
        );
        assert_eq!(session.hook(PRE, write.clone()).reason(), "secret_value");
        let prompt = session.hook(PROMPT, json!({"prompt": token}));
        assert_eq!(prompt.reason(), "secret_value");
        let shown = session.ran("ls", &token).stdout;
        assert!(shown.contains("[REDACTED]") && !shown.contains(&token));
    };
    session.write("work/.gitleaksignore", &entries);
    check(&session);
    session.write("work/a", &token);
    session.git("add a");
    let commit = session.bash("git commit -m x");
    assert_eq!(commit.reason(), "", "{}", commit.stderr);

    fs::remove_file(session.path("work/.gitleaksignore")).unwrap();
    symlink("none", session.path("work/.gitleaksignore")).unwrap();
    check(&session);
    assert_ne!(session.bash("git commit -m x").reason(), "");
}

#[test]
fn a_personal_file_that_cannot_be_trusted_or_read_blocks_every_call() {
    let blocks = |session: &Session, state: &str| {
        let answer = session.bash("ls");
        assert_eq!(answer.reason(), "check_failed", "{state}");
        assert!(answer.stderr.contains(".config/agent-guard"), "{state}");
        allow(&session.path(".config/agent-guard"), 0o700);
    };
    for name in ["settings", "rules.toml", "secrets.toml", "policies/a.json"] {
        let file = format!(".config/agent-guard/{name}");
        let session = Session::new(&format!("file-{}", name.replace('/', "-")));
        session.write(&file, "");
        let path = session.path(&file);
        let link = |to: &Path| {
            fs::remove_file(&path).unwrap();
            symlink(to, &path).unwrap();
        };
        link(&session.path("none"));
        blocks(&session, "a link that leads nowhere");
        if name == "policies/a.json" {
            allow(path.parent().unwrap(), 0);
            blocks(&session, "a folder of packs that cannot be read");
            allow(path.parent().unwrap(), 0o700);
            continue;
        }
        session.write("work/theirs", "version = 1\n");
        link(&session.path("work/theirs"));
        blocks(&session, "a link into a repository");
        link(&session.path("none"));
        session.write("none", "version = 1\n");
        allow(&session.path("none"), 0);
        blocks(&session, "a file that cannot be read");
        allow(&session.path(".config/agent-guard"), 0);
        blocks(&session, "a folder that cannot be read");
    }
}

#[test]
fn no_variable_moves_the_personal_folder() {
    let mut session = Session::new("xdg");
    session.set(
        "rules.toml",
        "version = 1\n[[rule]]\nid = 'a'\ncommand = 'make'\neffect = 'deny'\n",
    );
    session.write("work/config/agent-guard/settings", "nonsense\n");
    let folder = session.path("work/config").display().to_string();
    session.variables.push(("XDG_CONFIG_HOME", folder));
    assert_eq!(session.bash("make").reason(), "added_rule");
    assert_eq!(session.bash("ls").reason(), "");
}

#[test]
fn the_lists_of_the_user_count_from_the_personal_settings_only() {
    let mut session = Session::new("lists");
    session.set("names", "vault-*\n");
    session.set("patterns", "# mine\ndrop +table\n");
    let folder = session.path(".config/agent-guard");
    let lines = [
        ("AGENT_GUARD_DENY_READ_PATHS", "names"),
        ("AGENT_GUARD_DENY_BASH_PATTERNS", "patterns"),
    ];
    let path = |name: &str| folder.join(name).display().to_string();
    for (name, file) in lines {
        session.variables.push((name, path(file)));
    }
    let answers = |session: &Session| {
        ["cat vault-1", "cat .env", "echo 'drop  table a'"]
            .map(|command| session.bash(command).reason().to_owned())
    };
    assert_eq!(answers(&session), ["", "protected_file", ""]);
    let settings: String = lines
        .map(|(name, file)| format!("{name}={}\n", path(file)))
        .concat();
    session.set("settings", &settings);
    assert_eq!(answers(&session), ["protected_file", "", "secret_command"]);
    session.set("patterns", "a\n(b\n");
    let answer = session.bash("ls");
    assert_eq!(answer.reason(), "check_failed");
    assert!(answer.stderr.contains("line 2"), "{}", answer.stderr);
}
