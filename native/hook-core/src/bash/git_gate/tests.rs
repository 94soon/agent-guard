use super::*;
use crate::golden::{cases, Outcome};
use std::os::unix::fs::PermissionsExt;

// The environment the golden tables were made in: HOME=/h, no other variable
// the gate reads.
fn golden_env(name: &[u8]) -> Vec<u8> {
    match name {
        b"HOME" => b"/h".to_vec(),
        _ => Vec::new(),
    }
}

fn host() -> Host {
    Host {
        cwd: PathBuf::from("/"),
        path: "/usr/bin:/bin".into(),
        env: golden_env,
    }
}

fn same(function: &str, port: impl Fn(&[u8], &str) -> (i32, Vec<u8>)) {
    for case in cases(function) {
        let (status, stdout) = port(case.input.as_bytes(), &case.mode);
        let got = Outcome {
            status,
            stdout,
            stderr: Vec::new(),
            globals: Vec::new(),
        };
        for (locale, expected) in &case.outcomes {
            assert!(
                got == *expected,
                "{function}: input {:?} mode {:?} locale {locale}\nshell: {} {:?}\nrust:  {} {:?}",
                case.input,
                case.mode,
                expected.status,
                String::from_utf8_lossy(&expected.stdout),
                got.status,
                String::from_utf8_lossy(&got.stdout),
            );
        }
    }
}

fn joined(records: &[Record]) -> Vec<u8> {
    records
        .iter()
        .flat_map(|r| [r, &b"\n"[..]].concat())
        .collect()
}

fn flag(value: bool) -> char {
    char::from(b'0' + u8::from(value))
}

// printf writes a line even for no record.
fn printed(records: &[Record]) -> Vec<u8> {
    match joined(records) {
        out if out.is_empty() => b"\n".to_vec(),
        out => out,
    }
}

#[test]
fn git_gate_records_gives_what_the_shell_gives() {
    same("git_gate_records", |text, _| {
        let [own, child] = [false, true].map(|runner| printed(&git_gate_records(text, runner)));
        (0, [&own[..], b"child\n", &child].concat())
    });
}

#[test]
fn git_gate_command_vars_gives_what_the_shell_gives() {
    same("git_gate_command_vars", |text, _| {
        if !text.contains(&b'$') {
            return (0, Vec::new());
        }
        let vars = git_gate_command_vars(text, &git_gate_records(text, false), b"/h");
        let mut lines: Vec<Record> = vars
            .spread
            .iter()
            .map(|n| [b"S\t", &n[..]].concat())
            .collect();
        for (kind, list) in [(b"R\t", &vars.resolved), (b"A\t", &vars.plain)] {
            lines.extend(list.iter().map(|(n, v)| [kind, &n[..], b"\t", v].concat()));
        }
        lines.sort();
        (0, joined(&lines))
    });
}

#[test]
fn is_git_commit_or_push_gives_what_the_shell_gives() {
    let host = host();
    same("is_git_commit_or_push", |text, _| {
        let (matched, out) = Gate::new(&host, text).is_git_commit_or_push(b"/");
        (i32::from(!matched), out)
    });
}

#[test]
fn git_gate_fallback_scan_gives_what_the_shell_gives() {
    let host = host();
    same("git_gate_fallback_scan", |text, _| {
        let records = git_gate_records(text, false);
        let found = Gate::new(&host, text).fallback_scan(false, records);
        let out = format!("{} {}", flag(found.found), flag(found.flag));
        (0, out.into_bytes())
    });
}

#[test]
fn default_word_mark_gives_what_the_shell_gives() {
    same("default_word_mark", |text, _| {
        match default_word_mark(text, &golden_env) {
            Some(marked) => (0, marked),
            None => (1, Vec::new()),
        }
    });
}

#[test]
fn the_word_predicates_give_what_the_shell_gives() {
    same("git_option_takes_value", |text, _| {
        let records = git_gate_records(text, false);
        let mut out = Vec::new();
        for w in records
            .iter()
            .map(|r| word(r))
            .filter(|w| w.starts_with(b"-"))
        {
            for wrapper in [
                "env",
                "sudo",
                "doas",
                "nice",
                "time",
                "xargs",
                "timeout",
                "stdbuf",
                "ionice",
                "flock",
                "chroot",
                "nsenter",
                "caffeinate",
                "exec",
                "command",
            ] {
                let (takes, option, glued) = wrapper_option(wrapper.as_bytes(), w);
                out.push(flag(takes) as u8);
                out.extend([b" ", &option[..], b" ", glued, b"\n"].concat());
            }
        }
        for record in &records {
            let w = word(record);
            let redirect = git_redirect_word(record).map_or('-', flag);
            let bits: String = [
                git_option_takes_value(w),
                git_stops_at_option(w),
                git_runs_past_option(w),
                is_assignment_token(w),
                is_git_config_env_name(w),
                mentions_git_config_env(w),
                mentions_git_target_env(w),
                is_git_gate_wrapper(w),
                wrapper_operands(w) == 0,
                git_gate_inert_head(w),
                git_gate_doc_head(w),
                git_gate_text_head(w),
                git_gate_code_runner(w),
                git_word_file_name(w),
                git_config_skips_hooks(w),
                git_env_skips_hooks(w),
            ]
            .into_iter()
            .map(flag)
            .collect();
            out.extend(format!("{bits}{redirect} {}\n", git_reason_word(w)).into_bytes());
        }
        (0, out)
    });
}

#[test]
fn the_record_readers_give_what_the_shell_gives() {
    let host = host();
    same("git_commit_stage_records", |text, _| {
        let records = git_gate_records(text, false);
        let mut out = b"stage\n".to_vec();
        out.extend(git_commit_stage_records(&records));
        out.extend(format!("add {}\n", flag(git_add_is_forced(&records))).into_bytes());
        for sub in [&b"commit"[..], b"push"] {
            for spec in [false, true] {
                let all = records.iter().cloned().collect();
                let (off, split) = Gate::new(&host, text).words_skip_hooks(sub, &all, spec, spec);
                out.extend(format!("skip {}{}\n", flag(off), flag(split)).into_bytes());
            }
        }
        let rest = records.get(1..).unwrap_or_default();
        let readers = format!(
            "{}{} {}\n",
            flag(git_unknown_head_args_safe(rest)),
            flag(git_config_sets_hooks(rest)),
            git_redirects_ahead(rest)
        );
        out.extend(readers.into_bytes());
        let (status, target) = match shell_cd_target(rest, b"/h", true, false) {
            Some(target) => (0, target),
            None => (1, Vec::new()),
        };
        out.extend([format!("cd {status} ").as_bytes(), &target, b"\n"].concat());
        for name in ["sh", "eval"] {
            let (status, code) =
                match Gate::new(&host, text).shell_command_code(name.as_bytes(), rest) {
                    ShellCode::Runs(taken, code) => {
                        let mut code = [format!("{taken}:").as_bytes(), &code].concat();
                        // `$(...)` drops the trailing newlines.
                        while code.last() == Some(&b'\n') {
                            code.pop();
                        }
                        (0, code)
                    }
                    ShellCode::Unknown => (1, Vec::new()),
                    ShellCode::None => (2, Vec::new()),
                };
            out.extend([format!("{name} {status} ").as_bytes(), &code, b"\n"].concat());
        }
        for name in ["su", "script", "watch"] {
            match git_gate_sh_runner_code(name.as_bytes(), rest) {
                Some(code) => out.extend([name.as_bytes(), b" 0 ", &code, b"\n"].concat()),
                None => out.extend(format!("{name} 1\n").into_bytes()),
            }
        }
        (0, out)
    });
}
#[test]
fn git_alias_lookup_gives_what_the_shell_gives() {
    let host = host();
    same("git_alias_lookup", |text, _| {
        let options = [
            b"-c\nalias.zz=",
            text.split(|b| *b == b'\n').next().unwrap_or_default(),
        ]
        .concat();
        match Gate::new(&host, text).git_alias_lookup(b"ZZ", b"/", b"", &options, b"") {
            Alias::Expands(alias) => (0, [&alias[..], b"\n"].concat()),
            Alias::No => (1, Vec::new()),
            Alias::Unreadable => (2, Vec::new()),
            Alias::Guess => (3, Vec::new()),
        }
    });
}

// A git that records its arguments, fails for `broken` and lists one
// built-in.
fn fake_git() -> (PathBuf, Host) {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "agag-git-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let git = dir.join("git");
    std::fs::write(
        &git,
        format!(
            "#!/bin/sh\necho \"$*\" >>{0}/calls\ncase \"$*\" in\n--list-cmds=builtins) echo zzbuiltin ;;\n--exec-path) echo {0} ;;\n*broken*) exit 128 ;;\n*killed*) kill -9 $$ ;;\nesac\n",
            dir.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
    let host = Host {
        cwd: PathBuf::from("/"),
        path: dir.clone().into(),
        env: golden_env,
    };
    (dir, host)
}

#[test]
fn git_is_asked_with_the_shell_s_arguments() {
    let (dir, host) = fake_git();
    // A built-in by git's own list, then an alias lookup that finds nothing.
    for (command, matched) in [("git zzbuiltin", false), ("git zzalias", false)] {
        let (got, _) = Gate::new(&host, command.as_bytes()).is_git_commit_or_push(b"/");
        assert_eq!(got, matched, "{command}");
    }
    let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
    let lists = "--list-cmds=builtins\n--list-cmds=deprecated\n";
    assert_eq!(calls, format!("{lists}{lists}config -z --list\n"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_git_that_fails_is_read_as_the_shell_reads_it() {
    let (dir, host) = fake_git();
    // The configuration cannot be read: the command is one the scan cannot
    // resolve.
    let (matched, out) = Gate::new(&host, b"git -c broken=1 zzalias").is_git_commit_or_push(b"/");
    assert!(matched);
    assert_eq!(
        String::from_utf8_lossy(&out),
        "G\nU\nYgit `zzalias` is an alias or external command that could not be expanded\nG\n"
    );
    // A signal is not a clean answer: the call defers.
    assert!(clear(&host, b"git -c killed=1 zzalias", b"/").is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_shell_name_lists_are_the_cli_s() {
    let shell = include_str!("../../../../../plugins/agent-guard/bin/lib/data-shell-names.sh");
    for (name, list) in [
        ("SHELL_SET_VARIABLES_ERE", records::SHELL_SET_VARIABLES),
        (
            "SHELL_STARTUP_VARIABLES_ERE",
            records::SHELL_STARTUP_VARIABLES,
        ),
    ] {
        assert!(shell.contains(&format!("{name}='^({list})$'\n")), "{name}");
    }
}

#[test]
fn clear_answers_only_for_a_command_without_commit_or_push() {
    let host = host();
    for command in [
        "ls -la",
        "git status && git log -1",
        "gh pr view 1",
        "cd /tmp; git -C . diff",
    ] {
        assert_eq!(clear(&host, command.as_bytes(), b"/"), Ok(()), "{command}");
    }
    for command in [
        "git commit -m x",
        "git push",
        "sh -c 'git push'",
        "echo $'\\'' git status",
        "${X:-git} status",
    ] {
        assert_eq!(
            clear(&host, command.as_bytes(), b"/"),
            Err("bash-git-gate"),
            "{command}"
        );
    }
}
