use super::*;
use crate::golden::{cases, Outcome};
use crate::tests::{fresh_dir, script};
use crate::RUNDIR_TEST;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

// The environment the golden tables were made in: HOME=/h, no other variable
// the gate reads.
fn golden_env(name: &[u8]) -> Vec<u8> {
    match name {
        b"HOME" => b"/h".to_vec(),
        _ => Vec::new(),
    }
}

// The PATH the golden tables were made with: a git whose command lists are
// fixed, then the system's.
const GOLDEN_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/helpers/golden-git:/usr/bin:/bin"
);

fn host() -> Host {
    Host {
        cwd: PathBuf::from("/"),
        path: GOLDEN_PATH.into(),
        env: golden_env,
    }
}

#[test]
fn enter_goes_only_where_cd_goes() {
    let dir = std::fs::canonicalize(fresh_dir("enter")).unwrap();
    std::fs::create_dir_all(dir.join("a/b")).unwrap();
    std::fs::create_dir(dir.join("closed")).unwrap();
    std::fs::write(dir.join("file"), b"").unwrap();
    std::os::unix::fs::symlink("a/b", dir.join("link")).unwrap();
    let mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(dir.join("closed"), mode).unwrap();
    };
    mode(0);
    // Root enters it all the same.
    let closed = std::fs::metadata(dir.join("closed/.")).is_err();
    for (dirs, at) in [
        ("a", Some("a")),
        ("a/..", Some("")),
        ("a\n..", Some("")),
        ("link", Some("link")),
        ("link/..", None),
        ("link\n..", None),
        ("file", None),
        ("file/..", None),
        ("gone/..", None),
        ("closed", if closed { None } else { Some("closed") }),
        ("closed/..", if closed { None } else { Some("") }),
    ] {
        // Joining nothing adds a slash, which paths compare without.
        let at = at.map(|at| dir.join(at));
        let start = dir.as_os_str().as_bytes();
        let got = git::enter(Path::new("/"), start, dirs.as_bytes());
        assert_eq!(got, at, "{dirs:?}");
    }
    mode(0o700);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn is_git_hook_bypass_gives_what_the_shell_gives() {
    same("is_git_hook_bypass", |text, _| {
        (i32::from(!staged::is_git_hook_bypass(text)), Vec::new())
    });
}

#[test]
fn the_gate_reads_the_hooks_environment_as_the_shell_does() {
    same("git_gate_env", |text, mode| {
        let env: fn(&[u8]) -> Vec<u8> = match mode {
            "gitdir" => |name| match name {
                b"GIT_DIR" => b"/x".to_vec(),
                _ => golden_env(name),
            },
            "cdpath" => |name| match name {
                b"CDPATH" => b"/y".to_vec(),
                _ => golden_env(name),
            },
            "nohome" => |_| Vec::new(),
            "relhome" => |name| match name {
                b"HOME" => b"h".to_vec(),
                _ => Vec::new(),
            },
            other => panic!("mode {other}"),
        };
        let host = Host { env, ..host() };
        let (matched, out) = Gate::new(&host, text).is_git_commit_or_push(b"/");
        (i32::from(!matched), out)
    });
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
        let found = Gate::new(&host, text).fallback_scan(false, &records);
        let out = format!("{} {}", flag(found.found), flag(found.flag));
        (0, out.into_bytes())
    });
}

// If every command of the body copies the rest of it, or every ${...} reads all
// of it, a debug build takes about 20 seconds; read once, 0.2.
#[test]
fn a_long_body_is_read_in_time_that_grows_with_its_length() {
    let body = "const f = (a) => a[0] ? `x${a}` : \"\\n\"; /* v * 2 */\n".repeat(2400);
    let text = ["bash <<EOF\n", &body, "EOF\n"].concat();
    let started = std::time::Instant::now();
    Gate::new(&host(), text.as_bytes()).is_git_commit_or_push(b"/");
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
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
    script(
        &dir.join("git"),
        &format!(
            "#!/bin/sh\necho \"$*\" >>{0}/calls\n[ ! -e {0}/kill-lists ] || case \"$*\" in --list-cmds=*) kill -9 $$ ;; esac\n[ ! -e {0}/fail-deprecated ] || case \"$*\" in --list-cmds=deprecated) exit 1 ;; esac\n[ ! -e {0}/kill-exec ] || case \"$*\" in --exec-path) kill -9 $$ ;; esac\ncase \"$*\" in\n--list-cmds=builtins) echo zzbuiltin ;;\n--exec-path) echo {0}/exec ;;\n*broken*) exit 128 ;;\n*killed*) kill -9 $$ ;;\n*config*) [ ! -e {0}/alias ] || printf 'alias.zzbuiltin\\ncommit\\0' ;;\nesac\n",
            dir.display()
        ),
    );
    // The start that script() waits for may have been recorded.
    let _ = std::fs::remove_file(dir.join("calls"));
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
fn an_external_git_command_is_found_as_the_shell_finds_it() {
    let (dir, host) = fake_git();
    let file = |name: &str, mode: u32| {
        let path = dir.join(name);
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    std::fs::create_dir(dir.join("exec")).unwrap();
    // `command -v` takes a file on PATH as it is, `[ -x ]` only one to run.
    file("git-onpath", 0o644);
    file("exec/git-plain", 0o644);
    file("exec/git-run", 0o755);
    let host = Host {
        cwd: dir.clone(),
        ..host
    };
    for (name, found) in [
        ("onpath", true),
        ("plain", false),
        ("run", true),
        ("none", false),
    ] {
        let got = Gate::new(&host, b"").git_has_external(name.as_bytes());
        assert_eq!(got, found, "{name}");
    }
    // A name with a slash is a path from the hook's directory.
    std::fs::create_dir(dir.join("git-a")).unwrap();
    file("git-a/b", 0o644);
    assert!(Gate::new(&host, b"").git_has_external(b"a/b"));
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
    assert!(check(
        &host,
        b"git -c killed=1 zzalias",
        b"/",
        &mut None,
        &mut no_scan
    )
    .is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

// is_git_commit_or_push of the CLI under dash, with the fake git first on
// PATH: its status, its records, and whether a process death was recorded
// (producer_signal_mark).
fn shell_gate(dir: &Path, text: &str) -> (i32, String, bool) {
    let bin = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/agent-guard/bin/agent-guard"
    );
    let helpers = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/helpers");
    let fns = dir.join("fn");
    std::fs::create_dir_all(&fns).unwrap();
    let lib = Path::new(bin).parent().unwrap().join("lib");
    for name in [
        "git-gate.sh",
        "shell-words.sh",
        "bash-paths.sh",
        "data-shell-names.sh",
    ] {
        std::fs::copy(lib.join(name), fns.join(name)).unwrap();
    }
    let run = |script: &str, names: &[&str]| {
        let status = std::process::Command::new("sh")
            .arg(format!("{helpers}/{script}"))
            .arg(bin)
            .arg(&fns)
            .args(names)
            .status()
            .unwrap();
        assert!(status.success(), "{script}");
    };
    run(
        "extract-functions.sh",
        &["producer_signal_mark", "producer_signal_seen", "text_pipe"],
    );
    run(
        "extract-assignments.sh",
        &["AWK_RECORD_SEPARATOR", "DEFAULT_WORD_MARK"],
    );
    let marked = dir.join("signal");
    let script = format!(
        "for f in {0}/*.sh; do . \"$f\"; done\nPRODUCER_SIGNAL_FILE={1} PRODUCER_SIGNAL_STUCK=\nis_git_commit_or_push \"$1\" /\n",
        fns.display(),
        marked.display()
    );
    let output = std::process::Command::new("/bin/dash")
        .args(["-c", &script, "sh", text])
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("HOME", "/h")
        .env("PROGRAM", "agent-guard")
        .output()
        .unwrap();
    let signalled = std::fs::metadata(&marked).is_ok_and(|m| m.len() > 0);
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        signalled,
    )
}

#[test]
fn a_git_list_or_exec_path_killed_by_a_signal_is_a_failed_one_as_in_the_shell() {
    for (flag, command) in [
        ("kill-lists", "git zzbuiltin"),
        ("kill-lists", "git zzalias"),
        // An earlier write may change the configuration, so the alias is not
        // read and git is asked for its --exec-path.
        ("kill-exec", "echo x >f; git zzalias"),
        ("kill-exec", "echo x >f; git zzalias commit"),
    ] {
        let (dir, host) = fake_git();
        std::fs::write(dir.join(flag), "").unwrap();
        let mut gate = Gate::new(&host, command.as_bytes());
        let (matched, out) = gate.is_git_commit_or_push(b"/");
        let (status, records, signalled) = shell_gate(&dir, command);
        assert_eq!(
            (
                i32::from(!matched),
                String::from_utf8_lossy(&out).into_owned()
            ),
            (status, records),
            "{flag} {command}"
        );
        // Neither marks the call: the core answers it, as the shell does.
        assert!(!signalled && !gate.signalled, "{flag} {command}");
        let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
        let asked = if flag == "kill-lists" {
            "--list-cmds="
        } else {
            "--exec-path"
        };
        assert!(calls.contains(asked), "{flag} {command}: {calls}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}

// git runs an alias over a deprecated built-in, so a built-in is one only when
// git also said which ones are deprecated.
#[test]
fn an_alias_is_read_when_git_does_not_list_the_deprecated_commands() {
    let (dir, host) = fake_git();
    std::fs::write(dir.join("alias"), "").unwrap();
    for (fails, matched) in [(false, false), (true, true)] {
        if fails {
            std::fs::write(dir.join("fail-deprecated"), "").unwrap();
        }
        let (got, out) = Gate::new(&host, b"git zzbuiltin").is_git_commit_or_push(b"/");
        let (status, records, _) = shell_gate(&dir, "git zzbuiltin");
        assert_eq!((got, status == 0), (matched, matched), "{fails}");
        assert_eq!(String::from_utf8_lossy(&out), records, "{fails}");
    }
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

// The stdin of every scan the stand-in scanner got, sorted; and none left.
fn captured(dir: &Path) -> Vec<String> {
    let mut inputs: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let input = std::fs::read(&path).unwrap();
            std::fs::remove_file(path).unwrap();
            String::from_utf8_lossy(&input).into_owned()
        })
        .collect();
    inputs.sort();
    inputs
}

const NEW_REPO: &str = "set -e; git init -q -b main .; git config user.name t; git config user.email t@example.invalid; echo clean >f; git add f; git commit -qm init; secret() { echo 'PRIVATE KEY' >>\"$1\"; }; ";

// What the CLI's check_bash_command and `check` make of the same command over
// the same repository, with one stand-in scanner: the exit status, the block
// and every text scanned. `Err` marks what the port leaves to the CLI.
#[test]
fn a_commit_or_push_is_scanned_and_blocked_as_the_cli_does_it() {
    let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let base = fresh_dir("staged").canonicalize().unwrap();
    let dir = |name: &str| {
        let path = base.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        path
    };
    let [home, run, state, tmp, captures, bin] =
        ["home", "run", "state", "tmp", "captures", "bin"].map(dir);
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .join("../../plugins/agent-guard")
        .canonicalize()
        .unwrap();
    let mock = manifest
        .join("../../tests/fixtures/mock-gitleaks")
        .canonicalize()
        .unwrap();
    let scanner = bin.join("gitleaks");
    script(
        &scanner,
        &format!(
            "#!/bin/sh\n[ ! -e '{0}/fail' ] || [ \"$1\" = version ] || exit 2\nAGENT_GUARD_TEST_SCAN_CAPTURE='{1}' exec sh '{2}' \"$@\"\n",
            base.display(),
            captures.display(),
            mock.display()
        ),
    );
    // An external command git finds by name, executable or not to `command -v`.
    std::fs::write(bin.join("git-zzext"), "").unwrap();
    let jq = crate::path_lookup(std::env::var("PATH").unwrap().as_bytes(), "jq").unwrap();
    let path = format!(
        "{}:/usr/bin:/bin:{}",
        bin.display(),
        jq.parent().unwrap().display()
    );
    let env = crate::Env {
        home: home.display().to_string(),
        path: path.clone().into_bytes(),
        state_dir: state.display().to_string(),
        tmpdir: tmp.display().to_string(),
        gitleaks_dir: bin.display().to_string(),
    };
    *crate::RUNDIR.lock().unwrap() = Some(run);

    // setup, command, and the exit status both give; None where the port
    // leaves the call to the CLI.
    const BLOCKS: Option<i32> = Some(2);
    const PASSES: Option<i32> = Some(0);
    const DEFERS: Option<i32> = None;
    let cases = [
        ("secret f; git add f", "git commit -m x", BLOCKS),
        ("secret f; git add f", "git commit -m x\n\n", BLOCKS),
        ("echo ok >>f; git add f", "git commit -m x", PASSES),
        ("secret f", "git commit -m x", PASSES),
        ("secret f", "git commit -am x", BLOCKS),
        ("secret f", "git commit -m x f", BLOCKS),
        ("secret f", "git add f && git commit -m x", BLOCKS),
        ("secret new", "git commit -m x", PASSES),
        ("secret new", "git add . && git commit -m x", BLOCKS),
        (
            "secret f; git add f; secret new",
            "git add . && git commit -m x",
            BLOCKS,
        ),
        ("secret f; git add f", "git push", BLOCKS),
        (
            "secret f; git add f",
            "git commit -m x && git push",
            BLOCKS,
        ),
        ("", "git commit --no-verify -m x", BLOCKS),
        ("", "git -c core.hooksPath=/dev/null commit -m x", BLOCKS),
        ("", "git -C $D status -n", BLOCKS),
        ("mkdir s; secret f; git add f", "cd s && git commit -m x", BLOCKS),
        ("mkdir s; secret f; git add f", "git -C s commit -m x", BLOCKS),
        (
            "git init -q o; secret o/n; git -C o add n; secret f; git add f",
            "git commit -m x; git -C o commit -m y",
            BLOCKS,
        ),
        (
            "rm -rf .git; git init -q; secret f; git add f; secret f",
            "git commit -a -m x",
            BLOCKS,
        ),
        (
            "git config alias.zz commit; secret f; git add f",
            "git zz -m x",
            BLOCKS,
        ),
        (
            "mkdir h; printf '[alias]\\n zz = push\\n' >h/.gitconfig; secret f; git add f",
            "HOME={repo}/h git zz",
            BLOCKS,
        ),
        ("secret f; git add f", "git zzext", PASSES),
        (
            "git config help.autocorrect 1; secret f; git add f",
            "git comit -m x",
            DEFERS,
        ),
        (
            "mkdir -p a/b; ln -s a/b l; secret f; git add f",
            "cd l/.. && git commit -m x",
            DEFERS,
        ),
        (
            "git checkout -qb o; git commit -qm o --allow-empty; git checkout -q main; git merge -q --no-ff --no-commit o; secret f; git add f",
            "git commit -m x",
            DEFERS,
        ),
        ("secret yarn.lock; git add .", "git commit -m x", DEFERS),
        ("secret f; git add f", "GIT_DIR=.git git commit -m x", DEFERS),
        ("secret f; git add f", "git add -f f && git commit -m x", DEFERS),
        ("", "cd /nonexistent && git commit -m x", DEFERS),
        ("", "git -C {repo}/.. commit -m x", DEFERS),
        (
            "dd if=/dev/zero bs=1024 count=4096 2>/dev/null | tr '\\0' a >big; git add big",
            "git commit -m x",
            DEFERS,
        ),
        ("secret f; git add f; touch ../fail", "git commit -m x", DEFERS),
    ];
    for (number, (setup, command, expected)) in cases.into_iter().enumerate() {
        let repo = dir(&format!("r{number}"));
        let made = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("{NEW_REPO}{setup}")])
            .current_dir(&repo)
            .env("HOME", &home)
            .status()
            .unwrap();
        assert!(made.success(), "{setup}");
        let command = command.replace("{repo}", &repo.display().to_string());

        let event = serde_json::json!({"hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": command}, "cwd": repo});
        let mut cli = std::process::Command::new("/bin/sh")
            .arg(root.join("bin/agent-guard"))
            .arg("hook-pre-tool")
            .env_clear()
            .env("HOME", &home)
            .env("PATH", &path)
            .env("XDG_STATE_HOME", &state)
            .env("TMPDIR", &tmp)
            .env("AGENT_GUARD_HOOK_HOST", "claude")
            .env("AGENT_GUARD_GITLEAKS_BIN", &scanner)
            .current_dir(&repo)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = cli.stdin.take().unwrap();
        stdin.write_all(event.to_string().as_bytes()).unwrap();
        drop(stdin);
        let cli = cli.wait_with_output().unwrap();
        let mut scanned = captured(&captures);
        // Step 6 scans the command text first.
        let text = format!("{}\n", command.trim_end_matches('\n'));
        if let Some(at) = scanned.iter().position(|input| *input == text) {
            scanned.remove(at);
        }

        let host = Host {
            cwd: repo.clone(),
            path: path.clone().into(),
            env: golden_env,
        };
        let got = check(
            &host,
            command.as_bytes(),
            // No workdir is the hook's own directory.
            if number == 0 {
                b""
            } else {
                repo.as_os_str().as_bytes()
            },
            &mut None,
            &mut |label, text, from| {
                let scanner = scanner.to_str().unwrap();
                crate::bash::scan::repo(&env, &root, scanner, "8.30.1", label, text, from)
            },
        );
        let ported = captured(&captures);
        let _ = std::fs::remove_file(base.join("fail"));
        match (expected, got) {
            (None, got) => assert!(got.is_err(), "{setup} / {command}: {got:?}"),
            (Some(status), got) => {
                assert_eq!(cli.status.code(), Some(status), "{setup} / {command}");
                let block = got.unwrap_or_else(|why| panic!("{setup} / {command}: {why}"));
                assert_eq!(
                    (
                        if block.is_some() { 2 } else { 0 },
                        block.unwrap_or_default()
                    ),
                    (
                        cli.status.code().unwrap(),
                        String::from_utf8_lossy(&cli.stderr).into_owned()
                    ),
                    "{setup} / {command}"
                );
                assert_eq!(ported, scanned, "{setup} / {command}");
            }
        }
    }
    *crate::RUNDIR.lock().unwrap() = None;
    std::fs::remove_dir_all(base).unwrap();
}

// The scan of a command that must not reach it.
fn no_scan(label: &str, _: &[u8], _: crate::RepoDir) -> crate::Step<Option<String>> {
    panic!("scanned {label}")
}

#[test]
fn the_gate_checks_default_command_names_and_warns_on_unresolved_groups() {
    let host = host();
    for command in [
        "ls -la",
        "git status && git log -1",
        "gh pr view 1",
        "cd /tmp; git -C . diff",
    ] {
        assert_eq!(
            check(&host, command.as_bytes(), b"/", &mut None, &mut no_scan),
            Ok(None),
            "{command}"
        );
    }
    let mut notice = None;
    let result = staged::check(
        &host,
        b"echo x",
        b"/",
        b"G\nU\nYquoting the scan does not follow",
        &mut notice,
        &mut no_scan,
    );
    assert_eq!(result, Ok(None));
    assert!(notice.unwrap().contains("quoting the scan does not follow"));
    let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let run = crate::tests::fresh_dir("default-words");
    *crate::RUNDIR.lock().unwrap() = Some(run.clone());
    for (command, answer) in [
        ("${X:-git} status", None),
        (
            "${X:-git} commit --no-verify",
            Some("agent-guard: blocked git command that disables hooks/signing\n"),
        ),
        ("echo ${X:-git} commit --no-verify", None),
    ] {
        assert_eq!(
            check(&host, command.as_bytes(), b"/", &mut None, &mut no_scan)
                .unwrap()
                .as_deref(),
            answer,
            "{command}"
        );
    }
    *crate::RUNDIR.lock().unwrap() = None;
    std::fs::remove_dir_all(run).unwrap();
}
