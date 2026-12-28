//! Runs commands the way Claude Code does: in a shell that has only the
//! functions of the user's rc file, with both outputs in one file of the host.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use secret_filter_fake::{fake, seed};

#[path = "../src/tests.rs"]
mod common;

use common::{Folder, copy_program, write_program};

const SHELLS: [&str; 2] = ["bash", "zsh"];
const MASK: &str = "[REDACTED]";

struct Shell {
    name: &'static str,
    folder: Folder,
    secret: String,
}

/// What a command left behind.
#[derive(Debug, PartialEq)]
struct Left {
    code: Option<i32>,
    /// The text in the file of the host.
    told: String,
    files: Vec<(String, Vec<u8>)>,
}

impl Shell {
    /// Installs a plugin and its functions for the shell `name`.
    fn new(name: &'static str, test: &str) -> Self {
        let folder = Folder::new(&format!("{test}-{name}"));
        let version = folder.path().join("it's a cache/1.2.3");
        for part in ["bin", "libexec/system"] {
            fs::create_dir_all(version.join(part)).unwrap();
        }
        let program = version.join("libexec/system/agent-guard");
        copy_program(Path::new(env!("CARGO_BIN_EXE_agent-guard")), &program);
        let shim = "#!/bin/sh\nexec \"${0%/*}/../libexec/system/agent-guard\" \"$@\"\n";
        let command = version.join("bin/agent-guard");
        write_program(&command, shim);
        for part in ["home", "work", "claude-501/project/session/tasks"] {
            fs::create_dir_all(folder.path().join(part)).unwrap();
        }
        let shell = Shell {
            name,
            folder,
            secret: fake("jwt", seed()).value().to_owned(),
        };
        let rc = shell.path("home/rc");
        let done = shell
            .command(command.to_str().unwrap())
            .args(["setup-shell", "--rc"])
            .arg(&rc)
            .output();
        let done = done.unwrap();
        assert!(done.status.success(), "{done:?}");
        shell.reload();
        let write = |name: &str, text: String| fs::write(shell.path("work").join(name), text);
        write("secret", format!("DB_PASSWORD={}\n", shell.secret)).unwrap();
        write("bytes", format!("DB_PASSWORD={} no newline", shell.secret)).unwrap();
        shell
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("HOME", self.path("home"))
            .env("PATH", "/usr/bin:/bin")
            .env("CLAUDECODE", "1")
            .env("DEMO_PASSWORD", &self.secret)
            .current_dir(self.path("work"))
            .stdin(Stdio::null());
        command
    }

    /// Copies the functions of the rc file, as the host does.
    fn reload(&self) {
        let copied = self
            .command(self.name)
            .args(["-c", ". \"$HOME/rc\"; typeset -f"])
            .output()
            .unwrap();
        fs::write(self.path("functions"), copied.stdout).unwrap();
    }

    fn task(&self) -> PathBuf {
        self.path("claude-501/project/session/tasks/a.output")
    }

    fn run(&self, script: &str, outputs: [&Path; 2]) -> Option<i32> {
        let open = |path: &Path| {
            let mut options = OpenOptions::new();
            options.create(true).append(true).open(path).unwrap()
        };
        // More follows, so the shell does not turn into the last command.
        let run = ". \"$1\"; eval \"$2\"; code=$?; :; exit $code";
        let mut command = self.command(self.name);
        command
            .args(["-c", run, "-"])
            .arg(self.path("functions"))
            .arg(script)
            .stdout(open(outputs[0]))
            .stderr(open(outputs[1]));
        command.status().unwrap().code()
    }

    /// Runs the command as the host does, and takes what it wrote.
    fn call(&self, script: &str) -> Left {
        let task = self.task();
        let code = self.run(script, [&task, &task]);
        let told = fs::read_to_string(&task).unwrap();
        fs::remove_file(task).unwrap();
        let files = ["out", "err"].iter().filter_map(|name| {
            let file = self.path("work").join(name);
            let text = fs::read(&file).ok()?;
            fs::remove_file(file).unwrap();
            Some((name.to_string(), text))
        });
        let files = files.collect();
        Left { code, told, files }
    }
}

fn is_there(shell: &str) -> bool {
    let found = Command::new(shell).args(["-c", ":"]).status().is_ok();
    // A build server has to have both.
    assert!(found || std::env::var_os("CI").is_none(), "no {shell}");
    found
}

#[test]
fn a_file_that_the_user_chose_keeps_the_text() {
    for name in SHELLS.into_iter().filter(|name| is_there(name)) {
        let shell = Shell::new(name, "chosen-file");
        for script in [
            "cat bytes > out",
            "cat > out <<'EOF'\ntoken: \"a\"\nEOF",
            "printf 'first\\n' > out; cat bytes >> out",
            "set -C; cat bytes >| out",
            "head -c 40 bytes > out",
            "printenv DEMO_PASSWORD > out",
            "cat secret none > out",
            "cat secret none > out 2> err",
            "cat secret none > out 2>&1",
            "cat secret > out 2>/dev/null",
            "{ cat secret; head -n 1 bytes; } > out",
            "for f in secret bytes; do cat \"$f\"; done > out",
            "save() { cat \"$1\"; }; save bytes > out",
            "( cat bytes ) > out 2>&1",
            "cat bytes > out & wait",
            "printenv DEMO_PASSWORD > out & wait",
            "cat secret none > out & wait $!",
            "save() { cat bytes; echo \"status $?\"; }; save > out & wait",
        ] {
            let left = shell.call(script);
            // The same without the functions.
            let functions = fs::read(shell.path("functions")).unwrap();
            fs::write(shell.path("functions"), "").unwrap();
            assert_eq!(left, shell.call(script), "{name}: {script}");
            fs::write(shell.path("functions"), functions).unwrap();
        }
    }
}

#[test]
fn everything_else_is_masked() {
    for name in SHELLS.into_iter().filter(|name| is_there(name)) {
        let shell = Shell::new(name, "transcript");
        for script in [
            "cat secret",
            "cat secret 2>/dev/null",
            "cat secret 2>&1",
            "cat secret 2> err",
            "( cat secret ) 2>/dev/null",
            "head -n 1 secret",
            "printenv DEMO_PASSWORD",
            "agx sh -c 'cat secret >&2'",
            "cat secret & wait",
            "{ echo first; cat secret; } & wait",
            "agx cat secret & wait",
        ] {
            let left = shell.call(script);
            assert_eq!(left.code, Some(0), "{name}: {script}");
            assert!(!left.told.contains(&shell.secret), "{name}: {script}");
            assert!(left.told.contains(MASK), "{name}: {script}: {left:?}");
            assert!(!left.told.contains("agent-guard"), "{left:?}");
        }
        let left = shell.call("{ cat secret >&3; } 3>&1 > out");
        assert_eq!(left.told, format!("DB_PASSWORD={MASK}\n"));

        // Only the one state of a shell that was seen to be a redirection counts.
        let (plain, other, task) = (shell.path("plain"), shell.path("other"), shell.task());
        for (script, outputs) in [
            ("cat secret", [&plain, &plain]),
            ("cat secret", [&plain, &other]),
            ("cat secret 2>/dev/null", [&plain, &task]),
            ("cat secret 2>&1", [&plain, &task]),
        ] {
            shell.run(script, outputs.map(PathBuf::as_path));
            let text = fs::read_to_string(&plain).unwrap();
            assert_eq!(text, format!("DB_PASSWORD={MASK}\n"), "{name}: {script}");
            fs::remove_file(&plain).unwrap();
        }
    }
}

#[test]
fn a_pipe_gets_the_masked_text_and_the_user_is_told() {
    for name in SHELLS.into_iter().filter(|name| is_there(name)) {
        let shell = Shell::new(name, "pipe");
        for script in [
            "cat secret | cat -u > out",
            "head -n 1 secret | command cat > out",
            "printenv DEMO_PASSWORD | command cat > out",
        ] {
            let left = shell.call(script);
            let text = String::from_utf8(left.files[0].1.clone()).unwrap();
            assert!(!text.contains(&shell.secret) && text.contains(MASK));
            let lines: Vec<&str> = left.told.lines().collect();
            assert!(
                matches!(lines[..], [line] if line.starts_with("agent-guard: ")),
                "{name}: {script}: {left:?}"
            );
            assert_eq!(left.code, Some(0));
        }
        let left = shell.call("echo a > b; cat b none | command cat > out; exit 3");
        assert_eq!(left.files, [("out".to_owned(), b"a\n".to_vec())]);
        assert!(!left.told.contains("agent-guard"), "{left:?}");
        assert_eq!(left.code, Some(3));
        // No newline is added, and none is lost.
        let left = shell.call("printf 'a\\n\\n' > b; cat b | command cat > out");
        assert_eq!(left.files[0].1, b"a\n\n");
        let left = shell.call("printf a > b; cat b | command cat > out");
        assert_eq!(left.files[0].1, b"a");
    }
}

#[test]
fn a_status_is_the_one_of_the_command() {
    let shell = Shell::new("bash", "status");
    for (script, code) in [
        ("cat none", 1),
        ("agx sh -c 'exit 7'", 7),
        ("agx sh -c 'kill -TERM $$'", 143),
        ("agx no-such-program", 127),
        ("agx ./secret", 126),
        ("agx", 2),
    ] {
        assert_eq!(shell.call(script).code, Some(code), "{script}");
    }
}

#[test]
fn a_check_that_does_not_finish_masks_everything() {
    let shell = Shell::new("bash", "unfinished");
    let settings = shell.path("home/.config/agent-guard");
    fs::create_dir_all(&settings).unwrap();
    let settings = settings.join("settings");
    fs::write(&settings, "nonsense\n").unwrap();
    let left = shell.call("echo a > b; cat b");
    assert!(left.told.contains(&format!("{MASK}\n")), "{left:?}");
    assert!(left.told.contains("did not finish"), "{left:?}");
    assert!(!left.told.contains("\na\n"), "{left:?}");

    fs::write(&settings, "AGENT_GUARD_COMMAND_WRAPPING=off\n").unwrap();
    assert!(shell.call("cat secret").told.contains(&shell.secret));
    assert!(!shell.call("agx cat secret").told.contains(&shell.secret));
    fs::write(&settings, "AGENT_GUARD_OUTPUT_REDACT=off\n").unwrap();
    assert!(shell.call("agx cat secret").told.contains(&shell.secret));
    fs::write(&settings, "AGENT_GUARD_PII_HOOK_MODE=on\n").unwrap();
    for script in ["echo a > b; cat b", "agx cat b"] {
        let left = shell.call(script);
        assert!(left.told.contains(MASK), "{left:?}");
        assert!(left.told.contains("AGENT_GUARD_PII_HOOK_MODE"), "{left:?}");
    }
}

#[test]
fn the_functions_find_another_version_or_say_that_there_is_none() {
    for name in SHELLS.into_iter().filter(|name| is_there(name)) {
        let shell = Shell::new(name, "versions");
        let cache = shell.path("it's a cache");
        assert_eq!(
            fs::read_link(cache.join("current")).unwrap(),
            Path::new("1.2.3")
        );
        fs::rename(cache.join("1.2.3"), cache.join("1.10.0")).unwrap();
        assert!(shell.call("cat secret").told.contains(MASK));
        // The newest version answers.
        let versions = ["1.9.0", "1.10.0-rc.9", "1.10.0-rc.10", "1.10.0"];
        for version in versions {
            let bin = cache.join(version).join("bin");
            fs::create_dir_all(&bin).unwrap();
            let shim = format!("#!/bin/sh\necho {version}\n");
            if version != "1.10.0" {
                write_program(&bin.join("agent-guard"), &shim);
            }
        }
        let command = cache.join("1.10.0/bin/agent-guard");
        for version in versions.into_iter().rev() {
            let told = shell.call("cat secret").told;
            match version {
                "1.10.0" => {
                    assert!(told.contains(MASK), "{told}");
                    fs::rename(&command, cache.join("kept")).unwrap();
                }
                _ => {
                    assert_eq!(told, format!("{version}\n"));
                    fs::remove_dir_all(cache.join(version)).unwrap();
                }
            }
        }
        fs::rename(cache.join("kept"), command).unwrap();
        fs::rename(cache.join("1.10.0"), cache.join("gone")).unwrap();
        let left = shell.call("cat secret");
        assert!(left.told.contains("NOT masked"), "{left:?}");
        assert!(left.told.contains(&shell.secret));
        let left = shell.call("agx cat secret");
        assert_eq!(left.code, Some(127));
        assert!(!left.told.contains(&shell.secret), "{left:?}");

        // A program in PATH counts then, as it does without the plugin.
        fs::create_dir(shell.path("bin")).unwrap();
        let command = shell.path("bin/agent-guard");
        let shim = "#!/bin/sh\nexec \"$HOME/../it's a cache/gone/bin/agent-guard\" \"$@\"\n";
        write_program(&command, shim);
        let left = shell.call("PATH=$HOME/../bin:$PATH; cat secret");
        assert_eq!(left.told, format!("DB_PASSWORD={MASK}\n"));
    }
}

#[test]
fn an_rc_file_read_in_a_background_job_masks_too() {
    for name in SHELLS.into_iter().filter(|name| is_there(name)) {
        let shell = Shell::new(name, "background");
        for read in [
            ". \"$HOME/rc\"; cat secret",
            "f() { . \"$HOME/rc\"; cat secret; }; f",
        ] {
            let script = format!("unset -f cat; {{ {read}; echo after; }} & wait");
            let told = shell.call(&script).told;
            assert_eq!(
                told,
                format!("DB_PASSWORD={MASK}\nafter\n"),
                "{name}: {read}"
            );
        }
    }
}

#[test]
fn a_shell_without_claude_code_stays_as_it_is() {
    for name in SHELLS.into_iter().filter(|name| is_there(name)) {
        let shell = Shell::new(name, "plain");
        let out = shell.path("out");
        let script = ". \"$HOME/rc\"; . \"$HOME/rc\"; unset CLAUDECODE; cat secret; \
                      agent-guard version; echo \"$AGENT_GUARD_SHELL_INIT_VERSION\"";
        let mut command = shell.command(name);
        let command = command.args(["-c", script]);
        let done = command.stdout(File::create(&out).unwrap()).output();
        assert_eq!(done.unwrap().stderr, b"");
        let version = env!("CARGO_PKG_VERSION");
        let want = format!(
            "DB_PASSWORD={}\nagent-guard {version}\n{version}\n",
            shell.secret
        );
        assert_eq!(fs::read_to_string(out).unwrap(), want);
    }
}
