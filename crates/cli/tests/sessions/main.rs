//! Runs the hooks of a session whose settings, files or repository are not the
//! usual ones.

#[path = "../../src/tests.rs"]
mod common;

mod exec;
mod files;
mod log;
mod mentions;
mod rules;
mod settings;
mod setup;
mod starts;
mod unfinished;
mod variables;

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use common::Folder;
use secret_filter_fake::{fake, seed};
use serde_json::{Value, json};

const PROGRAM: &str = env!("CARGO_BIN_EXE_agent-guard");
const PLUGIN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../plugins/agent-guard");
const PRE: &str = "hook-pre-tool";
const POST: &str = "hook-post-tool";
const PROMPT: &str = "hook-user-prompt";
const STOP: &str = "hook-stop";

/// A home folder with a repository `work` in it.
struct Session {
    folder: Folder,
    host: &'static str,
    variables: Vec<(&'static str, String)>,
}

struct Answer {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Answer {
    fn output(&self, name: &str) -> Value {
        let stdout: Value = self.stdout.parse().unwrap_or_default();
        stdout["hookSpecificOutput"][name].clone()
    }

    /// The code of the reason for a block, or nothing for a pass.
    fn reason(&self) -> &str {
        let rest = self.stderr.split_once("blocked; reason=");
        let code = rest.and_then(|(_, rest)| rest.split(';').next());
        assert_eq!(self.code == 2, code.is_some(), "{}", self.stderr);
        code.unwrap_or_default()
    }
}

impl Session {
    fn new(name: &str) -> Self {
        Session::of("claude", name)
    }

    fn of(host: &'static str, name: &str) -> Self {
        let session = Session {
            folder: Folder::new(&format!("{name}-{host}")),
            host,
            variables: vec![("AI_AGENT", "claude-code_2-1-300_harness".to_owned())],
        };
        fs::create_dir(session.path("work")).unwrap();
        session.git("init -q -b main");
        session
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    /// Writes a file with the folders above it.
    fn write(&self, name: &str, text: impl AsRef<[u8]>) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Writes a file into the folder of the personal settings.
    fn set(&self, name: &str, text: &str) {
        self.write(&format!(".config/agent-guard/{name}"), text);
    }

    fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("HOME", self.folder.path())
            .env("PATH", "/usr/bin:/bin")
            .envs(self.variables.iter().map(|(name, value)| (name, value)))
            .current_dir(self.path("work"));
        command
    }

    fn git(&self, args: &str) {
        let mut git = self.command("git");
        git.args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
        ]);
        let output = git.args(args.split(' ')).output().unwrap();
        assert!(output.status.success(), "git {args}: {output:?}");
    }

    /// Installs the program with what starts it, and gives the folder.
    fn install(&self) -> PathBuf {
        let system = Command::new("uname").arg("-sm").output().unwrap().stdout;
        let system = String::from_utf8(system).unwrap();
        let program = format!("libexec/{}/agent-guard", system.trim_end());
        let root = self.path("app");
        for (from, to) in [
            (Path::new(PROGRAM), &*program),
            (&Path::new(PLUGIN).join("hooks/run"), "hooks/run"),
            (
                &Path::new(PLUGIN).join("bin/agent-guard"),
                "bin/agent-guard",
            ),
        ] {
            let to = root.join(to);
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            common::copy_program(from, &to);
        }
        root
    }

    fn start(&self, event: &str) -> Child {
        let mut command = self.command(PROGRAM);
        command
            .args(["hook", self.host, event])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command.spawn().unwrap()
    }

    fn hook(&self, event: &str, input: Value) -> Answer {
        let mut child = self.start(event);
        let mut stdin = child.stdin.take().unwrap();
        // A program that answers without the input closes it.
        _ = stdin.write_all(input.to_string().as_bytes());
        drop(stdin);
        answer(child)
    }

    /// Asks about a shell command.
    fn bash(&self, command: &str) -> Answer {
        self.hook(PRE, bash(command))
    }

    /// Tells that a command has printed `text`.
    fn ran(&self, command: &str, text: &str) -> Answer {
        let mut input = bash(command);
        input["tool_response"] = json!({"stdout": text, "stderr": ""});
        self.hook(POST, input)
    }
}

fn answer(child: Child) -> Answer {
    let output = child.wait_with_output().unwrap();
    Answer {
        code: output.status.code().unwrap(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn bash(command: &str) -> Value {
    json!({
        "tool_name": "Bash", "tool_use_id": "t1", "session_id": "s1",
        "tool_input": {"command": command},
    })
}

fn token() -> String {
    fake("github-pat", seed()).value().to_owned()
}

fn allow(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}
