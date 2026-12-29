//! Runs a command and masks the secrets in what it prints.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::time::SystemTime;

use guard::mask::{self, KnownValues, Sources};
use guard::{Host, names_secret};

use crate::event::Event;
use crate::hook;
use crate::settings::{self, Settings};
use crate::state::{Outcome, Record, State};

/// `exec [--from-shell PID] [--] COMMAND [ARGUMENT...]`
///
/// The function that stands for `cat` in the user's shell gives the process of
/// that shell.
pub fn run(args: &[OsString]) -> Option<ExitCode> {
    let (shell, args) = match args {
        [option, shell, rest @ ..] if option == "--from-shell" => {
            (Some(shell.to_str()?.parse().ok()?), rest)
        }
        args => (None, args),
    };
    let command = match args {
        [first, command @ ..] if first == "--" => command,
        [first, ..] if first.as_bytes().starts_with(b"-") => return None,
        command => command,
    };
    let (program, arguments) = command.split_first()?;

    let start = SystemTime::now();
    let home = env::var_os("HOME").unwrap_or_default();
    let settings = Settings::of_user(Path::new(&home));
    let says = |name, word| settings.as_ref().is_ok_and(|s| s.word(name) == word);
    let passes = says(settings::OUTPUT_REDACT, "off")
        || shell.is_some_and(|shell| {
            says(settings::COMMAND_WRAPPING, "off") || goes_to_chosen_file(shell)
        });
    if passes {
        let error = Command::new(program).args(arguments).exec();
        return Some(not_started(program, &error));
    }

    let (out, err) = (io::stdout(), io::stderr());
    let to_pipe = target(out.as_fd()).is_some_and(|out| out.file_type().is_fifo());
    // One pipe keeps the order of what goes to one place.
    let together = target(out.as_fd()).zip(target(err.as_fd()));
    let together = together.is_some_and(|(a, b)| (a.dev(), a.ino()) == (b.dev(), b.ino()));
    let script = match together {
        true => r#"exec "$@" 2>&1"#,
        false => r#"exec "$@""#,
    };
    let output = Command::new("/bin/sh")
        .args(["-c", script, "agent-guard"])
        .args(command)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(if together {
            Stdio::inherit()
        } else {
            Stdio::piped()
        })
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) => return Some(not_started(program, &error)),
    };

    let logs = !settings
        .as_ref()
        .is_ok_and(|s| s.is_off(settings::LOG_MODE));
    let masker = settings.and_then(|settings| Masker::new(Path::new(&home), &settings, command));
    let (error_text, of_errors, other_in_errors) = shown(&masker, output.stderr);
    let (text, of_text, other_in_text) = shown(&masker, output.stdout);
    // Nobody reads the rest once a pipe is closed.
    _ = err.lock().write_all(&error_text);
    _ = out
        .lock()
        .write_all(&text)
        .and_then(|()| out.lock().flush());
    if to_pipe && of_text == Outcome::Masked {
        eprintln!(
            "agent-guard: the program after the pipe got {} in the place of secret values",
            mask::MASK
        );
    }

    let code = code(output.status);
    if logs {
        let outcome = of_errors.max(of_text);
        // The log is no part of the check.
        _ = State::of_user().record(&Record {
            host: "cli",
            command: "exec",
            outcome,
            rule: None,
            added: &[],
            only_variables: outcome == Outcome::Masked && !other_in_errors && !other_in_text,
            exit_code: code,
            start,
        });
    }
    Some(code.into())
}

/// The status that a shell gives a command it cannot start.
fn not_started(program: &OsStr, error: &io::Error) -> ExitCode {
    eprintln!("agent-guard: {}: {error}", Path::new(program).display());
    ExitCode::from(match error.kind() {
        io::ErrorKind::NotFound => 127,
        _ => 126,
    })
}

/// The status of a command as a shell tells it.
fn code(status: ExitStatus) -> u8 {
    let code = status.code().or(status.signal().map(|signal| 128 + signal));
    code.and_then(|code| code.try_into().ok()).unwrap_or(1)
}

/// What of an output may be shown, and whether something else than the values of
/// variables was masked in it.
fn shown(masker: &Result<Masker, String>, text: Vec<u8>) -> (Vec<u8>, Outcome, bool) {
    if text.is_empty() {
        return (text, Outcome::Pass, false);
    }
    let masked = masker.as_ref().map_err(String::clone);
    match masked.and_then(|masker| masker.mask(&text)) {
        Ok(None) => (text, Outcome::Pass, false),
        Ok(Some((masked, sources))) => (masked, Outcome::Masked, !sources.only_variables),
        Err(why) => {
            eprintln!(
                "agent-guard: masked the whole output, because the check of it did not finish: \
                 {why}"
            );
            let nothing = format!("{}\n", mask::MASK).into_bytes();
            (nothing, Outcome::Degraded, true)
        }
    }
}

/// What is behind a descriptor of this process.
fn target(fd: BorrowedFd) -> Option<Metadata> {
    let file = File::from(fd.try_clone_to_owned().ok()?);
    file.metadata().ok()
}

struct Masker {
    guard: guard::Guard,
    known: KnownValues,
}

impl Masker {
    fn new(home: &Path, settings: &Settings, command: &[OsString]) -> Result<Self, String> {
        if let Some(why) = hook::left_behind(Event::PostTool, settings, home) {
            return Err(why);
        }
        let guard = hook::guard(Host::Claude, home, settings)?;
        let folder = env::current_dir().map_err(|e| e.to_string())?;
        let mut known = hook::known_values(&guard, settings, &folder);
        known.extend(printed_values(command));
        Ok(Masker { guard, known })
    }

    fn mask(&self, text: &[u8]) -> Result<Option<(Vec<u8>, Sources)>, String> {
        let masked = self.guard.scanner.mask_text(text, &self.known);
        masked.map_err(|e| e.to_string())
    }
}

/// The secret values that `printenv NAME` prints without their names.
fn printed_values(command: &[OsString]) -> Vec<String> {
    /// A shorter value stands in too many other words.
    const SHORTEST: usize = 4;
    let program = Path::new(&command[0]).file_name();
    let names = match program.is_some_and(|name| name == "printenv") {
        true => &command[1..],
        false => &[],
    };
    let names = names.iter().filter(|name| names_secret(name.as_bytes()));
    names
        .filter_map(env::var_os)
        .map(|value| String::from_utf8_lossy(&value.into_vec()).into_owned())
        .flat_map(|value| value.lines().map(str::to_owned).collect::<Vec<_>>())
        .filter(|line| line.len() >= SHORTEST)
        .collect()
}

/// Whether the user sends the output of this process to a file, so that it
/// reaches no transcript.
///
/// Claude Code starts a shell with both of its outputs in one file of its own.
/// While a command writes elsewhere, the shell still has that file twice: as an
/// output, or put aside under a higher number. Any other state is no proof.
fn goes_to_chosen_file(shell: u32) -> bool {
    let is_file = target(io::stdout().as_fd()).is_some_and(|out| out.is_file());
    if !is_file {
        return false;
    }
    let own = open_files(std::process::id());
    let Some((_, out)) = own.iter().find(|(fd, _)| *fd == 1) else {
        return false;
    };
    if !out.starts_with('/') || is_transcript(out) {
        return false;
    }
    let mut transcripts: Vec<String> = open_files(shell)
        .into_iter()
        .filter(|(fd, path)| matches!(fd, 1 | 2 | 10..) && is_transcript(path))
        .map(|(_, path)| path)
        .collect();
    transcripts.sort();
    transcripts.windows(2).any(|two| two[0] == two[1])
}

// `/tmp/claude-501/PROJECT/SESSION/tasks/ID.output`
fn is_transcript(path: &str) -> bool {
    let rest = path.split_once("/claude-").map(|(_, rest)| rest);
    let name = rest.and_then(|rest| rest.split_once("/tasks/"));
    name.is_some_and(|(_, name)| name.contains(".output"))
}

/// The number and the path of each file that a process has open.
fn open_files(process: u32) -> Vec<(u32, String)> {
    if let Ok(links) = fs::read_dir(format!("/proc/{process}/fd")) {
        let read = |link: fs::DirEntry| {
            let path = fs::read_link(link.path()).ok()?;
            let number = link.file_name().to_str()?.parse().ok()?;
            Some((number, path.to_string_lossy().into_owned()))
        };
        return links.flatten().filter_map(read).collect();
    }
    let process = process.to_string();
    let listed = Command::new("/usr/sbin/lsof")
        .args(["-nPwb", "-a", "-p", &process, "-Ffn"])
        .stderr(Stdio::null())
        .output();
    let listed = listed.map(|output| output.stdout).unwrap_or_default();
    let mut files = Vec::new();
    let mut number = None;
    for line in String::from_utf8_lossy(&listed).lines() {
        if let Some(fd) = line.strip_prefix('f') {
            number = fd.parse().ok();
        } else if let (Some(number), Some(path)) = (number, line.strip_prefix('n')) {
            files.push((number, path.to_owned()));
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_of_a_task_is_a_transcript() {
        for (path, is) in [
            ("/private/tmp/claude-501/p/s/tasks/b1.output", true),
            ("/tmp/claude-0/p/s/tasks/b1.output (deleted)", true),
            ("/tmp/claude-501/p/s/tasks/notes", false),
            ("/tmp/tasks/b1.output", false),
            ("/tmp/tasks/claude-501/b1.output", false),
        ] {
            assert_eq!(is_transcript(path), is, "{path}");
        }
    }

    #[test]
    fn the_open_files_of_this_process_have_their_numbers() {
        use std::os::fd::AsRawFd;
        let folder = crate::tests::Folder::new("open-files");
        let path = folder.path().join("a");
        let file = File::create(&path).unwrap();
        let number = file.as_raw_fd() as u32;
        let files = open_files(std::process::id());
        assert!(
            files.contains(&(number, path.to_str().unwrap().to_owned())),
            "{files:?}"
        );
    }
}
