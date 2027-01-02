//! Loads the functions of agent-guard into the shell of the user, where they
//! mask what a command prints.
//!
//! The rc file of the shell only reads a file in `~/.agent-guard`. That file
//! finds the program and runs what `shell-init` prints.

use std::env;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::install::Install;

const BLOCK_START: &str = "# >>> agent-guard shell-init >>>";
const BLOCK_END: &str = "# <<< agent-guard shell-init <<<";

/// The files of the loader, in the home folder: with the functions for `cat`,
/// `head` and `printenv`, and without.
const LOADERS: [&str; 2] = [
    ".agent-guard/shell-init.sh",
    ".agent-guard/shell-init-no-wrapping.sh",
];

/// The start of the loader. The number behind it grows with every change of the
/// text, so that `doctor` can tell an old one.
const LOADER_HEAD: &str = "# agent-guard shell-init bootstrap v";
const LOADER_NUMBER: u32 = 5;

const UNWRAPPED: &str = "--no-command-wrapping";

/// `shell-init [--no-command-wrapping]`
pub fn init(args: &[&str]) -> Option<ExitCode> {
    let wraps = match args {
        // Releases before 4.0 had an option for the shell.
        [] | ["--bash" | "--zsh"] => true,
        [UNWRAPPED] => false,
        _ => return None,
    };
    let install = match Install::find() {
        Ok(install) => install,
        Err(error) => return Some(failed(&error.to_string())),
    };
    let version = env!("CARGO_PKG_VERSION");
    print!("{}", finder(&install));
    print!(
        "{}",
        include_str!("shell/init.sh").replace("@VERSION@", version)
    );
    if wraps {
        print!("{}", include_str!("shell/wrap.sh"));
    }
    Some(ExitCode::SUCCESS)
}

/// `setup-shell [--bash|--zsh|--rc FILE] [--no-command-wrapping|--print-command-wrapping]`
pub fn setup(args: &[&str]) -> Option<ExitCode> {
    let mut args = args.iter();
    let (mut files, mut wraps, mut only_tells) = (None, true, false);
    let home = PathBuf::from(env::var_os("HOME").unwrap_or_default());
    while let Some(arg) = args.next() {
        match *arg {
            "--bash" => files = Some(vec![home.join(".bashrc")]),
            "--zsh" => files = Some(vec![home.join(".zshrc")]),
            "--rc" => files = Some(vec![PathBuf::from(args.next()?)]),
            UNWRAPPED => wraps = false,
            "--print-command-wrapping" => only_tells = true,
            _ => return None,
        }
    }
    if !home.is_absolute() {
        return Some(failed("HOME is not set"));
    }
    let files = files.unwrap_or_else(|| rc_files(&home));
    if only_tells {
        let wraps = files
            .iter()
            .any(|file| state(&home, file) != State::Unwrapped);
        println!("{}", if wraps { "on" } else { "off" });
        return Some(ExitCode::SUCCESS);
    }
    Some(match write(&home, &files, wraps) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => failed(&why),
    })
}

fn failed(why: &str) -> ExitCode {
    eprintln!("agent-guard: {why}");
    ExitCode::FAILURE
}

/// The rc files that the shell of the user reads. An agent takes its copy of the
/// shell from bash or zsh, so somebody with fish needs both.
pub fn rc_files(home: &Path) -> Vec<PathBuf> {
    let shell = env::var_os("SHELL").unwrap_or_default();
    let shell = Path::new(&shell).file_name().unwrap_or_default();
    // An agent does not always tell its commands the shell of the user.
    let has_fish = shell == "fish" || home.join(".config/fish").exists();
    let names: &[&str] = match shell.to_str() {
        _ if has_fish => &[".bashrc", ".zshrc"],
        Some("bash") => &[".bashrc"],
        _ => &[".zshrc"],
    };
    names.iter().map(|name| home.join(name)).collect()
}

/// What an rc file does for the commands in Claude Code, the best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// It loads the functions.
    Wrapped,
    /// The user said that `cat` and the others stay as they are.
    Unwrapped,
    /// A release before 4.0 wrote the loader. It works.
    Old,
    /// Nothing of agent-guard is in it.
    Missing,
    /// It names a loader that is not there.
    Broken,
}

pub fn state(home: &Path, rc: &Path) -> State {
    let text = fs::read(rc).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let Ok(Some((_, block, _))) = split(&text) else {
        return State::Missing;
    };
    let loader = LOADERS.iter().find(|name| block.contains(*name));
    if loader == Some(&LOADERS[1]) || block.contains(UNWRAPPED) {
        return State::Unwrapped;
    }
    let Some(loader) = loader else {
        // The first releases wrote all of the loader into the rc file.
        let lines = &block[BLOCK_START.len()..block.len() - BLOCK_END.len()];
        return match lines.contains("shell-init") {
            true => State::Old,
            false => State::Broken,
        };
    };
    match fs::read_to_string(home.join(loader)) {
        Ok(text) if is_current(&text) => State::Wrapped,
        Ok(_) => State::Old,
        Err(_) => State::Broken,
    }
}

// A newer release of agent-guard may have written the loader.
fn is_current(loader: &str) -> bool {
    let number = loader.strip_prefix(LOADER_HEAD).and_then(|rest| {
        let end = rest.find(|c: char| !c.is_ascii_digit());
        rest[..end.unwrap_or(rest.len())].parse::<u32>().ok()
    });
    number.is_some_and(|number| number >= LOADER_NUMBER)
}

fn write(home: &Path, files: &[PathBuf], wraps: bool) -> Result<(), String> {
    let install = Install::find().map_err(|e| e.to_string())?;
    // Without the link, the loader looks for a version itself.
    _ = install.select();
    let name = LOADERS[usize::from(!wraps)];
    let file = home.join(name);
    let cannot = |file: &Path, e: io::Error| format!("{} cannot be written: {e}", file.display());
    let mut folder = DirBuilder::new();
    folder
        .recursive(true)
        .mode(0o700)
        .create(home.join(".agent-guard"))
        // Every shell of the user runs it, so nobody else may write it.
        .and_then(|()| replace(&file, &loader(&install, wraps), Some(0o600)))
        .map_err(|e| cannot(&file, e))?;
    // The test keeps the last status at 0 where the file is gone.
    let line = format!("[ ! -r ~/{name} ] || . ~/{name}");
    for rc in files {
        match write_block(rc, &line)? {
            None => eprintln!("agent-guard: {} has the shell integration", rc.display()),
            Some(backup) => {
                eprintln!(
                    "agent-guard: wrote the shell integration to {}",
                    rc.display()
                );
                if let Some(backup) = backup {
                    eprintln!("agent-guard: the file as it was is {}", backup.display());
                }
            }
        }
    }
    eprintln!("agent-guard: start your shell and the programs in it again, such as Claude Code");
    Ok(())
}

/// Sets the block of agent-guard in an rc file. Gives nothing if it is there
/// already, and else the copy of a file that existed.
fn write_block(rc: &Path, line: &str) -> Result<Option<Option<PathBuf>>, String> {
    let cannot = |e: io::Error| format!("{} cannot be written: {e}", rc.display());
    // An rc file is often a link into a folder with all settings of the user.
    let rc = match rc.is_symlink() {
        true => rc.canonicalize().map_err(cannot)?,
        false => rc.to_owned(),
    };
    let old =
        match fs::read(&rc) {
            Ok(text) => Some(String::from_utf8(text).map_err(|_| {
                format!("{} is no UTF-8 text, so nothing was changed", rc.display())
            })?),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(cannot(e)),
        };
    let text = old.as_deref().unwrap_or_default();
    let split = split(text).map_err(|()| {
        format!(
            "{} has the line {BLOCK_START:?} without {BLOCK_END:?} after it. Remove that part, \
             and run this again.",
            rc.display()
        )
    })?;
    let block = format!("{BLOCK_START}\n{line}\n{BLOCK_END}\n");
    let new = match split {
        Some((before, _, after)) => [before, &block, after].concat(),
        None if text.is_empty() || text.ends_with('\n') => format!("{text}{block}"),
        None => format!("{text}\n{block}"),
    };
    if new == text {
        return Ok(None);
    }
    let backup = old.as_ref().map(|_| {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.unwrap_or_default().as_secs();
        let mut name = rc.clone().into_os_string();
        name.push(format!(".agent-guard-backup-{now}.{}", process::id()));
        PathBuf::from(name)
    });
    if let Some(backup) = &backup {
        fs::copy(&rc, backup).map_err(cannot)?;
    }
    replace(&rc, &new, None).map_err(cannot)?;
    Ok(Some(backup))
}

/// The text before the first block of agent-guard, the block, and the text after
/// it. An error stands for a block without an end.
fn split(text: &str) -> Result<Option<(&str, &str, &str)>, ()> {
    let find = |line: &str, from: usize| {
        let mut at = from;
        text[from..].split_inclusive('\n').find_map(|this| {
            let start = at;
            at += this.len();
            (this.trim_end_matches('\n') == line).then_some((start, at))
        })
    };
    let Some((start, _)) = find(BLOCK_START, 0) else {
        return Ok(None);
    };
    let (_, end) = find(BLOCK_END, start).ok_or(())?;
    Ok(Some((&text[..start], &text[start..end], &text[end..])))
}

/// Writes a file in one step, so that no shell reads half of it. Without a mode,
/// the file keeps the one it has.
fn replace(file: &Path, text: &str, mode: Option<u32>) -> io::Result<()> {
    let mut new = file.to_owned().into_os_string();
    new.push(format!(".agent-guard-{}", process::id()));
    let new = PathBuf::from(new);
    let mode = mode.map(Permissions::from_mode);
    let mode = mode.or_else(|| Some(fs::metadata(file).ok()?.permissions()));
    let written = fs::write(&new, text)
        .and_then(|()| mode.map_or(Ok(()), |mode| fs::set_permissions(&new, mode)))
        .and_then(|()| fs::rename(&new, file));
    written.inspect_err(|_| _ = fs::remove_file(&new))
}

/// The file that the rc file reads.
fn loader(install: &Install, wraps: bool) -> String {
    let option = if wraps { "" } else { " --no-command-wrapping" };
    // The user finds the commands of a plugin through this.
    let path = install.versions().map(|_| {
        let folder = install.command();
        let folder = quoted(folder.parent().unwrap());
        format!(
            "case :$PATH: in *:{folder}:*) ;; *) export PATH={folder}${{PATH:+:$PATH}} ;; esac\n"
        )
    });
    format!(
        "{LOADER_HEAD}{LOADER_NUMBER} (managed by agent-guard setup-shell)\n\
         unset AGENT_GUARD_SHELL_INIT_VERSION\n\
         {}{}\
         eval \"$(__ag_exe=$(__agentguard_exe) && \"$__ag_exe\" shell-init{option} 2>/dev/null)\"\n",
        path.unwrap_or_default(),
        finder(install),
    )
}

fn finder(install: &Install) -> String {
    let versions = install.versions().unwrap_or(Path::new("/none"));
    include_str!("shell/find.sh")
        .replace("@PROGRAM@", &quoted(&install.command()))
        .replace("@VERSIONS@", &quoted(versions))
}

/// The path as one word of a shell.
fn quoted(path: &Path) -> String {
    let path = path.to_string_lossy().replace('\'', r"'\''");
    format!("'{path}'")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Folder;

    const LINE: &str = "[ ! -r ~/.agent-guard/shell-init.sh ] || . ~/.agent-guard/shell-init.sh";

    #[test]
    fn a_block_takes_the_place_of_the_old_one() {
        let folder = Folder::new("rc");
        let rc = folder.path().join("rc");
        let block = format!("{BLOCK_START}\n{LINE}\n{BLOCK_END}\n");
        for (old, new) in [
            ("a", format!("a\n{block}")),
            ("a\n", format!("a\n{block}")),
            (
                &format!("a\n{BLOCK_START}\nold\n{BLOCK_END}\nb\n"),
                format!("a\n{block}b\n"),
            ),
            (&format!("{BLOCK_START}\nold\n{BLOCK_END}"), block.clone()),
        ] {
            fs::write(&rc, old).unwrap();
            let backup = write_block(&rc, LINE).unwrap().unwrap().unwrap();
            assert_eq!(fs::read_to_string(&rc).unwrap(), new);
            assert_eq!(fs::read_to_string(&backup).unwrap(), old);
            fs::remove_file(backup).unwrap();
            assert_eq!(write_block(&rc, LINE).unwrap(), None);
        }
        let open = format!("a\n{BLOCK_START}\nb\n");
        fs::write(&rc, &open).unwrap();
        assert!(write_block(&rc, LINE).is_err());
        assert_eq!(fs::read_to_string(&rc).unwrap(), open);
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);

        fs::remove_file(&rc).unwrap();
        assert_eq!(write_block(&rc, LINE).unwrap(), Some(None));
        assert_eq!(fs::read_to_string(&rc).unwrap(), block);
    }

    #[test]
    fn a_link_to_an_rc_file_stays_a_link() {
        let folder = Folder::new("rc-link");
        let (real, link) = (folder.path().join("real"), folder.path().join("link"));
        fs::write(&real, "a\n").unwrap();
        std::os::unix::fs::symlink("real", &link).unwrap();
        write_block(&link, LINE).unwrap();
        assert!(link.is_symlink());
        assert!(fs::read_to_string(&real).unwrap().contains(LINE));
    }

    #[test]
    fn the_state_of_an_rc_file() {
        let folder = Folder::new("rc-state");
        let home = folder.path();
        let rc = home.join("rc");
        let is = |line: &str, wanted: State| {
            fs::write(&rc, format!("{BLOCK_START}\n{line}\n{BLOCK_END}\n")).unwrap();
            assert_eq!(state(home, &rc), wanted, "{line}");
        };
        assert_eq!(state(home, &rc), State::Missing);
        is(LINE, State::Broken);
        fs::create_dir(home.join(".agent-guard")).unwrap();
        fs::write(
            home.join(LOADERS[0]),
            "# agent-guard shell-init bootstrap v4\n",
        )
        .unwrap();
        is(LINE, State::Old);
        is("eval \"$(agent-guard shell-init)\"", State::Old);
        is("true", State::Broken);
        is(
            &LINE.replace("init.sh", "init-no-wrapping.sh"),
            State::Unwrapped,
        );
        for (number, wanted) in [
            ("5", State::Wrapped),
            ("6", State::Wrapped),
            ("12", State::Wrapped),
            ("", State::Old),
            ("99999999999", State::Old),
        ] {
            let text = format!("# agent-guard shell-init bootstrap v{number} (a)\n");
            fs::write(home.join(LOADERS[0]), text).unwrap();
            is(LINE, wanted);
        }
    }
}
