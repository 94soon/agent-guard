//! What the gate asks git: whether a subcommand is a built-in, an external
//! program or an alias. git runs with the shell's arguments, in the shell's
//! directory and environment.

use super::{Gate, Host};
use std::ffi::OsStr;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

/// What git_alias_lookup gives: the alias (status 0), no alias (1), a
/// configuration it cannot read or an alias that is no plain git command line
/// (2), or a guess help.autocorrect may run (3).
#[derive(Debug, PartialEq)]
pub(crate) enum Alias {
    Expands(Vec<u8>),
    No,
    Unreadable,
    Guess,
}

fn executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|m| m.permissions().mode() & 0o111 != 0 && !m.is_dir())
}

// The directory the shell is in after `cd -- start` from `from` and then each
// line of `dirs`. None when a cd fails, or where a logical cd and the physical
// one of git -C and env -C resolve `..` apart. `cd -- -` goes to OLDPWD, which
// is not followed here.
pub(in crate::bash) fn enter(from: &Path, start: &[u8], dirs: &[u8]) -> Option<PathBuf> {
    let path = |bytes: &[u8]| PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec()));
    let cd = |from: &Path, dir: &[u8]| {
        let dir = path(dir);
        if dir.as_os_str() == "-" {
            return None;
        }
        let next = logical(from, &dir);
        physical(&next).map(|real| (next, real))
    };
    let (mut at, _) = cd(from, start)?;
    for dir in super::words::lines(dirs) {
        let expected = physical(&physical(&at)?.join(path(&dir)))?;
        match cd(&at, &dir) {
            Some((next, real)) if real == expected => at = next,
            _ => return None,
        }
    }
    Some(at)
}

// The directory a shell's logical `cd -- dir` names from `from`.
fn logical(from: &Path, dir: &Path) -> PathBuf {
    let mut path = from.to_path_buf();
    for part in dir.components() {
        match part {
            Component::RootDir => path = PathBuf::from("/"),
            Component::ParentDir => {
                path.pop();
            }
            Component::Normal(name) => path.push(name),
            _ => {}
        }
    }
    path
}

// `cd -P -- dir && pwd -P`. macOS realpath takes `file/..` and `closed/..`,
// which cd does not; the kernel walks `dir/.` as chdir does.
fn physical(dir: &Path) -> Option<PathBuf> {
    dir.join(".").metadata().ok()?;
    dir.canonicalize().ok()
}

impl Host {
    pub(super) fn program(&self, name: &str) -> Option<PathBuf> {
        std::env::split_paths(&self.path)
            .map(|dir| dir.join(name))
            .find(|path| executable(path))
    }
}

impl Gate<'_> {
    fn git(&mut self) -> Command {
        // `git` as the shell finds it on PATH; a missing one fails to run.
        let path = self
            .host
            .program("git")
            .unwrap_or_else(|| "/nonexistent/git".into());
        let mut command = Command::new(path);
        command.stdin(Stdio::null()).stderr(Stdio::null());
        command
    }

    // The stdout of a git command that succeeded. The shell reads a git a
    // signal ended here as a failed one, with no producer_signal_mark.
    fn run(&mut self, mut command: Command) -> Option<Vec<u8>> {
        let output = command.output().ok()?;
        let mut out = output.stdout;
        while out.last() == Some(&b'\n') {
            out.pop();
        }
        output.status.success().then_some(out)
    }

    fn list(&mut self, which: &str) -> Option<Vec<u8>> {
        let mut command = self.git();
        command.arg(format!("--list-cmds={which}"));
        self.run(command)
    }

    pub(crate) fn git_is_builtin(&mut self, name: &[u8]) -> bool {
        if matches!(
            name,
            b"status"
                | b"log"
                | b"diff"
                | b"show"
                | b"add"
                | b"stage"
                | b"rm"
                | b"mv"
                | b"rev-parse"
                | b"config"
                | b"remote"
                | b"branch"
                | b"tag"
                | b"ls-files"
                | b"describe"
                | b"shortlog"
                | b"blame"
                | b"grep"
                | b"fetch"
                | b"pull"
                | b"checkout"
                | b"switch"
                | b"restore"
                | b"reset"
                | b"stash"
                | b"merge"
                | b"rebase"
                | b"cherry-pick"
                | b"revert"
                | b"init"
                | b"clone"
                | b"worktree"
                | b"submodule"
                | b"apply"
                | b"am"
                | b"format-patch"
                | b"ls-tree"
                | b"ls-remote"
                | b"cat-file"
                | b"rev-list"
                | b"for-each-ref"
                | b"show-ref"
                | b"symbolic-ref"
                | b"reflog"
                | b"clean"
                | b"bisect"
                | b"notes"
                | b"gc"
                | b"fsck"
                | b"version"
                | b"help"
                | b"var"
                | b"merge-base"
                | b"update-index"
        ) {
            return true;
        }
        if self.builtins.is_none() {
            // Without both lists no name is a built-in, so its alias is
            // looked up.
            let lists = self
                .list("builtins")
                .and_then(|builtins| Some((builtins, self.list("deprecated")?)));
            self.builtins = Some(lists.unwrap_or_default());
        }
        let (builtins, deprecated) = self.builtins.as_ref().expect("set above");
        let listed = |names: &[u8]| names.split(|b| *b == b'\n').any(|n| n == name);
        !listed(deprecated) && listed(builtins)
    }

    pub(crate) fn git_has_external(&mut self, name: &[u8]) -> bool {
        // As dash's `command -v` finds it: a name with a slash that exists, else
        // a regular file on PATH, executable or not.
        let file = OsStr::from_bytes(&[b"git-", name].concat()).to_owned();
        let found = if name.contains(&b'/') {
            self.host.cwd.join(&file).exists()
        } else {
            std::env::split_paths(&self.host.path)
                .any(|dir| self.host.cwd.join(dir).join(&file).is_file())
        };
        if found {
            return true;
        }
        let mut command = self.git();
        command.arg("--exec-path");
        self.run(command).is_some_and(|dir| {
            let dir = PathBuf::from(std::ffi::OsString::from_vec(dir));
            // [ -x ] is access(2), from the hook's directory; 1 is X_OK.
            crate::accessible(&self.host.cwd.join(dir).join(&file), 1)
        })
    }

    // git_alias_lookup: what git expands `name` to in the directory `start`,
    // then in each directory of `dirs`, with the options `options` and the
    // assignments `assignments`, one a line.
    pub(crate) fn git_alias_lookup(
        &mut self,
        name: &[u8],
        start: &[u8],
        dirs: &[u8],
        options: &[u8],
        assignments: &[u8],
    ) -> Alias {
        // awk reads escapes in `-v name=`.
        self.unsure |= name.contains(&b'\\');
        let split = |text: &[u8]| super::words::lines(text);
        let Some(at) = enter(&self.host.cwd, start, dirs) else {
            return Alias::Unreadable;
        };
        let mut command = self.git();
        command
            .current_dir(&at)
            .env("PWD", &at)
            .env_remove("GIT_CONFIG")
            .stdout(Stdio::piped());
        for assignment in split(assignments) {
            let equals = assignment.iter().position(|b| *b == b'=').unwrap_or(0);
            command.env(
                OsStr::from_bytes(&assignment[..equals]),
                OsStr::from_bytes(&assignment[equals + 1..]),
            );
        }
        command.args(split(options).iter().map(|o| OsStr::from_bytes(o)));
        command.args(["config", "-z", "--list"]);
        let Ok(output) = command.output() else {
            return Alias::Unreadable;
        };
        self.signalled |= output.status.signal().is_some();
        if !output.status.success() {
            return Alias::Unreadable;
        }
        read_alias(name, &output.stdout)
    }
}

// The entries of `git config -z --list`: `key<LF>value<NUL>`, or `key<NUL>`
// for a bare boolean.
fn read_alias(name: &[u8], list: &[u8]) -> Alias {
    let name = name.to_ascii_lowercase();
    let direct = [b"alias.".as_slice(), &name].concat();
    let subsection = [direct.as_slice(), b".command"].concat();
    let mut found: Option<Option<&[u8]>> = None;
    let mut autocorrect: Vec<u8> = Vec::new();
    for entry in list.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let separator = entry.iter().position(|b| *b == b'\n');
        let key = entry[..separator.unwrap_or(entry.len())].to_ascii_lowercase();
        let value = separator.map(|at| &entry[at + 1..]);
        if key == direct || key == subsection {
            found = Some(value);
        } else if key == b"help.autocorrect" {
            autocorrect = value.map_or(b"true".to_vec(), <[u8]>::to_ascii_lowercase);
        }
    }
    match found {
        Some(None) => Alias::Unreadable,
        Some(Some(value)) => {
            let plain = |b: &u8| b.is_ascii_alphanumeric() || b"_./=:,+@%^~?*'\" \t-".contains(b);
            if value.is_empty() || value[0] == b'!' || !value.iter().all(plain) {
                Alias::Unreadable
            } else {
                Alias::Expands(value.to_vec())
            }
        }
        None if matches!(
            autocorrect.as_slice(),
            b"" | b"0" | b"false" | b"off" | b"no" | b"show" | b"never"
        ) =>
        {
            Alias::No
        }
        None => Alias::Guess,
    }
}
