//! What a tool call runs in.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use cmdfacts::text::holds;
use cmdfacts::{Disk, Script};

use crate::lists::is_exempt;

/// The environment and the folder of a tool call.
pub struct World<'a> {
    pub home: &'a [u8],
    pub cwd: &'a [u8],
    pub path: &'a [u8],
    /// What the environment gives a variable.
    pub variable: &'a dyn Fn(&[u8]) -> Option<Vec<u8>>,
}

impl World<'_> {
    pub(crate) fn is_set(&self, name: &[u8]) -> bool {
        (self.variable)(name).is_some()
    }

    pub(crate) fn read(&self, text: &[u8]) -> Script {
        self.read_with(text, false)
    }

    pub(crate) fn read_with(&self, text: &[u8], names_hold: bool) -> Script {
        cmdfacts::read(
            text,
            &cmdfacts::World {
                home: self.home,
                cwd: self.cwd,
                path: self.path,
                variable: self.variable,
                // Such a name can be a link to a protected file.
                is_placed: &is_exempt,
                names_hold,
                disk: &Files,
            },
        )
    }

    pub(crate) fn folder(&self) -> &Path {
        Path::new(OsStr::from_bytes(self.cwd))
    }
}

/// The disk of this machine.
pub(crate) struct Files;

impl Disk for Files {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_folder(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn list(&self, path: &Path) -> Vec<PathBuf> {
        let entries = fs::read_dir(path).into_iter().flatten().flatten();
        entries.map(|entry| entry.path()).collect()
    }

    fn real(&self, path: &Path) -> Option<PathBuf> {
        path.canonicalize().ok()
    }

    // The first folder on the way up that holds `.git`. The settings of a
    // repository can name another one.
    fn top(&self, folder: &Path) -> Option<PathBuf> {
        let folder = folder.canonicalize().ok()?;
        let top = folder.ancestors().find(|dir| dir.join(".git").exists())?;
        let git = top.join(".git");
        let is_plain = || {
            let settings = fs::read(git.join("config")).unwrap_or_default();
            git.join("HEAD").exists() && !holds(&settings.to_ascii_lowercase(), b"worktree")
        };
        (git.is_file() || is_plain()).then(|| top.to_path_buf())
    }
}
