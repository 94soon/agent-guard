//! What a tool call runs in.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use cmdfacts::{Disk, Script};

use crate::lists::is_exempt;

/// The environment and the folder of a tool call.
pub struct World<'a> {
    pub home: &'a [u8],
    pub cwd: &'a [u8],
    pub path: &'a [u8],
    /// Whether the environment holds a variable.
    pub is_set: &'a dyn Fn(&[u8]) -> bool,
}

impl World<'_> {
    pub(crate) fn read(&self, text: &[u8]) -> Script {
        cmdfacts::read(
            text,
            &cmdfacts::World {
                home: self.home,
                cwd: self.cwd,
                path: self.path,
                is_set: self.is_set,
                // Such a name can be a link to a protected file.
                is_placed: &is_exempt,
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
}
