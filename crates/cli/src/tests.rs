//! What the tests of several modules use.

use std::fs;
use std::path::{Path, PathBuf};

/// A folder for one test, removed with the value.
pub struct Folder(PathBuf);

impl Folder {
    /// Each test takes a name of its own.
    pub fn new(name: &str) -> Self {
        let name = format!("agent-guard-{name}-{}", std::process::id());
        let path = std::env::temp_dir().canonicalize().unwrap().join(name);
        fs::create_dir(&path).unwrap();
        Folder(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.0);
    }
}
