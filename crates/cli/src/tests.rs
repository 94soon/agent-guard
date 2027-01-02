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

/// Puts a program where a test can start it. Another process writes the file:
/// Linux starts no program that is open for writing, and a child that another
/// test starts in that moment would keep it open.
#[allow(dead_code, reason = "not every test starts a program of its own")]
pub fn copy_program(from: &Path, to: &Path) {
    let mut install = std::process::Command::new("install");
    let done = install.args(["-m", "755"]).args([from, to]).status();
    assert!(done.unwrap().success(), "{}", to.display());
}

/// The same for the text of a script.
#[allow(dead_code, reason = "not every test starts a program of its own")]
pub fn write_program(to: &Path, text: &str) {
    let draft = to.with_extension("draft");
    fs::write(&draft, text).unwrap();
    copy_program(&draft, to);
    fs::remove_file(draft).unwrap();
}

impl Drop for Folder {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.0);
    }
}
