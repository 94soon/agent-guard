//! What the tests of several modules use.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A folder of its own for one test, removed with the value.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new(name: &str) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("guard-{name}-{}-{count}", std::process::id());
        let path = fs::canonicalize(std::env::temp_dir()).unwrap().join(name);
        fs::create_dir(&path).unwrap();
        Folder(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn write(&self, name: &str) {
        self.above(name);
        fs::write(self.0.join(name), "").unwrap();
    }

    pub fn link(&self, target: &str, name: &str) {
        self.above(name);
        symlink(target, self.0.join(name)).unwrap();
    }

    pub fn make(&self, name: &str) {
        fs::create_dir_all(self.0.join(name)).unwrap();
    }

    fn above(&self, name: &str) {
        fs::create_dir_all(self.0.join(name).parent().unwrap()).unwrap();
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.0);
    }
}
