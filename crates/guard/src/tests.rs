//! What the tests of several modules use.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// How long this thread had a processor for `work`. The time that other programs
/// take meanwhile does not count.
#[allow(dead_code, reason = "the tests in the folder measure no time")]
pub fn time_of(work: impl FnOnce()) -> Duration {
    let now = || {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: the call writes to `time` alone.
        let done = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
        assert_eq!(done, 0);
        Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
    };
    let start = now();
    work();
    now() - start
}

/// Runs `work` for a number of things and for eight times as many. The square of
/// that is 64, and a slow runner has some room.
#[allow(dead_code, reason = "the tests in the folder measure no time")]
pub fn assert_in_proportion(few: usize, work: impl Fn(usize)) {
    assert_growth(few, 24, work);
}

/// The same for work that may take up to `most` times as long. How fast the
/// computer is does not count, as both are measured on it.
#[allow(dead_code, reason = "the tests in the folder measure no time")]
pub fn assert_growth(few: usize, most: u32, work: impl Fn(usize)) {
    let (mut short, mut long) = (Duration::MAX, Duration::MAX);
    // What runs beside it can still slow the processor down for one of them.
    for _ in 0..5 {
        for _ in 0..3 {
            short = short.min(time_of(|| work(few)));
        }
        long = long.min(time_of(|| work(few * 8)));
        if long < short * most {
            return;
        }
    }
    panic!("{short:?} and {long:?}");
}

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

    /// Puts a program where a test can start it. Another process writes the file:
    /// Linux starts no program that is open for writing, and a child that another
    /// test starts in that moment would keep it open.
    #[allow(dead_code, reason = "not every test starts a program of its own")]
    pub fn write_program(&self, name: &str, text: &str) {
        let (draft, program) = (self.0.join("draft"), self.0.join(name));
        self.above(name);
        fs::write(&draft, text).unwrap();
        let mut install = Command::new("install");
        let done = install.args(["-m", "755"]).args([&draft, &program]);
        assert!(done.status().unwrap().success(), "{name}");
        fs::remove_file(draft).unwrap();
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
