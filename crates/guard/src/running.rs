//! The programs that a check waits for. One that does not end outlives the check
//! unless the caller stops it.

use std::io;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError, RwLock, TryLockError};
use std::thread;
use std::time::Duration;

static RUNNING: Mutex<Vec<u32>> = Mutex::new(Vec::new());
/// Whether no program may start any longer. It is no part of the lock, which a
/// thread may not get while others start programs.
static IS_OVER: AtomicBool = AtomicBool::new(false);
/// Shared by the threads that start a program just now.
static STARTING: RwLock<()> = RwLock::new(());

fn change(to: impl FnOnce(&mut Vec<u32>)) {
    to(&mut RUNNING.lock().unwrap_or_else(PoisonError::into_inner));
}

/// Keeps other threads from starting a program, and gives the ids of those that
/// run now.
pub fn finish() -> Vec<u32> {
    IS_OVER.store(true, Ordering::SeqCst);
    // The answer of a hook may not wait for a program that hangs as it starts.
    for _ in 0..20 {
        if !matches!(STARTING.try_write(), Err(TryLockError::WouldBlock)) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut ids = Vec::new();
    change(|running| ids.clone_from(running));
    ids
}

/// A program whose output is read.
pub(crate) struct Running {
    // None once it was waited for.
    child: Option<Child>,
    id: u32,
}

impl Running {
    pub fn start(command: &mut Command) -> io::Result<Self> {
        let _starting = STARTING.read().unwrap_or_else(PoisonError::into_inner);
        if IS_OVER.load(Ordering::SeqCst) {
            return Err(io::Error::other("the check is over"));
        }
        let child = command.stdout(Stdio::piped()).spawn()?;
        let id = child.id();
        change(|running| running.push(id));
        Ok(Running {
            child: Some(child),
            id,
        })
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut()?.stdout.take()
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut()?.stdin.take()
    }

    pub fn output(mut self) -> io::Result<Output> {
        let child = self.child.take().expect("it is waited for once");
        child.wait_with_output()
    }

    pub fn wait(mut self) -> io::Result<ExitStatus> {
        let mut child = self.child.take().expect("it is waited for once");
        child.wait()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // No one wants its answer any longer.
        if let Some(mut child) = self.child.take() {
            _ = child.kill();
            _ = child.wait();
        }
        change(|running| running.retain(|id| *id != self.id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sleep() -> io::Result<Running> {
        Running::start(Command::new("sleep").arg("60"))
    }

    fn is_there(id: u32) -> bool {
        let mut kill = Command::new("kill");
        let kill = kill.args(["-0", &id.to_string()]).stderr(Stdio::null());
        kill.status().unwrap().success()
    }

    #[test]
    fn a_program_is_known_until_it_was_waited_for() {
        let is_known = |id| {
            let mut found = false;
            change(|running| found = running.contains(&id));
            found
        };
        let mut cat = Command::new("cat");
        let mut cat = Running::start(cat.stdin(Stdio::piped())).unwrap();
        let id = cat.id;
        let input = cat.child.as_mut().unwrap().stdin.take();
        assert!(is_known(id));
        drop(input);
        assert!(cat.wait().unwrap().success());
        assert!(!is_known(id));
        let failed = Running::start(&mut Command::new("false")).unwrap();
        assert!(!failed.wait().unwrap().success());
        // One that nobody waits for does not go on.
        let id = sleep().unwrap().id;
        assert!(!is_known(id) && !is_there(id));
    }

    #[test]
    #[ignore = "the test below starts it in a process of its own"]
    fn finishes() {
        let first = sleep().unwrap();
        // Threads that start one after the other, so that one is always starting.
        let others = [(); 8].map(|()| thread::spawn(|| while sleep().is_ok() {}));
        thread::sleep(Duration::from_millis(50));
        assert!(finish().contains(&first.id));
        assert!(sleep().is_err());
        for other in others {
            other.join().unwrap();
        }
    }

    #[test]
    fn nothing_starts_once_the_check_is_over() {
        let mut program = Command::new(std::env::current_exe().unwrap());
        let program = program.args(["--ignored", "--exact", "running::tests::finishes"]);
        let output = program.output().unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && said.contains("1 passed"),
            "{said}"
        );
    }
}
