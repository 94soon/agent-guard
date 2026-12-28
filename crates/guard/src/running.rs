//! The programs that a check waits for. One that does not end outlives the check
//! unless the caller stops it.

use std::io;
use std::process::{Child, ChildStdout, Command, ExitStatus, Output, Stdio};
use std::sync::{Mutex, PoisonError};

static RUNNING: Mutex<Vec<u32>> = Mutex::new(Vec::new());

fn change(to: impl FnOnce(&mut Vec<u32>)) {
    to(&mut RUNNING.lock().unwrap_or_else(PoisonError::into_inner));
}

/// The ids of the processes that run now.
pub fn ids() -> Vec<u32> {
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
        change(|running| running.retain(|id| *id != self.id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_known_until_it_was_waited_for() {
        let mut cat = Command::new("cat");
        let mut cat = Running::start(cat.stdin(Stdio::piped())).unwrap();
        let id = cat.id;
        let input = cat.child.as_mut().unwrap().stdin.take();
        assert!(ids().contains(&id));
        drop(input);
        assert!(cat.wait().unwrap().success());
        assert!(!ids().contains(&id));
        let failed = Running::start(&mut Command::new("false")).unwrap();
        assert!(!failed.wait().unwrap().success());
    }
}
