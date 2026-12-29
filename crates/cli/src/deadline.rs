//! Gives the answer of a hook exactly once: the one of the check, or the one for
//! a check that did not finish when the time runs out or the program fails.

use std::io::{self, Read, Write};
use std::panic;
use std::process;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use guard::Host;

use crate::answer::{Answer, LATE, unfinished};
use crate::event::Event;
use crate::state::{Record, State};

/// How often a run looks whether its caller is still there.
const LOOK: Duration = Duration::from_millis(100);

/// The status of the first answer.
static ANSWERED: OnceLock<u8> = OnceLock::new();
static INPUT: OnceLock<Vec<u8>> = OnceLock::new();
static LOG: OnceLock<State> = OnceLock::new();

/// One run of a hook.
#[derive(Clone, Copy)]
pub struct Run {
    pub host: Host,
    pub event: Event,
    /// The status that tells the caller that the event may go on.
    pass: u8,
    start: SystemTime,
}

impl Run {
    /// From here on the hook answers, whatever happens to the check.
    pub fn begin(host: Host, event: Event, pass: u8) -> Self {
        let run = Run {
            host,
            event,
            pass,
            start: SystemTime::now(),
        };
        panic::set_hook(Box::new(move |_| run.give_up("the program failed")));
        // SAFETY: the call takes nothing and cannot fail.
        let caller = || unsafe { libc::getppid() };
        let first = caller();
        // On macOS launchd is 1, and it waits for no hook. In a container the
        // host itself can be 1, so there this tells nothing.
        let is_left = cfg!(target_os = "macos") && first == 1;
        thread::spawn(move || {
            if is_left {
                run.give_up("the host stopped it");
            }
            let start = Instant::now();
            // A host that stops a hook ends the shell that waits for this program,
            // and the shell passes no signal on.
            while start.elapsed() < event.limit() {
                if caller() != first {
                    run.give_up("the host stopped it");
                }
                thread::sleep(LOOK);
            }
            run.give_up(LATE);
        });
        run
    }

    /// What the host sent.
    pub fn input(&self) -> Result<&'static [u8], String> {
        let mut text = Vec::new();
        let read = io::stdin().lock().read_to_end(&mut text);
        let text = INPUT.get_or_init(|| text);
        read.map_err(|e| format!("the input cannot be read: {e}"))?;
        Ok(text)
    }

    /// Answers for a check that does not finish.
    pub fn give_up(&self, why: &str) -> ! {
        for id in guard::running::finish() {
            // Nothing waits for it any longer.
            unsafe { libc::kill(id as i32, libc::SIGKILL) };
        }
        let input = INPUT.get().map_or(&[][..], Vec::as_slice);
        self.answer(&unfinished(self.host, self.event, why, input))
    }

    /// Keeps a record of the answer.
    pub fn log_to(&self, log: State) {
        _ = LOG.set(log);
    }

    /// Prints the answer and ends the program.
    pub fn answer(&self, answer: &Answer) -> ! {
        if ANSWERED.set(answer.code).is_err() {
            // The first answer ends the program, unless the log holds it up.
            thread::sleep(Duration::from_secs(1));
            process::exit(ANSWERED.get().map_or(2, |code| self.status(*code)));
        }
        _ = io::stderr().write_all(answer.stderr.as_bytes());
        let mut out = io::stdout();
        let written = out
            .write_all(answer.stdout.as_bytes())
            .and_then(|()| out.flush());
        if let Some(log) = LOG.get() {
            // The log is no part of the check.
            _ = log.record(&Record {
                host: self.host.name(),
                command: self.event.command(),
                outcome: answer.outcome,
                rule: answer.rule,
                added: &answer.added,
                only_variables: answer.only_variables,
                exit_code: answer.code,
                start: self.start,
            });
        }
        // Without the text, only the status tells that a call may not go on.
        process::exit(match written {
            Ok(()) => self.status(answer.code),
            Err(_) => 2,
        })
    }

    fn status(&self, code: u8) -> i32 {
        match code {
            0 => self.pass.into(),
            code => code.into(),
        }
    }
}

#[cfg(test)]
mod tests;
