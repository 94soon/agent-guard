//! Why a call does not pass, and what the agent is told about it.

use std::fmt;

/// The program that runs the agent. Its tools have other names.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Host {
    Claude,
    Codex,
}

impl Host {
    /// Its name in the commands and the log.
    pub fn name(self) -> &'static str {
        match self {
            Host::Claude => "claude",
            Host::Codex => "codex",
        }
    }

    /// The tool that writes a file.
    pub(crate) fn writer(self) -> &'static str {
        match self {
            Host::Claude => "the Write tool",
            Host::Codex => "apply_patch",
        }
    }

    /// How to read an ordinary file.
    pub(crate) fn reader(self) -> &'static str {
        match self {
            Host::Claude => "the Read tool",
            Host::Codex => "a shell command on that file alone",
        }
    }
}

/// The rule that blocks. The code is in the message and in the audit log.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Reason {
    ProtectedFile,
    SecretCommand,
    SecretValue,
    ChecksOff,
    Unreadable,
    CheckFailed,
    GuardConfig,
    AddedRule,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::ProtectedFile => "protected_file",
            Reason::SecretCommand => "secret_command",
            Reason::SecretValue => "secret_value",
            Reason::ChecksOff => "checks_off",
            Reason::Unreadable => "unreadable",
            Reason::CheckFailed => "check_failed",
            Reason::GuardConfig => "guard_config",
            Reason::AddedRule => "added_rule",
        }
    }

    fn retry(self) -> &'static str {
        match self {
            Reason::ProtectedFile
            | Reason::SecretCommand
            | Reason::CheckFailed
            | Reason::GuardConfig
            | Reason::AddedRule => "no",
            Reason::SecretValue | Reason::ChecksOff => "after-fix",
            Reason::Unreadable => "other-tool",
        }
    }
}

/// A call that does not pass.
#[derive(Clone, Debug, PartialEq)]
pub struct Block {
    pub reason: Reason,
    /// Whether the agent may try again, and how.
    retry: &'static str,
    /// What was found and what to do, in lines without a line break at the end.
    /// It never holds a secret value.
    pub text: String,
    /// The protected file without its values, or nothing.
    pub view: String,
}

impl Block {
    pub fn new(reason: Reason, text: impl Into<String>) -> Self {
        Block {
            reason,
            retry: reason.retry(),
            text: text.into(),
            view: String::new(),
        }
    }

    /// The block for a check that did not finish.
    pub fn check_failed(why: impl fmt::Display) -> Self {
        Block::new(
            Reason::CheckFailed,
            format!(
                "the check did not finish: {why}. The content of this call is not the cause, so \
                 another form of it changes nothing.\n\
                 Tell the user, who can run `agent-guard doctor`."
            ),
        )
    }

    /// The block for a check that ran out of time.
    pub fn check_late() -> Self {
        Block {
            retry: "same-call",
            ..Block::new(
                Reason::CheckFailed,
                "the check did not finish in time. The content of this call need not be the \
                 cause.\n\
                 Try the same call once more. If it blocks again, tell the user, who can run \
                 `agent-guard doctor`.",
            )
        }
    }
}

impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "agent-guard: blocked; reason={}; retry={}",
            self.reason.code(),
            self.retry
        )?;
        for line in self.text.lines() {
            write!(f, "\nagent-guard: {line}")?;
        }
        if !self.view.is_empty() {
            write!(f, "\n{}", self.view.trim_end())?;
        }
        Ok(())
    }
}
