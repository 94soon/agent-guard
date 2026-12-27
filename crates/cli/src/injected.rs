//! Recognizes a prompt that nobody typed. Claude Code sends the notification of
//! a background task and the message of another agent as prompts too. When one is
//! blocked, only the user reads why, so the session that waits for it is told
//! with its next prompt.

/// The kind of note that waits for the next prompt of a session.
pub const NOTE: &str = "blocked-prompt";

#[derive(Debug, PartialEq)]
pub struct Injected {
    what: String,
    recovery: String,
}

impl Injected {
    /// Reads the frame of the message. It changes only what is said about the
    /// block, because anybody can type one.
    pub fn read(prompt: &str) -> Option<Self> {
        let mut lines = prompt.lines();
        let first = lines.next()?;
        if first == "<task-notification>" {
            return Some(Injected::task(lines));
        }
        let from = first.strip_prefix("<agent-message from=\"")?;
        let from = from.strip_suffix("\">")?;
        if from.is_empty() || !from.bytes().all(is_id) {
            return None;
        }
        let is_report = lines
            .next()
            .is_some_and(|line| line.starts_with("[Subagent hand-back]"));
        let (from, sender) = match from.len() <= 32 {
            true => (format!(" from {from}"), from),
            false => (String::new(), "its sender"),
        };
        Some(Injected {
            what: match is_report {
                true => format!("the report of a subagent{from}"),
                false => format!("a message{from}, another agent or session"),
            },
            recovery: format!("ask {sender} to send it again without the secret values"),
        })
    }

    fn task<'a>(lines: impl Iterator<Item = &'a str>) -> Self {
        let (mut id, mut file) = ("", "");
        for line in lines {
            let field = |name: &str| {
                let rest = line.strip_prefix(&*format!("<{name}>"))?;
                rest.strip_suffix(&*format!("</{name}>"))
            };
            if let Some(found) = field("task-id") {
                id = found;
            } else if let Some(found) = field("output-file") {
                file = found;
            }
        }
        if id.is_empty() || id.len() > 32 || !id.bytes().all(is_id) {
            id = "";
        }
        let is_path = |b: u8| is_id(b) || b"./".contains(&b);
        let is_own = !id.is_empty()
            && file.len() <= 512
            && file.bytes().all(is_path)
            && file.starts_with('/')
            && !file.contains("/../")
            && file.ends_with(&format!("/tasks/{id}.output"));
        Injected {
            what: match id {
                "" => "the notification of a background task".to_owned(),
                id => format!("the notification of the background task {id}"),
            },
            recovery: match is_own {
                true => format!("read {file} with the Read tool, which masks secret values"),
                false => "read the output file of the task with the Read tool, which masks \
                          secret values"
                    .to_owned(),
            },
        }
    }

    /// For the user, below the reason of the block.
    pub fn told_to_user(&self) -> String {
        format!(
            "\nagent-guard: this was {}, which nobody will send again. The next prompt tells the \
             agent to {}.",
            self.what, self.recovery
        )
    }

    /// For the agent, with the next prompt.
    pub fn told_to_agent(&self) -> String {
        format!(
            "agent-guard: {} was blocked earlier in this session, so its text never reached you. \
             To recover it, {}.\n",
            self.what, self.recovery
        )
    }
}

fn is_id(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_-".contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_tells_what_was_lost_and_where_to_find_it() {
        let task = |id: &str, file: &str| {
            format!(
                "<task-notification>\n<task-id>{id}</task-id>\n<output-file>{file}</output-file>\n"
            )
        };
        for (prompt, what, recovery) in [
            (
                task("b1", "/tmp/x/tasks/b1.output"),
                "background task b1",
                "read /tmp/x/tasks/b1.output",
            ),
            (
                task("b1", "/tmp/../tasks/b1.output"),
                "background task b1",
                "read the output file",
            ),
            (
                task("b 1", "/tmp/tasks/b 1.output"),
                "a background task",
                "read the output file",
            ),
            (
                "<agent-message from=\"a1\">\n[Subagent hand-back] x".into(),
                "report of a subagent from a1",
                "ask a1",
            ),
            (
                "<agent-message from=\"a1\">\nx".into(),
                "a message from a1",
                "ask a1",
            ),
            (
                format!("<agent-message from=\"{}\">\nx", "a".repeat(40)),
                "a message, another",
                "ask its sender",
            ),
        ] {
            let injected = Injected::read(&prompt).unwrap();
            assert!(injected.what.contains(what), "{injected:?}");
            assert!(injected.recovery.contains(recovery), "{injected:?}");
        }
        for prompt in [
            "",
            "hello",
            "<agent-message from=\"a b\">",
            "x\n<task-notification>",
        ] {
            assert_eq!(Injected::read(prompt), None, "{prompt}");
        }
    }
}
