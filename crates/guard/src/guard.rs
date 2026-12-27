//! Judges a whole call: asks the rules in turn and says why the first one
//! blocks.

use secret_filter::Found;
use serde_json::Value;

use crate::block::{Block, Host, Reason};
use crate::lists::{Lists, Patterns, normalize};
use crate::names::Names;
use crate::reading::Reading;
use crate::rules::protected_file::{Advice, Hit};
use crate::rules::secret_command::Leak;
use crate::rules::{guard_config, protected_file, secret_command};
use crate::secrets::Scanner;
use crate::tools::{self, Read};
use crate::world::World;

/// What the calls of a session are judged by.
pub struct Guard {
    pub host: Host,
    pub lists: Lists,
    /// What the user's own file adds to the commands that block.
    pub patterns: Patterns,
    pub scanner: Scanner,
}

impl Guard {
    /// Judges a shell command.
    pub fn check_command(&self, command: &[u8], world: &World<'_>) -> Result<(), Block> {
        let reading = Reading::new(command, world, &self.lists);
        if guard_config::check(&reading).is_some() {
            return Err(settings_block());
        }
        if let Some(hit) = protected_file::check(&reading) {
            return Err(self.protected_name(command, &hit));
        }
        if let Some(leak) = secret_command::check(&reading) {
            return Err(leak_block(leak));
        }
        if let Some(line) = self.patterns.line_in(command) {
            return Err(Block::new(
                Reason::SecretCommand,
                format!(
                    "line {line} of the file in AGENT_GUARD_DENY_BASH_PATTERNS blocks this \
                     command.\n{ASK_FOR_SECRET}"
                ),
            ));
        }
        self.check_text(command, None, "this command")
    }

    /// Judges a call of any other tool, by what it writes, reads and sends.
    pub fn check_call(&self, tool: &str, input: &Value, world: &World<'_>) -> Result<(), Block> {
        if let Some(edits) = tools::edits(tool, input) {
            let paths = || edits.iter().filter_map(|edit| edit.path.as_deref());
            if paths().any(|path| guard_config::holds(path.as_bytes(), world)) {
                return Err(settings_block());
            }
            return edits.iter().try_for_each(|edit| {
                let path = edit.path.as_deref();
                self.check_text(edit.text.as_bytes(), path, "the new text")
            });
        }
        if let Some(reads) = tools::reads(tool, input) {
            reads
                .iter()
                .try_for_each(|read| self.check_read(read, world))?;
        }
        if tool.starts_with("mcp__") || matches!(tool, "WebFetch" | "WebSearch" | "Agent" | "Task")
        {
            let text = tools::text_of(tool, input);
            self.check_text(text.as_bytes(), None, "the input of this call")?;
        }
        Ok(())
    }

    /// Judges a name of a file to read.
    pub fn check_read(&self, read: &Read, world: &World<'_>) -> Result<(), Block> {
        let (name, held) = match read {
            Read::File(name) => {
                let path = normalize(name.as_bytes(), world.home);
                (name, !self.lists.is_safe(&path, world.folder()))
            }
            Read::Glob(glob) => (glob, Names::new(&self.lists).held(glob.as_bytes())),
        };
        if !held {
            return Ok(());
        }
        let entry = self.lists.entry_in(name.as_bytes());
        Err(protected_block(&format!(
            "a protected file{}",
            named(entry)
        )))
    }

    fn check_text(&self, text: &[u8], path: Option<&str>, what: &str) -> Result<(), Block> {
        let found = self.scanner.find_in_input(text, path);
        let found = found.map_err(Block::check_failed)?;
        match &found[..] {
            [] => Ok(()),
            found => Err(secret_block(found, what)),
        }
    }

    fn protected_name(&self, command: &[u8], hit: &Hit) -> Block {
        let entry = named(self.lists.entry_in(&hit.text));
        let place = word_place(command, &hit.text);
        if hit.unread {
            return Block::new(
                Reason::Unreadable,
                format!(
                    "this command names a protected file{entry}{place}, and whether it is text or \
                     a file to open cannot be told.\n\
                     Read an ordinary file with {}. Write text that only names the file with {}, \
                     and give the command that file. Do not split or rename the name.",
                    self.host.reader(),
                    self.host.writer()
                ),
            );
        }
        let mut block = protected_block(&format!("a protected file{entry}{place}"));
        block.text += &match hit.advice {
            Some(Advice::CopyNew) => {
                "\nTo make a file of this name that is not there yet, use `cp -n`.".to_owned()
            }
            Some(Advice::WriteTool) => {
                format!(
                    "\nTo write a file of this name, use {}.",
                    self.host.writer()
                )
            }
            None => String::new(),
        };
        block
    }
}

const ASK_FOR_SECRET: &str = "Let the program that needs the secret read it by itself, from its \
                              environment or its own settings. If you need the value, ask the user.";

fn named(entry: Option<&str>) -> String {
    entry.map_or(String::new(), |entry| format!(" (`{entry}`)"))
}

fn protected_block(what: &str) -> Block {
    Block::new(
        Reason::ProtectedFile,
        format!(
            "this call may open {what}. Its content must not enter the session, by this tool or \
             another.\n\
             What shows no content passes, such as `ls` or `test -f`. If you need the content, ask \
             the user."
        ),
    )
}

fn settings_block() -> Block {
    Block::new(
        Reason::GuardConfig,
        "this call may change the settings of agent-guard, which only the user does.\n\
         Tell the user what to change. A test uses a home folder of its own, from `mktemp -d`.",
    )
}

fn leak_block(leak: Leak) -> Block {
    let what = match leak {
        Leak::Environment => "print the variables of the environment",
        Leak::Store => "read a secret from the program that keeps it",
        Leak::Password => "show a password on its command line",
        Leak::ToFile => "write the value of a secret variable to a file",
        Leak::ToServer => "send the value of a secret variable",
    };
    let text = format!("this command may {what}. Another form of it blocks too.\n{ASK_FOR_SECRET}");
    Block::new(Reason::SecretCommand, text)
}

fn secret_block(found: &[Found], what: &str) -> Block {
    let first = &found[0];
    // Two rules can find one value.
    let is_new = |pair: &&[Found]| pair[0].end <= pair[1].start;
    let more = match 1 + found.windows(2).filter(is_new).count() {
        1 => String::new(),
        count => format!(", and {} more", count - 1),
    };
    Block::new(
        Reason::SecretValue,
        format!(
            "{what} holds a secret value: line {}, rule {}{more}.\n\
             Take the value out, or put the name of a variable or a placeholder in its place, and \
             try again.",
            first.line, first.rule
        ),
    )
}

// Where `text` starts in the command, counted in words.
fn word_place(command: &[u8], text: &[u8]) -> String {
    let Some(at) = cmdfacts::text::find(command, text) else {
        return String::new();
    };
    let words = command[..at].split(u8::is_ascii_whitespace);
    let before = words.filter(|word| !word.is_empty()).count();
    let inside = at > 0 && !command[at - 1].is_ascii_whitespace();
    format!(" at word {}", before + usize::from(!inside))
}

#[cfg(test)]
mod tests {
    use secret_filter_fake::{fake, seed};
    use serde_json::json;

    use super::*;

    fn guard() -> Guard {
        Guard {
            host: Host::Claude,
            lists: Lists::default(),
            patterns: Patterns::read("# mine\n\ndrop table\n").unwrap(),
            scanner: Scanner::default(),
        }
    }

    const WORLD: World<'_> = World {
        home: b"/h",
        cwd: b"/w",
        path: b"/usr/bin:/bin",
        is_set: &|_| false,
    };

    #[test]
    fn a_command_blocks_for_the_first_rule_it_breaks() {
        let token = fake("github-pat", seed());
        let guard = guard();
        for (command, expected) in [
            ("ls -la".to_owned(), None),
            (
                "cat a.key".into(),
                Some((Reason::ProtectedFile, "(`*.key`) at word 2")),
            ),
            (
                "cp a .env".into(),
                Some((Reason::ProtectedFile, "use `cp -n`")),
            ),
            (
                "echo x > .env".into(),
                Some((Reason::ProtectedFile, "the Write tool")),
            ),
            (
                "frobnicate a.key".into(),
                Some((Reason::Unreadable, "(`*.key`) at word 2")),
            ),
            (
                "printenv".into(),
                Some((Reason::SecretCommand, "environment")),
            ),
            (
                "db 'drop table x'".into(),
                Some((Reason::SecretCommand, "line 3")),
            ),
            (
                "rm ~/.config/agent-guard/settings; cat a.key".into(),
                Some((Reason::GuardConfig, "settings")),
            ),
            (
                format!("true\necho {}", token.value()),
                Some((Reason::SecretValue, "line 2, rule github-pat.")),
            ),
        ] {
            let block = guard.check_command(command.as_bytes(), &WORLD).err();
            assert_eq!(
                block.as_ref().map(|block| block.reason),
                expected.map(|(reason, _)| reason),
                "{command}"
            );
            if let (Some(block), Some((_, text))) = (block, expected) {
                assert!(block.text.contains(text), "{command}: {block}");
                assert!(!block.text.contains(token.value()));
            }
        }
    }

    #[test]
    fn a_call_blocks_by_what_it_writes_reads_and_sends() {
        let token = fake("github-pat", seed());
        let token = token.value();
        let guard = guard();
        for (tool, input, expected) in [
            (
                "Write",
                json!({"file_path": ".env", "content": "A=1"}),
                None,
            ),
            (
                "Write",
                json!({"file_path": "a", "content": token}),
                Some(Reason::SecretValue),
            ),
            (
                "Edit",
                json!({"file_path": "/h/.config/agent-guard/settings", "new_string": "x"}),
                Some(Reason::GuardConfig),
            ),
            (
                "Read",
                json!({"file_path": "/w/.env"}),
                Some(Reason::ProtectedFile),
            ),
            (
                "Read",
                json!({"file_path": "~/.ssh/id_rsa"}),
                Some(Reason::ProtectedFile),
            ),
            ("Read", json!({"file_path": "/w/.env.example"}), None),
            ("Grep", json!({"pattern": ".env", "glob": "*.rs"}), None),
            (
                "Grep",
                json!({"pattern": "x", "glob": "*.{rs,key}"}),
                Some(Reason::ProtectedFile),
            ),
            ("Glob", json!({"pattern": "**/.env"}), None),
            (
                "WebFetch",
                json!({"url": "file:///w/.env"}),
                Some(Reason::ProtectedFile),
            ),
            (
                "mcp__x__send",
                json!({"text": [token]}),
                Some(Reason::SecretValue),
            ),
            ("Task", json!({"prompt": token}), Some(Reason::SecretValue)),
            ("NewTool", json!({"path": ".env"}), None),
        ] {
            let block = guard.check_call(tool, &input, &WORLD).err();
            assert_eq!(block.map(|block| block.reason), expected, "{tool}");
        }
    }
}
