//! Judges a whole call: asks the rules in turn and says why the first one
//! blocks.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use secret_filter::Found;
use serde_json::Value;

use crate::added::{Added, Call, Rule};
use crate::allow::Allow;
use crate::block::{Block, Host, Reason};
use crate::changes;
use crate::folders::tool::{self, LeftOut};
use crate::folders::{self, Plan};
use crate::gate::changed::in_changes;
use crate::gate::{self, Stop};
use crate::lists::{Lists, Patterns, normalize};
use crate::lockfile::Kind;
use crate::mask::{Known, KnownValues, Outcome, Sources};
use crate::memory::Memory;
use crate::names::Names;
use crate::prompt;
use crate::reading::Reading;
use crate::rules::protected_file::{Advice, Hit};
use crate::rules::secret_command::Leak;
use crate::rules::{guard_config, protected_file, read_again, secret_command};
use crate::secrets::{self, IgnoreList, Scanner, Secret};
use crate::tools::{self, Read};
use crate::view::{self, View, ViewRules};
use crate::world::World;

/// What the calls of a session are judged by.
pub struct Guard {
    pub host: Host,
    pub lists: Lists,
    /// What the user's own file adds to the commands that block.
    pub patterns: Patterns,
    pub scanner: Scanner,
    rules: Vec<Rule>,
    pub(crate) allows: Vec<Allow>,
}

/// A folder search as it may run, without the protected files.
#[derive(Debug, PartialEq)]
pub struct Change {
    /// The new command, or the new `glob` of the Grep tool.
    pub text: String,
    /// What went into the text, in order.
    pub added: Vec<String>,
    /// What the agent is told about the result.
    pub note: String,
}

impl Guard {
    /// With the built-in rules alone.
    pub fn new(host: Host) -> Self {
        Guard {
            host,
            lists: Lists::default(),
            patterns: Patterns::default(),
            scanner: Scanner::default(),
            rules: Vec::new(),
            allows: Vec::new(),
        }
    }

    /// Judges a shell command. It may have to run in another form.
    pub fn check_command(&self, command: &str, world: &World<'_>) -> Result<Option<Change>, Block> {
        let text = command.as_bytes();
        let reading = Reading::new(text, world, &self.lists);
        self.check_reading(&reading)?;
        match folders::plan(&reading) {
            Plan::Unchanged => Ok(None),
            Plan::Blocked(name) => Err(self.search_block(name)),
            Plan::Rewritten(new) => Ok(Some(Change {
                text: String::from_utf8(new.text).map_err(Block::check_failed)?,
                added: new.added,
                note: left_out_note(new.names.as_ref()),
            })),
        }
    }

    fn check_reading(&self, reading: &Reading<'_>) -> Result<(), Block> {
        let command = reading.text;
        if guard_config::check(reading) {
            return Err(settings_block());
        }
        let check = |reading: &Reading<'_>| {
            if let Some(hit) = protected_file::check(reading) {
                return Err(self.protected_name(command, &hit));
            }
            secret_command::check(reading).map_or(Ok(()), |leak| Err(leak_block(leak)))
        };
        check(reading)?;
        let named = reading.as_named();
        named.as_ref().map_or(Ok(()), check)?;
        let readings = [Some(reading), named.as_ref()].into_iter().flatten();
        let mut texts: BTreeSet<_> = readings.flat_map(read_again::scripts).collect();
        texts.extend(read_again::without_marks(command));
        for text in texts {
            let again = Reading::new(&text, reading.world, reading.lists);
            check(&again)?;
            again.as_named().as_ref().map_or(Ok(()), check)?;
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
        self.check_text(command, None, "this command")?;
        gate::check(reading, &self.scanner).map_err(commit_block)
    }

    /// Judges what is new in the files of the repository around the folder, after
    /// a call or at the end of the work.
    pub fn check_changes(
        &self,
        call: Option<(&str, &Value)>,
        world: &World<'_>,
        memory: &Memory,
    ) -> Result<(), Block> {
        let edited = call.map(|(tool, input)| edited(tool, input, world));
        let files: Vec<_> = edited.into_iter().flatten().map(|(_, file)| file).collect();
        let found = in_changes(world.folder(), world.path, &self.scanner, memory, &files);
        let found = found.map_err(Block::check_failed)?.unwrap_or_default();
        match &found[..] {
            [] => Ok(()),
            [first, ..] => Err(changed_file_block(first)),
        }
    }

    /// Judges the files that an edit named, as they are after it, where
    /// `check_changes` does not look at them.
    pub fn check_written(&self, tool: &str, input: &Value, world: &World<'_>) -> Result<(), Block> {
        let edited = edited(tool, input, world).into_iter();
        let (names, files): (Vec<_>, Vec<_>) = edited.unzip();
        let unseen = gate::unseen(&files, world.folder(), world.path);
        for file in unseen.map_err(Block::check_failed)? {
            let at = files.iter().position(|other| other == file);
            let name = &names[at.expect("it is one of them")];
            self.check_file(name, file, world)?;
        }
        Ok(())
    }

    fn check_file(&self, name: &str, file: &Path, world: &World<'_>) -> Result<(), Block> {
        let failed = |why: String| Block::check_failed(format!("{name} {why}"));
        let most = self.scanner.most_new_bytes;
        let size = file.metadata().map(|data| data.len());
        if size.is_ok_and(|size| size > most as u64) {
            return Err(failed(format!(
                "is larger than {most} bytes. AGENT_GUARD_SCAN_INPUT_MAX_BYTES can allow more"
            )));
        }
        let text = fs::read(file).map_err(|e| failed(format!("cannot be read: {e}")))?;
        // Only the path of a lockfile counts: no rule may leave out a file that git
        // passes over.
        let path = Some(name).filter(|name| Kind::of(name).is_some());
        let found = self.scanner.find_in_repository(
            &text,
            path,
            &[],
            &IgnoreList::default(),
            &mut gate::TIME_FOR_ADDED.clone(),
        );
        let (mut found, added) = found.map_err(Block::check_failed)?;
        self.drop_allowed(&mut found, name, &text, world);
        match &found[..] {
            [] => added.map_err(Block::check_failed),
            [first, ..] => Err(changed_file_block(&Secret::new(name, first))),
        }
    }

    /// Whether a call may have changed a file.
    pub fn may_change_files(&self, tool: &str, command: Option<&str>, world: &World<'_>) -> bool {
        match command {
            Some(command) => {
                changes::may_change_files(&Reading::new(command.as_bytes(), world, &self.lists))
            }
            None => {
                tool.starts_with("mcp__")
                    || matches!(
                        tool,
                        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" | "apply_patch"
                    )
            }
        }
    }

    /// Judges what the user wrote, by the secrets in it.
    pub fn check_prompt(&self, text: &str) -> Result<(), Block> {
        let found = self.scanner.find_in_prompt(text.as_bytes());
        match &found.map_err(Block::check_failed)?[..] {
            [] => Ok(()),
            [first, ..] => Err(Block::new(
                Reason::SecretValue,
                format!(
                    "this prompt holds a secret value: line {}, rule {}.\n\
                     Take the value out and send the prompt again.",
                    first.line, first.rule
                ),
            )),
        }
    }

    /// Judges the files whose content Claude Code adds to a prompt.
    pub fn check_mentions(&self, text: &str, world: &World<'_>) -> Result<(), Block> {
        if self.host == Host::Codex {
            return Ok(());
        }
        let home = Path::new(OsStr::from_bytes(world.home));
        let named = prompt::mentions(text, world.folder(), home);
        if !named.is_empty() && !world.folder().is_dir() {
            let why = "the folder of the session is not there, so the files that the prompt names \
                       with @ cannot be looked up";
            return Err(Block::check_failed(why));
        }
        let mut held = named
            .into_iter()
            .filter(|path| path.exists() || path.is_symlink())
            .map(|path| path.to_string_lossy().into_owned());
        match held.find(|name| self.check_read(&Read::File(name.clone()), world).is_err()) {
            None => Ok(()),
            Some(name) => Err(Block::new(
                Reason::ProtectedFile,
                format!(
                    "the @ before the name of a protected file adds its content to the prompt: \
                     {name}.\n\
                     Take the @ out and send the prompt again."
                ),
            )),
        }
    }

    /// Masks the secrets in the result of a call. `values` are secret wherever
    /// they stand.
    pub fn mask_result(
        &self,
        tool: &str,
        input: &Value,
        result: &mut Value,
        values: KnownValues,
    ) -> Result<(Outcome, Sources), secrets::Error> {
        let paths = ["file_path", "notebook_path"].map(|name| input[name].as_str());
        let paths: Vec<&str> = paths.into_iter().flatten().collect();
        let known = Known {
            values,
            paths: &paths,
            is_figma: tools::is_figma(tool),
        };
        self.scanner.mask_result(result, &known)
    }

    /// The secret values in the files of variables of a folder and of the
    /// repository around it.
    pub fn known_values(&self, folder: &Path) -> Vec<String> {
        let top = folder.ancestors().find(|above| above.join(".git").exists());
        let folders = [Some(folder), top.filter(|top| *top != folder)];
        let values = folders.into_iter().flatten();
        values
            .flat_map(|folder| view::known_values(folder, &self.lists))
            .collect()
    }

    /// Adds the view of the protected file that a call would have read to its
    /// block, or why there is none. The text beside the rules is for the user.
    pub fn add_view(
        &self,
        block: &mut Block,
        (tool, command, input): (&str, Option<&str>, &Value),
        rules: Result<(ViewRules, Option<String>), String>,
        world: &World<'_>,
    ) {
        if !matches!(block.reason, Reason::ProtectedFile | Reason::Unreadable) {
            return;
        }
        let path = match command {
            Some(command) => view::shown_by_command(command),
            None if tool == "Read" => {
                let path = input["file_path"].as_str();
                path.filter(|path| path.starts_with('/'))
            }
            None => None,
        };
        let Some(path) = path else {
            let or_tool = match self.host {
                Host::Claude => "the Read tool or ",
                Host::Codex => "",
            };
            block.text += &format!(
                "\nTo see its keys without the values, read the file alone, with {or_tool}\
                 `cat FILE`."
            );
            return;
        };
        let path = normalize(path.as_bytes(), world.home);
        let file = world.folder().join(OsStr::from_bytes(&path));
        let view = rules.and_then(|(rules, note)| {
            let view = View::read(&file)?.for_agent(&rules, &self.scanner)?;
            Ok((view, note))
        });
        match view {
            Ok((view, note)) => {
                block.text += &note.map_or(String::new(), |note| format!("\n{note}."));
                block.text += "\nThe file follows with [REDACTED] in the place of each value.";
                block.view = view;
            }
            Err(why) => block.text += &format!("\nIts keys cannot be shown: {why}."),
        }
    }

    /// Judges a call of any other tool, by what it writes, reads and sends.
    pub fn check_call(
        &self,
        tool: &str,
        input: &Value,
        world: &World<'_>,
    ) -> Result<Option<Change>, Block> {
        if let Some(edits) = tools::edits(tool, input) {
            if !input.is_object() && !input.is_null() {
                let why = format!("the input of {tool} has no fields, so nothing could read it");
                return Err(Block::check_failed(why));
            }
            let paths = || edits.iter().filter_map(|edit| edit.path.as_deref());
            if paths().any(|path| guard_config::holds(path.as_bytes(), world)) {
                return Err(settings_block());
            }
            edits.iter().try_for_each(|edit| {
                let path = edit.path.as_deref();
                self.check_text(edit.text.as_bytes(), path, "the new text")
            })?;
            return Ok(None);
        }
        if let Some(reads) = tools::reads(tool, input) {
            reads
                .iter()
                .try_for_each(|read| self.check_read(read, world))?;
        }
        if tool.starts_with("mcp__")
            || matches!(tool, "WebFetch" | "WebSearch")
            || tools::is_for_an_agent(tool)
        {
            let text = tools::text_of(tool, input);
            self.check_text(text.as_bytes(), None, "the input of this call")?;
        }
        if tool == "Grep" {
            return self.check_grep(input, world);
        }
        Ok(None)
    }

    fn check_grep(&self, input: &Value, world: &World<'_>) -> Result<Option<Change>, Block> {
        let (names, is_whole) = match tool::left_out(input, &self.lists, world) {
            LeftOut::Nothing => return Ok(None),
            LeftOut::All => return Err(self.search_block(None)),
            LeftOut::Names { names, is_whole } => (names, is_whole),
        };
        let glob = input["glob"].as_str().unwrap_or_default();
        let Some(text) = tool::with_exclusions(glob, &names) else {
            return Ok(None);
        };
        // Codex takes no other input for this tool.
        if self.host == Host::Codex {
            return Err(self.search_block(names.into_iter().next()));
        }
        let shown = names.iter().cloned().collect();
        Ok(Some(Change {
            text,
            note: left_out_note(Some(&shown).filter(|_| !is_whole)),
            added: names.into_iter().map(|name| format!("!{name}")).collect(),
        }))
    }

    /// Judges a name of a file to read.
    fn check_read(&self, read: &Read, world: &World<'_>) -> Result<(), Block> {
        if !opens(read, &self.lists, world) {
            return Ok(());
        }
        let (Read::File(name) | Read::Glob(name)) = read;
        let entry = self.entry(name.as_bytes());
        Err(protected_block(&format!("a protected file{entry}")))
    }

    // The entry of the list that a text names, for a message.
    fn entry(&self, text: &[u8]) -> String {
        let Some(entry) = self.lists.entry_in(text) else {
            return String::new();
        };
        match self.lists.rule_of(entry) {
            Some(rule) => format!(" (`{entry}`, from {rule})"),
            None => format!(" (`{entry}`)"),
        }
    }

    /// Adds the rules of a file. One that denies a file is one more line in the
    /// list of protected files.
    pub fn add(&mut self, added: Added) {
        self.allows.extend(added.allows);
        for rule in added.rules {
            match rule.into_protected() {
                Ok((files, rule)) => self.lists.add(files, &rule),
                Err(rule) => self.rules.push(rule),
            }
        }
    }

    /// The added rules that fit a call which nothing else blocks.
    pub fn added(
        &self,
        (tool, command, input): (&str, Option<&str>, &Value),
        world: &World<'_>,
    ) -> Vec<&Rule> {
        if self.rules.is_empty() {
            return Vec::new();
        }
        let reading = command.map(|text| Reading::new(text.as_bytes(), world, &self.lists));
        let calls = reading.as_ref().map(Call::all).unwrap_or_default();
        let opens_file = |files: &Lists| {
            let reads = tools::reads(tool, input).unwrap_or_default();
            reads.iter().any(|read| opens(read, files, world))
                || tool == "Grep"
                    && !matches!(
                        tool::left_out(input, files, world),
                        LeftOut::Nothing | LeftOut::Names { is_whole: true, .. }
                    )
        };
        let fits = |rule: &&Rule| {
            rule.fits_call(tool, input)
                || match &reading {
                    Some(reading) => rule.fits_command(reading, &calls),
                    None => rule.files().is_some_and(opens_file),
                }
        };
        self.rules.iter().filter(fits).collect()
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
        let entry = self.entry(&hit.text);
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
            Some(Advice::Glob) => {
                "\nA pattern in this command takes in such a file. Name the files that you mean, or \
                 use a pattern that leaves it out, such as `*.md`. To search, name the folder: \
                 `grep -rn TEXT .` runs without the protected files."
                    .to_owned()
            }
            None => String::new(),
        };
        block
    }

    // `name` is a protected file that is there.
    fn search_block(&self, name: Option<String>) -> Block {
        let holds = name.map_or("may hold protected files".to_owned(), |name| {
            format!("holds a protected file (`{name}`)")
        });
        let or_tool = match self.host {
            Host::Claude => ", or use the Grep tool",
            Host::Codex => "",
        };
        Block::new(
            Reason::ProtectedFile,
            format!(
                "this search reads a folder that {holds}, and where to leave it out of this call \
                 cannot be told.\n\
                 Write the search as a command of its own with its options spelled out, such as \
                 `rg PATTERN FOLDER`{or_tool}. The protected files are then left out."
            ),
        )
    }
}

// None for the whole list of names.
fn left_out_note(names: Option<&BTreeSet<String>>) -> String {
    let Some(names) = names else {
        return "agent-guard: this search ran without any file of a protected name, templates \
                such as `.env.example` too, because its folder is not known before it runs or is \
                too large to look through. Search a smaller folder by its name to see those."
            .to_owned();
    };
    let shown: Vec<&str> = names.iter().take(10).map(String::as_str).collect();
    let more = match names.len() - shown.len() {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    format!(
        "agent-guard: this search ran without the protected files, so its result does not cover \
         files named {}{more}.",
        shown.join(", ")
    )
}

const ASK_FOR_SECRET: &str = "Let the program that needs the secret read it by itself, from its \
                              environment or its own settings. If you need the value, ask the user.";

fn opens(read: &Read, lists: &Lists, world: &World<'_>) -> bool {
    match read {
        Read::File(name) => {
            let path = normalize(name.as_bytes(), world.home);
            !lists.is_safe(&path, world.folder())
                && !lists.is_committed(&path, world.folder(), world.path)
        }
        Read::Glob(glob) => Names::new(lists).held(glob.as_bytes()),
    }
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

fn changed_file_block(Secret { path, line, rule }: &Secret) -> Block {
    Block::new(
        Reason::SecretValue,
        format!(
            "a changed file holds a secret value: {path}, line {line}, rule {rule}.\n\
             Take the value out before anything records or sends it."
        ),
    )
}

// The files that an edit names and that are there now, as the edit names them and
// without links.
fn edited(tool: &str, input: &Value, world: &World<'_>) -> Vec<(String, PathBuf)> {
    let edits = tools::edits(tool, input).unwrap_or_default();
    let names: BTreeSet<String> = edits.into_iter().filter_map(|e| e.path).collect();
    let files = names.into_iter().filter_map(|name| {
        let path = normalize(name.as_bytes(), world.home);
        let file = world.folder().join(OsStr::from_bytes(&path));
        // An edit may also have removed it.
        let file = file.canonicalize().ok().filter(|file| file.is_file())?;
        Some((name, file))
    });
    files.collect()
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

fn commit_block(stop: Stop) -> Block {
    match stop {
        Stop::Secret(Secret { path, line, rule }) => {
            let place = match path.is_empty() {
                true => "the message of a commit or a tag".to_owned(),
                false => format!("{path}, line {line},"),
            };
            Block::new(
                Reason::SecretValue,
                format!(
                    "{place} holds a secret value that this commit or push would record: rule \
                     {rule}.\n\
                     Take the value out of the file, and out of any commit that has it and was not \
                     pushed yet, and try again."
                ),
            )
        }
        Stop::ChecksOff => Block::new(
            Reason::ChecksOff,
            "this command turns off the checks that the repository has for a commit or a push, \
             such as with `--no-verify`.\n\
             Run it without that. If a check fails, fix what it reports.",
        ),
        Stop::Unknown(why) => Block::new(
            Reason::Unreadable,
            format!(
                "what this commit or push would record cannot be looked through: {why}.\n\
                 Run it as a command of its own, as `git -C FOLDER commit ...` with the absolute \
                 path of the repository written out."
            ),
        ),
        Stop::Failed(why) => {
            let mut block = Block::check_failed(why);
            block.text += " The user can also run this command in a terminal of their own.";
            block
        }
    }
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
    use std::os::unix::ffi::OsStrExt;

    use serde_json::json;

    use super::*;
    use crate::repository::tests::commit;
    use crate::tests::Folder;

    fn guard() -> Guard {
        Guard {
            patterns: Patterns::read("# mine\n\ndrop table\n").unwrap(),
            ..Guard::new(Host::Claude)
        }
    }

    const WORLD: World<'_> = World {
        home: b"/h",
        cwd: b"/w",
        path: b"/usr/bin:/bin",
        variable: &|_| None,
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
            let block = guard.check_command(&command, &WORLD).err();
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
    fn a_message_says_what_the_agent_may_do_next() {
        for (reason, retry) in [
            (Reason::ProtectedFile, "no"),
            (Reason::CheckFailed, "no"),
            (Reason::SecretValue, "after-fix"),
            (Reason::Unreadable, "other-tool"),
        ] {
            let first = format!(
                "agent-guard: blocked; reason={}; retry={retry}\n",
                reason.code()
            );
            let text = Block::new(reason, "why").to_string();
            assert!(text.starts_with(&first), "{text}");
        }
        let first = commit_block(Stop::ChecksOff).to_string();
        assert!(
            first.contains("reason=checks_off; retry=after-fix\n"),
            "{first}"
        );
        let block = commit_block(Stop::Failed("x".to_owned()));
        assert_eq!(block.reason, Reason::CheckFailed);
        assert!(block.text.contains("in a terminal of their own"));
        for (host, reader) in [
            (Host::Claude, "with the Read tool"),
            (Host::Codex, "with a shell command on that file alone"),
        ] {
            let block = Guard::new(host).check_command("frobnicate a.key", &WORLD);
            let text = block.unwrap_err().text;
            assert!(text.contains(reader), "{text}");
        }
    }

    #[test]
    fn a_view_goes_with_a_block_for_reading_one_file() {
        let folder = Folder::new("guard-view");
        let path = folder.path().join(".env");
        std::fs::write(&path, "NAME=quiet-harbor-7\n").unwrap();
        let guard = guard();
        for (tool, reason, has_view) in [
            ("Read", Reason::ProtectedFile, true),
            ("Read", Reason::SecretValue, false),
            ("NewTool", Reason::ProtectedFile, false),
        ] {
            let mut block = Block::new(reason, "");
            let input = json!({"file_path": path});
            let rules = Ok(Default::default());
            guard.add_view(&mut block, (tool, None, &input), rules, &WORLD);
            assert_eq!(block.view.contains("NAME"), has_view, "{tool}: {block}");
            assert!(!block.view.contains("quiet"), "{block}");
        }
    }

    #[test]
    fn the_values_of_a_folder_and_of_its_repository_are_known() {
        let folder = Folder::new("guard-known");
        folder.make(".git");
        folder.make("sub");
        let write =
            |name: &str, text: &str| std::fs::write(folder.path().join(name), text).unwrap();
        write(".env", "A=quiet-harbor-7\n");
        write("sub/.env", "A=silent-river-8\n");
        let known = |name: &str| guard().known_values(&folder.path().join(name));
        assert_eq!(known("sub"), ["silent-river-8", "quiet-harbor-7"]);
        assert_eq!(known(""), ["quiet-harbor-7"]);
    }

    #[test]
    fn a_tool_that_writes_or_is_not_known_may_change_files() {
        for (tool, may) in [
            ("Write", true),
            ("mcp__x__send", true),
            ("Read", false),
            ("Grep", false),
        ] {
            assert_eq!(guard().may_change_files(tool, None, &WORLD), may, "{tool}");
        }
    }

    #[test]
    fn a_message_counts_the_words_and_the_secrets() {
        for (command, text, place) in [
            (".env", ".env", " at word 1"),
            ("cat   .env", ".env", " at word 2"),
            ("cat a.env", ".env", " at word 2"),
            ("cat 'x' a", ".env", ""),
        ] {
            assert_eq!(word_place(command.as_bytes(), text.as_bytes()), place);
        }
        let token = |offset| fake("github-pat", seed() + offset).value().to_owned();
        let command = format!("echo {} {}\necho {}", token(0), token(1), token(2));
        let block = guard().check_command(&command, &WORLD).unwrap_err();
        assert!(
            block.text.contains("line 1, rule github-pat, and 2 more."),
            "{block}"
        );
        assert!(block.text.contains("Take the value out"), "{block}");
        assert!(![0, 1, 2].iter().any(|n| block.text.contains(&token(*n))));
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

    #[test]
    fn a_folder_search_runs_without_the_protected_files() {
        let folder = Folder::new("guard-search");
        folder.write("src/.env");
        folder.write("src/a.ts");
        let world = World {
            cwd: folder.path().as_os_str().as_bytes(),
            ..WORLD
        };
        let mut guard = guard();
        let note = "agent-guard: this search ran without the protected files, so its result does \
                    not cover files named .env.";
        let change = |text: &str, added: &str| {
            Ok(Some(Change {
                text: text.into(),
                added: vec![added.into()],
                note: note.into(),
            }))
        };
        assert_eq!(
            guard.check_command("rg x | head", &world),
            change("rg x --iglob='!.env' | head", "--iglob='!.env'")
        );
        assert_eq!(guard.check_command("ls | grep x", &world), Ok(None));
        let block = guard.check_command("sh -c 'grep -r x .'", &world);
        let block = block.unwrap_err();
        assert_eq!(block.reason, Reason::ProtectedFile);
        assert!(block.text.contains("(`.env`)"), "{block}");

        let input = json!({"pattern": "x", "path": "src", "glob": "*.ts"});
        let grep = |guard: &Guard| guard.check_call("Grep", &input, &world);
        assert_eq!(grep(&guard), change("*.ts !.env", "!.env"));
        guard.host = Host::Codex;
        assert_eq!(grep(&guard).unwrap_err().reason, Reason::ProtectedFile);
    }

    #[test]
    fn a_protected_name_that_the_last_commit_holds_may_be_read() {
        let folder = Folder::new("guard-committed");
        for name in ["a.pem", "b.pem", "sub/c.pem", ".aws/config"] {
            folder.write(name);
        }
        commit(folder.path());
        folder.write("nested/d.pem");
        commit(&folder.path().join("nested"));
        folder.link("sub", "link");
        std::fs::write(folder.path().join("b.pem"), "changed").unwrap();
        folder.link("a.pem", "linked.pem");
        let world = World {
            cwd: folder.path().as_os_str().as_bytes(),
            ..WORLD
        };
        let mut guard = guard();
        for (command, passes) in [
            ("cat a.pem", true),
            ("cat ./a.pem | head -3", true),
            ("grep -c x a.pem", true),
            ("cd sub && cat c.pem", true),
            ("cd sub; cat c.pem", false),
            ("cd nested && cat d.pem", false),
            ("cd link && cat c.pem", false),
            ("cd .. && cat c.pem", false),
            ("cd sub && cat ../a.pem", false),
            ("env -C sub cat ../a.pem", false),
            ("cat a.pem b.pem", false),
            ("cat linked.pem", false),
            ("cat *.pem", false),
            ("cat .aws/config", false),
            ("git checkout HEAD~1 -- a.pem; cat a.pem", false),
            ("for i in 1 2; do cat a.pem; make; done", false),
            ("openssl rsa -in a.pem", false),
            ("cat --files0-from=a.pem", false),
        ] {
            let passed = guard.check_command(command, &world).is_ok();
            assert_eq!(passed, passes, "{command}");
        }
        for (name, passes) in [("a.pem", true), ("b.pem", false), ("linked.pem", false)] {
            let input = json!({"file_path": folder.path().join(name)});
            let passed = guard.check_call("Read", &input, &world).is_ok();
            assert_eq!(passed, passes, "{name}");
        }
        guard.lists.allows_committed = false;
        assert!(guard.check_command("cat a.pem", &world).is_err());
    }
}
