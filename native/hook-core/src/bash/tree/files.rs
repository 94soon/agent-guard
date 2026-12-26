//! What the rest of a command does with a file it wrote a protected name to as
//! text. The name passes only when nothing after it can open or run that file
//! for the name: `judge` asks for the `Rest` and blocks for whatever this
//! reader cannot answer. A name that is only known while the command runs may
//! be the name of that file.

use std::collections::{HashMap, HashSet};

use super::facts::{self, words_of};
use super::kept::{self, File, Prints, Row};
use super::roles::{self, Role};
use super::*;
use crate::bash::text::{basename, find, is_one_of};

/// Where text may come from. More than one of these can hold.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Source(u8);

impl Source {
    /// The command itself, the environment, names of files.
    const NONE: Source = Source(0);
    /// Files that the command names in its text.
    pub const NAMED: Source = Source(1);
    /// A program that is not known to print no text of a file.
    pub const PROGRAM: Source = Source(2);
    /// Any file: a glob, a folder or the shell gives the name.
    pub const ANY: Source = Source(4);

    pub fn has(self, other: Source) -> bool {
        self.0 & other.0 != 0
    }

    pub fn add(&mut self, other: Source) {
        self.0 |= other.0;
    }

    fn and(self, other: Source) -> Source {
        Source(self.0 | other.0)
    }

    fn of_files(self) -> Source {
        Source(self.0 & (Source::NAMED.0 | Source::ANY.0))
    }
}

fn all(sources: impl Iterator<Item = Source>) -> Source {
    sources.fold(Source::NONE, Source::and)
}

/// What the commands from one place on do.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Rest {
    /// Of the names of the files they open, and of the commands they run.
    pub names: Source,
    /// One that may run, move or hand on a file gets a name that is worked out
    /// while the command runs.
    pub any_file: bool,
    /// Something runs files that are not named, as `make` and git's hooks do.
    pub programs: bool,
    /// Some git command runs.
    pub git: bool,
}

impl Rest {
    fn add(&mut self, other: Rest) {
        self.names.add(other.names);
        self.any_file |= other.any_file;
        self.programs |= other.programs;
        self.git |= other.git;
    }
}

/// A file that text of another file goes to.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Copied {
    pub from: Source,
    /// None when only the running shell knows it.
    pub path: Option<Vec<u8>>,
    part: usize,
}

type Place = (usize, usize);

#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Files {
    // Where the commands that do not run together start, and what those of
    // each part do.
    starts: Vec<usize>,
    parts: Vec<Rest>,
    now: usize,
    top: usize,
    // A part may run after the next one, or change what it means.
    unordered: bool,
    copies: HashMap<Place, Copied>,
    // The words of the commands that may run, move or hand on a file, and of
    // those of them that may only move it.
    handed: HashSet<Vec<u8>>,
    moved: HashSet<Vec<u8>>,
    // What the variables the command sets may hold. `@` stands for `$1` and
    // the like.
    given: HashMap<Vec<u8>, Source>,
    // Those that only `mktemp` gives a value.
    temporary: HashSet<Vec<u8>>,
    // What it may have put into a variable of any name.
    any_variable: Source,
    // The text of other files in those the command writes, by the last part of
    // the path in lower case, and in one of any name.
    held: HashMap<Vec<u8>, Source>,
    held_anywhere: Source,
    // The values of the words in lower case, each with its place.
    values: HashSet<(Vec<u8>, Place)>,
    bodies: HashMap<usize, Source>,
    // The standard input, and what `exec` may have made of it.
    input: Source,
    exec: Source,
}

// How often the commands are followed before the answer is taken for unknown.
const ROUNDS: usize = 8;

impl Files {
    pub(super) fn of(nodes: &[Node], text: &[u8]) -> Self {
        let mut files = Files {
            starts: starts(nodes, text),
            top: nodes.as_ptr() as usize,
            ..Files::default()
        };
        files.parts = vec![Rest::default(); files.starts.len() + 1];
        // A loop can use a variable before the command that sets it.
        let mut settled = false;
        for _ in 0..ROUNDS {
            let before = files.clone();
            files.nodes(nodes, text, Source::NONE);
            settled = files == before;
            if settled {
                break;
            }
        }
        if !settled {
            files.unordered = true;
            files.now = 0;
            files.rest_now().add(Rest {
                names: Source::ANY,
                any_file: true,
                programs: true,
                git: true,
            });
        }
        let mut after = Rest::default();
        for part in files.parts.iter_mut().rev() {
            part.add(after);
            after = *part;
        }
        files
    }

    /// What the part of the command that holds `at`, and all after it, do.
    pub(super) fn rest(&self, at: usize) -> Rest {
        self.parts[self.first(at)]
    }

    /// Text of another file in one that runs, runs. `is_quiet` says whether
    /// nothing runs the file of a copy, given what comes with and after it.
    pub(super) fn follow_copies(&mut self, is_quiet: impl Fn(&Copied, Rest) -> bool) {
        for copy in self.copies.values() {
            let part = if self.unordered { 0 } else { copy.part };
            if !is_quiet(copy, self.parts[part]) {
                for part in &mut self.parts[..=part] {
                    part.names.add(copy.from);
                }
            }
        }
    }

    fn first(&self, at: usize) -> usize {
        if self.unordered {
            0
        } else {
            self.starts.partition_point(|start| *start <= at)
        }
    }

    /// How many words name `name`, in lower case, once the shell has put them
    /// together: `li"st"`, or `$n` with a known value. The disk may not tell
    /// `List` from `list`.
    pub(super) fn mentions(&self, name: &[u8]) -> usize {
        let holds = |(value, _): &&(Vec<u8>, Place)| find(value, name).is_some();
        self.values.iter().filter(holds).count()
    }

    /// Whether a command that may run a file, move it or hand it on names it.
    pub(super) fn hands_on(&self, name: &[u8]) -> bool {
        self.handed.iter().any(|w| find(w, name).is_some())
    }

    pub(super) fn moves(&self, name: &[u8]) -> bool {
        self.moved.iter().any(|w| find(w, name).is_some())
    }

    /// Whether the command itself works a name out: it is not only made of
    /// variables that were there before, or that `mktemp` gave a value.
    pub(super) fn is_worked_out(&self, word: &Word, text: &[u8]) -> bool {
        let is_set = |name: &[u8]| self.given.contains_key(name) && !self.temporary.contains(name);
        word.pieces.iter().any(|p| match &p.part {
            Part::Param(Some(name), _) => is_set(name),
            Part::Param(None, _) => {
                let raw = text[p.span.clone()].strip_prefix(b"${").unwrap_or_default();
                let len = name_len(raw);
                len == 0 || is_set(&raw[..len])
            }
            part => !matches!(part, Part::Mark | Part::Text | Part::Tilde),
        })
    }

    // Whether a word may be the name of any file.
    fn may_be_any(&self, word: &Word, text: &[u8]) -> bool {
        match &word.value {
            Fact::Known(values) => values.iter().any(|v| !v.globs.is_empty()),
            _ => self.is_worked_out(word, text),
        }
    }

    fn rest_now(&mut self) -> &mut Rest {
        &mut self.parts[self.now]
    }

    fn name(&mut self, from: Source) {
        self.rest_now().names.add(from);
    }

    fn note(&mut self, word: &Word, text: &[u8]) {
        if let (Fact::Known(values), None) = (&word.value, &word.script) {
            let place = (text.as_ptr() as usize, word.span.start);
            let lower = |v: &facts::Value| (v.bytes.to_ascii_lowercase(), place);
            self.values.extend(values.iter().map(lower));
        }
    }

    // `from` goes into the files that these nodes write.
    fn copies(&mut self, nodes: &[Node], text: &[u8], from: Source) {
        if from == Source::NONE {
            return;
        }
        for node in nodes {
            match &node.kind {
                Kind::Redirect(r)
                    if text[r.op.clone()].contains(&b'>') && &text[r.op.clone()] != b">&" =>
                {
                    self.copy(&r.target, text, from)
                }
                Kind::Word(word) if word.role == Role::Write => self.copy(word, text, from),
                _ => {}
            }
        }
    }

    fn copy(&mut self, word: &Word, text: &[u8], from: Source) {
        let path = facts::literal(word).map(|p| p[word.from.min(p.len())..].to_vec());
        match &path {
            Some(path) if path.starts_with(b"/dev/") => return,
            Some(path) => {
                let name = basename(path).to_ascii_lowercase();
                self.held.entry(name).or_default().add(from);
            }
            None => self.held_anywhere.add(from),
        }
        let from = from.of_files();
        if from != Source::NONE {
            let copied = Copied {
                from,
                path,
                part: self.now,
            };
            self.copies
                .entry((text.as_ptr() as usize, word.span.start))
                .and_modify(|c| c.from.add(from))
                .or_insert(copied);
        }
    }

    // What these nodes print, with `input` as their standard input.
    fn nodes(&mut self, nodes: &[Node], text: &[u8], input: Source) -> Source {
        let mut printed = Source::NONE;
        let (mut last, mut piped, mut stdin) = (Source::NONE, false, input);
        for node in nodes {
            if nodes.as_ptr() as usize == self.top {
                self.now = self.starts.partition_point(|s| *s <= node.span.start);
            }
            match &node.kind {
                Kind::Operator => match &text[node.span.clone()] {
                    b"|" | b"|&" => (piped, stdin) = (true, last),
                    b"\n" if piped => {}
                    op => {
                        self.unordered |= op.starts_with(b"&") && op != b"&&";
                        (piped, stdin) = (false, input);
                    }
                },
                Kind::Keyword => {
                    (piped, stdin) = (false, input);
                    if &text[node.span.clone()] == b"coproc" {
                        self.exec = Source::ANY;
                        self.unordered = true;
                    }
                }
                Kind::Command(command) => {
                    piped = false;
                    last = self.command(command, text, stdin);
                    printed.add(last);
                }
                Kind::Compound(shape, inner) => {
                    piped = false;
                    let stdin = self.redirects(inner, text, stdin);
                    self.compound(*shape, inner, text);
                    last = self.nodes(inner, text, stdin);
                    self.copies(inner, text, last);
                    printed.add(last);
                }
                Kind::Word(word) => {
                    self.note(word, text);
                    self.word(word, text);
                }
                Kind::Body(body) => {
                    let from = self.word(&body.text, text);
                    // A script inside another counts its own from the start: two
                    // of one number share what is worse.
                    self.bodies.entry(body.id).or_default().add(from);
                    self.runs(&body.text, from);
                    // It runs where its command stands, before this place.
                    self.unordered |= body.script.is_some();
                    self.script(body.script.as_ref(), text, Source::NONE);
                }
                Kind::Unread(_) => {
                    self.unordered = true;
                    self.rest_now().add(Rest {
                        names: Source::ANY,
                        any_file: true,
                        programs: true,
                        git: true,
                    });
                    self.any_variable = Source::ANY;
                    printed = Source::ANY;
                }
                Kind::Redirect(_) | Kind::Blank | Kind::Comment => {}
            }
        }
        printed
    }

    fn compound(&mut self, shape: Shape, nodes: &[Node], text: &[u8]) {
        match shape {
            Shape::Function => {
                self.unordered = true;
                self.give(b"@", Source::ANY);
            }
            Shape::Loop => {
                let mut words = nodes.iter().filter_map(|n| match &n.kind {
                    Kind::Word(word) => Some(word),
                    _ => None,
                });
                if let Some(name) = words.next() {
                    let mut from = all(words.map(|w| self.word(w, text)));
                    let is_in =
                        |n: &Node| n.kind == Kind::Keyword && &text[n.span.clone()] == b"in";
                    if !nodes.iter().any(is_in) {
                        from = self.value_of(b"@");
                    }
                    self.give(&text[name.span.clone()], from);
                }
            }
            Shape::Test | Shape::Case => {
                let words = nodes.iter().filter_map(|n| match &n.kind {
                    Kind::Word(word) => Some(word),
                    _ => None,
                });
                let from = all(words.map(|w| self.word(w, text)));
                for name in super::judge::MATCHED {
                    self.give(name, from);
                }
            }
            _ => {}
        }
    }

    fn script(&mut self, script: Option<&Script>, around: &[u8], input: Source) -> Source {
        script.map_or(Source::NONE, |script| {
            let text = script.text.as_deref().unwrap_or(around);
            self.nodes(&script.nodes, text, input)
        })
    }

    fn give(&mut self, name: &[u8], from: Source) {
        self.given.entry(name.to_vec()).or_default().add(from);
        self.temporary.remove(name);
    }

    fn value_of(&self, name: &[u8]) -> Source {
        let given = self.given.get(name).copied().unwrap_or_default();
        given.and(self.any_variable)
    }

    // The one place that says a file is opened by a name that is not in the
    // text. `from` is where the name comes from.
    fn opens(&mut self, word: &Word, from: Source) {
        if may_open(word) {
            self.name(from);
        }
    }

    // A here-document or here-string opens nothing, unless its reader runs it.
    fn runs(&mut self, word: &Word, from: Source) {
        if matches!(word.role, Role::Program(_)) {
            self.opens(word, from);
        }
    }

    // What reading the file of this name gives.
    fn reads(&mut self, word: &Word, text: &[u8]) -> Source {
        let from = self.word(word, text);
        match &word.value {
            Fact::Known(values) if values.iter().all(|v| v.globs.is_empty()) => all(values
                .iter()
                .map(|v| self.holds(v.bytes.get(word.from..).unwrap_or_default()))),
            // The file of `<(...)` holds what the commands print.
            _ if is_process(word, text) => from,
            _ => Source::ANY,
        }
    }

    fn holds(&self, path: &[u8]) -> Source {
        match path {
            b"/dev/null" => Source::NONE,
            b"-" => self.input,
            path if path.starts_with(b"/dev/") => Source::ANY,
            path => {
                let name = basename(path).to_ascii_lowercase();
                let held = self.held.get(&name).copied().unwrap_or_default();
                Source::NAMED.and(held).and(self.held_anywhere)
            }
        }
    }

    // The standard input that these redirections leave.
    fn redirects(&mut self, nodes: &[Node], text: &[u8], input: Source) -> Source {
        let mut stdin = input.and(self.exec);
        for node in nodes {
            let Kind::Redirect(redirect) = &node.kind else {
                continue;
            };
            let word = &redirect.target;
            let op = &text[redirect.op.clone()];
            self.note(word, text);
            let from = self.word(word, text);
            self.script(word.script.as_ref(), text, Source::NONE);
            if roles::redirect_opens(op) && !is_process(word, text) {
                self.name(from);
            }
            stdin = match op {
                b"<<<" => {
                    self.runs(word, from);
                    from
                }
                b"<<" | b"<<-" => {
                    let body = redirect.body.and_then(|id| self.bodies.get(&id));
                    body.copied().unwrap_or_default()
                }
                // A descriptor that another command opened.
                b"<&" => Source::ANY,
                b"<" | b"<>" => self.reads(word, text),
                _ => stdin,
            };
        }
        stdin
    }

    fn command(&mut self, command: &Command, text: &[u8], input: Source) -> Source {
        let outer = self.input;
        self.input = input.and(self.exec);
        let stdin = self.redirects(&command.nodes, text, input);
        self.input.add(stdin);
        let row = kept::of(command, text);
        self.uses(command, row, text, stdin);
        let printed = self.prints(command, row, text, stdin);
        let mut content = printed.and(stdin);
        // `cp`, which prints nothing.
        if words_of(command).any(|w| w.role == Role::Write) {
            for word in words_of(command).filter(|w| w.role == Role::Read) {
                content.add(self.reads(word, text));
            }
        }
        self.copies(&command.nodes, text, content);
        self.input = outer;
        printed
    }

    // Whether the command may run, move or hand on a file, and which.
    fn uses(&mut self, command: &Command, row: Option<&Row>, text: &[u8], stdin: Source) {
        let name: &[u8] = match &command.name {
            Fact::Known(name) => name,
            _ => b"$",
        };
        self.unordered |= is_one_of(name, "trap alias source . eval exec")
            || command.wrappers.iter().any(|w| w == b"exec");
        let is_git = name == b"git";
        self.rest_now().git |= is_git;
        if name.is_empty() {
            return;
        }
        let row = match row {
            Some(row) => {
                self.rest_now().programs |= row.hooks;
                if row.file != File::Moves {
                    return;
                }
                Some(row)
            }
            None => {
                self.rest_now().programs = true;
                // It may take names or commands from there.
                self.name(stdin.of_files());
                None
            }
        };
        let words: Vec<&Word> = kept::after_name(command)
            .filter(|w| w.script.is_none())
            .collect();
        // Where the copy goes is no file that is there.
        let last = words.len().saturating_sub(1);
        let is_target = |at: usize, w: &Word| {
            row.is_some() && w.role == Role::Write && (name != b"ln" || at == last)
        };
        let by_xargs = command.wrappers.iter().any(|w| w == b"xargs");
        let any = words
            .iter()
            .enumerate()
            .any(|(at, w)| !is_target(at, w) && self.may_be_any(w, text));
        // These find files, or read their names, and run a command on them.
        let finds = row.is_none() && is_one_of(name, "find fd fdfind parallel entr");
        // Code in a word that is not read here: `trap 'sh r*' EXIT`.
        let is_code = |w: &&Word| match (w.role, facts::literal(w)) {
            (Role::Program(_), _) => true,
            (_, Some(code)) => {
                let finds = [&b"*"[..], b"$(", b"`", b"xargs", b"-exec", b"read "];
                code.contains(&b' ') && finds.iter().any(|f| find(code, f).is_some())
            }
            _ => false,
        };
        let finds = finds || row.is_none() && words.iter().any(is_code);
        if any || by_xargs || finds {
            self.rest_now().any_file = true;
            // A link shows the text that comes later.
            self.unordered |= name == b"ln";
        }
        let mut held = Source::NONE;
        for word in words {
            let Fact::Known(values) = &word.value else {
                continue;
            };
            for value in values {
                let value = value.bytes.to_ascii_lowercase();
                held.add(self.held.get(basename(&value)).copied().unwrap_or_default());
                match row {
                    Some(_) => self.moved.insert(value),
                    None => self.handed.insert(value),
                };
            }
        }
        // The copy of a copy.
        self.held_anywhere.add(held);
    }

    // Follows the words of a command, and says what it may print.
    fn prints(
        &mut self,
        command: &Command,
        row: Option<&Row>,
        text: &[u8],
        stdin: Source,
    ) -> Source {
        let is_wrapped = |name: &[u8]| command.wrappers.iter().any(|w| w == name);
        let name: &[u8] = match &command.name {
            Fact::Known(name) => name,
            _ => b"$",
        };
        // These take names, but open no file.
        let quiet = command.trusted
            && is_one_of(
                name,
                "read export declare typeset local readonly integer unset set shift return exit \
                 wait kill seq which type realpath readlink true false : let getopts mapfile \
                 readarray printf",
            );
        let mut words = Source::NONE;
        let mut runs = Source::NONE;
        for word in words_of(command) {
            self.note(word, text);
            let from = self.word(word, text);
            words.add(from);
            if word.script.is_some() {
                runs.add(self.script(word.script.as_ref(), text, stdin));
            } else if !quiet {
                self.opens(word, from);
            }
            if word.role == Role::List {
                let names = self.reads(word, text);
                self.name(names);
            }
            if facts::assigns(word, text) {
                let raw = &text[word.span.clone()];
                self.assign(raw, from);
            }
        }
        self.give(b"_", words);
        if (is_wrapped(b"exec") || name == b"exec") && words_of(command).count() == 1 {
            self.exec.add(stdin);
        }
        let has_script = words_of(command).any(|w| w.script.is_some());
        let is_shell = is_one_of(name, "sh bash dash zsh ksh ash");
        // Names, or commands, from the standard input.
        if is_wrapped(b"xargs") || is_shell && !has_script {
            self.name(stdin);
        }
        match name {
            b"$" => {
                self.name(Source::ANY);
                self.any_variable = Source::ANY;
                return Source::ANY;
            }
            b"source" | b"." | b"alias" | b"trap" => self.any_variable = Source::ANY,
            b"eval" if !has_script => self.any_variable = Source::ANY,
            _ => {}
        }
        // `$(< FILE)`
        if name.is_empty() {
            return words.and(stdin);
        }
        if has_script {
            return runs;
        }
        if command.trusted && !is_wrapped(b"xargs") {
            match name {
                b"read" | b"mapfile" | b"readarray" | b"getopts" => {
                    let from = stdin.and(words).and(self.value_of(b"@"));
                    self.sets(command, from);
                    for name in [&b"REPLY"[..], b"MAPFILE", b"OPTARG"] {
                        self.give(name, from);
                    }
                }
                b"printf" if words_of(command).any(is_v) => self.sets(command, words),
                b"set" => self.give(b"@", words),
                b"declare" | b"typeset" | b"local" | b"readonly" | b"integer" | b"export" => {
                    // `declare -n x`, or a name only the shell knows.
                    let is_open = |w: &Word| match facts::literal(w) {
                        Some([b'-', letters @ ..]) => letters.contains(&b'n'),
                        Some(_) => false,
                        None => !facts::assigns(w, text),
                    };
                    if words_of(command).any(is_open) {
                        self.any_variable = Source::ANY;
                    }
                }
                _ => {}
            }
        }
        if kept::prints_variables(command) {
            return all(self.given.values().copied()).and(self.any_variable);
        }
        let mut printed = match row.map(|r| r.prints) {
            Some(Prints::Nothing) => return Source::NONE,
            // `xargs echo` prints its names.
            Some(Prints::Words) if is_wrapped(b"xargs") => return words.and(stdin),
            Some(Prints::Words) => return words,
            Some(Prints::Text) => words.and(stdin),
            Some(Prints::Unknown) => words.and(stdin).and(Source::PROGRAM),
            None => return words.and(stdin.of_files()).and(Source::PROGRAM),
        };
        for word in words_of(command).filter(|w| w.role == Role::Read) {
            printed.add(self.reads(word, text));
        }
        if name == b"find" || is_wrapped(b"xargs") || name == b"git" || walks(command, name) {
            printed.add(Source::ANY);
        }
        printed
    }

    // `x=...`
    fn assign(&mut self, raw: &[u8], from: Source) {
        let name = &raw[..name_len(raw)];
        let value = raw.get(name.len() + 1..).unwrap_or_default();
        let value = value.strip_prefix(b"\"").unwrap_or(value);
        let made = value.starts_with(b"$(mktemp")
            && value.iter().filter(|b| **b == b'(').count() == 1
            && matches!(value.iter().position(|b| *b == b')'), Some(at)
                if value.len() - at <= 2);
        let is_new = !self.given.contains_key(name) || self.temporary.contains(name);
        self.give(name, from);
        if made && is_new {
            self.temporary.insert(name.to_vec());
        }
    }

    // The variables that `read` and the like name.
    fn sets(&mut self, command: &Command, from: Source) {
        for word in words_of(command).skip(1) {
            match facts::literal(word) {
                // `-af` and `-vf` hold the name f.
                Some([b'-', letters @ ..])
                    if letters.iter().any(|b| b"avA".contains(b)) && letters.len() > 1 =>
                {
                    self.any_variable.add(from);
                }
                Some([b'-', ..]) => {}
                Some(name) => {
                    let len = name_len(name);
                    if len > 0 {
                        self.give(&name[..len], from);
                    }
                }
                None => self.any_variable.add(from),
            }
        }
    }

    // Where the text of a word comes from.
    fn word(&mut self, word: &Word, text: &[u8]) -> Source {
        match &word.value {
            Fact::Known(_) => Source::NONE,
            Fact::Unread => {
                self.pieces(&word.pieces, text);
                Source::ANY
            }
            Fact::Runtime => self.pieces(&word.pieces, text),
        }
    }

    fn pieces(&mut self, pieces: &[Piece], text: &[u8]) -> Source {
        let mut from = Source::NONE;
        for piece in pieces {
            let raw = &text[piece.span.clone()];
            from.add(match &piece.part {
                Part::Code(script) if raw.starts_with(b">") => {
                    self.script(Some(script), text, Source::ANY);
                    Source::NONE
                }
                Part::Code(script) => {
                    let input = self.input;
                    self.script(Some(script), text, input)
                }
                Part::Param(_, inner) => {
                    let inner = self.pieces(inner, text);
                    if let Some(name) = super::judge::sets_variable(raw) {
                        self.give(name, inner);
                    }
                    inner.and(self.parameter(raw))
                }
                // It gives a number.
                Part::Arithmetic(inner) => {
                    self.pieces(inner, text);
                    Source::NONE
                }
                Part::Array(nodes) => {
                    let words = nodes.iter().filter_map(|n| match &n.kind {
                        Kind::Word(word) => Some(word),
                        _ => None,
                    });
                    all(words.map(|word| self.word(word, text)))
                }
                Part::Tilde => self.value_of(b"HOME"),
                Part::Unsure => Source::ANY,
                Part::Mark | Part::Text | Part::Glob | Part::Brace => Source::NONE,
            });
        }
        from
    }

    // Where `$x`, `${x...}` or `$1` gets its text.
    fn parameter(&self, raw: &[u8]) -> Source {
        let name = raw.strip_prefix(b"$").unwrap_or(raw);
        let name = name.strip_prefix(b"{").unwrap_or(name);
        let len = name_len(name);
        match name.first() {
            _ if len > 0 => self.value_of(&name[..len]),
            Some(b'0'..=b'9' | b'@' | b'*') => self.value_of(b"@"),
            // A number.
            Some(b'?' | b'$' | b'#' | b'-') => Source::NONE,
            Some(b'!') if name.len() == 1 => Source::NONE,
            // `${!x}` and `${(P)x}`.
            _ => all(self.given.values().copied()).and(self.any_variable),
        }
    }
}

// Where each part of the command after the first starts. The commands of a
// pipe run together.
fn starts(nodes: &[Node], text: &[u8]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut piped = false;
    for node in nodes {
        match &node.kind {
            Kind::Operator => match &text[node.span.clone()] {
                b"|" | b"|&" => piped = true,
                b"\n" if piped => {}
                _ => starts.push(node.span.end),
            },
            Kind::Blank | Kind::Comment => {}
            _ => piped = false,
        }
    }
    starts
}

fn is_v(word: &Word) -> bool {
    facts::literal(word).is_some_and(|w| w.starts_with(b"-v"))
}

// Whether a search goes through a folder, whose files have no name in the text.
fn walks(command: &Command, name: &[u8]) -> bool {
    let has = |option: &[u8]| {
        words_of(command)
            .filter(|w| w.role == Role::Option)
            .filter_map(facts::literal)
            .any(|w| roles::has_option(name, b"", w, option))
    };
    // `... | rg x` reads its input.
    let reads_input =
        || words_of(command).any(|w| w.role == Role::Read && facts::literal(w) == Some(b"-"));
    match name {
        b"rg" | b"ag" => !reads_input(),
        b"grep" | b"egrep" | b"fgrep" => {
            let recursive: [&[u8]; 4] = [b"-r", b"-R", b"--recursive", b"--dereference-recursive"];
            recursive.into_iter().any(has)
        }
        _ => false,
    }
}

// `<(...)` alone.
fn is_process(word: &Word, text: &[u8]) -> bool {
    matches!(&word.pieces[..], [piece] if matches!(piece.part, Part::Code(_)))
        && b"<>".contains(&text[word.span.start])
}

/// Whether a command may open a file that this word names, when the name is not
/// in the text. A word that becomes several can be more than its role says: of
/// `x='1 FILE'; head -n $x` the value of `-n` and an operand.
pub(super) fn may_open(word: &Word) -> bool {
    let one_kind = matches!(word.role, Role::Look | Role::Printed | Role::Name);
    word.role.opens() || !one_kind && splits(word)
}

fn splits(word: &Word) -> bool {
    match &word.value {
        Fact::Known(values) => values.len() != 1 || !values[0].globs.is_empty(),
        _ => word.pieces.iter().any(|p| {
            matches!(
                p.part,
                Part::Param(..) | Part::Code(_) | Part::Glob | Part::Unsure
            ) && p.quote != Quote::Double
        }),
    }
}
