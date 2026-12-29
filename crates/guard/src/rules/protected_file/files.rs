//! What the rest of a command does with a file it wrote a protected name to as
//! text. The name passes only when nothing after it can open or run that file
//! for the name: the rule asks for the `Rest` and blocks for whatever this
//! reader cannot answer. A name that is only known while the command runs may
//! be the name of that file.

use std::collections::{HashMap, HashSet};

use cmdfacts::output::{self, File, Prints, Row};
use cmdfacts::text::{basename, find, is_one_of, name_len};
use cmdfacts::{
    Command, Fact, Kind, Node, Part, Piece, Quote, Role, Script, Shape, Value, Word, assigns,
    literal, words_of,
};

use super::guess::{self, Guess, Guesses, is_plain};
use crate::rules::code_text::is_code_file;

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
    /// A file that `sed -i` changes.
    pub const EDITED: Source = Source(8);
    /// A file whose name says that its text is code of another language.
    const CODE: Source = Source(16);

    pub fn has(self, other: Source) -> bool {
        self.0 & other.0 != 0
    }

    pub fn add(&mut self, other: Source) {
        self.0 |= other.0;
    }

    fn and(self, other: Source) -> Source {
        Source(self.0 | other.0)
    }

    fn only(self, other: Source) -> Source {
        Source(self.0 & other.0)
    }

    fn without(self, other: Source) -> Source {
        Source(self.0 & !other.0)
    }

    fn of_files(self) -> Source {
        self.only(Source::NAMED.and(Source::ANY))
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
    /// while the command runs, and can be any.
    pub any_file: bool,
    /// Something runs files that are not named, as `make` and git's hooks do.
    pub programs: bool,
    /// Some git command runs.
    pub git: bool,
    /// `curl` or `wget` runs.
    pub fetches: bool,
}

impl Rest {
    /// What a command that is not followed may do.
    const ANYTHING: Rest = Rest {
        names: Source::ANY,
        any_file: true,
        programs: true,
        git: true,
        fetches: true,
    };

    fn add(&mut self, other: Rest) {
        self.names.add(other.names);
        self.any_file |= other.any_file;
        self.programs |= other.programs;
        self.git |= other.git;
        self.fetches |= other.fetches;
    }
}

/// A file that text of another file goes to.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Copied {
    pub from: Source,
    /// None when only the running shell knows it.
    pub path: Option<Vec<u8>>,
    /// What git itself prints.
    pub by_git: bool,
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
    // The words of the commands that may only move a file.
    moved: HashSet<Vec<u8>>,
    // What the words of the commands that may run, move or hand on a file can
    // name besides, each with its part.
    guesses: HashSet<(Guess, usize)>,
    // What the variables can hold, and which of them programs get: those that
    // are exported, all of them after `set -a`, and `X=... program`.
    values_of: HashMap<Vec<u8>, Guesses>,
    exported: HashSet<Vec<u8>>,
    all_exported: bool,
    environment: HashSet<Guess>,
    any_environment: bool,
    // The last parts of the paths it writes, in lower case, and whether there
    // is one whose name is not in the text.
    written: HashSet<Vec<u8>>,
    written_anywhere: bool,
    // `git switch -c x` and the like name what other git commands print.
    names_refs: bool,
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
            files.rest_now().add(Rest::ANYTHING);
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

    /// What the parts after that one do.
    pub(super) fn after(&self, at: usize) -> Rest {
        self.after_part(self.first(at))
    }

    fn after_part(&self, part: usize) -> Rest {
        let next = part + usize::from(!self.unordered);
        self.parts.get(next).copied().unwrap_or_default()
    }

    /// Whether a shell, or what takes names from a file, may read one of the
    /// written files that hold code of another language.
    pub(super) fn takes_names_from_code(&self) -> bool {
        let mut held = self.held.values().chain([&self.held_anywhere]);
        let names = self.rest(0).names;
        names.has(Source::CODE) || names.has(Source::ANY) && held.any(|from| from.has(Source::CODE))
    }

    /// Text of another file in one that runs, runs. `is_quiet` says whether
    /// nothing runs the file of a copy, given what comes with and after it, and
    /// what only comes after it.
    pub(super) fn follow_copies(&mut self, is_quiet: impl Fn(&Copied, Rest, Rest) -> bool) {
        for copy in self.copies.values() {
            let part = if self.unordered { 0 } else { copy.part };
            if !is_quiet(copy, self.parts[part], self.after_part(part)) {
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

    /// Whether another word than `target` names `name`, in lower case, once the
    /// shell has put it together: `li"st"`, or `$n` with a known value. The disk
    /// may not tell `List` from `list`.
    pub(super) fn is_named_beside(&self, target: &Word, name: &[u8]) -> bool {
        let holds = |(value, _): &&(Vec<u8>, Place)| find(value, name).is_some();
        // The values have no `"$DIR/list"`.
        let own = usize::from(literal(target).is_some());
        self.values.iter().filter(holds).nth(own).is_some()
    }

    /// Whether a command that may only move a file names it.
    pub(super) fn moves(&self, name: &[u8]) -> bool {
        self.moved.iter().any(|w| find(w, name).is_some())
    }

    /// Whether the command itself works a name out: it is not only made of
    /// variables that were there before, or that `mktemp` gave a value.
    pub(super) fn is_worked_out(&self, word: &Word, text: &[u8]) -> bool {
        self.are_worked_out(&word.pieces, text)
    }

    fn are_worked_out(&self, pieces: &[Piece], text: &[u8]) -> bool {
        pieces.iter().any(|p| match &p.part {
            Part::Param(Some(name), _) => self.is_set(name),
            Part::Param(None, inner) => {
                let (name, rest) = expansion(&text[p.span.clone()]);
                name.is_empty()
                    || self.is_set(name)
                    || is_default(rest)
                    || self.are_worked_out(inner, text)
            }
            part => !matches!(part, Part::Mark | Part::Text | Part::Tilde),
        })
    }

    // Whether the command gives a variable a value that is not from `mktemp`.
    fn is_set(&self, name: &[u8]) -> bool {
        self.given.contains_key(name) && !self.temporary.contains(name)
    }

    /// Whether a word is only a variable that `mktemp` gave a value.
    pub(super) fn is_temporary(&self, word: &Word) -> bool {
        word.pieces.iter().all(|p| match &p.part {
            Part::Param(Some(name), _) => self.temporary.contains(name),
            part => *part == Part::Mark,
        })
    }

    /// Whether a name that the commands at `at` and after it work out can be
    /// the file of this name, in lower case, or None for one not in the text.
    pub(super) fn may_name(&self, at: usize, name: Option<&[u8]>) -> bool {
        let first = self.first(at);
        let mut later = self.guesses.iter().filter(|(_, part)| *part >= first);
        later.any(|(guess, _)| self.fits(guess, name))
    }

    /// Whether programs get this name in a variable. `is_set` says which
    /// variables the shell already gives them.
    pub(super) fn is_in_environment(
        &self,
        name: Option<&[u8]>,
        is_set: &dyn Fn(&[u8]) -> bool,
    ) -> bool {
        let is_given = |variable: &[u8]| {
            // `$_` and `$@`.
            name_len(variable) > 0
                && variable != b"_"
                && (self.all_exported || self.exported.contains(variable) || is_set(variable))
        };
        let holds = |(variable, values): (&Vec<u8>, &Guesses)| {
            is_given(variable)
                && match values {
                    _ if self.temporary.contains(variable) => !name.is_some_and(is_plain),
                    Some(values) => values.iter().any(|guess| self.fits(guess, name)),
                    None => true,
                }
        };
        self.any_environment
            || self.environment.iter().any(|guess| self.fits(guess, name))
            || self.values_of.iter().any(holds)
    }

    // Also when it can be a file that got text of another one: a copy.
    fn fits(&self, guess: &Guess, name: Option<&[u8]>) -> bool {
        let is_copy = |from: Source| from.without(Source::CODE) != Source::NONE;
        let mut copies = self.held.iter().filter(|(_, from)| is_copy(**from));
        guess.fits(name)
            || is_copy(self.held_anywhere) && guess.fits(None)
            || copies.any(|(held, _)| guess.fits(Some(held)))
    }

    // What a word can name. A loop's `$f` is what the loop goes through.
    fn guess(&self, word: &Word, text: &[u8]) -> Guesses {
        let mut all: Guesses = Some(HashSet::new());
        if let Fact::Known(values) = &word.value {
            for value in values {
                guess::join(&mut all, guess::guesses(&value.bytes, false));
            }
            return all;
        }
        if word.value == Fact::Unread {
            return None;
        }
        let (mut like, mut outside) = (Vec::new(), true);
        for (at, piece) in word.pieces.iter().enumerate() {
            let raw = &text[piece.span.clone()];
            // `$x` between two `:` or `/`, or at an end, is what x can be. Read
            // so, `PATH=bin:$PATH` does not make its own value unknown.
            let stands_alone = || {
                let mut next = word.pieces[at + 1..]
                    .iter()
                    .filter(|p| p.part != Part::Mark);
                let after = next.next().is_none_or(|p| {
                    p.part == Part::Text && !text[p.span.clone()].first().is_some_and(is_in_name)
                });
                after && !like.last().is_some_and(is_in_name)
            };
            match &piece.part {
                Part::Mark => continue,
                Part::Param(Some(name), _) if self.is_set(name) && stands_alone() => {
                    guess::join(&mut all, self.values_of.get(name)?.clone());
                    continue;
                }
                Part::Text => {
                    like.extend(raw);
                    outside &= !raw.iter().any(|b| b"*?".contains(b));
                    continue;
                }
                Part::Glob => {
                    like.extend(raw);
                    outside = false;
                    continue;
                }
                Part::Tilde | Part::Arithmetic(_) => {}
                Part::Param(Some(name), _) if !self.is_set(name) => {}
                Part::Param(None, inner) => {
                    let (name, rest) = expansion(raw);
                    if name.is_empty() || self.is_set(name) || self.are_worked_out(inner, text) {
                        return None;
                    }
                    if is_default(rest) {
                        let rest = rest.strip_suffix(b"}").unwrap_or(rest);
                        guess::join(&mut all, guess::guesses(rest, false));
                    }
                }
                Part::Code(script) if self.is_outside(script, raw, text) => {}
                _ => return None,
            }
            like.push(b'*');
        }
        guess::join(&mut all, guess::guesses(&like, outside));
        all
    }

    // Whether `$(...)` prints only what the command has no part in: a line of
    // output.tsv says so, or `cat` reads a file the command does not write.
    fn is_outside(&self, script: &Script, raw: &[u8], around: &[u8]) -> bool {
        let text = script.text.as_deref().unwrap_or(around);
        let is_end = |n: &Node| n.kind == Kind::Operator && &text[n.span.clone()] == b")";
        let mut nodes = script
            .nodes
            .iter()
            .filter(|n| n.kind != Kind::Blank && !is_end(n));
        let (Some(node), None) = (nodes.next(), nodes.next()) else {
            return false;
        };
        let Kind::Command(command) = &node.kind else {
            return false;
        };
        let is_quiet = |n: &Node| match &n.kind {
            Kind::Redirect(r) => {
                &text[r.fd.clone()] == b"2"
                    && &text[r.op.clone()] == b">"
                    && literal(&r.target) == Some(b"/dev/null")
            }
            kind => matches!(kind, Kind::Word(_) | Kind::Blank),
        };
        let words: Vec<&Word> = output::after_name(command).collect();
        if raw.starts_with(b"<")
            || raw.starts_with(b">")
            || !command.wrappers.is_empty()
            || !command.nodes.iter().all(is_quiet)
            || words_of(command).count() != words.len() + 1
        {
            return false;
        }
        let Some(row) = output::of(command, text) else {
            return false;
        };
        if command.name == Fact::Known(b"cat".to_vec()) {
            let is_apart = |path: &[u8]| {
                let name = basename(path).to_ascii_lowercase();
                is_plain(&name) && !path.starts_with(b"/dev/") && !self.written.contains(&name)
            };
            return !self.written_anywhere
                && matches!(words[..], [word] if word.role == Role::Read
                    && literal(word).is_some_and(is_apart));
        }
        row.prints == Prints::Outside
            && !(self.names_refs && command.name == Fact::Known(b"git".to_vec()))
    }

    // Notes the files that these nodes write.
    fn writes(&mut self, nodes: &[Node], text: &[u8]) {
        for node in nodes {
            let word = match &node.kind {
                Kind::Redirect(r) if text[r.op.clone()].contains(&b'>') => &r.target,
                Kind::Word(word) if word.role == Role::Write => word,
                _ => continue,
            };
            let name = match literal(word) {
                Some(path) => Some(basename(path).to_ascii_lowercase()),
                None => last_part(word, text).filter(|name| is_plain(name)),
            };
            match name {
                Some(name) => _ = self.written.insert(name),
                None => self.written_anywhere = true,
            }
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
            let lower = |v: &Value| (v.bytes.to_ascii_lowercase(), place);
            self.values.extend(values.iter().map(lower));
        }
    }

    // `from` goes into the files that these nodes write.
    fn copies(&mut self, nodes: &[Node], text: &[u8], from: Source) {
        let by_git = names_git(nodes);
        for node in nodes {
            match &node.kind {
                Kind::Redirect(r)
                    if text[r.op.clone()].contains(&b'>') && &text[r.op.clone()] != b">&" =>
                {
                    self.copy(&r.target, text, from, by_git)
                }
                Kind::Word(word) if word.role == Role::Write => self.copy(word, text, from, by_git),
                _ => {}
            }
        }
    }

    fn copy(&mut self, word: &Word, text: &[u8], from: Source, by_git: bool) {
        let path = literal(word).map(|p| p[word.from.min(p.len())..].to_vec());
        let name = match &path {
            Some(path) if path.starts_with(b"/dev/") => return,
            Some(path) => Some(basename(path).to_ascii_lowercase()),
            None => last_part(word, text),
        };
        let is_code = name.as_ref().is_some_and(|name| is_code_file(name));
        let from = from.and(if is_code { Source::CODE } else { Source::NONE });
        if from == Source::NONE {
            return;
        }
        if let Some(name) = name {
            self.held.entry(name).or_default().add(from);
        }
        if path.is_none() {
            self.held_anywhere.add(from);
        }
        let from = from.of_files();
        if from != Source::NONE {
            let copied = Copied {
                from,
                path,
                by_git,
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
                    self.writes(inner, text);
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
                    self.rest_now().add(Rest::ANYTHING);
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
                    let mut from = Source::NONE;
                    let mut values: Guesses = Some(HashSet::new());
                    for word in words {
                        from.add(self.word(word, text));
                        guess::join(&mut values, self.guess(word, text));
                    }
                    let is_in =
                        |n: &Node| n.kind == Kind::Keyword && &text[n.span.clone()] == b"in";
                    if !nodes.iter().any(is_in) {
                        (from, values) = (self.value_of(b"@"), None);
                    }
                    self.give_one_of(&text[name.span.clone()], from, values);
                }
            }
            Shape::Test | Shape::Case => {
                let words = nodes.iter().filter_map(|n| match &n.kind {
                    Kind::Word(word) => Some(word),
                    _ => None,
                });
                let from = all(words.map(|w| self.word(w, text)));
                for name in super::MATCHED {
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
        self.give_one_of(name, from, None);
    }

    fn give_one_of(&mut self, name: &[u8], from: Source, values: Guesses) {
        self.given.entry(name.to_vec()).or_default().add(from);
        self.temporary.remove(name);
        let all = self.values_of.entry(name.to_vec());
        guess::join(all.or_insert_with(|| Some(HashSet::new())), values);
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
            let known = op.contains(&b'>') && known_text(word, text).is_some();
            if cmdfacts::redirect_opens(op) && !is_process(word, text) && !known {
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
        let row = output::of(command, text);
        self.writes(&command.nodes, text);
        self.exports(command, row, text);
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
        if !written_in_place(command).is_empty() {
            // `perl` may do anything with its words.
            let files = words_of(command).filter(|w| matches!(w.role, Role::Read | Role::Unknown));
            for path in files.filter_map(literal) {
                let name = basename(path).to_ascii_lowercase();
                self.held.entry(name).or_default().add(Source::EDITED);
            }
        }
        self.input = outer;
        printed
    }

    // Which variables the command gives to programs.
    fn exports(&mut self, command: &Command, row: Option<&Row>, text: &[u8]) {
        let name: &[u8] = match &command.name {
            Fact::Known(name) => name,
            _ => b"$",
        };
        let after: Vec<&Word> = output::after_name(command).collect();
        // `X=... program` and `env X=... program`.
        if row.is_none() || is_one_of(name, "git curl wget") {
            let before = words_of(command).count() - after.len();
            for word in words_of(command).take(before) {
                if assigns(word, text) {
                    match self.guess(word, text) {
                        Some(guesses) => self.environment.extend(guesses),
                        None => self.any_environment = true,
                    }
                }
            }
        }
        let has = |letter: u8| {
            after.iter().any(|w| match literal(w) {
                Some([b'-', letters @ ..]) => letters.contains(&letter),
                Some(_) => false,
                None => !assigns(w, text),
            })
        };
        self.all_exported |=
            name == b"set" && has(b'a') || after.iter().any(|w| literal(w) == Some(b"allexport"));
        if name == b"export"
            || is_one_of(name, "declare typeset local readonly integer float") && has(b'x')
        {
            for word in after {
                let raw = &text[word.span.clone()];
                let raw = literal(word).unwrap_or(raw);
                match name_len(raw) {
                    0 => self.all_exported |= !raw.starts_with(b"-"),
                    len => _ = self.exported.insert(raw[..len].to_vec()),
                }
            }
        }
    }

    // Whether the command may run, move or hand on a file, and which.
    fn uses(&mut self, command: &Command, row: Option<&Row>, text: &[u8], stdin: Source) {
        let name: &[u8] = match &command.name {
            Fact::Known(name) => name,
            _ => b"$",
        };
        self.unordered |=
            is_one_of(name, "trap alias source . eval exec") || command.has_wrapper("exec");
        let is_git = name == b"git";
        self.rest_now().git |= is_git;
        self.rest_now().fetches |= is_one_of(name, "curl wget");
        if name.is_empty() {
            return;
        }
        if is_git {
            // An alias or a program that a later command runs.
            self.unordered |= output::changes_settings(command);
            let names = "switch checkout branch tag symbolic-ref update-ref worktree";
            let is_it = |w: &Word| literal(w).is_some_and(|w| is_one_of(w, names));
            self.names_refs |=
                row.is_none_or(|r| r.prints != Prints::Outside) && words_of(command).any(is_it);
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
        let words: Vec<&Word> = output::after_name(command)
            .filter(|w| w.script.is_none())
            .collect();
        // Where the copy goes is no file that is there.
        let last = words.len().saturating_sub(1);
        let is_target = |at: usize, w: &Word| {
            row.is_some() && w.role == Role::Write && (name != b"ln" || at == last)
        };
        let by_xargs = command.has_wrapper("xargs");
        let mut any = false;
        for (at, word) in words.iter().enumerate() {
            if is_target(at, word) || !self.is_worked_out(word, text) {
                continue;
            }
            // A link shows the text that comes later.
            self.unordered |= name == b"ln";
            match self.guess(word, text) {
                Some(guesses) => {
                    let part = self.now;
                    self.guesses.extend(guesses.into_iter().map(|g| (g, part)));
                }
                None => any = true,
            }
        }
        // These find files, or read their names, and run a command on them.
        let finds = row.is_none() && is_one_of(name, "find fd fdfind parallel entr");
        // Code in a word that is not read here: `trap 'sh r*' EXIT`.
        let is_code = |w: &&Word| match (w.role, literal(w)) {
            (Role::Program(_), _) => true,
            (_, Some(code)) => {
                let finds = [&b"*"[..], b"$(", b"`", b"xargs", b"-exec", b"read "];
                code.contains(&b' ') && finds.iter().any(|f| find(code, f).is_some())
            }
            _ => false,
        };
        let has_code = row.is_none() && words.iter().any(is_code);
        // It may run later: `tmux new -d 'sh r*'`, or an alias.
        self.unordered |= has_code;
        if any || by_xargs || finds || has_code {
            self.rest_now().any_file = true;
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
                if row.is_some() {
                    self.moved.insert(value);
                }
            }
        }
        // The copy of a copy. That a file was edited says nothing of another one.
        self.held_anywhere.add(held.without(Source::EDITED));
    }

    // Follows the words of a command, and says what it may print.
    fn prints(
        &mut self,
        command: &Command,
        row: Option<&Row>,
        text: &[u8],
        stdin: Source,
    ) -> Source {
        let by_xargs = command.has_wrapper("xargs");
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
                let is_text =
                    word.role == Role::Read && !splits(word) && known_text(word, text).is_some();
                if !is_text {
                    self.opens(word, from);
                }
            }
            if word.role == Role::List {
                let names = self.reads(word, text);
                self.name(names);
            }
            if assigns(word, text) {
                self.assign(word, text, from);
            }
        }
        for list in lists_of_files(command, name) {
            let names = self.holds(list);
            self.name(names.only(Source::EDITED.and(Source::CODE)));
        }
        self.give(b"_", words);
        if name == b"exec" {
            self.exec.add(stdin);
        }
        let has_script = words_of(command).any(|w| w.script.is_some());
        let is_shell = is_one_of(name, "sh bash dash zsh ksh ash");
        // Names, or commands, from the standard input.
        if by_xargs || is_shell && !has_script {
            // These open no file that they get the name of.
            let is_shut = is_one_of(name, "echo printf ls stat rm mkdir touch basename dirname");
            let lists = Source::EDITED.and(Source::CODE);
            self.name(if is_shut { stdin.without(lists) } else { stdin });
        }
        // `sh a.js`, `. ./a.js`, `./a.js`
        let runs_words = is_shell && !has_script || is_one_of(name, "source .");
        for word in words_of(command) {
            let names = match literal(word) {
                Some(path) if runs_words || word.role == Role::Name && path.contains(&b'/') => {
                    self.holds(path)
                }
                None if runs_words => all(self.held.values().copied()),
                _ => continue,
            };
            self.name(names.only(Source::CODE));
        }
        match name {
            b"$" => {
                self.name(Source::ANY);
                self.any_variable = Source::ANY;
                return Source::ANY;
            }
            b"source" | b"." | b"alias" | b"trap" | b"eval" => self.any_variable = Source::ANY,
            _ => {}
        }
        // `$(< FILE)`
        if name.is_empty() {
            return words.and(stdin);
        }
        if has_script {
            return runs;
        }
        if command.trusted && !by_xargs {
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
                    let is_open = |w: &Word| match literal(w) {
                        Some([b'-', letters @ ..]) => letters.contains(&b'n'),
                        Some(_) => false,
                        None => !assigns(w, text),
                    };
                    if words_of(command).any(is_open) {
                        self.any_variable = Source::ANY;
                    }
                }
                _ => {}
            }
        }
        if output::prints_variables(command) {
            return all(self.given.values().copied()).and(self.any_variable);
        }
        let mut printed = match row.map(|r| r.prints) {
            Some(Prints::Nothing) => return Source::NONE,
            // `xargs echo` prints its names.
            Some(Prints::Words | Prints::Outside) if by_xargs => {
                return words.and(stdin);
            }
            Some(Prints::Words | Prints::Outside) => return words,
            Some(Prints::Text) => words.and(stdin),
            Some(Prints::Unknown) => words.and(stdin).and(Source::PROGRAM),
            None => return words.and(stdin.of_files()).and(Source::PROGRAM),
        };
        for word in words_of(command).filter(|w| w.role == Role::Read) {
            printed.add(self.reads(word, text));
        }
        if name == b"find" || by_xargs || name == b"git" || walks(command, name) {
            printed.add(Source::ANY);
        }
        printed
    }

    // `x=...`
    fn assign(&mut self, word: &Word, text: &[u8], from: Source) {
        let raw = &text[word.span.clone()];
        let name = &raw[..name_len(raw)];
        // `x+=` and `x[1]=` make a value of more than this word.
        let values = if raw[name.len()..].starts_with(b"=") {
            self.guess(word, text)
        } else {
            None
        };
        let value = raw.get(name.len() + 1..).unwrap_or_default();
        let value = value.strip_prefix(b"\"").unwrap_or(value);
        let made = value.starts_with(b"$(mktemp")
            && value.iter().filter(|b| **b == b'(').count() == 1
            && matches!(value.iter().position(|b| *b == b')'), Some(at)
                if value.len() - at <= 2);
        let is_new = !self.given.contains_key(name) || self.temporary.contains(name);
        self.give_one_of(name, from, values);
        if made && is_new {
            self.temporary.insert(name.to_vec());
        }
    }

    // The variables that `read` and the like name.
    fn sets(&mut self, command: &Command, from: Source) {
        for word in words_of(command).skip(1) {
            match literal(word) {
                // `-af` and `-vf` hold the name f.
                Some([b'-', letters @ .., _]) if letters.iter().any(|b| b"avA".contains(b)) => {
                    self.any_variable.add(from);
                }
                Some([b'-', ..]) => {}
                Some(name) => self.give(&name[..name_len(name)], from),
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
            // `<(...)` and `>(...)` run beside the commands after them.
            self.unordered |= matches!(piece.part, Part::Code(_))
                && (raw.starts_with(b"<") || raw.starts_with(b">"));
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
                    if let Some(name) = super::sets_variable(raw) {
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

// Whether a name goes on at this byte of a word.
fn is_in_name(byte: &u8) -> bool {
    is_plain(&[*byte]) || b"*?".contains(byte)
}

/// The texts that `sed -i 's/a/TEXT/' FILE` puts into its files.
pub(super) fn written_in_place(command: &Command) -> Vec<&[u8]> {
    // `-i`, `-Ei.bak` and `-pi`, but not `-Mstrict`.
    let is_in_place = |w: &Word| match literal(w) {
        Some([b'-', b'-', name @ ..]) => name.starts_with(b"in-place"),
        Some([b'-', letters @ ..]) => letters.split(|b| *b == b'i').next().is_some_and(|flags| {
            flags.len() < letters.len() && flags.iter().all(|b| b"nErsuzpwla0".contains(b))
        }),
        _ => false,
    };
    let is_editor = matches!(&command.name, Fact::Known(name) if is_one_of(name, "sed gsed perl"));
    if !is_editor || !words_of(command).any(is_in_place) {
        return Vec::new();
    }
    let is_script = |w: &&Word| matches!(w.role, Role::Program("sed" | "perl"));
    let scripts = words_of(command).filter(is_script);
    let parts = scripts
        .filter_map(literal)
        .flat_map(|script| script.split(|b| b";\n".contains(b)));
    let written = parts.filter_map(|part| {
        let start = part.iter().take_while(|b| b"0123456789$, ".contains(b));
        match &part[start.count()..] {
            [b's', end, rest @ ..] => rest.split(|b| b == end).nth(1),
            _ => None,
        }
    });
    written.collect()
}

// The files from which a command takes the names of the files to open.
fn lists_of_files<'c>(command: &'c Command, name: &[u8]) -> Vec<&'c [u8]> {
    let mut options = vec![&b"--files-from"[..]];
    if is_one_of(name, "tar bsdtar gtar") {
        options.push(b"-T");
    }
    if name == b"xargs" || command.has_wrapper("xargs") {
        options.extend([&b"-a"[..], b"--arg-file"]);
    }
    let words: Vec<_> = words_of(command).filter_map(literal).collect();
    let behind = words.windows(2).filter(|w| options.contains(&w[0]));
    let within = words.iter().filter_map(|word| {
        let (option, value) = word.split_at(word.iter().position(|b| *b == b'=')?);
        options.contains(&option).then_some(&value[1..])
    });
    behind.map(|w| w[1]).chain(within).collect()
}

/// Whether these nodes are a command of git, with nothing in front of it.
pub(super) fn names_git(nodes: &[Node]) -> bool {
    let first = nodes.iter().find_map(|n| match &n.kind {
        Kind::Word(word) => Some(word),
        _ => None,
    });
    first.is_some_and(|w| literal(w) == Some(b"git"))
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

// The name in `${x...}`, empty for `$1` and the like, and what follows it.
fn expansion(raw: &[u8]) -> (&[u8], &[u8]) {
    let raw = raw.strip_prefix(b"${").unwrap_or_default();
    raw.split_at(name_len(raw))
}

// `-word}` of `${x:-word}`, or with `=` or `+`: another value than that of x.
fn is_default(rest: &[u8]) -> bool {
    let rest = rest.strip_prefix(b":").unwrap_or(rest);
    matches!(rest.first(), Some(b'-' | b'=' | b'+'))
}

/// The name in lower case when a redirection to this word goes to a text file,
/// whatever its folder is: `notes.md` of `> "$DIR/notes.md"`.
pub(super) fn known_text(word: &Word, text: &[u8]) -> Option<Vec<u8>> {
    last_part(word, text).filter(|name| is_plain(name) && super::is_text_name(name))
}

/// The last part of a path that only the running shell knows, in lower case, as
/// far as the text has it: `notes.md` of `"$DIR/notes.md"`, `*.md` of
/// `"x-$DAY.md"`, and None of `"$FILE"`.
pub(super) fn last_part(word: &Word, text: &[u8]) -> Option<Vec<u8>> {
    // The text around what is not known.
    let mut known: Vec<Vec<u8>> = vec![Vec::new()];
    for piece in &word.pieces {
        match piece.part {
            Part::Mark => {}
            Part::Text | Part::Glob | Part::Brace => {
                let mut raw = &text[piece.span.clone()];
                if let Some(at) = raw.iter().rposition(|b| *b == b'/') {
                    known = vec![Vec::new()];
                    raw = &raw[at + 1..];
                }
                known.last_mut()?.extend(raw.to_ascii_lowercase());
            }
            _ => known.push(Vec::new()),
        }
    }
    // A variable can hold a `/`, and then the name starts in it.
    let name = match &known[..] {
        [name] => name.clone(),
        [.., end] if !end.is_empty() => [b"*", &end[..]].concat(),
        [start, ..] if !start.is_empty() => [start, &b"*"[..]].concat(),
        [..] => {
            let middle = known.iter().find(|part| !part.is_empty())?;
            [b"*", &middle[..], b"*"].concat()
        }
    };
    (!name.is_empty()).then_some(name)
}

fn is_v(word: &Word) -> bool {
    literal(word).is_some_and(|w| w.starts_with(b"-v"))
}

// Whether a search goes through a folder, whose files have no name in the text.
fn walks(command: &Command, name: &[u8]) -> bool {
    let has = |option: &[u8]| {
        words_of(command)
            .filter(|w| w.role == Role::Option)
            .filter_map(literal)
            .any(|w| cmdfacts::has_option(name, b"", w, option))
    };
    // `... | rg x` reads its input.
    let reads_input =
        || words_of(command).any(|w| w.role == Role::Read && literal(w) == Some(b"-"));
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
