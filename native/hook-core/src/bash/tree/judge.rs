//! Whether a command may open a protected file. A protected name blocks where
//! it is a file, and passes where it is text: as a pattern, a message, printed
//! text and the like, wherever the command stands. Text that can still become
//! a file operand (`echo NAME | xargs cat`), and a name whose role is not
//! known, block.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::rc::Rc;

use indexmap::IndexSet;

use super::dirs::{self, clean, Cwd, Dirs};
use super::facts::{self, words_of, Around, Value};
use super::files::{may_open, names_git, Copied, Files, Moment, Rest, Source};
use super::kept::{self, Runs};
use super::roles::{self, Role};
use super::*;
use crate::bash::deny_path::{command_regex, entries, Mode};
use crate::bash::heredoc::names_interpreter;
use crate::bash::lines::Matcher;
use crate::bash::text::{basename, find, is_name_byte, Shell};
use crate::bash::{allow, braces, quote};
use crate::DENY_READ_PATHS;

/// What the shell around the command gives, and where its files are.
pub(in crate::bash) struct World<'a> {
    pub home: &'a [u8],
    pub cwd: &'a Path,
    /// The PATH the command runs with.
    pub path: &'a [u8],
    pub path_is_absolute: bool,
    pub is_set: &'a dyn Fn(&[u8]) -> bool,
}

impl<'a> World<'a> {
    pub(in crate::bash) fn new(shell: Shell<'a>, cwd: &'a Path) -> Self {
        World {
            home: shell.home,
            cwd,
            path: shell.path,
            path_is_absolute: shell.path_entries_absolute(),
            is_set: &|name| std::env::var_os(OsStr::from_bytes(name)).is_some(),
        }
    }

    /// The tree of `text` with its facts.
    pub(super) fn read(&self, text: &[u8]) -> Script {
        let mut tree = super::read(text);
        let around = Around {
            home: self.home,
            cwd: self.cwd.as_os_str().as_bytes(),
            path_is_absolute: self.path_is_absolute,
            is_set: self.is_set,
        };
        facts::add(&mut tree, text, &around);
        tree
    }
}

/// A protected name that blocks the command.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::bash) struct Hit {
    /// The text that holds it.
    pub text: Vec<u8>,
    pub advice: Option<Advice>,
    /// It stands in text this reader could not follow.
    pub unread: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(in crate::bash) enum Advice {
    /// `cp` onto the name without `-n`.
    CopyNew,
    /// A redirection onto the name.
    WriteTool,
}

/// The first name in `text` that blocks it.
pub(in crate::bash) fn judge(text: &[u8], world: &World<'_>, names: &mut Names) -> Option<Hit> {
    let tree = world.read(text);
    let mut outside = Vec::new();
    without_bodies(&tree.nodes, text, &mut outside);
    let mut uses = Uses::default();
    uses.nodes(&tree.nodes, text);
    let mut judge = Judge {
        world,
        names,
        interpreter: names_interpreter(&outside),
        outside,
        bodies: HashMap::new(),
        hit: None,
        held: Vec::new(),
        passed_on: Vec::new(),
        opened: HashSet::new(),
        any_opened: uses.reads_variables,
        dirs: Dirs::new(world.cwd, world.home, std::mem::take(&mut uses.steps)),
        parts: HashSet::new(),
        glob: None,
        names_any: None,
        uses,
        whole: (&tree.nodes, text),
        files: OnceCell::new(),
        lower: OnceCell::new(),
        piped: RefCell::default(),
        at: 0,
        printed: Out::Loose,
    };
    let out = if judge.uses.output_moves {
        Out::Loose
    } else {
        Out::Text
    };
    judge.nodes(&tree.nodes, text, &out, &Out::Loose);
    judge.answer()
}

/// Whether a command that names the personal configuration may change it: not
/// where the name is text, where a command only reads the file, or where the
/// path is sure to be in a temporary directory.
pub(in crate::bash) fn changes_personal_config(text: &[u8], world: &World<'_>) -> bool {
    let mut names = Names {
        personal: true,
        ..Names::default()
    };
    judge(text, world, &mut names).is_some()
}

/// The names of the personal configuration directory, in lower case.
pub(in crate::bash) const PERSONAL: [&[u8]; 3] = [
    b"agent-guard/policies",
    b"agent-guard/settings",
    b".config/agent-guard",
];

/// Where bash and zsh put the parts of a word that a pattern matched.
pub(super) const MATCHED: [&[u8]; 3] = [b"BASH_REMATCH", b"match", b"MATCH"];

const TEMPORARY: [&[u8]; 4] = [
    b"/tmp/",
    b"/private/tmp/",
    b"/var/folders/",
    b"/private/var/folders/",
];

/// The protected names, and those a glob could write, each built when needed.
#[derive(Default)]
pub(in crate::bash) struct Names {
    literal: Option<Matcher>,
    globs: Option<Matcher>,
    /// Look for the personal configuration instead.
    personal: bool,
}

fn matcher<'a>(entries: impl Iterator<Item = &'a [u8]>, mode: Mode) -> Matcher {
    let regexes: Vec<Vec<u8>> = entries
        .filter_map(|entry| command_regex(entry, mode).ok())
        .collect();
    let regexes: Vec<&[u8]> = regexes.iter().map(Vec::as_slice).collect();
    Matcher::new(&regexes).expect("the deny list reads as patterns")
}

fn any_line(matcher: &mut Matcher, text: &[u8]) -> bool {
    text.split(|b| *b == b'\n')
        .any(|line| matcher.may_match(line))
}

impl Names {
    fn literal(&mut self, text: &[u8]) -> bool {
        if self.personal {
            let text = text.to_ascii_lowercase();
            return PERSONAL.iter().any(|name| find(&text, name).is_some());
        }
        let all = || matcher(entries(DENY_READ_PATHS), Mode::Literal);
        any_line(self.literal.get_or_insert_with(all), text)
    }

    fn globs(&mut self, text: &[u8]) -> bool {
        if self.personal {
            return self.literal(text);
        }
        let all = || matcher(entries(DENY_READ_PATHS), Mode::ShellExpanded);
        let globs = self.globs.get_or_insert_with(all);
        let mut held = |text: &[u8]| {
            any_line(globs, text) && entries(DENY_READ_PATHS).any(|entry| pinned(entry, text))
        };
        held(text) || without_classes(text).is_some_and(|text| held(&text))
    }

    // Whether text holds a protected name, as it is or as some other shell or
    // program would read it: without its quotes, or as a pattern.
    fn held(&mut self, text: &[u8]) -> bool {
        self.held_as_written(text)
            || text.contains(&b'{')
                && braces::expand(&unquoted(text))
                    .is_ok_and(|all| self.literal(&all) || self.globs(&all))
    }

    // The same without the names only a brace expansion would make.
    fn held_as_written(&mut self, text: &[u8]) -> bool {
        if self.literal(text) {
            return true;
        }
        if !text.iter().any(|b| b"*?[{\\'\"".contains(b)) {
            return false;
        }
        let joined = unquoted(text);
        self.literal(&joined) || self.globs(&joined)
    }

    /// The first entry of the deny list that `text` names.
    pub(in crate::bash) fn entry(text: &[u8]) -> Option<&'static [u8]> {
        let joined = unquoted(text);
        let expanded = braces::expand(&joined).unwrap_or_default();
        for text in [text, &joined, &expanded] {
            let names = |entry: &&'static [u8]| {
                any_line(&mut matcher(std::iter::once(*entry), Mode::Literal), text)
                    || pinned(entry, text)
            };
            if let Some(entry) = entries(DENY_READ_PATHS).find(names) {
                return Some(entry);
            }
        }
        None
    }
}

fn unquoted(text: &[u8]) -> Vec<u8> {
    let bare = |b: &&u8| !b"'\"\\".contains(b);
    text.iter().filter(bare).copied().collect()
}

// Whether a pattern in `text` stands for `entry` with more than `*` for each
// of its characters: `?.*` is no protected name.
fn pinned(entry: &[u8], text: &[u8]) -> bool {
    let one = |mode| matcher(std::iter::once(entry), mode);
    let mut expanded = one(Mode::ShellExpanded);
    if !any_line(&mut expanded, text) {
        return false;
    }
    if any_line(&mut one(Mode::Starless), text) {
        return true;
    }
    let words = text.split(|b| b" \t\n\x0b\x0c\r<>|;&`$()".contains(b));
    // One of the letters stands there itself or in brackets.
    let says = |word: &[u8]| {
        word.iter()
            .any(|b| b.is_ascii_alphanumeric() && entry.contains(b))
    };
    let mut alone = words.filter(|word| expanded.may_match(word)).peekable();
    // A bracket can hold what splits the words.
    alone.peek().is_none() || alone.any(says)
}

fn without_bodies(nodes: &[Node], text: &[u8], out: &mut Vec<u8>) {
    for node in nodes {
        match &node.kind {
            Kind::Body(_) => {}
            Kind::Compound(_, inner) => without_bodies(inner, text, out),
            _ => out.extend_from_slice(&text[node.span.clone()]),
        }
    }
}

type Variables = Rc<[Vec<u8>]>;

/// Where the text of a word, or what a command prints, goes.
#[derive(Clone, Debug)]
enum Out {
    /// To the reader of the output, or to a program that only reads text.
    Text,
    /// Into these variables.
    Vars(Variables),
    /// Where it may name a file or run.
    Loose,
}

/// What the whole command does with the files and variables it writes.
#[derive(Default)]
struct Uses {
    /// Something may run a file, or read file names from one.
    runs: bool,
    /// An operand is a file whose name is not in the text.
    unnamed: bool,
    /// `exec` or `coproc` gives the output of other commands a new place.
    output_moves: bool,
    /// Text that is not read as commands here may use any variable.
    reads_variables: bool,
    /// A shell runs what it reads from a pipe.
    fed_shell: bool,
    /// Something may run a word, a variable or a file as shell code.
    runs_text: bool,
    /// How many commands `xargs` runs.
    by_xargs: usize,
    /// `$_` stands for the last word of the command before.
    last_word: bool,
    /// How many commands could read the standard input.
    readers: usize,
    /// The variables that `mktemp -d` gives a value.
    temporary: Vec<Vec<u8>>,
    /// Where the `cd`s go.
    steps: IndexSet<Vec<u8>>,
}

impl Uses {
    fn nodes(&mut self, nodes: &[Node], text: &[u8]) {
        for node in nodes {
            match &node.kind {
                Kind::Command(command) => {
                    self.command(command, text);
                    self.nodes(&command.nodes, text);
                }
                Kind::Compound(shape, inner) => {
                    self.runs |= *shape == Shape::Function;
                    self.nodes(inner, text);
                }
                Kind::Word(word) => self.word(word, text),
                Kind::Redirect(redirect) => self.word(&redirect.target, text),
                Kind::Body(body) => {
                    self.word(&body.text, text);
                    self.script(body.script.as_ref(), text);
                }
                Kind::Unread(_) => {
                    self.runs = true;
                    self.reads_variables = true;
                    self.runs_text = true;
                }
                Kind::Keyword => self.output_moves |= &text[node.span.clone()] == b"coproc",
                _ => {}
            }
        }
    }

    fn script(&mut self, script: Option<&Script>, around: &[u8]) {
        if let Some(script) = script {
            self.nodes(&script.nodes, script.text.as_deref().unwrap_or(around));
        }
    }

    fn word(&mut self, word: &Word, text: &[u8]) {
        self.script(word.script.as_ref(), text);
        self.pieces(&word.pieces, text);
    }

    fn pieces(&mut self, pieces: &[Piece], text: &[u8]) {
        for piece in pieces {
            match &piece.part {
                Part::Code(script) => self.script(Some(script), text),
                Part::Param(_, inner) | Part::Arithmetic(inner) => {
                    self.last_word |= text[piece.span.clone()].starts_with(b"$_")
                        || text[piece.span.clone()].starts_with(b"${_");
                    self.pieces(inner, text);
                }
                Part::Array(nodes) => self.nodes(nodes, text),
                _ => {}
            }
        }
    }

    fn command(&mut self, command: &Command, text: &[u8]) {
        self.runs |= may_run(command, text);
        let redirects = || {
            let redirect = |n: &Node| matches!(n.kind, Kind::Redirect(_));
            command.nodes.iter().any(redirect)
        };
        self.by_xargs += usize::from(runs_by_xargs(command));
        // Also `docker exec x sh -c ...`.
        self.runs_text |= words_of(command)
            .filter_map(facts::literal)
            .any(|word| is_shell(basename(word)));
        let Fact::Known(name) = &command.name else {
            self.reads_variables = true;
            self.unnamed = true;
            self.runs_text = true;
            return;
        };
        self.runs_text |= !command.trusted || runs_files(name) || runs_words(name);
        // Where a name may run something else, these have no roles.
        let moves = matches!(name.as_slice(), b"cd" | b"pushd" | b"popd")
            || !command.trusted && facts::enters(words_of(command));
        for word in words_of(command) {
            let leads = match word.role {
                Role::Folder | Role::Chdir => true,
                role => moves && role == Role::Unknown,
            };
            if let (true, Fact::Known(values)) = (leads, &word.value) {
                let to = values.iter().map(|v| clean(&v.bytes[word.from..]));
                self.steps.extend(to);
            }
        }
        for word in words_of(command)
            .filter(|w| name.is_empty() && command.trusted && facts::assigns(w, text))
        {
            let raw = &text[word.span.clone()];
            let name = &raw[..name_len(raw)];
            if matches!(&raw[name.len()..], b"=$(mktemp -d)" | b"=\"$(mktemp -d)\"") {
                self.temporary.push(name.to_vec());
            }
        }
        let scripts = words_of(command).any(|w| w.script.is_some());
        // A command that names a file reads that one. An unquoted `$x` can be
        // no word at all.
        let named = words_of(command).any(|w| {
            let quoted = text[w.span.start] == b'"';
            w.role == Role::Read && facts::literal(w).map_or(quoted, |v| v != b"-")
        });
        let deaf = matches!(
            name.as_slice(),
            b"" | b":"
                | b"["
                | b"test"
                | b"echo"
                | b"printf"
                | b"true"
                | b"false"
                | b"break"
                | b"continue"
                | b"exit"
                | b"ls"
                | b"stat"
                | b"basename"
                | b"dirname"
                | b"date"
                | b"sleep"
                | b"cd"
                | b"pwd"
                | b"touch"
                | b"mkdir"
        );
        self.readers += usize::from(!named && !deaf);
        self.output_moves |=
            (name == b"exec" || command.wrappers.iter().any(|w| w == b"exec")) && redirects();
        self.reads_variables |= match name.as_slice() {
            b"trap" | b"alias" | b"source" | b"." | b"eval" => !scripts,
            b"set" | b"setopt" | b"shopt" => words_of(command).any(exports_all),
            // `sh -a`
            name => {
                is_shell(name)
                    && words_of(command).any(|w| {
                        w.role == Role::Option && facts::literal(w).is_some() && exports_all(w)
                    })
            }
        };
        self.fed_shell |= matches!(name.as_slice(), b"sh" | b"bash" | b"dash" | b"zsh" | b"ksh")
            && !scripts
            && !redirects()
            && !words_of(command).any(|w| w.role == Role::Read);
        self.unnamed |= words_of(command).any(|w| {
            matches!(w.role, Role::Read | Role::Folder | Role::Chdir) && facts::literal(w).is_none()
        });
    }
}

// `set -a`, `set -o allexport` and the spellings zsh takes.
fn exports_all(word: &Word) -> bool {
    match facts::literal(word) {
        Some([b'-', letters @ ..]) if !letters.starts_with(b"-") => letters.contains(&b'a'),
        Some(name) => {
            let letters = name.iter().filter(|b| **b != b'_');
            let name: Vec<u8> = letters.map(u8::to_ascii_lowercase).collect();
            name == b"allexport"
        }
        None => true,
    }
}

// Whether a command may run a file, or take from one the files it opens.
fn may_run(command: &Command, text: &[u8]) -> bool {
    let Fact::Known(name) = &command.name else {
        return true;
    };
    let program = |w: &Word| match w.role {
        Role::Program(language) => w.script.is_none() && opens_files(language, w),
        _ => false,
    };
    // `git push origin main`: the words of a known subcommand run nothing.
    let known = |w: &&Word| w.role == Role::Name && !facts::assigns(w, text);
    let subcommand = words_of(command).filter(known).nth(1).is_some();
    let listed = roles::is_listed(name) && !words_of(command).any(|w| w.role == Role::Unknown);
    !(command.trusted
        && !command.wrappers.iter().any(|w| w == b"xargs")
        && !words_of(command).any(program)
        && !runs_files(name)
        && (listed || subcommand || is_quiet(name)))
}

fn runs_files(name: &[u8]) -> bool {
    matches!(
        name,
        b"sh"
            | b"bash"
            | b"dash"
            | b"zsh"
            | b"ksh"
            | b"ash"
            | b"source"
            | b"."
            | b"python"
            | b"python3"
            | b"node"
            | b"nodejs"
            | b"bun"
            | b"deno"
            | b"perl"
            | b"ruby"
            | b"php"
            | b"osascript"
            | b"ssh"
    )
}

fn runs_by_xargs(command: &Command) -> bool {
    command.wrappers.iter().any(|w| w == b"xargs")
}

fn is_one_of(name: &[u8], names: &str) -> bool {
    names.split(' ').any(|n| n.as_bytes() == name)
}

fn is_shell(name: &[u8]) -> bool {
    is_one_of(
        name,
        "sh bash dash zsh ksh ash csh tcsh fish mksh yash rbash ssh",
    )
}

// Programs, besides the shells, that run their words as shell code, there and
// then or later.
fn runs_words(name: &[u8]) -> bool {
    is_one_of(
        name,
        "eval alias trap watch parallel su script flock entr hyperfine tmux screen mosh at batch \
         crontab expect make gmake just busybox",
    )
}

// Programs without a line in the table that expand braces in their words, or
// hand them to a shell on another machine.
fn expands_braces(name: &[u8]) -> bool {
    is_one_of(
        name,
        "scp sftp rsync lftp fd fdfind npx pnpx bunx npm pnpm yarn prettier eslint stylelint \
         rimraf jest vitest mocha",
    )
}

// Commands without a line in the table that open and run nothing.
fn is_quiet(name: &[u8]) -> bool {
    facts::is_inert(name)
        || matches!(
            name,
            b"" | b":"
                | b"read"
                | b"wait"
                | b"break"
                | b"continue"
                | b"return"
                | b"exit"
                | b"shift"
                | b"export"
                | b"unset"
                | b"local"
                | b"declare"
                | b"typeset"
                | b"readonly"
                | b"set"
                | b"seq"
                | b"kill"
                | b"which"
                | b"type"
                | b"realpath"
                | b"readlink"
        )
}

// A `|`, and what the rest of the command does where it is asked about.
type Bar = (*const Node, Option<Moment>);

struct Judge<'a> {
    world: &'a World<'a>,
    names: &'a mut Names,
    // The command without its here-documents, and whether it names a program
    // that could run a written file.
    outside: Vec<u8>,
    interpreter: bool,
    uses: Uses,
    // Where the text of each here-document goes.
    bodies: HashMap<usize, Out>,
    hit: Option<Hit>,
    // Names that went into variables, and block if one of those is opened.
    held: Vec<(Variables, Hit)>,
    passed_on: Vec<(Vec<u8>, Variables)>,
    opened: HashSet<Vec<u8>>,
    any_opened: bool,
    dirs: Dirs,
    // The words that may name files, and whether a directory only the running
    // shell knows can stand before each.
    parts: HashSet<(Vec<u8>, bool)>,
    // The first glob of a command that stands for a protected file, and
    // whether the text names one anywhere.
    glob: Option<Vec<u8>>,
    names_any: Option<bool>,
    whole: (&'a [Node], &'a [u8]),
    files: OnceCell<Files>,
    lower: OnceCell<(Vec<u8>, Vec<u8>)>,
    // Where what comes through each `|` goes, or None for where the last
    // command prints to.
    piped: RefCell<HashMap<Bar, Option<Out>>>,
    // Where the part of the whole command starts that is read now.
    at: usize,
    // Where the command that is read now prints to, but for its own files.
    printed: Out,
}

impl Judge<'_> {
    fn answer(mut self) -> Option<Hit> {
        if self.hit.is_none() && !self.names.personal {
            self.hit = self.named_in_parts();
        }
        if let Some(text) = self.glob.take() {
            self.found(&Out::Loose, text, None);
        }
        // The shell runs what stands in the prompt of `set -x`, and a program
        // sees the variables that were exported before.
        let is_set = self.world.is_set;
        let used = |opened: &HashSet<Vec<u8>>, names: &[Vec<u8>]| {
            let mut names = names.iter();
            names.any(|name| opened.contains(name) || name == b"PS4" || is_set(name))
        };
        loop {
            let known = self.opened.len();
            for (from, to) in &self.passed_on {
                if used(&self.opened, to) {
                    self.opened.insert(from.clone());
                }
            }
            if self.opened.len() == known {
                break;
            }
        }
        let opened = |names: &[Vec<u8>]| self.any_opened || used(&self.opened, names);
        let held = self.held.iter().find(|(names, _)| opened(names));
        self.hit.or_else(|| held.map(|(_, hit)| hit.clone()))
    }

    // The directory and the file of one entry, each in a word of its own.
    fn named_in_parts(&self) -> Option<Hit> {
        let split: Vec<(&[u8], &[u8])> = entries(DENY_READ_PATHS)
            .filter(|entry| !entry.starts_with(b"/"))
            .flat_map(|entry| {
                let slash = |at: &usize| entry[*at] == b'/';
                let places = (0..entry.len()).filter(slash);
                places.map(|at| (&entry[..at], &entry[at + 1..]))
            })
            .collect();
        let both = |(dir, name): &&(&[u8], &[u8])| {
            let mut parts = self.parts.iter();
            parts.any(|(word, below)| *below && meets(word, name))
                && self.parts.iter().any(|(word, _)| ends_with_dir(word, dir))
        };
        split.iter().find(both).map(|(dir, name)| Hit {
            text: [dir, &b"/"[..], name].concat(),
            advice: None,
            unread: false,
        })
    }

    // Keeps the words of a text that may name files.
    fn part(&mut self, text: &[u8]) {
        // `$=x` is `$x` in zsh.
        let text = quote::join_lines(text);
        let mut words: Vec<&[u8]> = Vec::new();
        let mut start = 0;
        for (i, b) in text.iter().enumerate() {
            if b" \t\n;|&()<>'\"=".contains(b) && (*b != b'=' || i == 0 || text[i - 1] != b'$') {
                words.push(&text[start..i]);
                start = i + 1;
            }
        }
        words.push(&text[start..]);
        let unknown_dir = self.dirs.now.unsure
            || words.len() > 1 && words.iter().any(|w| matches!(*w, b"cd" | b"pushd"));
        for word in words {
            let varies = word.contains(&b'$') || word.starts_with(b"~") || word.contains(&b'`');
            let rest = match word.iter().position(|b| *b == b'/') {
                Some(slash) if varies => &word[slash + 1..],
                _ if varies => continue,
                _ => word.strip_prefix(b"./").unwrap_or(word),
            };
            let named = rest.iter().any(|b| b.is_ascii_alphanumeric() || *b == b'*');
            if named && word.len() < 256 {
                self.parts.insert((rest.to_vec(), varies || unknown_dir));
            }
        }
    }

    // A protected name in text that goes to `out`.
    fn found(&mut self, out: &Out, text: Vec<u8>, advice: Option<Advice>) {
        let hit = Hit {
            text,
            advice,
            unread: false,
        };
        match out {
            Out::Text => {}
            Out::Vars(names) => self.held.push((names.clone(), hit)),
            Out::Loose => {
                self.hit.get_or_insert(hit);
            }
        }
    }

    // `words` is where the words of a compound command go, `out` what its
    // commands print.
    fn nodes(&mut self, nodes: &[Node], text: &[u8], out: &Out, words: &Out) {
        let printed = self.printed.clone();
        let now = self.dirs.now.clone();
        for (i, node) in nodes.iter().enumerate() {
            let raw = &text[node.span.clone()];
            if std::ptr::eq(nodes, self.whole.0) {
                self.at = node.span.start;
            }
            match &node.kind {
                Kind::Command(command) => {
                    self.printed = self.pipes(out, &nodes[i + 1..], text);
                    let out = self.flows(out, &command.nodes, &nodes[i + 1..], text);
                    self.command(command, text, &out);
                }
                Kind::Compound(shape, inner) => {
                    let out = match shape {
                        Shape::Function => Out::Loose,
                        _ => self.flows(out, inner, &nodes[i + 1..], text),
                    };
                    let words = match shape {
                        Shape::Test | Shape::Case => Out::Vars(MATCHED.map(<[u8]>::to_vec).into()),
                        Shape::Loop => loop_words(inner, text),
                        _ => Out::Loose,
                    };
                    let input = match shape {
                        Shape::Loop => self.read_by_loop(inner, text),
                        _ => Out::Loose,
                    };
                    // Its redirections are read where its first command runs.
                    if let Some(first) = first_command(inner) {
                        self.dirs.now = first.cwd.clone();
                    }
                    self.redirects(inner, text, &input);
                    self.nodes(inner, text, &out, &words);
                }
                Kind::Word(word) => self.text(word, text, words),
                Kind::Body(body) => self.body(body, text),
                Kind::Unread(_) => self.unread(raw),
                _ => {}
            }
        }
        self.printed = printed;
        self.dirs.now = now;
    }

    // What this reader could not follow is read as one text, quoted or not.
    fn unread(&mut self, raw: &[u8]) {
        let line = quote::join_lines(raw);
        let mut readings = vec![raw.to_vec(), quote::dequote(&line, false)];
        // This one puts a byte that ends a name in place of a backslash.
        if find(&line, b"$'").is_some() {
            readings.push(quote::decode_ansi(&line));
        }
        self.dirs.now = Rc::new(Cwd::unknown());
        self.part(raw);
        if let Some(text) = readings.into_iter().find(|text| self.names.held(text)) {
            self.hit.get_or_insert(Hit {
                text,
                advice: None,
                unread: true,
            });
        }
    }

    // Where a command with these nodes prints to, with what follows it.
    fn flows(&self, out: &Out, own: &[Node], after: &[Node], text: &[u8]) -> Out {
        if self.writes_apart(own, text) {
            self.pipes(out, after, text)
        } else {
            Out::Loose
        }
    }

    // The same without the files it writes itself.
    fn pipes(&self, out: &Out, after: &[Node], text: &[u8]) -> Out {
        let now = self.files.get().map(|files| files.moment(self.at));
        let mut piped = false;
        // Every command of a long pipeline asks for what follows it: what
        // follows a `|` is read once, and again only when the rest of the
        // command does something else.
        let mut bars = Vec::new();
        let mut end = None;
        for node in after {
            match &node.kind {
                Kind::Operator => match &text[node.span.clone()] {
                    b"|" | b"|&" => {
                        piped = true;
                        let bar = (std::ptr::from_ref(node), now);
                        if let Some(known) = self.piped.borrow().get(&bar) {
                            end = known.clone();
                            break;
                        }
                        bars.push(bar);
                    }
                    b"\n" if piped => {}
                    _ => break,
                },
                Kind::Command(command) if piped => {
                    end = match self.stdin_to(command, &Out::Text) {
                        Out::Text if self.writes_apart(&command.nodes, text) => continue,
                        Out::Text => Some(Out::Loose),
                        other => Some(other),
                    };
                    break;
                }
                Kind::Compound(Shape::Loop, inner) if piped => {
                    end = Some(self.read_by_loop(inner, text));
                    break;
                }
                Kind::Compound(..) | Kind::Unread(_) if piped => {
                    end = Some(Out::Loose);
                    break;
                }
                _ => {}
            }
        }
        let ends = bars.into_iter().map(|bar| (bar, end.clone()));
        self.piped.borrow_mut().extend(ends);
        end.unwrap_or_else(|| out.clone())
    }

    // Where the standard input of a command goes when it prints to `out`.
    fn stdin_to(&self, command: &Command, out: &Out) -> Out {
        let Fact::Known(name) = &command.name else {
            return Out::Loose;
        };
        if name == b"read" && command.wrappers.is_empty() {
            return variables_of(command);
        }
        let is_stdin = |w: &Word| facts::literal(w).is_some_and(|v| v.get(w.from..) == Some(b"-"));
        let reads = match name.as_slice() {
            b"gh" | b"git" => words_of(command).any(|w| w.role == Role::Read && is_stdin(w)),
            name => reads_text(name),
        };
        let only_text = |w: &Word| match w.role {
            Role::Program(language) => !opens_files(language, w),
            Role::Unknown | Role::List => false,
            Role::Option => facts::literal(w).is_some(),
            _ => true,
        };
        if reads
            && command.trusted
            && !command.wrappers.iter().any(|w| w == b"xargs")
            && words_of(command).all(only_text)
        {
            out.clone()
        } else {
            Out::Loose
        }
    }

    // `while read a b; do ...`: into a and b, unless the body could take the
    // rest of the input for something else.
    fn read_by_loop(&self, inner: &[Node], text: &[u8]) -> Out {
        let mut uses = Uses::default();
        uses.nodes(inner, text);
        let mut reads = inner.iter().filter_map(|n| match &n.kind {
            Kind::Command(c) => Some(c).filter(|c| c.name == Fact::Known(b"read".to_vec())),
            _ => None,
        });
        match reads.next() {
            Some(command) if !uses.runs && uses.readers == 1 => variables_of(command),
            _ => Out::Loose,
        }
    }

    // What the whole command does with the text it reads from files.
    fn files(&self) -> &Files {
        self.files.get_or_init(|| {
            let mut files = Files::of(self.whole.0, self.whole.1);
            files.follow_copies(|copy, rest, after| self.is_quiet(copy, rest, after));
            files
        })
    }

    // The whole command, and the same without its here-documents, in lower case.
    fn lower(&self) -> &(Vec<u8>, Vec<u8>) {
        self.lower.get_or_init(|| {
            (
                self.whole.1.to_ascii_lowercase(),
                self.outside.to_ascii_lowercase(),
            )
        })
    }

    // Whether it is sure that nothing in the rest of the command runs, or takes
    // names from, a file these nodes write.
    fn writes_apart(&self, nodes: &[Node], text: &[u8]) -> bool {
        let mut written = nodes
            .iter()
            .filter_map(|n| match &n.kind {
                Kind::Word(w) if w.role == Role::Write => Some(w),
                Kind::Redirect(r) => {
                    let op = &text[r.op.clone()];
                    (op.contains(&b'>') && op != b">&").then_some(&r.target)
                }
                _ => None,
            })
            .filter(|w| facts::literal(w) != Some(b"/dev/null"))
            .peekable();
        if written.peek().is_none() {
            return true;
        }
        let rest = self.files().rest(self.at);
        let fed = is_fed(nodes, text);
        let by_git = names_git(nodes);
        !rest.any_file && written.all(|word| self.keeps(word, text, rest, fed, by_git))
    }

    // Whether what goes into the file of this word stays text. `fed` when it is
    // a here-document or the output of a search.
    fn keeps(&self, word: &Word, text: &[u8], rest: Rest, fed: bool, by_git: bool) -> bool {
        let files = self.files();
        // A program gets the name, as one the shell works out or in a variable.
        let is_given = |name: Option<&[u8]>| {
            files.may_name(self.at, name)
                || (rest.programs || rest.git || rest.fetches)
                    && files.is_in_environment(name, self.world.is_set)
        };
        // A hook that was there before may run it, as it may any script. What git
        // itself prints is no script of its own hooks.
        let hooks = if by_git {
            files.after(self.at).programs
        } else {
            rest.programs
        };
        let is_script = |name: &[u8]| !fed && hooks && !is_text_name(name);
        let Some(path) = facts::literal(word) else {
            let raw = unquoted(&text[word.span.clone()]);
            let name = files::last_part(word, text);
            return !self.uses.runs
                && rest.names == Source::default()
                && !(files.is_worked_out(word, text) && (rest.programs || rest.git))
                && !runs_alone(&raw, rest)
                && (!is_script(&raw) || files.is_temporary(word))
                && !is_given(name.as_deref())
                && !word.pieces.iter().any(|p| matches!(p.part, Part::Code(_)));
        };
        let name = basename(path);
        // The text names the file here and nowhere else.
        let lower = name.to_ascii_lowercase();
        let is_once = |all: &[u8]| {
            !lower.is_empty()
                && find(&text[word.span.clone()], name).is_some()
                && count(all, &lower) == 1
                && !self.files().is_named_twice(&lower)
        };
        // A here-document can hold commands too.
        let named = !is_once(&self.lower().0);
        let comes_back = rest.names.has(Source::PROGRAM)
            || rest.names.has(Source::ANY)
            || rest.names.has(Source::NAMED) && named;
        let handed_on =
            named && (self.files().hands_on(&lower) || self.files().moves(&lower) && rest.programs);
        let may_run = self.uses.runs
            && (self.interpreter
                || !is_once(&self.lower().1)
                || !fed && (self.uses.unnamed || !is_text_name(name)));
        !comes_back
            && !handed_on
            && !may_run
            && !is_script(name)
            && !is_given(Some(&lower))
            && !runs_alone(path, rest)
    }

    // Whether nothing runs the file that text of another one goes to.
    fn is_quiet(&self, copy: &Copied, rest: Rest, after: Rest) -> bool {
        let hooks = if copy.by_git { after } else { rest }.programs;
        let Some(path) = &copy.path else {
            return !self.uses.runs && !hooks;
        };
        let name = basename(path);
        let lower = name.to_ascii_lowercase();
        let may_run = self.uses.runs && count(&self.lower().0, &lower) > 1
            || (self.uses.runs || hooks) && !is_text_name(name);
        !may_run && !runs_alone(path, rest)
    }

    fn command(&mut self, command: &Command, text: &[u8], out: &Out) {
        self.dirs.now = command.cwd.clone();
        let input = self.stdin_to(command, out);
        self.redirects(&command.nodes, text, &input);
        self.passes_on(command, text);
        // `printf -v x` prints into x.
        let printed = printed_variable(command);
        let out = printed.as_ref().unwrap_or(out);
        // The value of any variable goes there.
        self.any_opened |= !matches!(out, Out::Text) && kept::prints_variables(command);
        // An operand xargs adds can be `-e`, or a file of the list.
        let xargs = command.wrappers.iter().any(|w| w == b"xargs");
        let last = words_of(command).last();
        let mut programs = 0;
        // What only the shell knows can be `-exec`.
        let whole = command.name != Fact::Known(b"find".to_vec())
            || words_of(command).all(|w| matches!(w.value, Fact::Known(_)));
        // The words before this one: `-not -path` of find, but not `! ! -path`.
        let mut before: [Option<&[u8]>; 3] = [None; 3];
        for word in words_of(command) {
            let kept = self.uses.last_word && last.is_some_and(|l| l.span == word.span);
            let out = if xargs || kept { &Out::Loose } else { out };
            let is_not = |word: Option<&[u8]>| matches!(word, Some(b"-not" | b"!"));
            let not = is_not(before[1]) && !is_not(before[0]);
            if leaves_out(word, command) && whole {
                // No output holds a name that is left out.
                self.text(word, text, &Out::Text);
            } else if word.role == Role::Filter && not && whole {
                self.text(word, text, out);
            } else {
                self.operand(word, command, text, out, &input);
            }
            if matches!(word.role, Role::Program(language) if language != "sh" && opens_files(language, word))
            {
                programs += 1;
            }
            before = [before[1], before[2], facts::literal(word)];
        }
        // Several `-e` are one program, which can hold a name in parts.
        if let (Some(last), 2..) = (last, programs) {
            let whole = text[command.nodes[0].span.start..last.span.end].to_vec();
            if self.names.held(&whole) {
                self.found(&Out::Loose, whole, None);
            }
        }
    }

    // `export x` and `declare -x x` give x to every program that follows, and
    // `declare -n x` makes it stand for a variable of another name.
    fn passes_on(&mut self, command: &Command, text: &[u8]) {
        let Fact::Known(name) = &command.name else {
            return;
        };
        let declares = is_one_of(name, "declare typeset local readonly integer float");
        if !declares && name != b"export" {
            return;
        }
        let mut names = Vec::new();
        let (mut exports, mut points) = (name == b"export", false);
        for word in words_of(command).filter(|w| w.role != Role::Name) {
            match facts::literal(word) {
                Some([b'-', letters @ ..]) => {
                    exports |= letters.contains(&b'x');
                    points |= declares && letters.contains(&b'n');
                }
                Some(name) => names.push(name[..name_len(name)].to_vec()),
                None if facts::assigns(word, text) => {
                    let raw = &text[word.span.clone()];
                    names.push(raw[..name_len(raw)].to_vec());
                }
                // It can hold any name, or an option.
                None => points = true,
            }
        }
        self.any_opened |= points;
        if exports {
            self.opened.extend(names);
        }
    }

    fn operand(&mut self, word: &Word, command: &Command, text: &[u8], out: &Out, input: &Out) {
        // A word that may become several is not one pattern or program.
        let several = matches!(&word.value, Fact::Known(_)) && facts::literal(word).is_none();
        // `git log` gives a message back.
        let kept = word.role == Role::Message && {
            let names = self.files().rest(self.at).names;
            names.has(Source::PROGRAM) || names.has(Source::ANY)
        };
        let alone = command.name == Fact::Known(Vec::new());
        // It may be a file.
        if matches!(word.role, Role::Unknown | Role::Option) && !self.names.personal {
            if let Some(held) = self.names_file(word) {
                self.found(&Out::Loose, held, None);
            }
            self.look_for_glob(word);
        }
        match word.role {
            Role::Pattern if several => {
                // `{a,b}`: a is the pattern, b a file.
                let Fact::Known(values) = &word.value else {
                    return;
                };
                let later = values[1..].iter().any(|v| self.names.held(&v.bytes));
                if later || !values[0].globs.is_empty() {
                    self.text(word, text, &Out::Loose);
                }
            }
            _ if kept || !word.role.opens() && may_open(word) => self.text(word, text, &Out::Loose),
            Role::Message if self.uses.fed_shell => self.text(word, text, &Out::Loose),
            // `grep -l NAME > list`: the list does not hold the name.
            Role::Pattern
                if !matches!(out, Out::Text)
                    && matches!(self.printed, Out::Text)
                    && command.wrappers.is_empty()
                    && kept::hides_pattern(command, text) =>
            {
                self.text(word, text, &Out::Text)
            }
            Role::Message | Role::Look | Role::Printed | Role::Pattern => {
                self.text(word, text, out)
            }
            Role::Program("sh") if word.script.is_some() => {
                self.script(word.script.as_ref(), text, out);
            }
            Role::Program("sh") => {
                self.any_opened = true;
                self.text(word, text, &Out::Loose);
            }
            Role::Program(language) if !several && !opens_files(language, word) => {
                self.text(word, text, out);
            }
            Role::Read => {
                let read = printed_into(word, text, input);
                // Of the rest, `sed -i` changes a file and `mv` removes one.
                let only_read = matches!(&command.name, Fact::Known(name)
                    if facts::is_inert(name) || matches!(name.as_slice(), b"rg" | b"cp"));
                if self.names.personal && only_read {
                    return self.inside(word, text, read);
                }
                self.path(word, text, None, read);
            }
            Role::Write => self.written(word, command, text),
            Role::Unknown | Role::Option if self.is_taken_as_written(word, command) => {
                self.keep_parts(word, text);
            }
            // What follows may write there by a relative name.
            Role::Folder | Role::Chdir
                if self.names.personal
                    && (word.role == Role::Chdir
                        || matches!(&command.name, Fact::Known(name) if name == b"cd" || name == b"pushd")) =>
            {
                self.text(word, text, &Out::Loose)
            }
            Role::Folder | Role::Chdir | Role::List => self.path(word, text, None, &Out::Loose),
            Role::Name if alone && facts::assigns(word, text) => {
                let raw = &text[word.span.clone()];
                let name = raw[..name_len(raw)].to_vec();
                self.text(word, text, &Out::Vars([name].into()));
            }
            Role::Value => {
                if let Some(held) = self.holds_name(word, text) {
                    self.found(&Out::Loose, held, None);
                }
                self.inside(word, text, &Out::Text);
            }
            _ => self.text(word, text, &Out::Loose),
        }
    }

    // Whether a program that is not in the table gets this one word, which holds
    // no protected name unless something expands its braces once more: a shell
    // that reads it as code, or a program known to expand them.
    fn is_taken_as_written(&mut self, word: &Word, command: &Command) -> bool {
        let (Some(value), Fact::Known(name)) = (facts::literal(word), &command.name) else {
            return false;
        };
        command.trusted
            && !self.uses.runs_text
            // What it prints may be the words of another command.
            && self.uses.by_xargs == usize::from(runs_by_xargs(command))
            && !self.names.personal
            && !roles::is_listed(name)
            && !expands_braces(name)
            && !value
                .iter()
                .any(|b| b.is_ascii_whitespace() || b";&|()<>$`".contains(b))
            && !self.names.held_as_written(value)
    }

    fn written(&mut self, word: &Word, command: &Command, text: &[u8]) {
        let name = match &command.name {
            Fact::Known(name) => name.as_slice(),
            _ => b"",
        };
        let new_only = match name {
            b"touch" => true,
            b"cp" => copies_new(command),
            b"openssl" => self.is_new(word, command.cwd.one()),
            _ => false,
        };
        if new_only && !self.names.personal && matches!(word.value, Fact::Known(_)) {
            return self.inside(word, text, &Out::Loose);
        }
        let advice = (name == b"cp").then_some(Advice::CopyNew);
        self.path(word, text, advice, &Out::Loose);
    }

    // Whether no file has this name yet.
    fn is_new(&self, word: &Word, cwd: Option<&[u8]>) -> bool {
        let (Some(name), Some(cwd)) = (facts::literal(word), cwd) else {
            return false;
        };
        let path = allow::normalize(&name[word.from..], self.world.home);
        let path = Path::new(OsStr::from_bytes(cwd)).join(OsStr::from_bytes(&path));
        std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    }

    // The redirections among these nodes. `input` is where what they read goes.
    fn redirects(&mut self, nodes: &[Node], text: &[u8], input: &Out) {
        for node in nodes {
            let Kind::Redirect(redirect) = &node.kind else {
                continue;
            };
            let word = &redirect.target;
            let op = &text[redirect.op.clone()];
            if let Some(id) = redirect.body {
                self.bodies.insert(id, input.clone());
            } else if word.script.is_some() {
                self.script(word.script.as_ref(), text, &Out::Loose);
            } else if op == b"<<<" {
                self.any_opened |= word.role == Role::Program("sh");
                self.text(word, text, input);
            } else if self.names.personal && op == b"<" {
                self.inside(word, text, input);
            } else {
                let advice = op.contains(&b'>').then_some(Advice::WriteTool);
                let read = if op == b"<" { input } else { &Out::Loose };
                self.path(word, text, advice, printed_into(word, text, read));
            }
        }
    }

    fn body(&mut self, body: &Body, text: &[u8]) {
        if body.script.is_some() {
            return self.script(body.script.as_ref(), text, &Out::Loose);
        }
        let out = self.bodies.get(&body.id).cloned().unwrap_or(Out::Loose);
        self.any_opened |= body.text.role == Role::Program("sh");
        self.text(&body.text, text, &out);
    }

    fn script(&mut self, script: Option<&Script>, around: &[u8], out: &Out) {
        let Some(script) = script else { return };
        let Some(text) = &script.text else {
            return self.nodes(&script.nodes, around, out, &Out::Loose);
        };
        // It counts its here-documents from the start.
        let bodies = std::mem::take(&mut self.bodies);
        self.nodes(&script.nodes, text, out, &Out::Loose);
        self.bodies = bodies;
    }

    // A word whose text goes to `out`.
    fn text(&mut self, word: &Word, text: &[u8], out: &Out) {
        if !matches!(out, Out::Text) {
            self.keep_parts(word, text);
            if let Some(held) = self.holds_name(word, text) {
                self.found(out, held, None);
            }
        }
        self.inside(word, text, out);
    }

    // A word that names a file. `read` is where the output of a command that
    // stands for the file goes.
    fn path(&mut self, word: &Word, text: &[u8], advice: Option<Advice>, read: &Out) {
        if self.names.personal {
            if !self.is_temporary(word, text) {
                self.text(word, text, &Out::Loose);
            }
            return;
        }
        self.keep_parts(word, text);
        // The file has the name as it is: a quoted `*` is no pattern.
        let held = match &word.value {
            Fact::Known(values) if values.iter().all(|v| v.globs.is_empty()) => {
                let named = |v: &&Value| {
                    !self.is_exempt(&v.bytes[word.from..]) && self.names.literal(&v.bytes)
                };
                let mut values = values.iter();
                values.find(named).map(|v| v.bytes.clone())
            }
            _ => self.holds_name(word, text),
        };
        if let Some(held) = held.or_else(|| self.names_file(word)) {
            self.found(&Out::Loose, held, advice);
        }
        self.look_for_glob(word);
        self.inside(word, text, read);
    }

    // Whether a word is a path in a temporary directory, as written: in one of
    // the system's, or in the one `mktemp -d` gave the variable it starts with.
    fn is_temporary(&self, word: &Word, text: &[u8]) -> bool {
        let raw = &text[word.span.clone()];
        let raw: Vec<u8> = raw.iter().filter(|b| **b != b'"').copied().collect();
        let plain = |path: &[u8]| {
            let mut steps = path.split(|b| *b == b'/');
            path.iter()
                .all(|b| b.is_ascii_alphanumeric() || b"/._+@%-".contains(b))
                && steps.all(|step| step != b"..")
        };
        let made = |name: &Vec<u8>| {
            let braced = [b"${", &name[..], b"}/"].concat();
            let bare = [b"$", &name[..], b"/"].concat();
            let rest = raw
                .strip_prefix(&bare[..])
                .or(raw.strip_prefix(&braced[..]));
            name != b"HOME" && rest.is_some_and(plain) && set_once(&self.outside, name)
        };
        plain(&raw) && TEMPORARY.iter().any(|dir| raw.starts_with(dir))
            || self.uses.temporary.iter().any(made)
    }

    // Whether a glob stands for a protected file that is there. It only
    // counts where the command also names one somewhere.
    fn look_for_glob(&mut self, word: &Word) {
        let Fact::Known(values) = &word.value else {
            return;
        };
        for value in values.iter().filter(|v| !v.globs.is_empty()) {
            let held = || self.names.held(self.whole.1);
            if self.glob.is_some() || !*self.names_any.get_or_insert_with(held) {
                return;
            }
            let path = allow::normalize(&live(value)[word.from..], self.world.home);
            let opens = |glob: &[u8]| opens(Path::new("/"), glob);
            self.glob = if path.starts_with(b"/") {
                opens(&path).then_some(path)
            } else {
                self.dirs.glob(&path, opens)
            };
        }
    }

    // What only the whole path shows: a directory the command changed to, or
    // a template name that links to a protected file.
    fn names_file(&mut self, word: &Word) -> Option<Vec<u8>> {
        let (here, search) = (self.world.cwd, self.world.path);
        facts::names_in(word).find_map(|name| {
            let path = allow::normalize(name, self.world.home);
            let absolute = path.starts_with(b"/");
            let links = || absolute && allow::has_env_exception(&path);
            let hidden = word.hidden && allow::has_env_exception(&path);
            if hidden
                || allow::matches_deny(&path)
                || links() && !allow::is_safe(&path, here, search)
            {
                Some(path)
            } else if absolute {
                None
            } else {
                self.dirs.protected(&path, here, search)
            }
        })
    }

    fn is_exempt(&self, name: &[u8]) -> bool {
        let path = allow::normalize(name, self.world.home);
        allow::has_env_exception(&path) && !allow::matches_deny(&path)
    }

    fn keep_parts(&mut self, word: &Word, text: &[u8]) {
        match &word.value {
            Fact::Known(values) => {
                for value in values {
                    self.part(&value.bytes);
                }
            }
            _ => self.part(&shown(&word.pieces, text)),
        }
    }

    // What a word holds that has a protected name in it.
    fn holds_name(&mut self, word: &Word, text: &[u8]) -> Option<Vec<u8>> {
        let Fact::Known(values) = &word.value else {
            let shown = shown(&word.pieces, text);
            // More words than the facts keep, or than anyone counts.
            if word.pieces.iter().any(|p| p.part == Part::Brace) {
                let all = braces::expand(&text[word.span.clone()]).unwrap_or_default();
                if all.is_empty() || self.names.held(&all) {
                    return Some(shown);
                }
            }
            let globs = word.pieces.iter().any(|p| p.part == Part::Glob);
            let decoded = quote::decode_ansi(&shown);
            return (self.names.held(&shown)
                || globs && self.names.globs(&shown)
                || self.names.held(&decoded))
            .then_some(shown);
        };
        values.iter().find_map(|value| {
            let held = if value.globs.is_empty() {
                !self.is_exempt(&value.bytes[word.from..]) && self.names.held(&value.bytes)
            } else {
                self.names.globs(&live(value))
            };
            held.then(|| value.bytes.clone())
        })
    }

    // The commands in the substitutions of a word that goes to `out`, and the
    // variables it uses.
    fn inside(&mut self, word: &Word, text: &[u8], out: &Out) {
        if !matches!(word.value, Fact::Known(_)) {
            self.pieces(&word.pieces, text, out);
        }
    }

    fn pieces(&mut self, pieces: &[Piece], text: &[u8], out: &Out) {
        for piece in pieces {
            match &piece.part {
                Part::Code(script) => self.script(Some(script), text, out),
                Part::Param(_, inner) => {
                    let raw = &text[piece.span.clone()];
                    self.mention(raw, out);
                    // `${x:=NAME}` gives x the name too.
                    let into = sets_variable(raw).filter(|_| !matches!(out, Out::Loose));
                    if let Some(name) = into {
                        let mut names = vec![name.to_vec()];
                        if let Out::Vars(more) = out {
                            names.extend(more.iter().cloned());
                        }
                        let into = Out::Vars(names.into());
                        if self.names.held(&shown(inner, text)) {
                            self.found(&into, raw.to_vec(), None);
                        }
                        self.pieces(inner, text, &into);
                    } else {
                        self.pieces(inner, text, out);
                    }
                }
                Part::Arithmetic(inner) => {
                    // Some shells run what is no arithmetic.
                    let raw = &text[piece.span.clone()];
                    if self.names.held(raw) {
                        self.found(&Out::Loose, raw.to_vec(), None);
                    }
                    self.pieces(inner, text, &Out::Text);
                }
                Part::Array(nodes) => self.nodes(nodes, text, out, out),
                Part::Tilde => self.mention(b"$HOME", &Out::Loose),
                _ => {}
            }
        }
    }

    // `$name` or `${name...}` in a word that goes to `out`.
    fn mention(&mut self, raw: &[u8], out: &Out) {
        let name = raw.strip_prefix(b"$").unwrap_or(raw);
        let name = name.strip_prefix(b"{").unwrap_or(name);
        let name = name.strip_prefix(b"#").unwrap_or(name);
        let len = name_len(name);
        // `${!name}` and the flags of zsh can read any variable, and some of
        // them run its value.
        let any = len == 0 && raw.starts_with(b"${") && name.iter().any(u8::is_ascii_alphabetic);
        self.any_opened |= raw.starts_with(b"${(") || raw.ends_with(b"@P}");
        // These hold the command itself.
        let whole = "BASH_COMMAND BASH_EXECUTION_STRING ZSH_EXECUTION_STRING";
        if !matches!(out, Out::Text)
            && is_one_of(&name[..len], whole)
            && self.names.held(self.whole.1)
        {
            self.found(&Out::Loose, self.whole.1.to_vec(), None);
        }
        match out {
            Out::Text => {}
            Out::Loose if any => self.any_opened = true,
            Out::Vars(_) if any => self.any_opened = true,
            Out::Loose => {
                self.opened.insert(name[..len].to_vec());
            }
            Out::Vars(to) => self.passed_on.push((name[..len].to_vec(), to.clone())),
        }
    }
}

// Where the output of a command in a word that names a file goes: into what
// the file is read for when the word is `<(...)`, and else into the name.
fn printed_into<'o>(word: &Word, text: &[u8], input: &'o Out) -> &'o Out {
    match &word.pieces[..] {
        [Piece {
            part: Part::Code(_),
            ..
        }] if text[word.span.start] == b'<' => input,
        _ => &Out::Loose,
    }
}

// The x of `${x=...}` and `${x:=...}`.
pub(super) fn sets_variable(raw: &[u8]) -> Option<&[u8]> {
    let name = raw.strip_prefix(b"${")?;
    let (name, rest) = name.split_at(name_len(name));
    let sets = rest.starts_with(b"=") || rest.starts_with(b":=") || rest.starts_with(b"::=");
    (sets && !name.is_empty()).then_some(name)
}

// Whether a variable's name stands once where it could be given a value, before
// every use of it.
fn set_once(text: &[u8], name: &[u8]) -> bool {
    let mut set = false;
    for at in 0..text.len() {
        let is_part = |b: Option<&u8>| b.is_some_and(|b| is_name_byte(*b));
        if !text[at..].starts_with(name) || is_part(text.get(at + name.len())) {
            continue;
        }
        match &text[..at] {
            before if is_part(before.last()) => {}
            [.., b'$'] | [.., b'$', b'{'] if set => {}
            [.., b'$'] | [.., b'$', b'{'] => return false,
            // A step of a path, or an option.
            [.., b'/' | b'.' | b'-' | b'='] => {}
            _ if set => return false,
            _ => set = true,
        }
    }
    set
}

// The variable `printf -v` prints into.
fn printed_variable(command: &Command) -> Option<Out> {
    if command.name != Fact::Known(b"printf".to_vec()) {
        return None;
    }
    let mut words = words_of(command).skip_while(|w| facts::literal(w) != Some(b"printf"));
    let name = match facts::literal(words.nth(1)?)? {
        b"-v" => facts::literal(words.next()?),
        word => Some(word.strip_prefix(b"-v")?),
    };
    Some(match name {
        Some(name) if name_len(name) > 0 => Out::Vars([name[..name_len(name)].to_vec()].into()),
        _ => Out::Loose,
    })
}

// Where `read` puts its input.
fn variables_of(command: &Command) -> Out {
    let mut names = Vec::new();
    let mut words = words_of(command).skip_while(|w| facts::literal(w) != Some(b"read"));
    words.next();
    while let Some(word) = words.next() {
        match facts::literal(word) {
            // `-af` puts an array into f, and some shells know other letters.
            Some([b'-', letters @ ..])
                if letters.len() > 1
                    && letters[..letters.len() - 1]
                        .iter()
                        .any(|b| b"aA".contains(b)) =>
            {
                return Out::Loose
            }
            // The value of `-d` and the like is the next word, but in zsh some
            // of these take none and a name follows.
            Some([b'-', .., b'd' | b'n' | b'N' | b'p' | b't' | b'u' | b'i']) => {
                let value = words.next().and_then(facts::literal).unwrap_or_default();
                if !value.is_empty() && name_len(value) == value.len() {
                    names.push(value.to_vec());
                }
            }
            Some([b'-', ..]) => {}
            Some(name) if name_len(name) == name.len() => names.push(name.to_vec()),
            _ => return Out::Loose,
        }
    }
    if names.is_empty() {
        names.push(b"REPLY".to_vec());
    }
    Out::Vars(names.into())
}

// The words of `for x in ...` go into x.
fn loop_words(nodes: &[Node], text: &[u8]) -> Out {
    let name = nodes.iter().find_map(|n| match &n.kind {
        Kind::Word(_) => Some(text[n.span.clone()].to_vec()),
        _ => None,
    });
    Out::Vars(name.into_iter().collect())
}

// Whether a here-document or a search gives the text. The shell engine lets
// that go to a file of any name.
fn is_fed(nodes: &[Node], text: &[u8]) -> bool {
    nodes.iter().any(|n| match &n.kind {
        Kind::Redirect(r) => matches!(&text[r.op.clone()], b"<<" | b"<<-"),
        Kind::Word(word) => word.role == Role::Pattern,
        _ => false,
    })
}

// Whether a program that is not told of a file of this name takes it for text.
fn is_text_name(name: &[u8]) -> bool {
    let mut ends = "ignore .md .txt .log .rst .csv .out .patch .diff".split(' ');
    name != b"CMakeLists.txt" && ends.any(|end| name.ends_with(end.as_bytes()))
}

// Whether something runs the file of this path without being told its name.
fn runs_alone(path: &[u8], rest: Rest) -> bool {
    match kept::run_by_itself(path) {
        Runs::No => false,
        Runs::Programs => rest.programs,
        Runs::Git => rest.programs || rest.git,
        Runs::Fetches => rest.programs || rest.fetches,
    }
}

// How many times the name is there, where 2 stands for more too.
fn count(text: &[u8], name: &[u8]) -> usize {
    let found = memchr::memmem::find_iter(text, name);
    found.take(if name.is_empty() { 0 } else { 2 }).count()
}

// `cp -n`, which leaves a file that is there as it is.
fn copies_new(command: &Command) -> bool {
    let mut new = false;
    for word in words_of(command).filter(|w| w.role == Role::Option) {
        match facts::literal(word) {
            Some(b"--no-clobber") => new = true,
            Some([b'-', b'-', ..]) | None => return false,
            // With another of these the last one counts, or not, by system.
            Some(letters) if letters.iter().any(|b| b"fi".contains(b)) => return false,
            Some(letters) => new |= letters.contains(&b'n'),
        }
    }
    new
}

// The length of the bracket `glob` starts with, where every shell ends it at the
// same place. A `]` that comes first is one of its letters.
fn bracket(glob: &[u8]) -> Option<usize> {
    let mut at = match glob {
        // dash takes `^` for a letter.
        [b'[', b'^', b']', ..] => return None,
        [b'[', b'!' | b'^', ..] => 2,
        [b'[', ..] => 1,
        _ => return None,
    };
    at += usize::from(glob.get(at) == Some(&b']'));
    loop {
        match glob.get(at..)? {
            [b']', ..] => return Some(at + 1),
            // `[:alpha:]`
            [b'[', kind @ (b':' | b'.' | b'='), more @ ..] => {
                at += 4 + find(more, &[*kind, b']'])?;
            }
            [_, ..] => at += 1,
            [] => return None,
        }
    }
}

// `text` with `?` for each bracket that holds a `[:alpha:]` or starts with `]`,
// which the patterns of the deny list do not read.
fn without_classes(text: &[u8]) -> Option<Vec<u8>> {
    let starts = ["[[:", "[[.", "[[=", "[![", "[^[", "[]", "[!]"];
    if !starts
        .iter()
        .any(|start| find(text, start.as_bytes()).is_some())
    {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let end = text[at..].iter().position(|b| b" \t\n/".contains(b));
        let part = &text[at..end.map_or(text.len(), |end| at + end)];
        let len = bracket(part);
        out.push(len.map_or(text[at], |_| b'?'));
        at += len.unwrap_or(1);
    }
    Some(out)
}

// Whether a glob and an entry of the deny list, with its `*`, can stand for
// the same name.
pub(super) fn meets(word: &[u8], name: &[u8]) -> bool {
    // Any bracket stands for one character here, and one whose end the shells
    // read differently, with what follows, for any.
    let mut one = Vec::with_capacity(word.len());
    let mut rest = word;
    while let [first, more @ ..] = rest {
        let end = rest.iter().position(|b| *b == b'/').unwrap_or(rest.len());
        let (part, below) = rest.split_at(end);
        (rest, _) = match bracket(part) {
            Some(len) => (&rest[len..], one.push(b'?')),
            None if *first == b'[' && part.contains(&b']') => (below, one.push(b'*')),
            None => (more, one.push(*first)),
        };
    }
    // ok[j]: the word from its byte i on meets the name from its byte j on.
    let mut ok = vec![false; name.len() + 1];
    for i in (0..=one.len()).rev() {
        let below = ok.clone();
        let w = one.get(i).copied();
        for j in (0..=name.len()).rev() {
            let n = name.get(j).copied();
            let in_part = |b: Option<u8>| b.is_some_and(|b| b != b'/');
            ok[j] = match (w, n) {
                (None, None) => true,
                (Some(b'*'), _) => below[j] || in_part(n) && ok[j + 1],
                (_, Some(b'*')) => ok[j + 1] || in_part(w) && below[j],
                (Some(b'?'), _) => in_part(n) && below[j + 1],
                (Some(w), Some(n)) => w == n && below[j + 1],
                _ => false,
            };
        }
    }
    ok[0]
}

// Whether `glob`, a path below `dir`, stands for a protected file that is there.
fn opens(dir: &Path, glob: &[u8]) -> bool {
    dirs::walk(dir, glob, &mut |path, _| {
        allow::matches_deny(path.as_os_str().as_bytes())
    })
}

fn first_command(nodes: &[Node]) -> Option<&Command> {
    nodes.iter().find_map(|node| match &node.kind {
        Kind::Command(command) => Some(command),
        Kind::Compound(_, inner) => first_command(inner),
        _ => None,
    })
}

// Whether a word names a directory of this name, wherever it is.
fn ends_with_dir(word: &[u8], dir: &[u8]) -> bool {
    let word = word.strip_suffix(b"/").unwrap_or(word);
    let depth = dir.iter().filter(|b| **b == b'/').count();
    let start = word.iter().enumerate().rev();
    let start = start.filter(|(_, b)| **b == b'/').nth(depth);
    let end = &word[start.map_or(0, |(at, _)| at + 1)..];
    end.iter().any(u8::is_ascii_alphanumeric) && meets(end, dir)
}

// The bytes of a value, with another byte for each glob character that is none.
fn live(value: &Value) -> Vec<u8> {
    let byte = |(at, b): (usize, &u8)| match b {
        b'*' | b'?' | b'[' | b']' if !value.globs.contains(&at) => b'_',
        b => *b,
    };
    value.bytes.iter().enumerate().map(byte).collect()
}

pub(super) fn opens_files(language: &str, word: &Word) -> bool {
    facts::literal(word).is_none_or(|text| roles::can_open(language, &text[word.from..]))
}

// A word without its quoting, its expansions as written.
fn shown(pieces: &[Piece], text: &[u8]) -> Vec<u8> {
    pieces
        .iter()
        .filter(|p| p.part != Part::Mark)
        .flat_map(|p| match p.part {
            Part::Code(_) => b"$()",
            _ => &text[p.span.clone()],
        })
        .copied()
        .collect()
}

// `!name` for rg, `:!name` and its other forms for git, and the options of
// grep and ag in one word with their value.
fn leaves_out(word: &Word, command: &Command) -> bool {
    let is_git = command.trusted && command.name == Fact::Known(b"git".to_vec());
    let (from, marks): (usize, &[&[u8]]) = match word.role {
        Role::Filter => (word.from, &[b"!", b":!", b":^", b":(exclude"]),
        // git ls-files
        Role::Look => (0, &[b":!", b":^", b":(exclude"]),
        // An option only the shell knows hides the place of the word, but no
        // place in a git command makes this the name of the file it leaves out.
        Role::Unknown if is_git => (0, &[b":!", b":^", b":(exclude"]),
        Role::Pattern if word.from > 0 => (0, &[b"--exclude", b"--ignore"]),
        _ => return false,
    };
    facts::literal(word).is_some_and(|value| marks.iter().any(|m| value[from..].starts_with(m)))
}

fn reads_text(name: &[u8]) -> bool {
    facts::is_inert(name)
        || matches!(
            name,
            b"sort" | b"uniq" | b"stat" | b"sed" | b"awk" | b"tee" | b"nl"
        )
}

#[cfg(test)]
mod tests;
