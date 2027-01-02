//! Whether a command may open a protected file. A protected name blocks where
//! it is a file, and passes where it is text: as a pattern, a message, printed
//! text and the like, wherever the command stands. Text that can still become
//! a file operand (`echo NAME | xargs cat`), and a name whose role is not
//! known, block.

mod dirs;
mod files;
mod guess;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::rc::Rc;

use cmdfacts::glob::meets;
use cmdfacts::output::{self, Runs};
use cmdfacts::text::{basename, find, is_name_byte, is_one_of, name_len};
use cmdfacts::{
    Body, Command, Cwd, Fact, Item, Kind, Made, Node, Part, Piece, Quote, Role, Script, Shape,
    Value, Word, assigns, braces, can_open, clean, enters, is_inert, is_listed, literal, names_in,
    quote, visit, walk, words_of,
};
use indexmap::IndexSet;

use self::dirs::Dirs;
use self::files::{Copied, Files, Rest, Source, may_open, names_git, written_in_place};
use crate::folders::git_is_led;
use crate::lists::{is_exempt, normalize};
use crate::names::{Names, unquoted};
use crate::reading::Reading;
use crate::rules::code_place::{Place, Places};
use crate::rules::code_text::{Codes, Language, names_interpreter};
use crate::rules::env_reads::{
    hides_all, variables, with_plain_names, without_reads, without_texts,
};
use crate::rules::known_program::Line;
use crate::rules::program_text::{without_calls, without_env_calls};
use crate::rules::shell_text::{Scripts, is_shell, runs_words};
use crate::world::{self, World};

/// A protected name that blocks the command.
#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    /// The text that holds it.
    pub text: Vec<u8>,
    pub advice: Option<Advice>,
    /// It stands in text this reader could not follow.
    pub unread: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Advice {
    /// `cp` onto the name without `-n`.
    CopyNew,
    /// A redirection onto the name.
    WriteTool,
    /// A pattern that takes in more than the command means.
    Glob,
}

/// The first protected name for which a command blocks.
pub fn check(reading: &Reading<'_>) -> Option<Hit> {
    judge(reading, Names::new(reading.lists))
}

pub(crate) fn judge<'a>(reading: &'a Reading<'_>, names: Names<'a>) -> Option<Hit> {
    let (text, tree, world) = (reading.text, &reading.script, reading.world);
    let outside = outside(reading);
    let mut uses = Uses::default();
    uses.nodes(&tree.nodes, text);
    let mut judge = Judge {
        world,
        names,
        interpreter: names_interpreter(&outside),
        codes: reading.codes(),
        places: Places::of(reading),
        outside,
        bodies: HashMap::new(),
        hit: None,
        held: Vec::new(),
        scripts: Vec::new(),
        run: HashSet::new(),
        passed_on: Vec::new(),
        opened: HashSet::new(),
        any_opened: uses.reads_variables,
        dirs: Dirs::new(world, std::mem::take(&mut uses.steps)),
        parts: HashSet::new(),
        glob: None,
        names_any: None,
        uses,
        whole: (tree, text),
        code_in_body: OnceCell::new(),
        line: OnceCell::new(),
        files: OnceCell::new(),
        lower: OnceCell::new(),
        piped: RefCell::default(),
        at: 0,
        printed: Out::Loose,
        unread: false,
    };
    let out = if judge.uses.output_moves {
        Out::Loose
    } else {
        Out::Text
    };
    judge.nodes(&tree.nodes, text, &out, &Out::Loose);
    judge.answer()
}

/// Where bash and zsh put the parts of a word that a pattern matched.
const MATCHED: [&[u8]; 3] = [b"BASH_REMATCH", b"match", b"MATCH"];

const TEMPORARY: [&[u8]; 4] = [
    b"/tmp/",
    b"/private/tmp/",
    b"/var/folders/",
    b"/private/var/folders/",
];

// The text of the commands, without that of the here-documents no shell runs.
fn outside(reading: &Reading<'_>) -> Vec<u8> {
    let mut outside = Vec::new();
    without_bodies(&reading.script.nodes, reading.text, &mut outside);
    outside
}

fn without_bodies(nodes: &[Node], text: &[u8], out: &mut Vec<u8>) {
    for node in nodes {
        match &node.kind {
            Kind::Body(body) => {
                let code = body.text.pieces.iter().filter_map(|p| match &p.part {
                    Part::Code(script) => Some(script),
                    _ => None,
                });
                for script in body.script.iter().chain(code) {
                    let text = script.text.as_deref().unwrap_or(text);
                    without_bodies(&script.nodes, text, out);
                }
            }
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
    /// To a shell, or to where a command starts, so that one word runs too.
    Shell,
}

impl Out {
    // Where text goes that goes to a shell too if `other` is one.
    fn or_shell(self, other: Out) -> Out {
        match other {
            Out::Shell => other,
            _ => self,
        }
    }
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
    /// The same in a function.
    fed_function: bool,
    /// The variables that `read` fills, and those that run: `eval "$x"`.
    read: HashSet<Vec<u8>>,
    run: HashSet<Vec<u8>>,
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
    /// The files that a shell runs, and those that a program prints.
    scripts: HashSet<Vec<u8>>,
    shown: HashSet<Vec<u8>>,
}

impl Uses {
    fn nodes(&mut self, nodes: &[Node], text: &[u8]) {
        for node in nodes {
            match &node.kind {
                Kind::Command(command) => {
                    self.command(command, text);
                    self.nodes(&command.nodes, text);
                }
                Kind::Compound(Shape::Function, inner) => {
                    self.runs = true;
                    let before = std::mem::take(&mut self.fed_shell);
                    self.nodes(inner, text);
                    self.fed_function |= self.fed_shell;
                    self.fed_shell |= before;
                }
                Kind::Compound(_, inner) => self.nodes(inner, text),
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

    // Whether a shell or a variable among the commands runs what they read.
    fn runs_input(&self) -> bool {
        self.fed_shell || !self.read.is_disjoint(&self.run)
    }

    fn command(&mut self, command: &Command, text: &[u8]) {
        self.runs |= may_run(command, text);
        let is_eval = command.name == Fact::Known(b"eval".to_vec());
        for word in words_of(command).filter(|w| literal(w).is_none() && !assigns(w, text)) {
            if is_eval || matches!(word.role, Role::Name | Role::Program("sh")) {
                let raw = word.pieces.iter().map(|p| &text[p.span.clone()]);
                let names = raw.filter_map(|raw| raw.strip_prefix(b"$"));
                let names = names.map(|raw| raw.strip_prefix(b"{").unwrap_or(raw));
                self.run
                    .extend(names.map(|raw| raw[..name_len(raw)].to_vec()));
            }
        }
        if command.name == Fact::Known(b"read".to_vec()) {
            if let Out::Vars(names) = variables_of(command) {
                self.read.extend(names.iter().cloned());
            }
        }
        let redirects = || {
            let redirect = |n: &Node| matches!(n.kind, Kind::Redirect(_));
            command.nodes.iter().any(redirect)
        };
        self.by_xargs += usize::from(command.has_wrapper("xargs"));
        // Also `docker exec x sh -c ...`.
        self.runs_text |= words_of(command)
            .filter_map(literal)
            .any(|word| is_shell(basename(word)));
        let Fact::Known(name) = &command.name else {
            self.reads_variables = true;
            self.unnamed = true;
            self.runs_text = true;
            return;
        };
        self.runs_text |= !command.trusted || runs_files(name) || runs_words(name);
        let reads = words_of(command).filter(|w| w.role == Role::Read);
        let reads = reads.map(|w| file_name(w, text));
        if is_shell(name) || matches!(name.as_slice(), b"source" | b".") {
            self.scripts.extend(reads);
        } else {
            self.shown.extend(reads);
        }
        // Also `docker exec -i x sh < FILE`.
        let mut said = words_of(command).filter_map(literal);
        if said.any(|word| is_shell(basename(word)) || matches!(word, b"source" | b".")) {
            let from = command.nodes.iter().filter_map(|n| match &n.kind {
                Kind::Redirect(r) if &text[r.op.clone()] == b"<" => Some(&r.target),
                _ => None,
            });
            self.scripts.extend(from.map(|w| file_name(w, text)));
        }
        // `./x`
        let paths = words_of(command).filter(|w| w.role == Role::Name && !assigns(w, text));
        let paths = paths.filter(|w| text[w.span.clone()].contains(&b'/'));
        self.scripts.extend(paths.map(|w| file_name(w, text)));
        // Where a name may run something else, these have no roles.
        let moves = matches!(name.as_slice(), b"cd" | b"pushd" | b"popd")
            || !command.trusted && enters(words_of(command));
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
        for word in
            words_of(command).filter(|w| name.is_empty() && command.trusted && assigns(w, text))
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
            w.role == Role::Read && literal(w).map_or(quoted, |v| v != b"-")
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
        self.output_moves |= (name == b"exec" || command.has_wrapper("exec")) && redirects();
        self.reads_variables |= match name.as_slice() {
            b"trap" | b"alias" | b"source" | b"." | b"eval" => !scripts,
            b"set" | b"setopt" | b"shopt" => words_of(command).any(exports_all),
            // `sh -a`
            name => {
                is_shell(name)
                    && words_of(command)
                        .any(|w| w.role == Role::Option && literal(w).is_some() && exports_all(w))
            }
        };
        self.fed_shell |= matches!(name.as_slice(), b"sh" | b"bash" | b"dash" | b"zsh" | b"ksh")
            && !scripts
            && !redirects()
            && !words_of(command).any(|w| w.role == Role::Read);
        self.unnamed |= words_of(command).any(|w| {
            matches!(w.role, Role::Read | Role::Folder | Role::Chdir) && literal(w).is_none()
        });
    }
}

// `set -a`, `set -o allexport` and the spellings zsh takes.
fn exports_all(word: &Word) -> bool {
    match literal(word) {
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
    let known = |w: &&Word| w.role == Role::Name && !assigns(w, text);
    let subcommand = words_of(command).filter(known).nth(1).is_some();
    let listed = is_listed(name) && !words_of(command).any(|w| w.role == Role::Unknown);
    !(command.trusted
        && !command.has_wrapper("xargs")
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
    is_inert(name)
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
                | b"mktemp"
        )
}

struct Judge<'a> {
    world: &'a World<'a>,
    names: Names<'a>,
    // The command without its here-documents, and whether it names a program
    // that could run a written file.
    outside: Vec<u8>,
    interpreter: bool,
    codes: Rc<Codes>,
    places: Places,
    uses: Uses,
    // Where the text of each here-document goes.
    bodies: HashMap<usize, Out>,
    hit: Option<Hit>,
    // Names that went into variables, and block if one of those is opened.
    held: Vec<(Variables, Hit)>,
    // Those that block only if a shell runs the value, and what it runs.
    scripts: Vec<(Variables, Hit)>,
    run: HashSet<Vec<u8>>,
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
    whole: (&'a Script, &'a [u8]),
    code_in_body: OnceCell<bool>,
    line: OnceCell<Line>,
    files: OnceCell<Files>,
    lower: OnceCell<(Vec<u8>, Vec<u8>)>,
    // Where what comes through each `|` goes, or None for where the last
    // command prints to, and whether a command on the way keeps it too.
    piped: RefCell<HashMap<*const Node, (bool, Option<Out>)>>,
    // Where the part of the whole command starts that is read now.
    at: usize,
    // Where the command that is read now prints to, but for its own files.
    printed: Out,
    // Whether the text that is read now is no name of a file for sure.
    unread: bool,
}

impl Judge<'_> {
    fn answer(mut self) -> Option<Hit> {
        if self.hit.is_none() && self.names.are_protected() {
            self.hit = self.named_in_parts();
        }
        if let Some(text) = self.glob.take() {
            self.found(&Out::Loose, text, Some(Advice::Glob));
        }
        // The shell runs what stands in the prompt of `set -x`, and a program
        // sees the variables that were exported before.
        let is_set = |name: &[u8]| self.world.is_set(name);
        let used = |opened: &HashSet<Vec<u8>>, names: &[Vec<u8>]| {
            let mut names = names.iter();
            names.any(|name| opened.contains(name) || name == b"PS4" || is_set(name))
        };
        for opened in [&mut self.opened, &mut self.run] {
            loop {
                let known = opened.len();
                for (from, to) in &self.passed_on {
                    if used(opened, to) {
                        opened.insert(from.clone());
                    }
                }
                if opened.len() == known {
                    break;
                }
            }
        }
        let opened = |names: &[Vec<u8>]| self.any_opened || used(&self.opened, names);
        let held = self.held.iter().find(|(names, _)| opened(names));
        let run = |names: &[Vec<u8>]| names.iter().any(|name| self.run.contains(name));
        let held = held.or_else(|| self.scripts.iter().find(|(names, _)| run(names)));
        self.hit.or_else(|| held.map(|(_, hit)| hit.clone()))
    }

    // The directory and the file of one entry, each in a word of its own.
    fn named_in_parts(&self) -> Option<Hit> {
        let entries = self.names.lists.names().map(str::as_bytes);
        let mut split = entries
            .filter(|entry| !entry.starts_with(b"/"))
            .flat_map(|entry| {
                let slash = |at: &usize| entry[*at] == b'/';
                let places = (0..entry.len()).filter(slash);
                places.map(|at| (&entry[..at], &entry[at + 1..]))
            });
        let both = |(dir, name): &(&[u8], &[u8])| {
            let mut parts = self.parts.iter();
            parts.any(|(word, below)| *below && meets(word, name))
                && self.parts.iter().any(|(word, _)| ends_with_dir(word, dir))
        };
        split.find(both).map(|(dir, name)| Hit {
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
            unread: self.unread,
        };
        match out {
            Out::Text => {}
            Out::Vars(names) => self.held.push((names.clone(), hit)),
            Out::Loose | Out::Shell => {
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
            if std::ptr::eq(nodes, &self.whole.0.nodes[..]) {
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
        let mut readings = vec![raw.to_vec(), quote::dequote(&line)];
        // This one puts a byte that ends a name in place of a backslash.
        if find(&line, b"$'").is_some() {
            readings.push(quote::decode_ansi(&line));
        }
        self.dirs.now = Rc::new(Cwd {
            unsure: true,
            ..Cwd::default()
        });
        self.part(raw);
        if let Some(text) = readings.into_iter().find(|text| self.names.held(text)) {
            self.hit.get_or_insert(Hit {
                text,
                advice: None,
                unread: true,
            });
        }
    }

    // Where a command with these nodes prints to, with what follows it. `tee a |`
    // and, in zsh, `> a |` serve both the file and the pipe.
    fn flows(&self, out: &Out, own: &[Node], after: &[Node], text: &[u8]) -> Out {
        let end = self.pipes(out, after, text);
        if self.writes_apart(own, text) {
            end
        } else {
            self.into(own, text).or_shell(end)
        }
    }

    // The same without the files it writes itself.
    fn pipes(&self, out: &Out, after: &[Node], text: &[u8]) -> Out {
        // Every command of a long pipeline asks for what follows it, so what
        // follows a `|` is read once.
        let mut bars = Vec::new();
        let mut end = None;
        // How many of them stand before the last command that keeps the text and
        // passes it on.
        let mut kept = 0;
        for node in after {
            match &node.kind {
                Kind::Operator => match &text[node.span.clone()] {
                    b"|" | b"|&" => {
                        let bar = std::ptr::from_ref(node);
                        if let Some((is_kept, known)) = self.piped.borrow().get(&bar) {
                            end = known.clone();
                            if *is_kept {
                                kept = bars.len() + 1;
                            }
                            break;
                        }
                        bars.push(bar);
                    }
                    b"\n" if !bars.is_empty() => {}
                    _ => break,
                },
                Kind::Command(command) => {
                    end = match self.stdin_to(command, &Out::Text) {
                        Out::Text if self.writes_apart(&command.nodes, text) => continue,
                        Out::Text => match self.into(&command.nodes, text) {
                            Out::Loose => {
                                kept = bars.len();
                                continue;
                            }
                            other => Some(other),
                        },
                        other => Some(other),
                    };
                    break;
                }
                Kind::Compound(Shape::Loop, inner) => {
                    end = Some(self.read_by_loop(inner, text));
                    break;
                }
                Kind::Compound(_, inner) => {
                    end = match self.into(inner, text) {
                        Out::Loose => {
                            kept = bars.len();
                            continue;
                        }
                        other => Some(other),
                    };
                    break;
                }
                Kind::Unread(_) => {
                    end = Some(Out::Loose);
                    break;
                }
                _ => {}
            }
        }
        let ends = bars.into_iter().enumerate();
        let ends = ends.map(|(at, bar)| (bar, (at < kept, end.clone())));
        self.piped.borrow_mut().extend(ends);
        let end = end.unwrap_or_else(|| out.clone());
        if kept > 0 {
            Out::Loose.or_shell(end)
        } else {
            end
        }
    }

    // Where text goes that these nodes take: to a shell among them, as in
    // `| (sh)` and `tee >(sh)`, to a file that a shell runs, or anywhere.
    fn into(&self, nodes: &[Node], text: &[u8]) -> Out {
        let mut uses = Uses::default();
        uses.nodes(nodes, text);
        let is_script = |word: &Word| {
            let name = file_name(word, text);
            let mut ends = ".sh .bash .zsh .ksh".split(' ');
            ends.any(|end| name.ends_with(end.as_bytes()))
                || self.uses.scripts.contains(&name)
                || self.uses.fed_shell && self.uses.shown.contains(&name)
        };
        if uses.runs_input() || written(nodes, text).any(is_script) {
            Out::Shell
        } else {
            Out::Loose
        }
    }

    // Where the standard input of a command goes when it prints to `out`.
    fn stdin_to(&self, command: &Command, out: &Out) -> Out {
        let Fact::Known(name) = &command.name else {
            return Out::Shell;
        };
        if name == b"read" && command.wrappers.is_empty() {
            return variables_of(command);
        }
        let is_stdin = |w: &Word| literal(w).is_some_and(|v| v.get(w.from..) == Some(b"-"));
        let reads = match name.as_slice() {
            b"gh" | b"git" => words_of(command).any(|w| w.role == Role::Read && is_stdin(w)),
            name => reads_text(name),
        };
        let only_text = |w: &Word| match w.role {
            Role::Program(language) => !opens_files(language, w),
            Role::Unknown | Role::List => false,
            Role::Option => literal(w).is_some(),
            _ => true,
        };
        if reads
            && command.trusted
            && !command.has_wrapper("xargs")
            && words_of(command).all(only_text)
        {
            out.clone()
        } else if runs_words(name)
            || !command.trusted && self.uses.fed_function
            || matches!(name.as_slice(), b"." | b"source" | b"{}")
            // Also `docker exec -i x sh`.
            || words_of(command)
                .filter(|w| matches!(w.role, Role::Name | Role::Unknown))
                .any(|w| literal(w).is_some_and(|w| is_shell(basename(w))))
        {
            Out::Shell
        } else {
            Out::Loose
        }
    }

    // `while read a b; do ...`: into a and b, unless the body could take the
    // rest of the input for something else.
    fn read_by_loop(&self, inner: &[Node], text: &[u8]) -> Out {
        let mut uses = Uses::default();
        uses.nodes(inner, text);
        if uses.runs_input() {
            return Out::Shell;
        }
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
            let mut files = Files::of(&self.whole.0.nodes, self.whole.1);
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
        let mut written = written(nodes, text)
            .filter(|w| literal(w) != Some(b"/dev/null"))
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
                    && files.is_in_environment(name, &|name| self.world.is_set(name))
        };
        // A hook that was there before may run it, as it may any script. What git
        // itself prints is no script of its own hooks.
        let hooks = if by_git {
            files.after(self.at).programs
        } else {
            rest.programs
        };
        let is_script = |name: &[u8]| !fed && hooks && !is_text_name(name);
        // An operand can be more than one word, and only the last has this name.
        let known = files::known_text(word, text).filter(|_| word.role != Role::Write);
        let Some(path) = literal(word).or(known.as_deref()) else {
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
                && find(&text[word.span.clone()].to_ascii_lowercase(), &lower).is_some()
                && count(all, &lower) == 1
                && !self.files().is_named_beside(word, &lower)
        };
        // A here-document can hold commands too.
        let named = !is_once(&self.lower().0);
        let comes_back = rest.names.has(Source::PROGRAM)
            || rest.names.has(Source::ANY)
            || rest.names.has(Source::NAMED) && named;
        let moved_on = named && self.files().moves(&lower) && rest.programs;
        let may_run = self.uses.runs
            && (self.interpreter
                || !is_once(&self.lower().1)
                || !fed && (self.uses.unnamed || !is_text_name(name)));
        !comes_back
            && !moved_on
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
        self.any_opened |= !matches!(out, Out::Text) && output::prints_variables(command);
        if matches!(out, Out::Shell) {
            for line in output::printed(command) {
                if self.names.runs(&line) {
                    self.found(out, line, None);
                }
            }
            if matches!(&command.name, Fact::Known(name) if name == b"echo" || name == b"printf") {
                let words: Vec<&Word> = output::after_name(command).collect();
                self.names.is_script = true;
                if self.names.in_words(&words, text) {
                    self.found(out, b"echo".to_vec(), None);
                }
                self.names.is_script = false;
            }
        }
        // `sed -i 's/a/NAME/' LIST; xargs cat < LIST`
        for name in written_in_place(command) {
            let is_name = !name.iter().any(u8::is_ascii_whitespace) && self.names.held(name);
            if is_name && self.files().rest(self.at).names.has(Source::EDITED) {
                self.found(&Out::Loose, name.to_vec(), None);
            }
        }
        // An operand xargs adds can be `-e`, or a file of the list.
        let xargs = command.has_wrapper("xargs");
        let last = words_of(command).last();
        // What only the shell knows can be `-exec`.
        let finds = command.name == Fact::Known(b"find".to_vec());
        let whole = !finds || words_of(command).all(|w| matches!(w.value, Fact::Known(_)));
        let mut scripts = Scripts::default();
        for word in words_of(command) {
            let is_script = scripts.is_next(word, text) && word.role == Role::Unknown;
            if is_script && !self.names.are_protected() {
                self.text(word, text, &Out::Shell);
            }
            let kept = self.uses.last_word && last.is_some_and(|l| l.span == word.span);
            let out = if xargs || kept { &Out::Loose } else { out };
            if leaves_out(word, command) && whole {
                // No output holds a name that is left out.
                self.text(word, text, &Out::Text);
            } else if word.role == Role::Filter
                && is_git_grep(command)
                && is_glob(word)
                && !git_is_led(self.whole.1, self.world)
            {
                // `folders` adds the protected files that it stands for to those
                // the search leaves out.
                self.text(word, text, &Out::Text);
            } else if word.role == Role::Filter && finds && whole {
                // `find` prints the names it finds and opens no file.
                self.text(word, text, out);
            } else {
                let around = self.unread;
                self.unread = !matches!(
                    word.role,
                    Role::Read | Role::Write | Role::Folder | Role::Chdir | Role::List | Role::Name
                );
                self.operand(word, command, text, out, &input);
                self.unread = around;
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
            match literal(word) {
                Some([b'-', letters @ ..]) => {
                    exports |= letters.contains(&b'x');
                    points |= declares && letters.contains(&b'n');
                }
                Some(name) => names.push(name[..name_len(name)].to_vec()),
                None if assigns(word, text) => {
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
        let several = matches!(&word.value, Fact::Known(_)) && literal(word).is_none();
        // `git log` gives a message back.
        let kept = word.role == Role::Message && {
            let names = self.files().rest(self.at).names;
            names.has(Source::PROGRAM) || names.has(Source::ANY)
        };
        let alone = command.name == Fact::Known(Vec::new());
        // `deno eval CODE`, `node -pe CODE`, and `env node -e CODE` in a function
        let is_js =
            matches!(&command.name, Fact::Known(name) if is_one_of(name, "node nodejs deno bun"));
        let is_code = (is_js || self.places.get(word).is_alone)
            && self.codes.get(word).is_some_and(|code| code.is_run);
        // It may be a file.
        if matches!(word.role, Role::Unknown | Role::Option)
            && !is_code
            && self.names.are_protected()
        {
            // The program of `python3.12 -c`, a name that the tables do not have.
            let held = self.names_file(word);
            if let Some(held) = held.filter(|_| self.known_program(word, text).is_none()) {
                self.found(&Out::Loose, held, None);
            }
            self.look_for_glob(word);
        }
        if let Some(held) = self.names_file_in_folder(word, command) {
            self.found(&Out::Loose, held, None);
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
            // `sh <(...)`
            _ if matches!(input, Out::Shell) && text[word.span.start] == b'<' => {
                self.text(word, text, input);
            }
            _ if kept || !word.role.opens() && may_open(word) => self.text(word, text, &Out::Loose),
            Role::Message if self.uses.fed_shell => self.text(word, text, &Out::Loose),
            // `grep -l NAME > list`: the list does not hold the name.
            Role::Pattern
                if !matches!(out, Out::Text)
                    && matches!(self.printed, Out::Text)
                    && command.wrappers.is_empty()
                    && output::hides_pattern(command, text) =>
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
                self.text(word, text, &Out::Shell);
            }
            Role::Name if !alone && literal(word).is_none() => self.text(word, text, &Out::Shell),
            _ if !self.names.are_protected() && may_be_started(word, command) => {
                self.text(word, text, &Out::Shell);
            }
            // The scripts of perl are one program.
            Role::Program(language)
                if !several
                    && !words_of(command).any(|w| {
                        (language == "perl" || w.span == word.span)
                            && w.role == word.role
                            && opens_files(language, w)
                    }) =>
            {
                self.text(word, text, out);
            }
            Role::Unknown if self.is_only_given(word, command, text) => self.text(word, text, out),
            Role::Read => {
                let read = printed_into(word, text, input);
                // Of the rest, `sed -i` changes a file and `mv` removes one.
                let only_read = matches!(&command.name, Fact::Known(name)
                    if is_inert(name) || matches!(name.as_slice(), b"rg" | b"cp"));
                if only_read && (!self.names.are_protected() || self.is_committed(word, command)) {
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
                if !self.names.are_protected()
                    && (word.role == Role::Chdir
                        || matches!(&command.name, Fact::Known(name) if name == b"cd" || name == b"pushd")) =>
            {
                self.text(word, text, &Out::Loose)
            }
            Role::Folder | Role::Chdir | Role::List => self.path(word, text, None, &Out::Loose),
            Role::Name if alone && assigns(word, text) => {
                let raw = &text[word.span.clone()];
                let name = raw[..name_len(raw)].to_vec();
                self.text(word, text, &Out::Vars([name].into()));
            }
            Role::Value => {
                // `awk -v f=NAME` gives the name to the program.
                let given = words_of(command)
                    .any(|w| matches!(w.role, Role::Program(language) if opens_files(language, w)));
                self.text(word, text, if given { &Out::Loose } else { out });
            }
            _ => self.text(word, text, &Out::Loose),
        }
    }

    // Whether a word is an argument of a script here that runs none of them and
    // writes no file: `sh -c 'echo "$1"' x WORD`. It may print them.
    fn is_only_given(&self, word: &Word, command: &Command, text: &[u8]) -> bool {
        let runs_no_word = |script: &Script| {
            let mut uses = Uses::default();
            uses.script(Some(script), text);
            let mut writes = false;
            visit(script, text, &mut |item, text| {
                if let Item::Nodes(nodes) = item {
                    writes |= written(nodes, text).next().is_some();
                }
            });
            !uses.runs_text && uses.by_xargs == 0 && !writes
        };
        !self.names.are_protected()
            && literal(word).is_some()
            && matches!(&command.name, Fact::Known(name) if is_one_of(name, "sh bash dash zsh ksh ash"))
            && words_of(command)
                .take_while(|w| w.span != word.span)
                .find_map(|w| w.script.as_ref())
                .is_some_and(runs_no_word)
    }

    // Whether the last commit already shows what the command would.
    fn is_committed(&mut self, word: &Word, command: &Command) -> bool {
        const READERS: [&[u8]; 14] = [
            b"cat", b"head", b"tail", b"wc", b"cut", b"nl", b"tac", b"sort", b"file", b"grep",
            b"egrep", b"fgrep", b"rg", b"jq",
        ];
        let (Some(value), Fact::Known(name)) = (literal(word), &command.name) else {
            return false;
        };
        // Only where the call starts or below: elsewhere is another repository.
        let below = command
            .cwd
            .one()
            .and_then(|now| now.strip_prefix(self.world.cwd));
        let file = match below {
            Some(b"") => value.to_vec(),
            Some([b'/', below @ ..]) if !value.starts_with(b"/") => [below, b"/", value].concat(),
            _ => return false,
        };
        command.trusted
            && word.from == 0
            && READERS.contains(&&name[..])
            // No command before this one may have changed the file.
            && command.cwd.made == Made::Nothing
            && !self.code_in_body.get_or_init(|| has_code_in_body(self.whole.0, self.whole.1))
            && self.names.literal(value)
            && self.names.lists.is_committed(&file, self.world.folder(), self.world.path)
    }

    // Whether a program that is not in the table gets this one word, which holds
    // no protected name unless something expands its braces once more: a shell
    // that reads it as code, or a program known to expand them.
    fn is_taken_as_written(&mut self, word: &Word, command: &Command) -> bool {
        let (Some(value), Fact::Known(name)) = (literal(word), &command.name) else {
            return false;
        };
        command.trusted
            && !self.uses.runs_text
            // What it prints may be the words of another command.
            && self.uses.by_xargs == usize::from(command.has_wrapper("xargs"))
            && self.names.are_protected()
            && !is_listed(name)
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
        if new_only && self.names.are_protected() && matches!(word.value, Fact::Known(_)) {
            return self.inside(word, text, &Out::Loose);
        }
        let advice = (name == b"cp").then_some(Advice::CopyNew);
        self.path(word, text, advice, &Out::Loose);
    }

    // Whether no file has this name yet.
    fn is_new(&self, word: &Word, cwd: Option<&[u8]>) -> bool {
        let (Some(name), Some(cwd)) = (literal(word), cwd) else {
            return false;
        };
        let path = normalize(&name[word.from..], self.world.home);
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
                if let (Out::Shell, Some(line)) = (input, literal(word)) {
                    if self.names.runs(line) {
                        self.found(input, line.to_vec(), None);
                    }
                }
                self.text(word, text, input);
            } else if !self.names.are_protected() && op == b"<" {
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
        let mut out = self.bodies.get(&body.id).cloned().unwrap_or(Out::Loose);
        // `#!/usr/bin/env python3`
        let raw = &text[body.text.span.clone()];
        let line = raw.split(|b| *b == b'\n').next().unwrap_or(raw);
        if matches!(out, Out::Shell) && line.starts_with(b"#!") && names_interpreter(line) {
            out = Out::Loose;
        }
        self.any_opened |= body.text.role == Role::Program("sh");
        let around = std::mem::replace(&mut self.unread, true);
        self.text(&body.text, text, &out);
        self.unread = around;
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
            self.names.is_script = matches!(out, Out::Shell);
            self.names.language = self.codes.get(word).map(|code| code.language);
            let held = self.holds_name(word, text);
            self.names.language = None;
            self.names.is_script = false;
            if let Some(held) = held {
                self.found(out, held, None);
            } else if let (Out::Vars(names), false) = (out, self.names.are_protected()) {
                self.names.is_script = true;
                if let Some(text) = self.holds_name(word, text) {
                    let hit = Hit {
                        text,
                        advice: None,
                        unread: self.unread,
                    };
                    self.scripts.push((names.clone(), hit));
                }
                self.names.is_script = false;
            }
        }
        self.inside(word, text, out);
    }

    // A word that names a file. `read` is where the output of a command that
    // stands for the file goes.
    fn path(&mut self, word: &Word, text: &[u8], advice: Option<Advice>, read: &Out) {
        if !self.names.are_protected() {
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
    // counts where the command also names one somewhere, or by the setting
    // where the command reads it.
    fn look_for_glob(&mut self, word: &Word) {
        let Fact::Known(values) = &word.value else {
            return;
        };
        let lists = self.names.lists;
        let counts = lists.also_unnamed && matches!(word.role, Role::Read | Role::List);
        for value in values.iter().filter(|v| !v.globs.is_empty()) {
            if self.glob.is_some() {
                return;
            }
            // Asked only where it matters: it takes longer than all the rest.
            let mut is_named = || {
                let held = || self.names.held(self.whole.1);
                *self.names_any.get_or_insert_with(held)
            };
            if !counts && !is_named() {
                return;
            }
            let path = normalize(&live(value)[word.from..], self.world.home);
            let opens = |glob: &[u8]| {
                walk(
                    &world::Files,
                    Path::new("/"),
                    glob,
                    &mut |path, is_whole| is_whole && lists.protects(path.as_os_str().as_bytes()),
                )
            };
            self.glob = if path.starts_with(b"/") {
                opens(&path).then_some(path)
            } else {
                self.dirs.glob(&path, is_named, opens)
            };
        }
    }

    // What only the whole path shows: a directory the command changed to, or
    // a template name that links to a protected file.
    fn names_file(&mut self, word: &Word) -> Option<Vec<u8>> {
        let (lists, world) = (self.names.lists, self.world);
        names_in(word).find_map(|name| {
            let path = normalize(name, world.home);
            let absolute = path.starts_with(b"/");
            let exempt = is_exempt(&path);
            if word.hidden && exempt
                || lists.protects(&path)
                || absolute && exempt && !lists.is_safe(&path, world.folder())
            {
                Some(path)
            } else if absolute {
                None
            } else {
                self.dirs.protected(&path, lists, world)
            }
        })
    }

    // The same for a name that is protected in some folder only, where another
    // word of the command names that folder.
    fn names_file_in_folder(&mut self, word: &Word, command: &Command) -> Option<Vec<u8>> {
        let is_git = command.name == Fact::Known(b"git".to_vec());
        let may_name = match word.role {
            Role::Unknown | Role::Option => true,
            Role::Filter => is_git,
            _ => false,
        };
        if !may_name || !self.names.are_protected() {
            return None;
        }
        let (lists, world) = (self.names.lists, self.world);
        names_in(word).find_map(|name| {
            // `HEAD:NAME` and `:(top)NAME`
            let mut parts = name.rsplit(|b| is_git && b":)".contains(b));
            let path = normalize(parts.next()?, world.home);
            if path.starts_with(b"/") || is_exempt(&path) || !lists.needs_folder(&path) {
                return None;
            }
            self.dirs.protected_in_named(&path, command, lists, world)
        })
    }

    fn is_exempt(&self, name: &[u8]) -> bool {
        // `:(glob)env.d.ts` of git
        let is_magic = |b: &u8| b.is_ascii_lowercase() || *b == b',';
        let name = match name.strip_prefix(b":(") {
            Some(rest) => {
                let len = rest.iter().take_while(|b| is_magic(b)).count();
                rest[len..].strip_prefix(b")").unwrap_or(name)
            }
            None => name,
        };
        let path = normalize(name, self.world.home);
        is_exempt(&path) && !self.names.lists.protects(&path)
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
            if self.names.in_words(&[word], text) {
                return Some(shown);
            }
            // More words than the facts keep, or than anyone counts.
            if word.pieces.iter().any(|p| p.part == Part::Brace) {
                let all = braces::expand(&text[word.span.clone()]).unwrap_or_default();
                if all.is_empty() || self.names.held(&all) {
                    return Some(shown);
                }
            }
            let globs = word.pieces.iter().any(|p| p.part == Part::Glob);
            let said = match self.names.are_protected() {
                true => without_env_calls(&shown),
                false => Cow::Borrowed(&shown[..]),
            };
            let decoded = quote::decode_ansi(&said);
            return (self.names.held(&said)
                || globs && self.names.globs(&said)
                || self.names.held(&decoded))
            .then_some(shown);
        };
        let said = self.codes.get(word).map(|code| code.language);
        let place = self.places.get(word);
        // Only the text of a here-document ends with a line.
        let is_word = !text[..word.span.end].ends_with(b"\n");
        let is_js = said == Some(Language::Js) && self.names.are_protected();
        values.iter().find_map(|value| {
            let held = if is_js && hides_all(&value.bytes) {
                true
            } else if value.globs.is_empty() {
                !self.is_exempt(&value.bytes[word.from..])
                    && self.names.held(&value.bytes)
                    && (!self.names.are_protected()
                        || variables(&value.bytes).any(|name| self.is_there(name))
                        || self.names_more(&value.bytes, said, is_word, place)
                            && self
                                .known_program(word, text)
                                .is_none_or(|left| self.names_more(&left, None, is_word, place)))
            } else {
                self.names.globs(&live(value))
            };
            held.then(|| value.bytes.clone())
        })
    }

    // Whether a text holds a name besides the variables that it reads and the
    // members that it calls.
    fn names_more(
        &mut self,
        text: &[u8],
        language: Option<Language>,
        is_word: bool,
        place: Place,
    ) -> bool {
        let left = match language {
            Some(Language::Js) => without_reads(text, is_word, place),
            Some(_) if is_word => without_texts(text, place),
            _ => None,
        };
        let left = left.map_or(Cow::Borrowed(text), Cow::Owned);
        let left = self.without_calls(&without_env_calls(&left));
        self.names.held(&left)
    }

    // Only for a command that is not in a text of another one.
    fn known_program(&self, word: &Word, text: &[u8]) -> Option<Vec<u8>> {
        let (script, whole) = self.whole;
        if !std::ptr::eq(text, whole) {
            return None;
        }
        let named = |word: &Word, code: &[u8]| {
            with_plain_names(code, &whole[word.span.clone()], self.places.get(word))
        };
        self.line
            .get_or_init(|| Line::of(script, whole, self.world, self.names.lists, named))
            .left(word, whole, named)
    }

    fn without_calls(&self, text: &[u8]) -> Vec<u8> {
        without_calls(text, |name| self.dirs.now.unsure || self.is_there(name))
    }

    fn is_there(&self, name: &[u8]) -> bool {
        let dirs = self.dirs.now.dirs.iter();
        let mut files =
            dirs.map(|dir| Path::new(OsStr::from_bytes(dir)).join(OsStr::from_bytes(name)));
        files.any(|file| file.symlink_metadata().is_ok())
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
                    let into =
                        sets_variable(raw).filter(|_| matches!(out, Out::Text | Out::Vars(_)));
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
            _ if any => self.any_opened = true,
            Out::Loose | Out::Shell => {
                self.opened.insert(name[..len].to_vec());
                if matches!(out, Out::Shell) {
                    self.run.insert(name[..len].to_vec());
                }
            }
            Out::Vars(to) => self.passed_on.push((name[..len].to_vec(), to.clone())),
        }
    }
}

// Whether a program that starts another one may start this word: `sudo $(a)`.
// Of a word that only the running shell knows, the table cannot tell it.
fn may_be_started(word: &Word, command: &Command) -> bool {
    const STARTERS: &str = "command builtin exec nohup setsid nice sudo doas env";
    // `command -v a` only looks for it.
    let ends = |w: &&Word| matches!(literal(w), None | Some(b"-v" | b"-V"));
    word.role == Role::Unknown
        && literal(word).is_none()
        && matches!(&command.name, Fact::Known(name) if is_one_of(name, STARTERS))
        && output::after_name(command)
            .find(ends)
            .is_some_and(|first| first.span == word.span)
}

// Where the output of a command in a word that names a file goes: into what
// the file is read for when the word is `<(...)`, and else into the name.
fn printed_into<'o>(word: &Word, text: &[u8], input: &'o Out) -> &'o Out {
    match &word.pieces[..] {
        [
            Piece {
                part: Part::Code(_),
                ..
            },
        ] if text[word.span.start] == b'<' => input,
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
    let mut words = words_of(command).skip_while(|w| literal(w) != Some(b"printf"));
    let name = match literal(words.nth(1)?)? {
        b"-v" => literal(words.next()?),
        word => Some(word.strip_prefix(b"-v")?),
    };
    Some(name.map_or(Out::Loose, |name| {
        Out::Vars([name[..name_len(name)].to_vec()].into())
    }))
}

// Where `read` puts its input.
fn variables_of(command: &Command) -> Out {
    let mut names = Vec::new();
    let mut words = words_of(command).skip_while(|w| literal(w) != Some(b"read"));
    words.next();
    while let Some(word) = words.next() {
        match literal(word) {
            // `-af` puts an array into f, and some shells know other letters.
            Some([b'-', letters @ .., _]) if letters.iter().any(|b| b"aA".contains(b)) => {
                return Out::Loose;
            }
            // The value of `-d` and the like is the next word, but in zsh some
            // of these take none and a name follows.
            Some([b'-', .., b'd' | b'n' | b'N' | b'p' | b't' | b'u' | b'i']) => {
                names.extend(words.next().and_then(literal).map(<[u8]>::to_vec));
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

// Whether a here-document or a search gives the text.
fn is_fed(nodes: &[Node], text: &[u8]) -> bool {
    nodes.iter().any(|n| match &n.kind {
        Kind::Redirect(r) => matches!(&text[r.op.clone()], b"<<" | b"<<-"),
        Kind::Word(word) => word.role == Role::Pattern,
        _ => false,
    })
}

// Whether a program that is not told of a file of this name takes it for text.
pub(super) fn is_text_name(name: &[u8]) -> bool {
    let mut ends = "ignore .md .txt .log .rst .csv .out .patch .diff".split(' ');
    name != b"CMakeLists.txt" && ends.any(|end| name.ends_with(end.as_bytes()))
}

// Whether something runs the file of this path without being told its name.
fn runs_alone(path: &[u8], rest: Rest) -> bool {
    match output::run_by_itself(path) {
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
        match literal(word) {
            Some(b"--no-clobber") => new = true,
            Some([b'-', b'-', ..]) | None => return false,
            // With another of these the last one counts, or not, by system.
            Some(letters) if letters.iter().any(|b| b"fi".contains(b)) => return false,
            Some(letters) => new |= letters.contains(&b'n'),
        }
    }
    new
}

// The last part of the path in a word, as it is written.
pub(super) fn file_name(word: &Word, text: &[u8]) -> Vec<u8> {
    let raw = unquoted(&text[word.span.clone()]);
    basename(literal(word).unwrap_or(&raw)).to_vec()
}

// The words that name what these nodes write.
pub(super) fn written<'n>(nodes: &'n [Node], text: &'n [u8]) -> impl Iterator<Item = &'n Word> {
    nodes.iter().filter_map(|n| match &n.kind {
        Kind::Word(w) if w.role == Role::Write => Some(w),
        Kind::Redirect(r) => {
            let op = &text[r.op.clone()];
            (op.contains(&b'>') && op != b">&").then_some(&r.target)
        }
        _ => None,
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
    literal(word).is_none_or(|text| can_open(language, &text[word.from..]))
}

// A word without its quoting, its expansions as written.
fn shown(pieces: &[Piece], text: &[u8]) -> Vec<u8> {
    let mut shown = Vec::new();
    for piece in pieces {
        let raw = &text[piece.span.clone()];
        match piece.part {
            Part::Mark => {}
            Part::Code(_) => shown.extend(b"$()"),
            Part::Text if piece.quote == Quote::Ansi => {
                shown.extend(quote::ansi(raw).unwrap_or_else(|| raw.to_vec()));
            }
            _ => shown.extend(raw),
        }
    }
    shown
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
    // What the shell finds for `!*.env` starts with the mark as well.
    let is_marked = |value: &Value| {
        let rest = value.bytes.get(from..).unwrap_or_default();
        marks.iter().any(|m| rest.starts_with(m))
    };
    matches!(&word.value, Fact::Known(values) if values.iter().all(is_marked))
}

// Whether a here-document has a command in its text. The tree keeps it after the
// line, but it runs with the command that reads the text.
fn has_code_in_body(script: &Script, text: &[u8]) -> bool {
    fn has_code(pieces: &[Piece]) -> bool {
        pieces.iter().any(|piece| match &piece.part {
            Part::Code(_) => true,
            Part::Param(_, inner) | Part::Arithmetic(inner) => has_code(inner),
            _ => false,
        })
    }
    let mut found = false;
    visit(script, text, &mut |item, _| {
        if let Item::Nodes(nodes) = item {
            found |= nodes
                .iter()
                .any(|node| matches!(&node.kind, Kind::Body(body) if has_code(&body.text.pieces)));
        }
    });
    found
}

fn is_git_grep(command: &Command) -> bool {
    let is_grep = |word: &Word| word.role == Role::Name && literal(word) == Some(b"grep");
    command.trusted
        && command.name == Fact::Known(b"git".to_vec())
        && words_of(command).any(is_grep)
}

// Whether git or the shell takes every value of a word for a pattern.
fn is_glob(word: &Word) -> bool {
    matches!(&word.value, Fact::Known(values)
        if values.iter().all(|v| v.bytes.iter().any(|b| b"*?[".contains(b))))
}

fn reads_text(name: &[u8]) -> bool {
    is_inert(name)
        || matches!(
            name,
            b"sort" | b"uniq" | b"stat" | b"sed" | b"awk" | b"tee" | b"nl"
        )
}
