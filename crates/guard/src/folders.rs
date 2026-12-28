//! Searches that read a whole folder. The names of the protected files that are
//! there go into the command as exclusions, at its end, where they win over
//! what the caller wrote. Where their place is not sure, such a search blocks
//! if its folder holds a protected file.

mod find;
#[cfg(test)]
mod tests;
pub mod tool;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use cmdfacts::glob::{fits, meets};
use cmdfacts::roles::{self, assign};
use cmdfacts::text::{basename, holds, is_one_of};
use cmdfacts::{
    Command, Fact, Kind, Node, Part, Piece, Role, Script, Value, Word, literal, takes_next,
    words_of,
};

use crate::held::{self, Below, Disk, Held, Walk};
use crate::lists::Lists;
use crate::reading::Reading;
use crate::repository;
use crate::world::{Files, World};

/// More names than this, and the whole list is shorter.
const MOST_NAMES: usize = 60;
/// The same for the Grep tool, whose list costs no command line.
const MOST_TOOL_NAMES: usize = 200;
/// Git is not asked about more files than this.
const MOST_FILES: usize = 200;

/// What becomes of a command with searches in it.
#[derive(Debug, PartialEq)]
pub enum Plan {
    Unchanged,
    Rewritten(Rewritten),
    /// It would read a protected file: this one, where one was found.
    Blocked(Option<String>),
}

#[derive(Debug, PartialEq)]
pub struct Rewritten {
    pub text: Vec<u8>,
    /// What went into the text, in order.
    pub added: Vec<String>,
    /// The names that are left out. None for the whole list.
    pub names: Option<BTreeSet<String>>,
}

pub fn plan(reading: &Reading<'_>) -> Plan {
    let text = reading.text;
    let lists_files = |program: &&[u8]| holds(text, program);
    let listers = [&b"find"[..], b"ls-files", b"--files", b"ls -"];
    let also_readers = reading.lists.also_unnamed && listers.iter().any(lists_files);
    let mut searches = Searches {
        world: reading.world,
        also_readers,
        found: Vec::new(),
        remote: HashSet::new(),
    };
    searches.nodes(&reading.script.nodes, text, true);
    let mut answers = Answers {
        lists: reading.lists,
        world: reading.world,
        disk: Disk::new(reading.lists),
        known: HashMap::new(),
    };
    let mut edits: Vec<(usize, Vec<String>)> = Vec::new();
    let mut names = Some(BTreeSet::new());
    for search in searches.found {
        let mut held = BTreeSet::new();
        let mut whole = search.folders.open;
        let known = &search.folders.known;
        // One that only the running shell knows may be the one it starts in.
        let start = [reading.world.folder().to_path_buf()];
        let start = &start[..usize::from(whole || known.is_empty())];
        for folder in known.iter().chain(start) {
            let mut below = answers.disk.below(folder, search.walk, held::NEAR);
            if let (Below::Unsure(some), None) = (&below, &search.place) {
                // One is enough to block, and only the end tells that none is there.
                held.extend(answers.names(some, folder, &search));
                if held.is_empty() {
                    below = answers.disk.below(folder, search.walk, held::FAR);
                }
            }
            match below {
                Below::Every => return Plan::Blocked(None),
                Below::These(more) => held.extend(answers.names(&more, folder, &search)),
                Below::Unsure(_) => whole = true,
            }
        }
        let Some(place) = search.place else {
            if held.is_empty() && (search.folders.open || !whole) {
                continue;
            }
            return Plan::Blocked(held.pop_first().map(|(name, _)| shown(&name)));
        };
        whole |= held.len() > MOST_NAMES || search.reads_commits && !reading.lists.allows_committed;
        // What a `find` gives on is told by its command, so that one in a folder
        // that only the running shell knows stays as it is.
        let is_apart = search.tool == Tool::Find && search.folders.open;
        if held.is_empty() && (!whole || is_apart) {
            continue;
        }
        let words = if whole {
            names = None;
            every_name(reading.lists, search.tool, search.is_top)
        } else {
            if let Some(names) = &mut names {
                names.extend(held.iter().map(|(name, _)| shown(name)));
            }
            let word = |(name, is_folder): &(Vec<u8>, bool)| {
                leave_out(search.tool, &shown(name), *is_folder, search.is_top)
            };
            held.iter().map(word).collect()
        };
        let all = words.join(" ").into_bytes();
        let at_start = |start: usize| text[start..].trim_ascii_start().starts_with(&all);
        match place {
            Place::Ends { start, end } => {
                if !text[..end].ends_with(&all) {
                    edits.push((end, words.clone()));
                }
                if let Some(start) = start.filter(|start| !at_start(*start)) {
                    edits.push((start, words));
                }
            }
            // Two readers can stand behind one `find`.
            Place::Tests { start, .. } if edits.iter().any(|(at, _)| *at == start) => {}
            Place::Tests {
                start,
                end,
                is_split: true,
            } => {
                edits.push((start, words));
                edits.push((start, vec!["\\(".to_owned()]));
                edits.push((end, vec!["\\)".to_owned()]));
            }
            Place::Tests { start, end, .. } => {
                let mut words = words;
                words.retain(|word| !holds(&text[start..end], word.as_bytes()));
                if !words.is_empty() {
                    edits.push((start, words));
                }
            }
        }
    }
    if edits.is_empty() {
        return Plan::Unchanged;
    }
    edits.sort_by_key(|(at, _)| *at);
    let mut out = Vec::new();
    let mut from = 0;
    for (at, words) in &edits {
        out.extend_from_slice(&text[from..*at]);
        out.push(b' ');
        out.extend_from_slice(words.join(" ").as_bytes());
        from = *at;
    }
    out.extend_from_slice(&text[from..]);
    Plan::Rewritten(Rewritten {
        text: out,
        added: edits.into_iter().flat_map(|(_, words)| words).collect(),
        names,
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Tool {
    Grep,
    Rg,
    Ag,
    Git,
    Find,
}

fn tool_named(name: &[u8]) -> Option<Tool> {
    Some(match name {
        b"grep" | b"egrep" | b"fgrep" => Tool::Grep,
        b"rg" => Tool::Rg,
        b"ag" => Tool::Ag,
        _ => return None,
    })
}

struct Search {
    tool: Tool,
    /// None where the exclusions cannot be put in with certainty.
    place: Option<Place>,
    folders: Folders,
    walk: Walk,
    takes: Takes,
    /// git: the folders are not below the one it runs in.
    is_top: bool,
    /// git: it may search the files of a commit, which need not be on disk.
    reads_commits: bool,
}

#[derive(Default)]
struct Folders {
    known: Vec<PathBuf>,
    /// Only the running shell knows whether there are others.
    open: bool,
}

impl Folders {
    fn unknown() -> Self {
        Folders {
            known: Vec::new(),
            open: true,
        }
    }

    // `path` below each of them.
    fn below(&self, path: &[u8]) -> Self {
        let path = Path::new(OsStr::from_bytes(path));
        if path.is_absolute() {
            return Folders {
                known: vec![path.to_path_buf()],
                open: false,
            };
        }
        Folders {
            known: self.known.iter().map(|folder| folder.join(path)).collect(),
            open: self.open,
        }
    }

    fn all(folders: impl Iterator<Item = Folders>) -> Self {
        folders.fold(Folders::default(), |mut all, one| {
            all.known.extend(one.known);
            all.open |= one.open;
            all
        })
    }
}

/// Where the exclusions go.
enum Place {
    Ends {
        end: usize,
        /// Behind the name of the program too: a word only the shell knows may
        /// stand between, and may end the options.
        start: Option<usize>,
    },
    /// In front of the tests of a `find`.
    Tests {
        start: usize,
        end: usize,
        /// They need parentheses, because a `-o` among them would let what is
        /// in front hold for one side alone.
        is_split: bool,
    },
}

/// The files of its folders that a search reads.
#[derive(Clone, Eq, Hash, PartialEq)]
enum Takes {
    All,
    /// Those git has in its index.
    Indexed,
    /// Those with a name that meets every pattern of one of `ways`, and none
    /// of `not`.
    Named {
        ways: Vec<Vec<Vec<u8>>>,
        not: Vec<Vec<u8>>,
    },
}

impl Takes {
    fn name(&self, name: &[u8]) -> bool {
        let Takes::Named { ways, not } = self else {
            return true;
        };
        let lower = name.to_ascii_lowercase();
        let meets = |pattern: &Vec<u8>| meets(&pattern.to_ascii_lowercase(), &lower);
        ways.iter().any(|way| way.iter().all(meets)) && !not.iter().any(|p| fits(p, name))
    }
}

// An argument of a command: one of the values of a word.
struct Arg<'a> {
    word: usize,
    value: Option<&'a Value>,
    role: Role,
    from: usize,
    /// It is the value of the option before it.
    is_value: bool,
}

impl<'a> Arg<'a> {
    // Whether it is a file or folder to search, and not a file of patterns.
    fn is_searched(&self) -> bool {
        self.role == Role::Read && self.from == 0 && !self.is_value
    }

    fn bytes(&self) -> &'a [u8] {
        self.value.map_or(b"", |value| &value.bytes)
    }

    fn is_end(&self) -> bool {
        self.role == Role::Option && self.bytes() == b"--"
    }
}

// The arguments as the table reads them, a word only the running shell knows
// taken for an operand.
fn args_of<'a>(name: &[u8], words: &[&'a Word]) -> Vec<Arg<'a>> {
    let mut out = Vec::new();
    let mut read = Vec::new();
    for (word, node) in words.iter().enumerate() {
        let values = match &node.value {
            Fact::Known(values) => values.iter().map(Some).collect(),
            _ => vec![None],
        };
        for value in values {
            read.push(match value {
                None => roles::Arg::One,
                Some(v) if v.globs.is_empty() || v.bytes.starts_with(b"-") => {
                    roles::Arg::Known(&v.bytes)
                }
                Some(_) => roles::Arg::Many,
            });
            out.push(Arg {
                word,
                value,
                role: Role::Unknown,
                from: 0,
                is_value: false,
            });
        }
    }
    for (arg, (role, from)) in out.iter_mut().zip(assign(name, &read)) {
        (arg.role, arg.from) = (role, from);
    }
    for at in 1..out.len() {
        let before = &out[at - 1];
        out[at].is_value = before.role == Role::Option && takes_next(name, before.bytes());
    }
    out
}

// Whether an option is given, alone or among others in one word. The letters
// in `valued` take the rest of their word.
fn has_option(args: &[Arg<'_>], letters: &[u8], valued: &[u8], long: &[&str]) -> bool {
    let options = args.iter().take_while(|arg| !arg.is_end());
    let mut options = options.filter(|arg| arg.role == Role::Option || arg.from > 0);
    options.any(|arg| match arg.bytes() {
        [b'-', b'-', ..] => long.iter().any(|name| name.as_bytes() == arg.bytes()),
        [b'-', cluster @ ..] => {
            let mut cluster = cluster.iter().take_while(|b| !valued.contains(b));
            cluster.any(|b| letters.contains(b))
        }
        _ => false,
    })
}

// Whether a text that is not read as commands here names a search. With
// `folder` a grep counts only where it is told to read folders.
fn mentions(text: &[u8], folder: bool) -> bool {
    // A shell drops these, also inside a name.
    let quote = |b: &u8| b"\\'\"".contains(b);
    names_search(text, folder)
        || text.iter().any(quote) && {
            let bare: Vec<u8> = text.iter().copied().filter(|b| !quote(b)).collect();
            names_search(&bare, folder)
        }
}

fn names_search(text: &[u8], folder: bool) -> bool {
    let apart = |b: &u8| !b.is_ascii_alphanumeric() && !b"-_./".contains(b);
    let mut words = text.split(apart).filter(|w| !w.is_empty()).map(basename);
    while let Some(word) = words.next() {
        let tool = tool_named(word);
        if tool.is_some() && (tool != Some(Tool::Grep) || !folder)
            || word == b"git" && words.clone().next() == Some(b"grep")
        {
            return true;
        }
        let recursive = |w: &[u8]| {
            w == b"--recursive" || !w.starts_with(b"--") && w.iter().any(|b| b"rR".contains(b))
        };
        let mut options = words.clone().take_while(|w| w.starts_with(b"-"));
        if tool.is_some() && options.any(recursive) {
            return true;
        }
    }
    false
}

// Whether a text names a program that prints the files it is given.
fn reads(text: &[u8]) -> bool {
    const READERS: &str = "awk bat cat cut diff gawk head hexdump less more nl od sed sort strings \
                           tac tail uniq xxd";
    let mut words = text.split(|b| b.is_ascii_whitespace() || b"'\"`;|&()".contains(b));
    words.any(|word| is_one_of(basename(word), READERS))
}

// Whether a text names a program that copies the files it is given, or sends
// them to a server.
fn copies(text: &[u8]) -> bool {
    let mut words = text.split(|b| b.is_ascii_whitespace() || b"'\"`;|&()".contains(b));
    let uploads =
        |word: &[u8]| word.starts_with(b"-T") || word == b"--upload-file" || word.contains(&b'@');
    words
        .clone()
        .any(|word| is_one_of(basename(word), "cp scp rsync"))
        || words.clone().any(|word| basename(word) == b"curl") && words.any(uploads)
}

// `git grep` and `git ls-files`.
fn subcommand<'a>(args: &[Arg<'a>]) -> &'a [u8] {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.bytes() {
            b"-c" | b"-C" | b"--git-dir" | b"--work-tree" => {
                args.next();
            }
            [b'-', ..] => {}
            name => return name,
        }
    }
    b""
}

struct Searches<'a> {
    world: &'a World<'a>,
    // Whether a program that lists files for a reader counts too.
    also_readers: bool,
    found: Vec<Search>,
    // The here-documents another machine reads.
    remote: HashSet<usize>,
}

impl Searches<'_> {
    // Where a command runs.
    fn here(&self, command: &Command) -> Folders {
        let path = |folder: &Vec<u8>| PathBuf::from(OsStr::from_bytes(folder));
        Folders {
            known: command.cwd.dirs.iter().map(path).collect(),
            open: command.cwd.is_open(&Files),
        }
    }

    // `own` is whether `text` is the command itself, and no text that stands
    // for a command in it.
    fn nodes(&mut self, nodes: &[Node], text: &[u8], own: bool) {
        // The commands before this one in its pipeline.
        let mut before: Vec<&Command> = Vec::new();
        let mut piped = false;
        for node in nodes {
            match &node.kind {
                Kind::Operator => match &text[node.span.clone()] {
                    b"|" | b"|&" => piped = true,
                    b"\n" if piped => {}
                    _ => {
                        piped = false;
                        before.clear();
                    }
                },
                Kind::Command(command) => {
                    if command.name == Fact::Known(b"ssh".to_vec()) {
                        self.ssh(command, text, own);
                    } else {
                        if !command.trusted && words_of(command).any(is_shell) {
                            let words = words_of(command).filter(|w| w.script.is_none());
                            words.filter_map(literal).for_each(|w| self.unread(w));
                        }
                        self.command(command, text, own, &before, piped);
                        self.nodes(&command.nodes, text, own);
                    }
                    before.push(command);
                    piped = false;
                }
                Kind::Compound(_, inner) => {
                    let raw = &text[node.span.clone()];
                    // `ls -a | while read f; do cat "$f"; done`
                    if piped && holds(raw, b"read ") && self.opens(raw) {
                        for lister in &before {
                            self.lister(lister, text, own, mentions(raw, true));
                        }
                    }
                    self.nodes(inner, text, own);
                    piped = false;
                }
                Kind::Word(word) => self.word(word, text, own),
                Kind::Redirect(redirect) => self.word(&redirect.target, text, own),
                Kind::Body(body) if !self.remote.contains(&body.id) => {
                    self.word(&body.text, text, own);
                    self.script(body.script.as_ref(), text, own);
                }
                Kind::Unread(_) => self.unread(&text[node.span.clone()]),
                _ => {}
            }
        }
    }

    // Whether a text opens the files it is told the names of.
    fn opens(&self, text: &[u8]) -> bool {
        mentions(text, false) || self.also_readers && (reads(text) || copies(text))
    }

    // Text that is not read as commands, though it may be some.
    fn unread(&mut self, text: &[u8]) {
        if mentions(text, true) {
            self.found.push(Search {
                tool: Tool::Grep,
                place: None,
                folders: Folders::default(),
                walk: Walk::default(),
                takes: Takes::All,
                is_top: false,
                reads_commits: false,
            });
        }
    }

    // Another machine runs what ssh is given, but for what this shell puts in.
    fn ssh(&mut self, command: &Command, text: &[u8], own: bool) {
        for node in &command.nodes {
            match &node.kind {
                Kind::Word(word) => self.pieces(&word.pieces, text, own),
                Kind::Redirect(redirect) => self.remote.extend(redirect.body),
                _ => {}
            }
        }
    }

    fn word(&mut self, word: &Word, text: &[u8], own: bool) {
        self.script(word.script.as_ref(), text, own);
        self.pieces(&word.pieces, text, own);
    }

    fn script(&mut self, script: Option<&Script>, around: &[u8], own: bool) {
        match script {
            Some(Script {
                text: Some(text),
                nodes,
            }) => self.nodes(nodes, text, false),
            Some(script) => self.nodes(&script.nodes, around, own),
            None => {}
        }
    }

    fn pieces(&mut self, pieces: &[Piece], text: &[u8], own: bool) {
        for piece in pieces {
            match &piece.part {
                Part::Code(script) => self.script(Some(script), text, own),
                Part::Param(_, inner) | Part::Arithmetic(inner) => self.pieces(inner, text, own),
                Part::Array(nodes) => self.nodes(nodes, text, own),
                _ => {}
            }
        }
    }

    fn command(
        &mut self,
        command: &Command,
        text: &[u8],
        own: bool,
        before: &[&Command],
        piped: bool,
    ) {
        let Some((name, at, words)) = named(command) else {
            return;
        };
        let raw = &text[words[at].span.start..words[words.len() - 1].span.end];
        // Where a name is not trusted, no command behind it is read.
        let xargs = name == b"xargs" || command.has_wrapper("xargs");
        if xargs && self.opens(raw) {
            // The files it searches are the ones a command before it lists.
            let known = self.found.len();
            for lister in before {
                self.lister(lister, text, own, mentions(raw, true));
            }
            let searched = |c: &&Command| {
                named(c).is_some_and(|(name, ..)| tool_named(name).is_some() || name == b"git")
            };
            if self.found.len() > known || before.iter().any(searched) {
                return;
            }
        }
        if name == b"find" {
            if words.iter().any(|w| find::runs(literal(w))) && self.opens(raw) {
                self.lister(command, text, own, mentions(raw, true));
            }
            return;
        }
        let args = args_of(name, &words[at + 1..]);
        let git = name == b"git" && subcommand(&args) == b"grep";
        let Some(tool) = tool_named(name).or(git.then_some(Tool::Git)) else {
            return;
        };
        let reads_folder = match tool {
            Tool::Grep => {
                let long = ["--recursive", "--dereference-recursive"];
                has_option(&args, b"rR", b"ABCmdDef", &long)
                    || args.iter().any(|a| {
                        a.role == Role::Value && a.bytes().get(a.from..) == Some(b"recurse")
                    })
                    // An option that is not in the table.
                    || args.iter().any(|a| a.role == Role::Unknown) && mentions(raw, true)
            }
            Tool::Rg if has_option(&args, b"", b"", &["--files"]) => false,
            // Without an operand it reads its standard input.
            Tool::Rg | Tool::Ag => xargs || !piped || args.iter().any(Arg::is_searched),
            Tool::Git | Tool::Find => true,
        };
        if !reads_folder {
            return;
        }
        let mut search = self.search(tool, command, text, own, &args);
        if xargs {
            search.folders = Folders::unknown();
        }
        // rg and ag open a file the shell gives them by name in any case.
        if matches!(tool, Tool::Rg | Tool::Ag) {
            let here = self.here(command);
            for arg in args.iter().filter(|a| a.is_searched()) {
                let last = basename(arg.bytes());
                if arg.value.is_some_and(|v| !v.globs.is_empty()) && !last.is_empty() {
                    self.found.push(Search {
                        tool,
                        place: None,
                        folders: folder(arg, &here),
                        walk: Walk {
                            is_flat: true,
                            ..Walk::default()
                        },
                        takes: Takes::Named {
                            ways: vec![vec![last.to_vec()]],
                            not: Vec::new(),
                        },
                        is_top: false,
                        reads_commits: false,
                    });
                }
            }
        }
        self.found.push(search);
    }

    // A command whose output names the files of a folder.
    // `enters` tells whether what gets them reads a folder among them too.
    fn lister(&mut self, command: &Command, text: &[u8], own: bool, enters: bool) {
        let Some((name, at, words)) = named(command) else {
            return;
        };
        if name == b"find" {
            let sure = own && (command.trusted || command.sourced);
            let search = find::search(&self.here(command), &words[at..], sure, enters);
            return self.found.push(search);
        }
        let args = args_of(name, &words[at + 1..]);
        // The names of `ls FOLDER` lead nowhere from here.
        let shows_all = has_option(&args, b"aAf", b"", &["--all", "--almost-all"]);
        if name == b"ls" && shows_all && args.iter().all(|a| a.bytes().starts_with(b"-")) {
            return self.found.push(Search {
                tool: Tool::Find,
                place: None,
                folders: self.here(command),
                walk: Walk {
                    is_flat: true,
                    ..Walk::default()
                },
                takes: Takes::All,
                is_top: false,
                reads_commits: false,
            });
        }
        let tool = match name {
            b"rg" if has_option(&args, b"", b"", &["--files"]) => Tool::Rg,
            b"git" if subcommand(&args) == b"ls-files" => Tool::Git,
            _ => return,
        };
        let search = self.search(tool, command, text, own, &args);
        self.found.push(search);
    }

    fn search(
        &self,
        tool: Tool,
        command: &Command,
        text: &[u8],
        own: bool,
        args: &[Arg<'_>],
    ) -> Search {
        let (_, at, words) = named(command).expect("the caller read its name");
        // The file of `rg -f FILE` is no folder, and what the search goes through
        // then is not in the text.
        let only_patterns = tool != Tool::Git
            && args
                .iter()
                .any(|arg| arg.role == Role::Read && arg.is_value)
            && !args.iter().any(Arg::is_searched);
        let sure = (command.trusted || command.sourced)
            && !only_patterns
            && !args.iter().any(|arg| arg.role == Role::Unknown)
            && (tool != Tool::Git || !git_is_led(text, self.world));
        let end = args.iter().position(Arg::is_end);
        let end = end.filter(|_| tool != Tool::Git);
        let runtime = |args: &[Arg<'_>]| args.iter().any(|arg| arg.value.is_none());
        let start = tool != Tool::Git && runtime(&args[..end.unwrap_or(args.len())]);
        let place = Place::Ends {
            // The word before `--`, or the last one.
            end: match end {
                Some(end) => words[at + args[end].word].span.end,
                None => words[words.len() - 1].span.end,
            },
            start: start.then(|| words[at].span.end),
        };
        let takes = match sure && !runtime(args) {
            true => takes(tool, args),
            false => Takes::All,
        };
        let is_top = tool == Tool::Git
            && args.iter().any(|arg| {
                let path = arg.bytes();
                let starts = [&b":/"[..], b"/", b":(top"];
                arg.role == Role::Filter
                    && (starts.iter().any(|start| path.starts_with(start)) || holds(path, b".."))
            });
        let mut here = self.here(command);
        // Git takes a word that names no file for a commit.
        let is_file = |path: &[u8]| {
            let path = OsStr::from_bytes(path);
            here.known.iter().any(|folder| folder.join(path).exists())
        };
        let before = args.iter().take_while(|arg| !arg.is_end());
        let reads_commits = tool == Tool::Git
            && before.filter(|arg| arg.role == Role::Filter).any(|arg| {
                let path = arg.bytes();
                !path.iter().any(|b| b"*?[:".contains(b)) && !is_file(path)
            });
        let folders = if tool == Tool::Git {
            for folder in here.known.iter_mut().filter(|_| is_top) {
                let mut above = folder.ancestors();
                if let Some(found) = above.find(|folder| folder.join(".git").exists()) {
                    *folder = found.to_path_buf();
                }
            }
            here
        } else {
            let operands = args.iter().filter(|arg| match arg.role {
                Role::Read => arg.is_searched(),
                // One of these may be the folder.
                Role::Unknown => !arg.bytes().starts_with(b"-"),
                _ => false,
            });
            let mut folders = Folders::all(operands.map(|arg| folder(arg, &here)));
            if !sure {
                folders.known.retain(|folder| folder.is_dir());
            }
            if folders.known.is_empty() && !folders.open {
                here
            } else {
                folders
            }
        };
        let follows = match tool {
            Tool::Grep => has_option(args, b"RS", b"ABCmdDef", &["--dereference-recursive"]),
            Tool::Rg => has_option(args, b"L", b"ABCmjMtTErefg", &["--follow"]),
            Tool::Ag => has_option(args, b"f", b"ABCmG", &["--follow"]),
            Tool::Git | Tool::Find => false,
        };
        Search {
            tool,
            place: (own && sure).then_some(place),
            folders,
            walk: Walk {
                follows_links: follows || !sure,
                is_flat: false,
                skips_git: takes == Takes::Indexed,
            },
            takes,
            is_top,
            reads_commits,
        }
    }
}

/// Whether a variable may make git search somewhere else, or read a pathspec in
/// another way, so that leaving out what is on disk here means nothing.
pub fn git_is_led(text: &[u8], world: &World<'_>) -> bool {
    const NAMES: [&[u8]; 6] = [
        b"GIT_DIR",
        b"GIT_WORK_TREE",
        b"GIT_INDEX_FILE",
        b"GIT_COMMON_DIR",
        b"GIT_LITERAL_PATHSPECS",
        b"GIT_NOGLOB_PATHSPECS",
    ];
    let mut names = NAMES.iter();
    names.any(|name| holds(text, name) || (world.is_set)(name))
}

fn takes(tool: Tool, args: &[Arg<'_>]) -> Takes {
    if tool == Tool::Git {
        let others = match subcommand(args) {
            b"grep" => has_option(args, b"", b"", &["--untracked", "--no-index"]),
            _ => has_option(args, b"o", b"", &["--others"]),
        };
        return if others { Takes::All } else { Takes::Indexed };
    }
    let filters = args.iter().filter(|arg| arg.role == Role::Filter);
    let filters: Vec<&[u8]> = filters
        .map(|arg| &arg.bytes()[arg.from..])
        // What the caller leaves out makes the others take no more.
        .filter(|p| !p.starts_with(b"!"))
        .collect();
    let is_plain = |p: &&[u8]| !p.iter().any(|b| b"{\\/".contains(b));
    if tool == Tool::Ag || filters.is_empty() || !filters.iter().all(is_plain) {
        return Takes::All;
    }
    Takes::Named {
        ways: filters.iter().map(|p| vec![p.to_vec()]).collect(),
        not: Vec::new(),
    }
}

pub(crate) fn is_shell(word: &Word) -> bool {
    literal(word).is_some_and(|name| is_one_of(basename(name), "eval sh bash dash zsh ksh ash"))
}

// The program of a command, its place among the words, and the words.
fn named(command: &Command) -> Option<(&[u8], usize, Vec<&Word>)> {
    let Fact::Known(name) = &command.name else {
        return None;
    };
    let words: Vec<&Word> = words_of(command).collect();
    let is_name =
        |w: &&Word| w.role == Role::Name && literal(w).is_some_and(|v| basename(v) == &name[..]);
    let at = words.iter().position(is_name)?;
    Some((name, at, words))
}

// The folder an operand names, or the one its first glob looks in.
fn folder(arg: &Arg<'_>, here: &Folders) -> Folders {
    let Some(value) = arg.value else {
        return Folders::unknown();
    };
    let path = match value.globs.first() {
        Some(glob) => {
            let slash = value.bytes[..*glob].iter().rposition(|b| *b == b'/');
            slash.map_or(&b"."[..], |at| &value.bytes[..at + 1])
        }
        None => &value.bytes,
    };
    here.below(path)
}

// A name as a pattern that needs no quoting and holds no text of its own: any
// character that could mean more is `?`, and what is not ASCII is `*`.
fn shown(name: &[u8]) -> String {
    let mut out = String::new();
    for b in name {
        match b {
            b if b.is_ascii_alphanumeric() || b"._-+@%=".contains(b) => out.push(*b as char),
            0x80.. if out.ends_with('*') => {}
            0x80.. => out.push('*'),
            _ => out.push('?'),
        }
    }
    out
}

fn leave_out(tool: Tool, name: &str, is_folder: bool, is_top: bool) -> String {
    match tool {
        Tool::Grep if is_folder => format!("--exclude-dir='{name}'"),
        Tool::Grep => format!("--exclude='{name}'"),
        Tool::Rg => format!("--iglob='!{name}'"),
        Tool::Ag => format!("--ignore='{name}'"),
        // Not every find has `-ipath`.
        Tool::Find if is_folder => format!("! -path '*/{}/*'", in_any_case(name)),
        Tool::Find => format!("! -iname '{name}'"),
        Tool::Git => {
            let top = if is_top { "top," } else { "" };
            // The name alone is a file: git looks at each path by itself. All
            // that is below a protected folder is protected.
            let below = if is_folder { "/**" } else { "" };
            format!("':(exclude,{top}icase,glob)**/{name}{below}'")
        }
    }
}

// The whole list, for a folder that was not looked through.
fn every_name(lists: &Lists, tool: Tool, is_top: bool) -> Vec<String> {
    let mut out = Vec::new();
    for entry in lists.names() {
        let name = shown_entry(entry.rsplit('/').next().unwrap_or(entry));
        let name: String = match tool {
            Tool::Grep | Tool::Ag => in_any_case(&name),
            Tool::Rg | Tool::Git | Tool::Find => name,
        };
        out.push(leave_out(tool, &name, false, is_top));
        if matches!(tool, Tool::Grep | Tool::Git | Tool::Find) && !entry.contains('/') {
            out.push(leave_out(tool, &name, true, is_top));
        }
    }
    out.dedup();
    out
}

fn in_any_case(name: &str) -> String {
    let both = |c: char| match c.to_ascii_uppercase() {
        upper if upper != c => format!("[{c}{upper}]"),
        _ => c.to_string(),
    };
    name.chars().map(both).collect()
}

// The same for an entry of the list, whose `*` and `?` stay.
fn shown_entry(entry: &str) -> String {
    let parts: Vec<String> = entry
        .split('*')
        .map(|part| shown(part.as_bytes()))
        .collect();
    parts.join("*")
}

/// The names that keep a search from the protected files, and whether each is
/// a folder.
type Names = BTreeSet<(Vec<u8>, bool)>;

struct Answers<'a> {
    lists: &'a Lists,
    world: &'a World<'a>,
    disk: Disk<'a>,
    /// What git left of the files, by folder and what is read of it.
    known: HashMap<(PathBuf, Walk, Takes), Names>,
}

impl Answers<'_> {
    fn names(&mut self, held: &[Held], folder: &Path, search: &Search) -> Names {
        let mut held: Vec<&Held> = held.iter().filter(|h| search.takes.name(&h.own)).collect();
        if held.is_empty() {
            return Names::new();
        }
        let key = (folder.to_path_buf(), search.walk, search.takes.clone());
        if let Some(names) = self.known.get(&key) {
            return names.clone();
        }
        let indexed = search.takes == Takes::Indexed;
        let committed = self.lists.allows_committed;
        if held.len() <= MOST_FILES && (committed || indexed) {
            let repositories: BTreeSet<&Path> = held.iter().map(|h| &*h.repository).collect();
            for repository in repositories {
                let files = held.iter().filter(|h| *h.repository == *repository);
                let files: Vec<&Path> = files.filter_map(|h| h.path.as_deref()).collect();
                // No answer from git vouches for nothing.
                let states = repository::states(self.world.path, repository, &files);
                let states = files.iter().zip(states.unwrap_or_default());
                let unread: HashSet<&Path> = states
                    .filter(|(_, state)| {
                        committed && state.is_committed || indexed && !state.is_indexed
                    })
                    .map(|(file, _)| *file)
                    .collect();
                held.retain(|h| h.path.as_deref().is_none_or(|path| !unread.contains(path)));
            }
        }
        let names: Names = held.iter().map(|h| (h.name.clone(), h.is_folder)).collect();
        self.known.insert(key, names.clone());
        names
    }
}
