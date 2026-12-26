//! Searches that read a whole folder. The names of the protected files that are
//! there go into the command as exclusions, at its end, where they win over
//! what the caller wrote. Where their place is not sure, such a search blocks
//! if its folder holds a protected file.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::dirs::Cwd;
use super::facts::{self, words_of, Value};
use super::judge::{meets, World};
use super::roles::{self, Role};
use super::*;
use crate::bash::deny_path::entries;
use crate::bash::search::InGit;
use crate::bash::text::basename;
use crate::bash::{allow, cwd};
use crate::DENY_READ_PATHS;

const TIME: Duration = Duration::from_millis(300);
const MOST_ENTRIES: usize = 200_000;
/// More names than this, and the whole list is shorter.
const MOST_NAMES: usize = 60;
/// More files than this are not asked of git.
const MOST_FILES: usize = 200;

#[derive(Debug, PartialEq)]
pub(in crate::bash) enum Answer {
    Unchanged,
    Rewritten(Rewritten),
    /// A protected file such a search would read, where one was found.
    Blocked(Option<String>),
}

#[derive(Debug, PartialEq)]
pub(in crate::bash) struct Rewritten {
    pub text: Vec<u8>,
    /// What went into the text, in order.
    pub added: Vec<String>,
    /// The names left out. None for the whole list.
    pub names: Option<BTreeSet<String>>,
}

/// What to do about the folder searches in `text`. `tracked` lets the files
/// git keeps as they are be read.
pub(in crate::bash) fn plan(text: &[u8], world: &World<'_>, tracked: bool) -> Answer {
    if !mentions(text, false) {
        return Answer::Unchanged;
    }
    let tree = world.read(text);
    let mut searches = Searches {
        world,
        found: Vec::new(),
        remote: HashSet::new(),
        open: Default::default(),
    };
    searches.nodes(&tree.nodes, text, true);
    let mut disk = Disk {
        path: world.path,
        tracked,
        begun: Instant::now(),
        left: MOST_ENTRIES,
        seen: HashMap::new(),
        named: HashMap::new(),
        asked: HashMap::new(),
    };
    let mut edits: Vec<(usize, Vec<String>)> = Vec::new();
    let mut names = Some(BTreeSet::new());
    for search in searches.found {
        let here = [world.cwd.to_path_buf()];
        let mut held = BTreeSet::new();
        let mut whole = search.folders.open;
        let known = &search.folders.known;
        let start = here
            .iter()
            .filter(|_| search.folders.open || known.is_empty());
        for folder in known.iter().chain(start) {
            match disk.below(folder, search.follows, search.flat) {
                Below::Every => return Answer::Blocked(None),
                Below::These(more) => held.extend(disk.names(&more, folder, &search)),
                Below::Unsure => whole = true,
            }
        }
        let Some(place) = search.place else {
            if held.is_empty() && (search.folders.open || !whole) {
                continue;
            }
            return Answer::Blocked(held.pop_first().map(|(name, _)| shown(&name)));
        };
        whole |= held.len() > MOST_NAMES;
        if !whole && held.is_empty() {
            continue;
        }
        let words = if whole {
            names = None;
            every_name(search.tool, search.top)
        } else {
            if let Some(names) = &mut names {
                names.extend(held.iter().map(|(name, _)| shown(name)));
            }
            let word = |(name, dir): &(Vec<u8>, bool)| {
                leave_out(search.tool, &shown(name), *dir, search.top)
            };
            held.iter().map(word).collect()
        };
        let all = words.join(" ").into_bytes();
        if !text[..place.end].ends_with(&all) {
            edits.push((place.end, words.clone()));
        }
        if let Some(start) = place.start {
            if !text[start..].trim_ascii_start().starts_with(&all) {
                edits.push((start, words));
            }
        }
    }
    if edits.is_empty() {
        return Answer::Unchanged;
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
    Answer::Rewritten(Rewritten {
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
    /// Only the files in the folders themselves.
    flat: bool,
    follows: bool,
    takes: Takes,
    /// git: the folders are not below the directory it runs in.
    top: bool,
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
            known: self.known.iter().map(|dir| dir.join(path)).collect(),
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

struct Place {
    end: usize,
    /// Behind the name of the program too: a word only the shell knows may
    /// stand between, and may end the options.
    start: Option<usize>,
}

/// The files of its folders a search reads.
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
        ways.iter().any(|way| way.iter().all(meets)) && !not.iter().any(|p| allow::glob(p, name))
    }
}

// An argument of a command: one of the values of a word.
struct Arg<'a> {
    word: usize,
    value: Option<&'a Value>,
    role: Role,
    from: usize,
    /// The value of the option before it.
    valued: bool,
}

impl<'a> Arg<'a> {
    // Whether it is a file or folder to search, and not a file of patterns.
    fn is_searched(&self) -> bool {
        self.role == Role::Read && self.from == 0 && !self.valued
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
                valued: false,
            });
        }
    }
    for (arg, (role, from)) in out.iter_mut().zip(roles::assign(name, &read)) {
        (arg.role, arg.from) = (role, from);
    }
    for at in 1..out.len() {
        let before = &out[at - 1];
        out[at].valued = before.role == Role::Option && roles::takes_next(name, before.bytes());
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
    found: Vec<Search>,
    // The here-documents another machine reads.
    remote: HashSet<usize>,
    // The last directories asked for, and whether there can be others.
    open: (Rc<Cwd>, bool),
}

impl Searches<'_> {
    // Where a command runs.
    fn here(&mut self, command: &Command) -> Folders {
        let cwd = &command.cwd;
        if !Rc::ptr_eq(&self.open.0, cwd) {
            self.open = (cwd.clone(), cwd.is_open());
        }
        let path = |dir: &Vec<u8>| PathBuf::from(OsStr::from_bytes(dir));
        Folders {
            known: cwd.dirs.iter().map(path).collect(),
            open: self.open.1,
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
                    _ => (piped, _) = (false, before.clear()),
                },
                Kind::Command(command) => {
                    if command.name == Fact::Known(b"ssh".to_vec()) {
                        self.ssh(command, text, own);
                    } else {
                        self.command(command, text, own, &before, piped);
                        self.nodes(&command.nodes, text, own);
                    }
                    before.push(command);
                    piped = false;
                }
                Kind::Compound(_, inner) => {
                    self.nodes(inner, text, own);
                    piped = false;
                }
                Kind::Word(word) => self.word(word, text, own),
                Kind::Redirect(redirect) => self.word(&redirect.target, text, own),
                Kind::Body(body) if !self.remote.contains(&body.id) => {
                    self.word(&body.text, text, own);
                    self.script(body.script.as_ref(), text, own);
                }
                Kind::Unread(_) if mentions(&text[node.span.clone()], true) => {
                    self.found.push(Search {
                        tool: Tool::Grep,
                        place: None,
                        folders: Folders::default(),
                        flat: false,
                        follows: false,
                        takes: Takes::All,
                        top: false,
                    })
                }
                _ => {}
            }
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
        let xargs = command.wrappers.iter().any(|w| w == b"xargs");
        if xargs && mentions(raw, false) {
            // The files it searches are the ones a command before it lists.
            let known = self.found.len();
            for lister in before {
                self.lister(lister, text, own);
            }
            let searched = |c: &&Command| {
                named(c).is_some_and(|(name, ..)| tool_named(name).is_some() || name == b"git")
            };
            if self.found.len() > known || before.iter().any(searched) {
                return;
            }
        }
        if name == b"find" {
            let runs = |w: &&&Word| {
                facts::literal(w)
                    .is_some_and(|v| matches!(v, b"-exec" | b"-execdir" | b"-ok" | b"-okdir"))
            };
            if words.iter().any(|w| runs(&w)) && mentions(raw, false) {
                self.lister(command, text, own);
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
                has_option(&args, b"rR", b"ABCmdDef", &["--recursive", "--dereference-recursive"])
                    || args.iter().any(|a| {
                        a.role == Role::Value && a.bytes().get(a.from..) == Some(b"recurse")
                    })
                    // An option that is not listed.
                    || args.iter().any(|a| a.role == Role::Unknown) && mentions(raw, true)
            }
            Tool::Rg if has_option(&args, b"", b"", &["--files"]) => false,
            // Without an operand it reads its standard input.
            Tool::Rg | Tool::Ag => xargs || !piped || args.iter().any(Arg::is_searched),
            Tool::Git => true,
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
                let globs = arg.value.is_some_and(|v| !v.globs.is_empty());
                if globs && !last.is_empty() {
                    self.found.push(Search {
                        tool,
                        place: None,
                        folders: folder(arg, &here),
                        flat: true,
                        follows: false,
                        takes: Takes::Named {
                            ways: vec![vec![last.to_vec()]],
                            not: Vec::new(),
                        },
                        top: false,
                    });
                }
            }
        }
        self.found.push(search);
    }

    // A command whose output names the files of a folder.
    fn lister(&mut self, command: &Command, text: &[u8], own: bool) {
        let Some((name, at, words)) = named(command) else {
            return;
        };
        if name == b"find" {
            let search = find(&self.here(command), &words[at + 1..]);
            return self.found.push(search);
        }
        let args = args_of(name, &words[at + 1..]);
        let tool = match name {
            b"rg" if has_option(&args, b"", b"", &["--files"]) => Tool::Rg,
            b"git" if subcommand(&args) == b"ls-files" => Tool::Git,
            _ => return,
        };
        let search = self.search(tool, command, text, own, &args);
        self.found.push(search);
    }

    fn search(
        &mut self,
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
            && args.iter().any(|arg| arg.role == Role::Read && arg.valued)
            && !args.iter().any(Arg::is_searched);
        let sure =
            command.trusted && !only_patterns && !args.iter().any(|arg| arg.role == Role::Unknown);
        let end = args.iter().position(Arg::is_end);
        let end = end.filter(|_| tool != Tool::Git);
        let runtime = |args: &[Arg<'_>]| args.iter().any(|arg| arg.value.is_none());
        let start = tool != Tool::Git
            && (runtime(&args[..end.unwrap_or(args.len())])
                || (self.world.is_set)(b"POSIXLY_CORRECT")
                || crate::holds(text, b"POSIXLY_CORRECT"));
        let place = Place {
            // The word before `--`, or the last one.
            end: match end {
                Some(end) => words[at + args[end].word].span.end,
                None => words[words.len() - 1].span.end,
            },
            start: start.then(|| words[at].span.end),
        };
        let mut here = self.here(command);
        let filters: Vec<&[u8]> = args
            .iter()
            .filter(|arg| arg.role == Role::Filter)
            .map(|arg| &arg.bytes()[arg.from..])
            // What the caller leaves out makes the others take no more.
            .filter(|p| !p.starts_with(b"!"))
            .collect();
        let plain = |p: &&[u8]| !p.iter().any(|b| b"{\\/".contains(b));
        let takes = match tool {
            _ if !sure || runtime(args) => Takes::All,
            Tool::Git
                if !has_option(
                    args,
                    b"o",
                    b"ABCmefO",
                    &["--untracked", "--no-index", "--others"],
                ) || subcommand(args) == b"grep"
                    && !has_option(args, b"", b"", &["--untracked", "--no-index"]) =>
            {
                Takes::Indexed
            }
            Tool::Grep | Tool::Rg if !filters.is_empty() && filters.iter().all(plain) => {
                Takes::Named {
                    ways: filters.iter().map(|p| vec![p.to_vec()]).collect(),
                    not: Vec::new(),
                }
            }
            _ => Takes::All,
        };
        let top = tool == Tool::Git
            && args.iter().any(|arg| {
                arg.role == Role::Filter
                    && (arg.bytes().starts_with(b":/")
                        || arg.bytes().starts_with(b"/")
                        || arg.bytes().starts_with(b":(top")
                        || crate::holds(arg.bytes(), b".."))
            });
        let folders = if tool == Tool::Git {
            for dir in here.known.iter_mut().filter(|_| top) {
                let mut above = dir.ancestors();
                if let Some(found) = above.find(|dir| dir.join(".git").exists()) {
                    *dir = found.to_path_buf();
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
                folders.known.retain(|dir| dir.is_dir());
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
            Tool::Git => false,
        };
        Search {
            tool,
            place: (own && sure).then_some(place),
            folders,
            flat: false,
            follows: follows || !sure,
            takes,
            top,
        }
    }
}

// The program of a command, its place among the words, and the words.
fn named(command: &Command) -> Option<(&[u8], usize, Vec<&Word>)> {
    let Fact::Known(name) = &command.name else {
        return None;
    };
    let words: Vec<&Word> = words_of(command).collect();
    let is_name = |w: &&Word| {
        w.role == Role::Name && facts::literal(w).is_some_and(|v| basename(v) == &name[..])
    };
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

// find gives the files on, and no exclusion of the reader holds for a file it
// gets by name.
fn find(here: &Folders, words: &[&Word]) -> Search {
    let values: Vec<Option<&[u8]>> = words
        .iter()
        .map(|w| match &w.value {
            Fact::Known(values) if values.len() == 1 => Some(&values[0].bytes[..]),
            _ => None,
        })
        .take_while(|v| !matches!(v, Some(b"-exec" | b"-execdir" | b"-ok" | b"-okdir")))
        .collect();
    let is_flag = |v: &&Option<&[u8]>| matches!(v, Some(b"-H" | b"-L" | b"-P" | b"-E"));
    let skip = values.iter().take_while(is_flag).count();
    let is_folder = |v: &&Option<&[u8]>| !matches!(v, Some([b'-' | b'(' | b'!', ..]));
    let mut folders: Vec<&Option<&[u8]>> = values[skip..].iter().take_while(is_folder).collect();
    let mut rest = values[skip + folders.len()..].iter();
    if folders.is_empty() {
        folders.push(&Some(b"."));
    }
    let place = |dir: &Option<&[u8]>| dir.map_or_else(Folders::unknown, |dir| here.below(dir));
    let mut ways = vec![Vec::new()];
    let mut not = Vec::new();
    let mut any = false;
    let mut last: Option<&[u8]> = None;
    while let Some(value) = rest.next() {
        match value {
            Some(b"-name" | b"-iname") => {
                let negated = matches!(last, Some(b"!" | b"-not"));
                let pattern = rest.next().copied().flatten();
                let pattern = pattern.filter(|p| !p.contains(&b'\\'));
                match pattern {
                    Some(p) if negated && !p.iter().any(|b| b"?[".contains(b)) => {
                        not.push(p.to_vec())
                    }
                    Some(p) if !negated => ways.last_mut().unwrap().push(p.to_vec()),
                    _ => {}
                }
            }
            Some(b"-o" | b"-or" | b",") => ways.push(Vec::new()),
            // `! ( ... )` turns the names in it around.
            Some(b"(") if matches!(last, Some(b"!" | b"-not")) => any = true,
            Some(b"!" | b"-not") if matches!(last, Some(b"!" | b"-not")) => any = true,
            None => any = true,
            _ => {}
        }
        last = *value;
    }
    if ways.len() > 1 {
        not.clear();
    }
    Search {
        tool: Tool::Grep,
        place: None,
        folders: Folders::all(folders.into_iter().map(place)),
        flat: false,
        follows: values.contains(&Some(b"-L")) || values.contains(&Some(b"-follow")),
        takes: if any {
            Takes::All
        } else {
            Takes::Named { ways, not }
        },
        top: false,
    }
}

// A name as a pattern that needs no quoting and holds no text of its own: any
// character that could mean more is `?`, and what is not ASCII is `*`.
fn shown(name: &[u8]) -> String {
    let mut out = String::new();
    for b in name {
        match b {
            b if b.is_ascii_alphanumeric() || b"._-+@%=,".contains(b) => out.push(*b as char),
            0x80.. if out.ends_with('*') => {}
            0x80.. => out.push('*'),
            _ => out.push('?'),
        }
    }
    out
}

fn leave_out(tool: Tool, name: &str, dir: bool, top: bool) -> String {
    match tool {
        Tool::Grep if dir => format!("--exclude-dir='{name}'"),
        Tool::Grep => format!("--exclude='{name}'"),
        Tool::Rg => format!("--iglob='!{name}'"),
        Tool::Ag => format!("--ignore='{name}'"),
        Tool::Git => {
            let top = if top { "top," } else { "" };
            // The name alone is a file: git looks at each path by itself. All
            // that is below a protected folder is protected.
            let below = if dir { "/**" } else { "" };
            format!("':(exclude,{top}icase,glob)**/{name}{below}'")
        }
    }
}

// The whole list, for a folder that was not looked through.
fn every_name(tool: Tool, top: bool) -> Vec<String> {
    let mut out = Vec::new();
    for entry in entries(DENY_READ_PATHS) {
        let name = String::from_utf8_lossy(basename(entry));
        let name: String = match tool {
            Tool::Grep | Tool::Ag => name
                .chars()
                .map(|c| match c.to_ascii_uppercase() {
                    upper if upper != c => format!("[{c}{upper}]"),
                    _ => c.to_string(),
                })
                .collect(),
            _ => name.into_owned(),
        };
        out.push(leave_out(tool, &name, false, top));
        if matches!(tool, Tool::Grep | Tool::Git) && !entry.contains(&b'/') {
            out.push(leave_out(tool, &name, true, top));
        }
    }
    out.dedup();
    out
}

// A protected file, or a link to one.
struct Held {
    /// What leaves it out, and whether that is a directory above it.
    name: Vec<u8>,
    dir: bool,
    /// The name of the file itself.
    own: Vec<u8>,
    /// None where git cannot vouch for it.
    path: Option<PathBuf>,
    repository: Rc<Path>,
}

struct Disk<'a> {
    path: &'a [u8],
    tracked: bool,
    begun: Instant,
    left: usize,
    /// What each walk found, by folder, `follows` and `flat`.
    seen: HashMap<(PathBuf, bool, bool), Walked>,
    /// The same by the name a command gives the folder.
    named: HashMap<(bool, bool), HashMap<OsString, Below>>,
    /// What git left of them, by folder, `follows`, `flat` and what is read.
    asked: HashMap<(OsString, bool, bool, Takes), Names>,
}

type Walked = Option<Rc<Vec<Held>>>;
/// The names that keep a search from the protected files, and whether each is
/// a directory.
type Names = BTreeSet<(Vec<u8>, bool)>;

/// The protected files below a folder.
#[derive(Clone)]
enum Below {
    These(Rc<Vec<Held>>),
    /// Every file below a protected folder is protected.
    Every,
    /// Not all of it was looked through.
    Unsure,
}

impl Disk<'_> {
    fn below(&mut self, folder: &Path, follows: bool, flat: bool) -> Below {
        let known = self.named.entry((follows, flat)).or_default();
        if let Some(below) = known.get(folder.as_os_str()) {
            return below.clone();
        }
        if self.count().is_none() {
            return Below::Unsure;
        }
        let below = match folder.canonicalize() {
            Ok(root) if is_inside(&root) => Below::Every,
            Ok(root) => {
                let key = (root, follows, flat);
                let held = match self.seen.get(&key) {
                    Some(held) => held.clone(),
                    None => {
                        let held = self.walk(&key.0, follows, flat).map(Rc::new);
                        self.seen.insert(key, held.clone());
                        held
                    }
                };
                held.map_or(Below::Unsure, Below::These)
            }
            Err(e) if leads_nowhere(&e) => Below::These(Rc::default()),
            Err(_) => Below::Unsure,
        };
        let known = self.named.entry((follows, flat)).or_default();
        known.insert(folder.into(), below.clone());
        below
    }

    fn names(&mut self, held: &[Held], folder: &Path, search: &Search) -> Names {
        let mut held: Vec<&Held> = held.iter().filter(|h| search.takes.name(&h.own)).collect();
        if held.is_empty() {
            return Names::new();
        }
        let takes = search.takes.clone();
        let key = (folder.into(), search.follows, search.flat, takes);
        if let Some(names) = self.asked.get(&key) {
            return names.clone();
        }
        let indexed = matches!(search.takes, Takes::Indexed);
        if held.len() <= MOST_FILES && (self.tracked || indexed) {
            let repositories: BTreeSet<&Path> = held.iter().map(|h| &*h.repository).collect();
            for repository in repositories {
                let files = held.iter().filter(|h| *h.repository == *repository);
                let files: Vec<&Path> = files.filter_map(|h| h.path.as_deref()).collect();
                // No answer from git vouches for nothing.
                let Ok(Some(git)) = InGit::of(self.path, repository, &files) else {
                    continue;
                };
                let out: HashSet<&Path> = (0..files.len())
                    .filter(|at| self.tracked && git.kept[*at] || indexed && !git.indexed[*at])
                    .map(|at| files[at])
                    .collect();
                held.retain(|h| h.path.as_deref().is_none_or(|path| !out.contains(path)));
            }
        }
        let names: Names = held.iter().map(|h| (h.name.clone(), h.dir)).collect();
        self.asked.insert(key, names.clone());
        names
    }

    // None where this is one look at the disk too many.
    fn count(&mut self) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        (self.left % 256 != 0 || self.begun.elapsed() <= TIME).then_some(())
    }

    // None where the walk did not reach the end: only a folder this user may
    // not read is passed over, as the search cannot read it either.
    fn walk(&mut self, root: &Path, follows: bool, flat: bool) -> Option<Vec<Held>> {
        match root.metadata() {
            Ok(root) if root.is_dir() => {}
            Ok(_) => return Some(Vec::new()),
            Err(e) if leads_nowhere(&e) => return Some(Vec::new()),
            Err(_) => return None,
        }
        let mut out = Vec::new();
        let mut entered = HashSet::from([root.to_path_buf()]);
        let mut left: Vec<(PathBuf, Option<Vec<u8>>, Rc<Path>)> =
            vec![(root.to_path_buf(), None, root.into())];
        while let Some((dir, owner, mut repository)) = left.pop() {
            let listed = match std::fs::read_dir(&dir) {
                Ok(listed) => listed,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => continue,
                Err(_) => return None,
            };
            let mut entries = Vec::new();
            for entry in listed {
                match entry {
                    Ok(entry) => entries.push(entry),
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => break,
                    Err(_) => return None,
                }
            }
            if dir != root && entries.iter().any(|entry| entry.file_name() == ".git") {
                repository = dir.as_path().into();
            }
            for entry in entries {
                self.count()?;
                let (path, name) = (entry.path(), entry.file_name().as_bytes().to_vec());
                let kind = entry.file_type().ok()?;
                let (target, is_dir) = if kind.is_symlink() {
                    let end = path.canonicalize();
                    match end.and_then(|end| Ok((end.metadata()?.is_dir(), end))) {
                        Ok((is_dir, end)) => (Some(end), is_dir),
                        Err(e) if leads_nowhere(&e) => continue,
                        Err(_) => return None,
                    }
                } else {
                    (None, kind.is_dir())
                };
                let hit = is_protected(&path, is_dir)
                    || target.as_ref().is_some_and(|t| is_protected(t, is_dir));
                let linked = target.is_some();
                if is_dir && !(linked && hit) {
                    let next = target.unwrap_or(path);
                    if !flat && (!linked || follows && entered.insert(next.clone())) {
                        let owner = owner.clone().or_else(|| hit.then_some(name));
                        left.push((next, owner, repository.clone()));
                    }
                } else if hit || owner.is_some() {
                    let vouched = !linked && !in_named_folder(&path);
                    out.push(Held {
                        name: owner.clone().unwrap_or_else(|| name.clone()),
                        dir: owner.is_some() || is_dir,
                        own: name,
                        path: vouched.then_some(path),
                        repository: repository.clone(),
                    });
                }
            }
        }
        Some(out)
    }
}

fn is_inside(root: &Path) -> bool {
    if root.is_dir() {
        allow::matches_deny(&lower(&root.join("_")))
    } else {
        is_protected(root, false)
    }
}

// Whether a path has nothing at its end that the search could open.
fn leads_nowhere(e: &std::io::Error) -> bool {
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;
    #[cfg(not(target_os = "macos"))]
    const ELOOP: i32 = 40;
    let gone = [ErrorKind::NotFound, ErrorKind::NotADirectory];
    gone.contains(&e.kind())
        || e.kind() == ErrorKind::PermissionDenied
        || e.raw_os_error() == Some(ELOOP)
}

// Disks that do not tell the cases apart open `.ENV` as `.env`.
fn lower(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_ascii_lowercase()
}

fn is_protected(path: &Path, is_dir: bool) -> bool {
    let path = lower(path);
    let name = cwd::base(&path);
    // Most names meet no entry, whatever stands before them.
    if !entries(DENY_READ_PATHS).any(|entry| allow::glob(basename(entry), name)) {
        return false;
    }
    if is_dir {
        allow::is_listed(&path)
    } else {
        allow::matches_deny(&path)
    }
}

// Whether an entry with a folder, such as `.aws/config`, names the file. git
// does not vouch for those.
fn in_named_folder(path: &Path) -> bool {
    let path = lower(path);
    let mut named = entries(DENY_READ_PATHS).filter(|entry| entry.contains(&b'/'));
    named.any(|entry| allow::glob(&[b"*/", entry].concat(), &path))
}

#[cfg(test)]
mod tests;
