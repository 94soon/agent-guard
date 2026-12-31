//! What the words of a tree mean: their values, the program each command runs
//! and in which folder, and the role of each argument.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::rc::Rc;

use crate::cwd::{Cwd, Disk, Looks, Made, climbs};
use crate::glob::{self, meets};
use crate::roles::{self, Arg, Role};
use crate::text::{basename, captured, holds, is_one_of, name_len};
use crate::tree::*;
use crate::{braces, quote};

/// One value a word may have. `globs` holds the places of its live `*`, `?`
/// and brackets.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Value {
    pub bytes: Vec<u8>,
    pub globs: Vec<usize>,
}

const MAX_VALUES: usize = 64;
// The most the values of one word may hold together.
const MAX_BYTES: usize = 262_144;

/// What the shell around the command gives.
#[derive(Clone, Copy)]
pub struct World<'a> {
    pub home: &'a [u8],
    pub cwd: &'a [u8],
    pub path: &'a [u8],
    /// What the environment gives a variable.
    pub variable: &'a dyn Fn(&[u8]) -> Option<Vec<u8>>,
    /// Whether the caller asks in which folder a file of this name lies. Only a
    /// command that holds such a name is followed into the folders it names.
    pub is_placed: &'a dyn Fn(&[u8]) -> bool,
    pub disk: &'a dyn Disk,
}

impl World<'_> {
    fn is_set(&self, name: &[u8]) -> bool {
        (self.variable)(name).is_some()
    }

    /// Whether no entry of PATH depends on the working directory.
    fn path_is_absolute(&self) -> bool {
        self.path
            .split(|b| *b == b':')
            .all(|entry| entry.first() == Some(&b'/'))
    }

    fn names_placed(&self, word: &Word) -> bool {
        names_in(word).any(self.is_placed)
    }
}

/// Fills in the facts of `script`, which is read over `text`.
pub(crate) fn add(script: &mut Script, text: &[u8], around: &World<'_>) {
    let plain = quote::dequote(text);
    let misread: Rc<[&str]> = READ_BY
        .iter()
        .filter(|(_, name)| around.is_set(name.as_bytes()) || holds(&plain, name.as_bytes()))
        .map(|(names, _)| *names)
        .collect();
    let mut state = State {
        around,
        vars: HashMap::new(),
        cwd: Cwd::at(around.cwd),
        left: Cwd::default(),
        here: Rc::default(),
        made: Rc::default(),
        functions: Rc::default(),
        functions_move: Rc::default(),
        whole: text.into(),
        cdpath: around.is_set(b"CDPATH") || holds(&plain, b"CDPATH"),
        moves: names_cd(&plain),
        git_is_led: holds(&plain, b"GIT_")
            || [
                &b"GIT_DIR"[..],
                b"GIT_WORK_TREE",
                b"GIT_CEILING_DIRECTORIES",
            ]
            .into_iter()
            .any(|name| around.is_set(name)),
        anywhere: Rc::new(Cell::new(holds(&plain, b"chpwd"))),
        physical: false,
        trusted: !script
            .nodes
            .iter()
            .any(|n| matches!(n.kind, Kind::Unread(_))),
        sourced: false,
        written: Rc::default(),
        any_written: Rc::default(),
        linked: Rc::default(),
        depth: 0,
        looking: false,
        all_misread: Rc::new(Cell::new(misread.contains(&""))),
        misread,
        fills: Rc::default(),
        is_open: Rc::default(),
        looks: Rc::default(),
    };
    if runs_at_once(text) {
        // A command can go to what a later one makes.
        let mut ahead = state.clone();
        (ahead.functions, ahead.written) = Default::default();
        ahead.any_written = Rc::default();
        ahead.all_misread = Rc::new(Cell::new(ahead.all_misread.get()));
        ahead.looking = true;
        ahead.nodes(&mut script.nodes.to_vec(), text);
    }
    state.script(script, text);
}

// Whether a word of the text is `cd`, `pushd` or `popd`, also inside a script.
fn names_cd(text: &[u8]) -> bool {
    text.split(|b| !b.is_ascii_alphanumeric())
        .any(|word| matches!(word, b"cd" | b"pushd" | b"popd"))
}

// Whether the text may run commands at the same time: `&`, `|`, `<(`, `>(`.
fn runs_at_once(text: &[u8]) -> bool {
    [&b"<("[..], b">(", b"coproc"]
        .iter()
        .any(|word| holds(text, word))
        || (0..text.len()).any(|at| {
            let near = |other: &[u8]| {
                let before = at.checked_sub(1).and_then(|at| text.get(at));
                [before, text.get(at + 1)]
                    .into_iter()
                    .flatten()
                    .any(|b| other.contains(b))
            };
            match text[at] {
                b'|' => !near(b"|"),
                b'&' => !near(b"&<>"),
                _ => false,
            }
        })
}

type Linked = HashMap<Vec<u8>, bool>;

type Readers = HashMap<usize, (Option<Role>, Rc<Cwd>, bool)>;

#[derive(Clone)]
struct State<'a> {
    around: &'a World<'a>,
    // The text of the whole command.
    whole: Rc<[u8]>,
    // Variables this command gave a value, none for one it may have changed.
    // Any other is known at run time.
    vars: HashMap<Vec<u8>, Vec<Value>>,
    // Where the shell is if every `cd` since the last operator other than `&&`
    // worked, and where it is if one of them failed.
    cwd: Cwd,
    left: Cwd,
    // The last `cwd` a command got.
    here: Rc<Cwd>,
    made: Rc<Cell<Made>>,
    functions: Rc<RefCell<HashSet<Vec<u8>>>>,
    // Whether one of them may change the directory.
    functions_move: Rc<Cell<bool>>,
    // `cd x` may look for x in other directories than this one.
    cdpath: bool,
    // The text names `cd`, `pushd` or `popd`.
    moves: bool,
    // A variable can tell git where its repository is.
    git_is_led: bool,
    // Something that runs by itself (`trap`, `chpwd`) can move the shell.
    anywhere: Rc<Cell<bool>>,
    // `cd ..` may follow links.
    physical: bool,
    trusted: bool,
    // Only files that the shell read may have changed what a name runs.
    sourced: bool,
    // The names of the files any command so far may have written.
    written: Rc<RefCell<HashSet<Vec<u8>>>>,
    // Whether any may have written one, also of a name that is not in the text.
    any_written: Rc<Cell<bool>>,
    // The names in the paths `ln` got: folders that may not be there yet, and
    // whether it is the last of its path. `*` stands for any.
    linked: Rc<RefCell<Linked>>,
    depth: usize,
    // This read of a loop body only finds what it changes.
    looking: bool,
    // The programs whose options read another way here, as in READ_BY, and
    // whether from here on all do.
    misread: Rc<[&'static str]>,
    all_misread: Rc<Cell<bool>>,
    // What xargs puts its input in place of (`-I`).
    fills: Rc<[Vec<u8>]>,
    // Whether a jq filter in the command that is read now may read the
    // environment.
    is_open: Rc<Cell<bool>>,
    looks: Rc<Looks>,
}

// Variables that give programs options or change how they read them, with the
// programs of the table that do so. No program stands for all.
const READ_BY: [(&str, &str); 5] = [
    ("", "POSIXLY_CORRECT"),
    // The posix mode of bash sets the one above.
    ("", "SHELLOPTS"),
    ("grep egrep fgrep", "GREP_OPTIONS"),
    ("rg", "RIPGREP_CONFIG_PATH"),
    ("git", "GIT_CONFIG"),
];

const STANDARD_DIRS: [&[u8]; 5] = [
    b"/bin/",
    b"/usr/bin/",
    b"/usr/local/bin/",
    b"/opt/homebrew/bin/",
    b"/usr/sbin/",
];

impl State<'_> {
    fn script(&mut self, script: &mut Script, around: &[u8]) {
        let Script { text, nodes } = script;
        self.nodes(nodes, text.as_deref().unwrap_or(around));
    }

    // Commands that run apart, or only maybe: what they change is unsure after.
    fn apart(&mut self, nodes: &mut [Node], text: &[u8]) {
        let mut inner = self.clone();
        inner.nodes(nodes, text);
        self.trust_as(&inner);
        self.unsure_after(&inner);
    }

    // Trusts what comes next no more than the commands of `inner` leave it.
    fn trust_as(&mut self, inner: &State<'_>) {
        self.trusted &= inner.trusted;
        self.sourced &= inner.sourced;
    }

    // Only HOME has a value the command did not give it.
    fn forget(&mut self, name: &[u8]) {
        self.vars.remove(name);
        if name == b"HOME" {
            self.vars.insert(name.to_vec(), Vec::new());
        }
    }

    fn forget_all(&mut self) {
        self.vars.clear();
        self.forget(b"HOME");
    }

    fn unsure_after(&mut self, inner: &State<'_>) {
        let home = |state: &State<'_>| state.vars.get(&b"HOME"[..]).cloned();
        let moved = home(self) != home(inner);
        self.vars
            .retain(|name, value| inner.vars.get(name) == Some(value));
        if moved {
            self.forget(b"HOME");
        }
        self.cwd.join(inner.cwd.clone());
        self.physical |= inner.physical;
    }

    // What comes next runs whether every `cd` worked or not.
    fn settle(&mut self) {
        let left = std::mem::take(&mut self.left);
        self.cwd.join(left);
    }

    fn nodes(&mut self, nodes: &mut [Node], text: &[u8]) {
        // Here-documents: what their command does with them, where it runs, and
        // whether its `cd ..` may follow links.
        let mut readers = HashMap::new();
        // The state before a chain of `&&`, whose later commands may not run,
        // and before the whole list, which `&` runs apart.
        let mut chain: Option<State<'_>> = None;
        let mut list: Option<State<'_>> = None;
        // The operator before a command, and the `!` and `coproc` behind it.
        let mut before: &[u8] = b"";
        let (mut negated, mut aside) = (false, false);
        let around = std::mem::take(&mut self.left);
        for i in 0..nodes.len() {
            let next = nodes[i + 1..].iter().find(|n| n.kind != Kind::Blank);
            let after = next
                .filter(|n| n.kind == Kind::Operator)
                .map_or(&b""[..], |n| &text[n.span.clone()]);
            let node = &mut nodes[i];
            let raw = &text[node.span.clone()];
            match &mut node.kind {
                Kind::Command(_) | Kind::Compound(..) => {
                    if list.is_none() && matches!(after, b"&&" | b"||") {
                        list = Some(self.clone());
                    }
                    if before == b"&&" && chain.is_none() {
                        chain = Some(self.clone());
                    }
                    aside |= after == b"&";
                    if aside || matches!(before, b"|" | b"|&" | b"||") || after.starts_with(b"|") {
                        let mut inner = self.clone();
                        inner.left = Cwd::default();
                        inner.run(node, text, &mut readers);
                        inner.settle();
                        if aside {
                            inner.cwd = self.cwd.clone();
                        }
                        self.trust_as(&inner);
                        self.unsure_after(&inner);
                    } else {
                        self.run(node, text, &mut readers);
                    }
                    if negated {
                        self.settle();
                    }
                }
                Kind::Word(word) => self.word(word, text),
                Kind::Redirect(redirect) => self.word(&mut redirect.target, text),
                Kind::Operator => {
                    let operator = if raw == b"\n" { before } else { raw };
                    if raw != b"&&" {
                        self.only_maybe(chain.take());
                    }
                    if !matches!(operator, b"&&" | b"|" | b"|&") {
                        self.settle();
                    }
                    if !matches!(operator, b"&&" | b"||" | b"|" | b"|&") {
                        self.only_maybe(list.take().filter(|_| raw == b"&"));
                    }
                }
                Kind::Body(body) => {
                    let (reader, cwd, linked) = readers.remove(&body.id).unwrap_or_default();
                    let physical = self.physical;
                    self.physical |= linked;
                    self.body(body, reader, cwd, text);
                    self.physical = physical;
                }
                Kind::Unread(_) => {
                    self.cwd = Cwd::unknown();
                    self.makes(Made::Any);
                }
                Kind::Keyword => {
                    negated |= raw == b"!";
                    aside |= raw == b"coproc";
                }
                Kind::Blank | Kind::Comment => {}
            }
            // A list goes on over the end of a line and a here-document.
            let passed = matches!(nodes[i].kind, Kind::Blank | Kind::Comment | Kind::Body(_));
            if !passed && nodes[i].kind != Kind::Keyword && raw != b"\n" {
                let is_operator = nodes[i].kind == Kind::Operator;
                before = if is_operator { raw } else { b"" };
                (negated, aside) = (false, false);
            }
        }
        self.only_maybe(chain);
        self.settle();
        self.left = around;
    }

    fn run(&mut self, node: &mut Node, text: &[u8], readers: &mut Readers) {
        match &mut node.kind {
            Kind::Command(command) => self.command(command, text, readers),
            Kind::Compound(shape, inner) => self.compound(*shape, inner, text),
            _ => {}
        }
    }

    // What ran since `before` may not have, or not in this shell.
    fn only_maybe(&mut self, before: Option<State<'_>>) {
        if let Some(before) = before {
            let ran = self.clone();
            self.vars = before.vars;
            self.unsure_after(&ran);
        }
    }

    fn compound(&mut self, shape: Shape, nodes: &mut [Node], text: &[u8]) {
        match shape {
            Shape::Group => return self.nodes(nodes, text),
            Shape::Subshell => return self.clone().nodes(nodes, text),
            Shape::Function => {
                let names = nodes.iter().filter(|n| matches!(n.kind, Kind::Word(_)));
                let names: Vec<&[u8]> = names.map(|n| &text[n.span.clone()]).collect();
                // zsh runs these by itself.
                if names.iter().any(|name| name.starts_with(b"TRAP")) {
                    self.anywhere.set(true);
                }
                let mut functions = self.functions.borrow_mut();
                functions.extend(names.iter().map(|name| name.to_vec()));
                drop(functions);
                if self.changes_only_its_name(&names, nodes, text) {
                    // It can run at any later place.
                    if !self.looking {
                        let mut later = self.clone();
                        later.made = Rc::default();
                        later.distrust();
                        later.nodes(nodes, text);
                    }
                    return;
                }
                self.distrust();
            }
            Shape::Loop => {
                // The body may have run before: look for what it changes first,
                // once for all the loops in it.
                if !self.looking {
                    let mut after = self.clone();
                    after.looking = true;
                    after.nodes(&mut nodes.to_vec(), text);
                    self.trust_as(&after);
                    // Each round may go on from where the last one ended.
                    after.cwd.unsure |= after.cwd != self.cwd;
                    self.unsure_after(&after);
                }
                self.loop_variable(nodes, text);
            }
            _ => {}
        }
        self.apart(nodes, text);
    }

    // Whether after this function, and after a call of it, every other name still
    // runs what it did.
    fn changes_only_its_name(&self, names: &[&[u8]], nodes: &[Node], text: &[u8]) -> bool {
        // The shell runs these when something else happens.
        const HOOKS: &str = "chpwd precmd preexec periodic zshaddhistory zshexit \
                             command_not_found_handle command_not_found_handler";
        let is_plain = |b: &u8| b.is_ascii_alphanumeric() || b"_-".contains(b);
        let &[name] = names else { return false };
        let is_own = name.iter().all(is_plain)
            && !is_one_of(name, HOOKS)
            && !name.starts_with(b"TRAP")
            && !name.ends_with(b"_functions");
        if !self.trusted || !is_own {
            return false;
        }
        let mut after = self.clone();
        after.made = Rc::new(Cell::new(self.made.get()));
        after.looking = true;
        after.nodes(&mut nodes.to_vec(), text);
        if after.cwd != self.cwd {
            self.functions_move.set(true);
        }
        after.trusted && after.physical == self.physical
    }

    // `for x in a b`: x is one of the words.
    fn loop_variable(&mut self, nodes: &mut [Node], text: &[u8]) {
        let is_keyword =
            |n: &Node, word: &[u8]| n.kind == Kind::Keyword && &text[n.span.clone()] == word;
        let Some(start) = nodes.iter().position(|n| is_keyword(n, b"in")) else {
            return;
        };
        let name = nodes[..start].iter().find_map(|n| match &n.kind {
            Kind::Word(_) => Some(text[n.span.clone()].to_vec()),
            _ => None,
        });
        let mut values = Vec::new();
        for node in &mut nodes[start + 1..] {
            match &mut node.kind {
                Kind::Word(word) => {
                    self.word(word, text);
                    match &word.value {
                        Fact::Known(more) => values.extend(more.iter().cloned()),
                        _ => return,
                    }
                }
                Kind::Blank | Kind::Comment => {}
                _ => break,
            }
        }
        if let Some(name) = name.filter(|_| values.len() <= MAX_VALUES) {
            self.vars.insert(name, values);
        }
    }

    fn makes(&self, made: Made) {
        if made > self.made.get() {
            self.made.set(made);
        }
    }

    // Any name may run something else from here on.
    fn distrust(&mut self) {
        (self.trusted, self.sourced) = (false, false);
        self.forget_all();
        self.cwd.join(Cwd::unknown());
        self.physical = true;
        self.makes(Made::Any);
    }

    fn command(&mut self, command: &mut Command, text: &[u8], readers: &mut Readers) {
        let around_is_open = self.is_open.replace(false);
        // `a=x b=$a` gives each its value in turn.
        let in_turn = words_of(command).all(|w| assigns(w, text));
        for node in &mut command.nodes {
            match &mut node.kind {
                Kind::Word(word) => {
                    self.word(word, text);
                    if in_turn {
                        self.assignment(word, text);
                    }
                }
                Kind::Redirect(redirect) => self.word(&mut redirect.target, text),
                _ => {}
            }
        }
        let mut words: Vec<&mut Word> = Vec::new();
        let mut heredocs = Vec::new();
        let mut strings = Vec::new();
        for node in &mut command.nodes {
            match &mut node.kind {
                Kind::Word(word) => words.push(word),
                Kind::Redirect(redirect) => {
                    heredocs.extend(redirect.body);
                    if &text[redirect.op.clone()] == b"<<<" {
                        strings.push(&mut redirect.target);
                    }
                }
                _ => {}
            }
        }
        let mut reader = None;
        let mut at = 0;
        while at < words.len() && assigns(words[at], text) {
            words[at].role = Role::Name;
            at += 1;
        }
        if at == words.len() {
            command.name = Fact::Known(Vec::new());
        } else {
            // Some shells keep `a=x` before a builtin.
            for word in &words[..at] {
                let raw = &text[word.span.clone()];
                self.forget(&raw[..name_len(raw)]);
            }
        }
        command.cwd = self.here();
        // `IFS= read` splits only what it reads.
        let reads = words
            .get(at)
            .is_some_and(|w| &text[w.span.clone()] == b"read");
        let is_found = reads || !words[..at].iter().any(|w| finds_programs(w, text));
        command.trusted = self.trusted && is_found;
        command.sourced = self.sourced && is_found;
        // What xargs fills in: in place of these, or as more words at the end.
        let mut fills = self.fills.to_vec();
        let mut appends = false;
        // One pass for each program: a wrapper hands over to the next one.
        while at < words.len() {
            if let Some(name) = self.default_name(words[at], text) {
                words[at].value = Fact::Known(vec![plain(name)]);
            }
            let name = words[at].value.clone();
            words[at].role = Role::Name;
            let full = match name {
                Fact::Known(values) if values.len() == 1 && values[0].globs.is_empty() => {
                    values[0].bytes.clone()
                }
                Fact::Unread => break,
                _ => {
                    // It is judged like an `eval` of the same words.
                    if let Some(line) = self.split_line(&words[at..], text) {
                        command.name = Fact::Known(b"eval".to_vec());
                        for word in &mut words[at..] {
                            word.role = Role::Program("sh");
                        }
                        let script = self.inner(line, Cwd::clone(&command.cwd));
                        words[at].script = script.map(|(script, _)| script);
                        break;
                    }
                    command.name = Fact::Runtime;
                    command.trusted = false;
                    self.is_open.set(true);
                    break;
                }
            };
            let name = basename(&full).to_vec();
            let is_standard = name == full
                || STANDARD_DIRS
                    .iter()
                    .any(|dir| full.strip_prefix(*dir) == Some(&name));
            let lower = name.to_ascii_lowercase();
            let is_as_named = is_standard
                && !self.written.borrow().iter().any(|w| glob::fits(w, &lower))
                && !self.functions.borrow().contains(&name);
            command.trusted &= is_as_named;
            command.sourced &= is_as_named;
            let is_shell = is_one_of(&name, "sh bash dash zsh ksh ash");
            let mode = |w: &[u8]| w.ends_with(b"posix") || is_shell && w == b"allexport";
            let mut options = words[at + 1..].iter().filter_map(|w| literal(w));
            if (is_shell || name == b"set") && options.any(mode) {
                self.all_misread.set(true);
            }
            let misread =
                self.all_misread.get() || self.misread.iter().any(|names| is_one_of(&name, names));
            command.sourced &= !misread;
            command.name = Fact::Known(name.clone());
            // zsh: `repeat 2 cd x`, and `- cd x`.
            let hands_over = matches!(name.as_slice(), b"repeat" | b"-") && at + 1 < words.len();
            if self.moves && hands_over {
                self.cwd.join(Cwd::unknown());
                command.cwd = self.here();
            }
            let args: Vec<Arg<'_>> = words[at + 1..].iter().map(|w| arg(w, text)).collect();
            let (mut assigned, is_open) = roles::roles_of(&name, &args);
            if is_open {
                self.is_open.set(true);
            }
            if !command.trusted {
                assigned = roles::assign(b"", &args);
                if roles::may_filter(&name, &args) {
                    self.is_open.set(true);
                }
            }
            let mut stdin = roles::stdin(&name, &args).filter(|_| command.trusted);
            // What a shell or a wrapper runs is still read.
            let runs = |role: Role| matches!(role, Role::Command | Role::Program("sh"));
            if misread && !assigned.iter().any(|a| runs(a.0)) && !stdin.is_some_and(runs) {
                command.trusted = false;
                (assigned, stdin) = (roles::assign(b"", &args), None);
            }
            reader = stdin;
            for word in &mut strings {
                word.role = stdin.unwrap_or(Role::Unknown);
            }
            let mut next = words.len();
            let start = command.cwd.clone();
            for (i, (role, from)) in assigned.into_iter().enumerate() {
                if role == Role::Command {
                    next = at + 1 + i;
                    break;
                }
                let word = &mut words[at + 1 + i];
                (word.role, word.from) = (role, from);
                if role == Role::Chdir {
                    // Each `-C` of git goes on from the one before. Of env and
                    // sudo only the last one counts.
                    let base = if name == b"git" { &command.cwd } else { &start };
                    let to = literal(word).filter(|_| !is_filled(word, &fills));
                    let to = to.map(|to| base.entered(&to[from..], self.around.disk));
                    let mut cwd = to.unwrap_or_else(Cwd::unknown);
                    cwd.made = self.made.get();
                    command.cwd = Rc::new(cwd);
                }
            }
            // The options in the text of `env -S` count like those before it.
            if name == b"env" && words[at + 1..].iter().any(|w| starts_with_option(w)) {
                let mut cwd = Cwd::clone(&command.cwd);
                cwd.join(Cwd::clone(&start));
                command.cwd = Rc::new(cwd);
            }
            if name == b"xargs" {
                let more = replaced(&words[at + 1..next]);
                appends |= more.is_empty();
                fills.extend(more);
            }
            if next == words.len() {
                break;
            }
            command.wrappers.push(name);
            at = next;
            // `env -u x a=1 cat`, and the same of sudo.
            while words.get(at).is_some_and(|w| assigns(w, text)) {
                command.trusted &= !finds_programs(words[at], text);
                words[at].role = Role::Name;
                at += 1;
            }
        }
        let args = words.get_mut(at + 1..).unwrap_or_default();
        if args.iter().any(|w| self.around.names_placed(w)) {
            let name = match &command.name {
                Fact::Known(name) => Some(&name[..]),
                _ => None,
            };
            if let Some(cwd) = self.other_folder(name, &command.cwd, args, &fills, appends) {
                command.cwd = Rc::new(cwd);
            }
        }
        if !command.trusted && enters(words.iter().map(|w| &**w)) {
            self.cwd.join(Cwd::unknown());
            command.cwd = self.here();
        }
        // The `PWD` a shell gets behind `env -C` is not its directory, so that
        // it starts where the links lead.
        let physical = self.physical;
        self.physical |= words.iter().any(|w| w.role == Role::Chdir);
        readers.extend(
            heredocs
                .iter()
                .map(|id| (*id, (reader, command.cwd.clone(), self.physical))),
        );
        let cwd = Cwd::clone(&command.cwd);
        let around = std::mem::replace(&mut self.fills, fills.into());
        self.scripts(&mut words[at..], &command.name, &cwd);
        self.scripts(&mut strings, &Fact::Unread, &cwd);
        self.fills = around;
        self.physical = physical;
        // The filter can also be that of a program that this one starts.
        let is_open = self.is_open.get();
        for node in &mut command.nodes {
            match &mut node.kind {
                Kind::Word(word) => word.is_open = is_open,
                Kind::Redirect(redirect) => redirect.target.is_open = is_open,
                _ => {}
            }
        }
        self.is_open.set(is_open || around_is_open);
        self.effects(command, text);
    }

    // The program that `${A_B:-name}` starts, where the environment gives A_B no
    // other value and the command only asks for it in this way. The shells
    // themselves set none with such a name.
    fn default_name(&self, word: &Word, text: &[u8]) -> Option<Vec<u8>> {
        let mut pieces = word.pieces.iter().filter(|p| p.part != Part::Mark);
        let (Some(piece), None) = (pieces.next(), pieces.next()) else {
            return None;
        };
        let raw = text[piece.span.clone()].strip_prefix(b"${")?;
        let (variable, rest) = raw.split_at(name_len(raw));
        let name = rest.strip_prefix(b":-")?.strip_suffix(b"}")?;
        let is_plain = |b: &u8| b.is_ascii_alphanumeric() || b"_-".contains(b);
        let of_shell = [&b"BASH_"[..], b"ZSH_", b"COMP_"];
        if name.is_empty()
            || !name.iter().all(is_plain)
            || !variable.iter().skip(1).any(|b| *b == b'_')
            || of_shell.iter().any(|start| variable.starts_with(start))
        {
            return None;
        }
        let asked = [b"${", variable, b":-"].concat();
        let count = |part: &[u8]| memchr::memmem::find_iter(&self.whole, part).count();
        let value = (self.around.variable)(variable).unwrap_or_default();
        ((value.is_empty() || value == name) && count(variable) == count(&asked))
            .then(|| name.to_vec())
    }

    // Where a program with these arguments may work, if that can be another
    // folder than `from`. One that is not in the table, or gets an option that is
    // not, may work in any folder its words name. Also marks the words that do
    // not reach it as they are written.
    fn other_folder(
        &self,
        name: Option<&[u8]>,
        from: &Cwd,
        args: &mut [&mut Word],
        fills: &[Vec<u8>],
        appends: bool,
    ) -> Option<Cwd> {
        let is_placed = |w: &Word| self.around.names_placed(w);
        // The command that find runs is among its words, and that of xargs where
        // the table lacks one of its options.
        let is_exec = |w: &Word| literal(w).is_some_and(|w| is_one_of(w, EXEC));
        let is_xargs = name == Some(b"xargs");
        let finds = name.is_some_and(|name| name.ends_with(b"find") || name == b"bfs")
            || args.first().is_some_and(|w| literal(w) == Some(b"find"));
        let runs = match args.iter().position(|w| is_exec(w)) {
            Some(at) if finds => at,
            None if finds => args.len(),
            _ => 0,
        };
        let fills_in = |name: &[u8]| is_one_of(basename(name), FILLS);
        let takes_place = finds
            || is_xargs
            || name.is_none_or(fills_in)
            || args.iter().any(|w| literal(w).is_some_and(fills_in));
        let has_place = |w: &Word| takes_place && has_place(w);
        let run = &args[runs..];
        let fills_folder = appends
            || is_xargs
            || args.iter().any(|w| is_filled(w, fills))
            || run.iter().any(|w| is_placed(w)) && run.iter().any(|w| has_place(w));
        let is_open = |w: &Word| w.role == Role::Unknown || w.role == Role::Option && is_placed(w);
        let is_elsewhere = args.iter().any(|w| is_open(w));
        let folder = is_elsewhere.then(|| match fills_folder {
            true => Cwd::unknown(),
            false => self.named_folders(from, name == Some(b"env"), args),
        });
        for (i, word) in args.iter_mut().enumerate() {
            let runs_it = i >= runs && matches!(word.role, Role::Unknown | Role::Option);
            word.hidden |= is_filled(word, fills)
                || runs_it && (has_place(word) || (finds || is_xargs) && moves_first(word));
        }
        folder
    }

    // The command that `c='rg x'; $c .` runs, where the value of the first word
    // is known.
    fn split_line(&self, words: &[&mut Word], text: &[u8]) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        for piece in &words[0].pieces {
            match &piece.part {
                Part::Mark => {}
                Part::Text => line.extend_from_slice(&text[piece.span.clone()]),
                Part::Param(Some(name), _) => match &self.variable(name, Quote::Double)?[..] {
                    [value] => line.extend_from_slice(&value.bytes),
                    _ => return None,
                },
                _ => return None,
            }
        }
        for word in &words[1..] {
            let plain = |b: &u8| b.is_ascii_alphanumeric() || b"-_./=:,@%+".contains(b);
            line.push(b' ');
            line.extend_from_slice(match literal(word) {
                Some(value) if value.iter().all(plain) => value,
                _ => &text[word.span.clone()],
            });
        }
        Some(line)
    }

    // Where a program that starts in `from` may work with these words: in a
    // folder one of them names, or a later one from there.
    fn named_folders(&self, from: &Cwd, is_env: bool, args: &[&mut Word]) -> Cwd {
        let mut cwd = from.clone();
        let mut seen = HashSet::new();
        for word in args {
            let globs = match &word.value {
                Fact::Known(values) => values.iter().any(|v| !v.globs.is_empty()),
                _ => return Cwd::unknown(),
            };
            let moves = matches!(literal(word), Some(b"-execdir" | b"-okdir"));
            // What `env -S` gets can go anywhere before it runs the other words.
            let splits = is_env && literal(word).is_some_and(splits_text);
            if moves || splits || globs && self.cwd.unsure {
                return Cwd::unknown();
            }
            let mut names: Vec<Vec<u8>> = names_in(word).map(<[u8]>::to_vec).collect();
            for name in names.clone().iter().filter(|_| globs) {
                names.extend(self.cwd.folders(name, self.around.disk, &self.looks));
            }
            for name in names {
                if seen.contains(&name) {
                    continue;
                }
                let to = cwd.folder(&name, self.around.disk, &self.looks);
                let known = cwd.dirs.len();
                if to == Cwd::default() && self.links_folder(&name) {
                    return Cwd::unknown();
                }
                cwd.join(to);
                if cwd.unsure || self.looks.are_over() {
                    return Cwd::unknown();
                }
                if cwd.dirs.len() > known {
                    seen.clear();
                }
                seen.insert(name);
            }
        }
        cwd
    }

    // Whether `ln` may make the folder `path`, or one above it.
    fn links_folder(&self, path: &[u8]) -> bool {
        may_be_linked(&self.linked.borrow(), path, |_| true)
    }

    // The words a shell runs in `cwd`. `eval` and ssh join theirs with blanks,
    // and what `env -S` gets can start with more options of env.
    fn scripts(&mut self, words: &mut [&mut Word], name: &Fact<Vec<u8>>, cwd: &Cwd) {
        let before: &[u8] = match name {
            Fact::Known(name) if name == b"env" => b"env ",
            _ => b"",
        };
        let joins = matches!(name, Fact::Known(name) if name == b"eval" || name == b"ssh");
        let is_run = |w: &&mut Word| w.role == Role::Program("sh");
        // Behind the first of the words that are joined, an option is one too.
        // eval has none of its own.
        let first = match name {
            Fact::Known(name) if name == b"eval" && words[0].role == Role::Name => 1,
            _ => words.iter().position(&is_run).unwrap_or(words.len()),
        };
        let mut run: Vec<&mut &mut Word> = words[first..]
            .iter_mut()
            .filter(|w| joins || is_run(w))
            .collect();
        if joins && run.len() > 1 {
            let texts: Option<Vec<&[u8]>> = run.iter().map(|w| literal(w)).collect();
            if let Some(texts) = texts {
                let script = self.inner(texts.join(&b' '), cwd.clone());
                run[0].script = script.map(|(script, _)| script);
            }
            return;
        }
        for word in run {
            if let Some(text) = literal(word) {
                let script = self.inner([before, &text[word.from..]].concat(), cwd.clone());
                word.script = script.map(|(script, _)| script);
            }
        }
    }

    // `text` as another shell reads it, and where that ends: it starts in
    // `cwd`, and sees no variable but the exported ones.
    fn inner(&self, text: Vec<u8>, cwd: Cwd) -> Option<(Script, Cwd)> {
        if self.depth == MAX_DEPTH / 4 {
            return None;
        }
        let mut script = read_at(&text, self.depth * 4);
        let home = |(name, _): &(&Vec<u8>, &Vec<Value>)| name.as_slice() == b"HOME";
        let mut inner = State {
            vars: self
                .vars
                .iter()
                .filter(home)
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            cwd,
            depth: self.depth + 1,
            ..self.clone()
        };
        let is_read = !matches!(script.nodes.last(), Some(n) if matches!(n.kind, Kind::Unread(_)));
        inner.trusted &= is_read;
        inner.sourced &= is_read;
        inner.nodes(&mut script.nodes, &text);
        script.text = Some(text);
        Some((script, inner.cwd))
    }

    // The files a command may write: all it names, once one of them is written
    // or of an unknown role, for a copy keeps the name of its source.
    fn writes(&self, command: &Command, text: &[u8]) {
        let mut named = Vec::new();
        let mut writes = false;
        for node in &command.nodes {
            match &node.kind {
                Kind::Word(word) => {
                    // `sed 'w bin/jq'`: any name in the program.
                    if let (Role::Program(language), Some(program)) = (word.role, literal(word)) {
                        if language != "sh" && roles::can_open(language, program) {
                            let apart = |b: &u8| b"/ \t\n;\"'>".contains(b);
                            let is_glob = |name: &[u8]| name.iter().any(|b| b"*?".contains(b));
                            let is_said = language == "sed" && roles::sed_only_writes(program);
                            let names = program
                                .split(apart)
                                .filter(|name| !is_said || !is_glob(name))
                                .map(<[u8]>::to_ascii_lowercase);
                            self.written.borrow_mut().extend(names);
                        }
                    }
                    writes |= matches!(word.role, Role::Write | Role::Unknown);
                    if matches!(word.role, Role::Write | Role::Unknown | Role::Read) {
                        named.push(word);
                    }
                }
                Kind::Redirect(r) if text[r.op.clone()].contains(&b'>') => {
                    let is_file = &text[r.op.clone()] != b">&"
                        && literal(&r.target) != Some(&b"/dev/null"[..]);
                    writes |= is_file;
                    named.extend(Some(&r.target).filter(|_| is_file));
                }
                _ => {}
            }
        }
        if writes && !sources(&command.name) {
            self.any_written.set(true);
        }
        for word in named.into_iter().filter(|_| writes) {
            let Fact::Known(values) = &word.value else {
                continue;
            };
            let names = values.iter().filter_map(|v| {
                // `:` can stand in the brackets of a glob.
                let ends: &[u8] = if v.globs.is_empty() { b"/=:" } else { b"/" };
                let name = v.bytes.rsplit(|b| ends.contains(b)).next()?;
                // A bare `*` says nothing about a name.
                let says = name.iter().any(u8::is_ascii_alphanumeric);
                let mut name = name.to_ascii_lowercase();
                if let Some(at) = name.iter().position(|b| b"?[".contains(b)) {
                    name.truncate(at);
                    name.push(b'*');
                }
                says.then_some(name)
            });
            self.written.borrow_mut().extend(names);
        }
    }

    // What a command does to the ones after it.
    fn effects(&mut self, command: &Command, text: &[u8]) {
        self.writes(command, text);
        let words: Vec<&Word> = words_of(command).collect();
        // `$_` is the last word of the command before.
        match words.last().map(|w| &w.value) {
            Some(Fact::Known(values)) => self.vars.insert(b"_".to_vec(), values.clone()),
            _ => self.vars.remove(&b"_"[..]),
        };
        let Fact::Known(name) = &command.name else {
            // It may be `source` or `alias`.
            return self.distrust();
        };
        self.makes(makes(name));
        if makes(name) == Made::Any && !sources(&command.name) {
            self.any_written.set(true);
        }
        if self.functions.borrow().contains(name) {
            if self.functions_move.get() {
                self.cwd.join(Cwd::unknown());
            }
            self.forget_all();
            return self.makes(Made::Any);
        }
        // The names of the wrappers and of the command, then what it gets.
        let is_name = |w: &&Word| w.role == Role::Name && !assigns(w, text);
        let at = words.iter().rposition(is_name).map_or(0, |at| at + 1);
        let args = &words[at..];
        let mut names = words.iter().copied().filter(is_name).map(literal);
        match name.as_slice() {
            b"set" if words[1..].iter().any(|w| turns_physical(w)) => self.physical = true,
            b"ln" => {
                for word in args {
                    let mut linked = self.linked.borrow_mut();
                    let Some(path) = literal(word) else {
                        linked.insert(b"*".to_vec(), false);
                        continue;
                    };
                    let names = path.split(|b| b"/=".contains(b));
                    let names = names.filter(|n| !matches!(*n, b"" | b"." | b".."));
                    // The last one is the link, or a folder that gets it.
                    let mut names = names.rev();
                    if let Some(last) = names.next() {
                        linked.insert(last.to_vec(), true);
                    }
                    for name in names {
                        linked.entry(name.to_vec()).or_insert(false);
                    }
                }
            }
            b"cd" | b"pushd" | b"popd" => {
                // Behind any other name, or by its path, it moves a process of
                // its own. In some shells `time` is a program, and `command`
                // runs only programs.
                const HERE: [&[u8]; 5] = [b"builtin", b"command", b"nocorrect", b"noglob", b"time"];
                let stays = |w: &Vec<u8>| matches!(w.as_slice(), b"command" | b"time");
                let may_stay = command.wrappers.iter().any(stays);
                if !names.all(|w| w.is_some_and(|w| w == name || HERE.contains(&w))) {
                    return;
                }
                let mut to = self.moved(name, args);
                if may_stay {
                    to.join(self.cwd.clone());
                }
                self.left.join(std::mem::replace(&mut self.cwd, to));
                if !self.around.path_is_absolute() {
                    self.distrust();
                }
            }
            // An alias or an extension can stand for any command of theirs.
            b"gh" | b"git"
                if words
                    .iter()
                    .filter_map(|w| literal(w))
                    .any(|w| matches!(w, b"alias" | b"extension" | b"config")) =>
            {
                self.written.borrow_mut().insert(name.clone());
            }
            // What a sourced file does is not in the text: it could open a file
            // itself just as well as go to another directory. One that a command
            // before wrote is in the text.
            b"source" | b"." | b"unalias" | b"enable" | b"hash" | b"autoload" => {
                let (cwd, trusted) = (self.cwd.clone(), self.trusted || self.sourced);
                self.distrust();
                self.cwd = cwd;
                let is_file = |w: &&Word| literal(w).is_some_and(|w| !w.starts_with(b"/dev/"));
                self.sourced = trusted
                    && !self.any_written.get()
                    && sources(&command.name)
                    && args.first().is_some_and(is_file);
            }
            b"trap" => {
                // No `cd` leads to this name.
                let start = Cwd::at(b"/\0");
                let stays = args.first().and_then(|w| literal(w)).is_some_and(|action| {
                    let end = self.inner(action.to_vec(), start.clone());
                    end.is_some_and(|(_, end)| end == start)
                });
                let at_end = |w: &&Word| matches!(literal(w), Some(b"EXIT" | b"0"));
                if !stays && !args.iter().skip(1).all(at_end) {
                    self.anywhere.set(true);
                }
                self.distrust();
            }
            // A glob without a match stays as it is written, as in sh.
            b"setopt" if args.iter().all(|w| literal(w) == Some(b"nonomatch")) => {}
            b"eval" | b"alias" | b"setopt" | b"shopt" | b"emulate" => self.distrust(),
            b"export" | b"declare" | b"typeset" | b"local" | b"readonly" | b"read" | b"unset"
            | b"mapfile" | b"readarray" | b"getopts" | b"let" | b"printf" => {
                // Other options (`typeset -L4`) change the value on its way.
                // `export PATH` changes nothing.
                let is_bare = |w: &Word| {
                    name == b"export" && literal(w).is_some_and(|w| w.len() == name_len(w))
                };
                let as_given = words[1..].iter().all(|w| match literal(w) {
                    Some([b'-', letters @ ..]) => letters.iter().all(|b| b"rxg".contains(b)),
                    _ => true,
                });
                let exports = name == b"export"
                    || words[1..].iter().any(|w| {
                        literal(w).is_some_and(|w| w.starts_with(b"-") && w.contains(&b'x'))
                    });
                if exports && words[1..].iter().any(|w| may_misread(w, text)) {
                    self.all_misread.set(true);
                }
                for word in &words[1..] {
                    if name != b"printf" && finds_programs(word, text) && !is_bare(word) {
                        return self.distrust();
                    } else if !as_given {
                        self.forget_all();
                    } else if assigns(word, text) {
                        self.assignment(word, text);
                    } else if literal(word).is_some() {
                        self.forget(&assigned_name(word, text));
                    } else if name != b"printf" {
                        self.forget_all();
                    }
                }
            }
            _ => {}
        }
    }

    fn assignment(&mut self, word: &Word, text: &[u8]) {
        let raw = &text[word.span.clone()];
        let name = &raw[..name_len(raw)];
        if finds_programs(word, text) {
            return self.distrust();
        }
        let sets = raw.get(name.len()) == Some(&b'=');
        let appends = raw.get(name.len()) == Some(&b'+');
        let before = match self.vars.get(name).map(Vec::as_slice) {
            Some([one]) if appends => Some(one),
            _ => None,
        };
        let value = match &word.value {
            Fact::Known(values) if sets || before.is_some() => Some(values),
            _ => None,
        };
        let Some(values) = value else {
            return self.forget(name);
        };
        let skip = name.len() + 1 + usize::from(appends);
        let values = values.iter().map(|v| {
            let mut value = match before {
                Some(before) => before.clone(),
                None => Value::default(),
            };
            // An assignment expands no glob.
            value.push(&plain(v.bytes[skip..].to_vec()));
            value
        });
        let values = values.collect();
        self.vars.insert(name.to_vec(), values);
    }

    fn here(&mut self) -> Rc<Cwd> {
        let made = self.made.get();
        if (&self.here.dirs, self.here.unsure, self.here.made)
            != (&self.cwd.dirs, self.cwd.unsure, made)
        {
            let cwd = self.cwd.clone();
            self.here = Rc::new(Cwd { made, ..cwd });
        }
        self.here.clone()
    }

    // Where a `cd` or `pushd` with these arguments leads if it works.
    fn moved(&mut self, name: &[u8], args: &[&Word]) -> Cwd {
        let mut to = None;
        for word in args {
            match literal(word) {
                Some(b"-P") => self.physical = true,
                Some(b"-L" | b"--") => {}
                // `cd -`, `pushd +1`, and `cd old new` of zsh.
                Some([b'-' | b'+', ..]) | None => return Cwd::unknown(),
                Some(_) if is_filled(word, &self.fills) => return Cwd::unknown(),
                Some(path) if to.is_none() => to = Some(path.to_vec()),
                Some(_) => return Cwd::unknown(),
            }
        }
        let to = match (to, self.home().as_deref()) {
            (Some(to), _) if name != b"popd" => to,
            (None, Some([home])) if name == b"cd" => home.bytes.clone(),
            _ => return Cwd::unknown(),
        };
        let first = to.split(|b| *b == b'/').next();
        let elsewhere = self.cdpath && !matches!(first, Some(b"" | b"." | b".."));
        if elsewhere || self.physical && climbs(&to) {
            return Cwd::unknown();
        }
        let mut to = self.cwd.below(&to);
        to.unsure |= self.anywhere.get();
        to
    }

    fn body(&mut self, body: &mut Body, reader: Option<Role>, cwd: Rc<Cwd>, text: &[u8]) {
        self.word(&mut body.text, text);
        body.text.role = reader.unwrap_or(Role::Unknown);
        if body.text.role != Role::Program("sh") {
            return;
        }
        if let Some(value) = literal(&body.text) {
            let mut value = value.to_vec();
            if body.strip {
                let lines: Vec<&[u8]> = value
                    .split(|b| *b == b'\n')
                    .map(|line| &line[line.iter().take_while(|b| **b == b'\t').count()..])
                    .collect();
                value = lines.join(&b'\n');
            }
            let script = self.inner(value, Cwd::clone(&cwd));
            body.script = script.map(|(script, _)| script);
        }
    }

    // The value of a word, and the commands inside it.
    fn word(&mut self, word: &mut Word, text: &[u8]) {
        self.pieces(&mut word.pieces, text);
        word.value = if word.pieces.iter().any(|p| p.part == Part::Brace) {
            self.braces(&text[word.span.clone()])
        } else {
            self.value(&word.pieces, text)
        };
        // xargs fills in a part of it, or it lies below a link of `ln`.
        word.hidden |= is_filled(word, &self.fills) || self.is_below_link(word);
    }

    fn is_below_link(&self, word: &Word) -> bool {
        let linked = self.linked.borrow();
        !linked.is_empty()
            && names_in(word)
                .filter(|n| (self.around.is_placed)(n))
                .any(|name| {
                    let end = name.iter().rposition(|b| *b == b'/').unwrap_or(0);
                    let above = &name[..end];
                    may_be_linked(&linked, above, |is_link| is_link)
                        || end > 0
                            && linked.contains_key(&b"*"[..])
                            && self.cwd.folder(above, self.around.disk, &self.looks)
                                == Cwd::default()
                })
    }

    fn pieces(&mut self, pieces: &mut [Piece], text: &[u8]) {
        for piece in pieces {
            // `${a:=b}` and `$((a = 1))` give a variable another value.
            let raw = &text[piece.span.clone()];
            let counts = |raw: &[u8]| holds(raw, b"++") || holds(raw, b"--");
            if match piece.part {
                Part::Param(None, _) => raw.contains(&b'='),
                Part::Arithmetic(_) => raw.contains(&b'=') || counts(raw),
                _ => false,
            } {
                self.forget_all();
            }
            match &mut piece.part {
                Part::Code(script) => {
                    let mut inner = self.clone();
                    inner.script(script, text);
                }
                Part::Param(_, inner) | Part::Arithmetic(inner) => self.pieces(inner, text),
                Part::Array(nodes) => self.nodes(nodes, text),
                _ => {}
            }
        }
    }

    fn braces(&self, raw: &[u8]) -> Fact<Vec<Value>> {
        let Ok(expanded) = braces::expand(raw) else {
            return Fact::Unread;
        };
        let expanded = captured(expanded);
        let mut values = Vec::new();
        for node in read(&expanded).nodes {
            let Kind::Command(command) = node.kind else {
                return Fact::Unread;
            };
            for node in command.nodes {
                match node.kind {
                    Kind::Word(word) if values.len() < MAX_VALUES => {
                        match self.value(&word.pieces, &expanded) {
                            Fact::Known(more) => values.extend(more),
                            other => return other,
                        }
                    }
                    Kind::Blank => {}
                    _ => return Fact::Unread,
                }
            }
        }
        Fact::Known(values)
    }

    // What `$(git rev-parse --show-toplevel)` prints where only the disk tells.
    fn printed_top(&self, script: &Script, text: &[u8], quote: Quote) -> Option<Vec<u8>> {
        let mut nodes = nodes_inside(script, script.text.as_deref().unwrap_or(text));
        let (Some(Kind::Command(command)), None) = (nodes.next().map(|n| &n.kind), nodes.next())
        else {
            return None;
        };
        let words: Option<Vec<&[u8]>> = words_of(command).map(literal).collect();
        let asks = words? == [&b"git"[..], b"rev-parse", b"--show-toplevel"];
        let made = command.cwd.made;
        if !asks || !command.trusted || self.git_is_led || made != Made::Nothing {
            return None;
        }
        let folder = Path::new(OsStr::from_bytes(command.cwd.one()?));
        let top = self.around.disk.top(folder)?.into_os_string().into_vec();
        // Without quotes the shell would split it.
        let is_plain = |b: &u8| b.is_ascii_alphanumeric() || b"/._-+@".contains(b);
        (quote == Quote::Double || top.iter().all(is_plain)).then_some(top)
    }

    fn value(&self, pieces: &[Piece], text: &[u8]) -> Fact<Vec<Value>> {
        let mut values = vec![Value::default()];
        let mut runtime = false;
        for piece in pieces {
            let raw = &text[piece.span.clone()];
            let more: Vec<Value> = match &piece.part {
                Part::Mark => continue,
                Part::Text if piece.quote == Quote::Ansi => match quote::ansi(raw) {
                    Some(bytes) => vec![plain(bytes)],
                    None => return Fact::Unread,
                },
                Part::Text | Part::Brace => vec![plain(raw.to_vec())],
                Part::Glob => vec![Value {
                    bytes: raw.to_vec(),
                    globs: vec![0],
                }],
                Part::Tilde => match self.home() {
                    Some(home) => home,
                    None => {
                        runtime = true;
                        continue;
                    }
                },
                Part::Unsure => return Fact::Unread,
                Part::Param(Some(name), _) => match self.variable(name, piece.quote) {
                    Some(values) => values,
                    None => {
                        runtime = true;
                        continue;
                    }
                },
                Part::Code(script) => match printed_body(script, text)
                    .or_else(|| self.printed_top(script, text, piece.quote))
                {
                    Some(bytes) => vec![plain(bytes)],
                    None => {
                        runtime = true;
                        continue;
                    }
                },
                Part::Param(..) | Part::Arithmetic(_) | Part::Array(_) => {
                    runtime = true;
                    continue;
                }
            };
            let size: usize = values.iter().chain(&more).map(|v| v.bytes.len()).sum();
            if values.len() * more.len() > MAX_VALUES || size * more.len() > MAX_BYTES {
                return Fact::Unread;
            }
            values = match &more[..] {
                [one] => {
                    for value in &mut values {
                        value.push(one);
                    }
                    values
                }
                _ => more
                    .iter()
                    .flat_map(|end| {
                        values.iter().map(|start| {
                            let mut value = start.clone();
                            value.push(end);
                            value
                        })
                    })
                    .collect(),
            };
        }
        if runtime {
            Fact::Runtime
        } else {
            Fact::Known(values)
        }
    }

    fn home(&self) -> Option<Vec<Value>> {
        self.variable(b"HOME", Quote::Double)
    }

    // None when only the shell knows it, or it may be several words.
    fn variable(&self, name: &[u8], quote: Quote) -> Option<Vec<Value>> {
        let values = match (self.vars.get(name), name, self.cwd.one()) {
            (Some(values), ..) if values.is_empty() => return None,
            (Some(values), ..) => values.clone(),
            (None, b"HOME", _) => vec![plain(self.around.home.to_vec())],
            (None, b"PWD", Some(cwd)) => vec![plain(cwd.to_vec())],
            _ => return None,
        };
        if quote == Quote::Double {
            // A loop over a glob gives the names it found, quoted or not.
            return Some(values);
        }
        let splits = |v: &Value| v.bytes.is_empty() || v.bytes.iter().any(|b| b" \t\n".contains(b));
        if values.iter().any(splits) {
            return None;
        }
        // Unquoted, what looks like a glob is one.
        let live = values.into_iter().map(|v| Value {
            globs: (0..v.bytes.len())
                .filter(|at| b"*?[]".contains(&v.bytes[*at]))
                .collect(),
            bytes: v.bytes,
        });
        Some(live.collect())
    }
}

impl Value {
    fn push(&mut self, more: &Value) {
        let at = self.bytes.len();
        self.globs.extend(more.globs.iter().map(|glob| glob + at));
        self.bytes.extend_from_slice(&more.bytes);
    }
}

const EXEC: &str = "-exec -execdir -ok -okdir";

// The other programs that fill in `{}` in the command they run.
const FILLS: &str = "entr fd fdfind parallel rush watchexec xe";

// Whether xargs or find puts something else in place of a part of the word.
fn is_filled(word: &Word, fills: &[Vec<u8>]) -> bool {
    let Fact::Known(values) = &word.value else {
        return false;
    };
    let mut fills = fills.iter();
    fills.any(|fill| values.iter().any(|v| holds(&v.bytes, fill)))
}

// Whether a program may fill in a part of the word: `{}`, or `{1}`, `{//}` and
// the like of parallel.
fn has_place(word: &Word) -> bool {
    let Fact::Known(values) = &word.value else {
        return false;
    };
    let is_place = |rest: &[u8]| {
        let inside = |b: &&u8| b.is_ascii_digit() || b"/.#%+-".contains(b);
        let end = rest.iter().take_while(inside).count();
        matches!(rest.get(end), Some(b'}')) || rest.starts_with(b"=")
    };
    let mut starts = values.iter().flat_map(|v| {
        let open = (0..v.bytes.len()).filter(|at| v.bytes[*at] == b'{');
        open.map(|at| &v.bytes[at + 1..])
    });
    starts.any(is_place)
}

// More names than this that a glob may stand for are not compared.
const MOST_LINKED: usize = 64;

// Whether a name in `path` is one that `ln` got and that `counts`.
fn may_be_linked(linked: &Linked, path: &[u8], counts: impl Fn(bool) -> bool) -> bool {
    if linked.is_empty() || path.is_empty() {
        return false;
    }
    let is_glob = |name: &[u8]| name.iter().any(|b| b"*?[".contains(b));
    linked.get(&b"*"[..]).is_some_and(|last| counts(*last))
        || path.split(|b| *b == b'/').any(|name| {
            if is_glob(name) {
                let mut known = linked.iter();
                linked.len() > MOST_LINKED || known.any(|(n, last)| counts(*last) && meets(name, n))
            } else {
                linked.get(name).is_some_and(|last| counts(*last))
            }
        })
}

// Whether this option of env takes a text to split.
fn splits_text(word: &[u8]) -> bool {
    match word {
        [b'-', b'-', long @ ..] => long.starts_with(b"s"),
        [b'-', letters @ ..] => letters.contains(&b'S'),
        _ => false,
    }
}

// Whether the word is a script that goes to another folder.
fn moves_first(word: &Word) -> bool {
    literal(word).is_some_and(|w| w.contains(&b' ') && names_cd(w))
}

// What xargs with these options replaces: an empty name stands for any.
fn replaced(options: &[&mut Word]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (i, word) in options.iter().enumerate() {
        let letters = literal(word).and_then(|w| w.strip_prefix(b"-"));
        let Some((letters, at)) =
            letters.and_then(|w| Some((w, w.iter().position(|b| *b == b'I')?)))
        else {
            continue;
        };
        let next = options.get(i + 1).and_then(|w| literal(w));
        out.push(match &letters[at + 1..] {
            b"" => next.unwrap_or_default().to_vec(),
            glued => glued.to_vec(),
        });
    }
    out
}

// Whether the text `env -S` gets starts with more options.
fn starts_with_option(word: &Word) -> bool {
    word.role == Role::Program("sh")
        && literal(word).is_some_and(|w| w[word.from..].trim_ascii_start().starts_with(b"-"))
}

// Whether this word of `export` may be one of READ_BY, put together from parts.
fn may_misread(word: &Word, text: &[u8]) -> bool {
    match literal(word) {
        Some(value) => {
            let name = &value[..name_len(value)];
            READ_BY.iter().any(|(_, known)| known.as_bytes() == name)
        }
        None => !assigns(word, text),
    }
}

// `set -P` or `set -o physical`.
fn turns_physical(word: &Word) -> bool {
    literal(word).is_none_or(|w| w == b"physical" || w.starts_with(b"-") && w.contains(&b'P'))
}

fn sources(name: &Fact<Vec<u8>>) -> bool {
    matches!(name, Fact::Known(name) if matches!(name.as_slice(), b"source" | b"."))
}

/// What a program makes that `cd` can go to.
pub fn makes(name: &[u8]) -> Made {
    const NOTHING: &str = "pushd popd [ test : printf export unset set read local declare typeset \
         readonly setopt shift wait exit return break continue mkdir touch";
    if is_one_of(name, "cp mv ln install rsync ditto") {
        Made::Copies
    } else if name.is_empty() || is_inert(name) || is_one_of(name, NOTHING) {
        Made::Nothing
    } else {
        Made::Any
    }
}

fn plain(bytes: Vec<u8>) -> Value {
    Value {
        bytes,
        globs: Vec::new(),
    }
}

/// The words of a command, its name and its assignments too.
pub fn words_of(command: &Command) -> impl Iterator<Item = &Word> {
    command.nodes.iter().filter_map(|n| match &n.kind {
        Kind::Word(word) => Some(word),
        _ => None,
    })
}

/// Whether a command that has no roles may go to another directory: `cd`, or
/// `env -C`, is among its words.
pub fn enters<'a>(words: impl Iterator<Item = &'a Word>) -> bool {
    let mut env = false;
    words.filter_map(literal).any(|w| {
        env |= basename(w) == b"env";
        names_cd(w) || env && (w.starts_with(b"--c") || w.starts_with(b"-") && w.contains(&b'C'))
    })
}

/// The one value of a word that expands to nothing else.
pub fn literal(word: &Word) -> Option<&[u8]> {
    match &word.value {
        Fact::Known(values) if values.len() == 1 && values[0].globs.is_empty() => {
            Some(&values[0].bytes)
        }
        _ => None,
    }
}

/// The names of files or folders a word may give its command. Where the role is
/// not known, `--x=a` and `-xa` may give `a`.
pub fn names_in(word: &Word) -> impl Iterator<Item = &[u8]> {
    let values = match &word.value {
        Fact::Known(values) => &values[..],
        _ => &[],
    };
    let open = matches!(word.role, Role::Unknown | Role::Option);
    values.iter().flat_map(move |value| {
        let name = &value.bytes[..];
        let equals = name.iter().position(|b| *b == b'=').map(|at| at + 1);
        let glued = name.len() > 2 && name[0] == b'-' && name[1] != b'-';
        let inside = [equals, glued.then_some(2)].into_iter().flatten();
        let starts = std::iter::once(word.from).chain(inside.filter(move |_| open));
        starts.map(|from| &name[from..])
    })
}

// Whether a word stays one whatever its variables hold: `$@` and `{a,b}` do not.
// Without quotes that is so only where the values are known.
fn is_one_word(word: &Word) -> bool {
    let is_one = |p: &Piece| matches!(p.part, Part::Text | Part::Mark | Part::Param(Some(_), _));
    word.pieces.iter().all(is_one)
}

/// Whether a word has one of several values each time it is read, as the variable
/// of a loop, and each is one word that is no option and no pattern.
pub fn is_each(word: &Word) -> bool {
    let is_plain = |v: &Value| v.globs.is_empty() && !v.bytes.starts_with(b"-");
    matches!(&word.value, Fact::Known(values) if values.len() > 1 && values.iter().all(is_plain))
        && !word.is_open
        && is_one_word(word)
}

// What the word gives its command as an argument.
pub(crate) fn arg<'a>(word: &'a Word, text: &[u8]) -> Arg<'a> {
    match &word.value {
        Fact::Known(values) => match &values[..] {
            // `--include=*.ts` stays as it is where no file has such a name.
            [one] if one.globs.is_empty() || one.bytes.starts_with(b"-") => Arg::Known(&one.bytes),
            _ if values.iter().any(|v| v.bytes.starts_with(b"-")) => Arg::Any,
            _ if is_each(word) => Arg::Each,
            _ => Arg::Many,
        },
        _ => {
            let first = word.pieces.iter().find(|p| p.part != Part::Mark);
            if first.is_some_and(|p| p.part == Part::Text && text[p.span.start] != b'-') {
                Arg::One
            } else if is_one_word(word) && word.pieces.iter().all(|p| p.quote == Quote::Double) {
                Arg::Word
            } else {
                Arg::Any
            }
        }
    }
}

/// `name=...`, the name and `=` unquoted.
pub fn assigns(word: &Word, text: &[u8]) -> bool {
    let raw = &text[word.span.clone()];
    let name = name_len(raw);
    let rest = &raw[name..];
    let subscript = rest.starts_with(b"[") && holds(rest, b"]=");
    name > 0 && (rest.starts_with(b"=") || rest.starts_with(b"+=") || subscript)
}

// The variable that a word such as `x=1`, `"x=$y"` or `x` names.
fn assigned_name(word: &Word, text: &[u8]) -> Vec<u8> {
    let mut name = match literal(word) {
        Some(value) => value.to_vec(),
        None => quote::dequote(&text[word.span.clone()]),
    };
    name.truncate(name_len(&name));
    name
}

// An assignment that changes how a shell splits words, finds programs or starts.
fn finds_programs(word: &Word, text: &[u8]) -> bool {
    let name = assigned_name(word, text);
    matches!(
        &name[..],
        b"IFS" | b"ENV" | b"BASH_ENV" | b"ZDOTDIR"
        // The zsh arrays that define what a name runs.
        | b"functions" | b"aliases" | b"galiases" | b"saliases" | b"commands"
    ) || name.eq_ignore_ascii_case(b"path")
}

// What stands between the brackets of a substitution, without the last one.
fn nodes_inside<'a>(script: &'a Script, text: &'a [u8]) -> impl Iterator<Item = &'a Node> {
    script.nodes.iter().filter(|n| {
        n.kind != Kind::Blank && (n.kind != Kind::Operator || !b"\n)".contains(&text[n.span.start]))
    })
}

/// `$(cat <<'EOF' ...)`: the lines it prints are its value.
fn printed_body(script: &Script, text: &[u8]) -> Option<Vec<u8>> {
    let text = script.text.as_deref().unwrap_or(text);
    let mut nodes = nodes_inside(script, text);
    let (Some(command), Some(body), None) = (nodes.next(), nodes.next(), nodes.next()) else {
        return None;
    };
    let (Kind::Command(command), Kind::Body(body)) = (&command.kind, &body.kind) else {
        return None;
    };
    let mut parts = command.nodes.iter().filter(|n| n.kind != Kind::Blank);
    let is_cat = matches!(parts.next().map(|n| &n.kind), Some(Kind::Word(w)) if &text[w.span.clone()] == b"cat");
    let is_body =
        matches!(parts.next().map(|n| &n.kind), Some(Kind::Redirect(r)) if r.body == Some(body.id));
    if !is_cat || !is_body || parts.next().is_some() || !command.trusted || body.strip {
        return None;
    }
    literal(&body.text).map(|text| captured(text.to_vec()))
}

/// The program names whose output or reading changes no later command.
pub fn is_inert(name: &[u8]) -> bool {
    const INERT: &str = "grep egrep fgrep ls cat head tail wc cut tr echo true false pwd cd jq \
                         diff comm basename dirname date sleep";
    is_one_of(name, INERT)
}
