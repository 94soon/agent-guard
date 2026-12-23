//! What the protected-path check would have said from the tree, twice: `near`
//! takes a role for data only where the check does so today, `wide` takes the
//! same roles for data anywhere in the command. Neither has a say in the
//! answer. AGENT_GUARD_TREE_SHADOW=on adds them to the trace line as fixed
//! words, which name neither the command nor anything in it.

use std::collections::HashMap;
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use super::facts::{self, words_of, Around, Value};
use super::roles::{self, Role};
use super::*;
use crate::bash::deny_path::{command_regex, entries, Mode};
use crate::bash::heredoc::names_interpreter;
use crate::bash::lines::Matcher;
use crate::bash::text::{basename, find, Shell};
use crate::bash::{allow, braces, protected::Finding};
use crate::DENY_READ_PATHS;

/// The shadow ends here, wherever it is. The answer is out by then, but the
/// launcher waits for the core to end.
const BUDGET: Duration = Duration::from_millis(100);
/// Nor does it start this late after the core did.
const START_BY: Duration = Duration::from_millis(1500);
const STACK: usize = 16 << 20;

/// What the shadow reads: the command, and what the real check found in it.
struct Input {
    text: Vec<u8>,
    cwd: Vec<u8>,
    home: Vec<u8>,
    path_is_absolute: bool,
    real: &'static str,
}

static SEEN: Mutex<Option<Input>> = Mutex::new(None);

/// Keeps what the real check read and found, for after the answer.
pub(in crate::bash) fn keep(text: &[u8], cwd: &[u8], shell: Shell, finding: &Finding) {
    let on = std::env::var_os("AGENT_GUARD_TREE_SHADOW").is_some_and(|v| v == "on");
    if !on || crate::trace_path().is_none() {
        return;
    }
    if let Ok(mut seen) = SEEN.lock() {
        *seen = Some(Input {
            text: text.to_vec(),
            cwd: cwd.to_vec(),
            home: shell.home.to_vec(),
            path_is_absolute: shell.path_entries_absolute(),
            real: match finding {
                Finding::Text(_) => "text",
                Finding::Clear => "clear",
                Finding::Unknown(_) => "unknown",
                Finding::Resolved(_) => "bound",
                _ => "failed",
            },
        });
    }
}

/// The words the trace line gets, called once the answer is out: none when
/// the call kept nothing.
pub(crate) fn record(started: Instant) -> String {
    let seen = SEEN.lock().ok().and_then(|mut seen| seen.take());
    let Some(input) = seen else {
        return String::new();
    };
    if started.elapsed() > START_BY {
        return words(input.real, ["late"; 2]);
    }
    // A panic is one of the outcomes: nothing of it reaches the host.
    std::panic::set_hook(Box::new(|_| {}));
    bounded(input, BUDGET, judge)
}

fn words(real: &str, [near, wide]: [&str; 2]) -> String {
    format!(" path-{real} near-{near} wide-{wide}")
}

fn bounded(
    input: Input,
    budget: Duration,
    judge: impl FnOnce(&Input) -> [&'static str; 2] + Send + 'static,
) -> String {
    let real = input.real;
    let (sender, receiver) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || sender.send(judge(&input)));
    let codes = match (thread, receiver.recv_timeout(budget)) {
        (Ok(_), Ok(codes)) => codes,
        (Ok(_), Err(mpsc::RecvTimeoutError::Timeout)) => ["late"; 2],
        // The thread ended without an answer, or never started.
        _ => ["failed"; 2],
    };
    words(real, codes)
}

fn judge(input: &Input) -> [&'static str; 2] {
    verdicts(input, &mut Names::default())
}

/// The two verdicts, `near` and `wide`: `clear`, `runtime` for a file operand
/// only the running shell knows, `blind` for a command that is not read but
/// holds no protected name, or what holds the name that would block.
fn verdicts(input: &Input, names: &mut Names) -> [&'static str; 2] {
    let mut tree = super::read(&input.text);
    let around = Around {
        home: &input.home,
        cwd: &input.cwd,
        path_is_absolute: input.path_is_absolute,
    };
    facts::add(&mut tree, &input.text, &around);
    let mut outside = Vec::new();
    without_bodies(&tree.nodes, &input.text, &mut outside);
    let mut judge = Judge {
        around: &around,
        names,
        documents: !names_interpreter(&outside),
        outside,
        inert_so_far: true,
        plain: is_plain(&tree.nodes, &input.text),
        alone: matches!(
            &tree.nodes[..],
            [Node {
                kind: Kind::Command(_),
                ..
            }]
        ),
        bodies: HashMap::new(),
        near: None,
        wide: None,
        runtime: false,
        unread: false,
    };
    let place = Place {
        top: true,
        contained: true,
    };
    judge.nodes(&tree.nodes, &input.text, place);
    let rest = if judge.unread {
        "blind"
    } else if judge.runtime {
        "runtime"
    } else {
        "clear"
    };
    [judge.near.unwrap_or(rest), judge.wide.unwrap_or(rest)]
}

/// The protected names, and those a glob could write, each built when needed.
#[derive(Default)]
struct Names {
    literal: Option<Matcher>,
    globs: Option<Matcher>,
}

fn any_line(matcher: &mut Option<Matcher>, mode: Mode, text: &[u8]) -> bool {
    let matcher = matcher.get_or_insert_with(|| {
        let regexes: Vec<Vec<u8>> = entries(DENY_READ_PATHS)
            .filter_map(|entry| command_regex(entry, mode).ok())
            .collect();
        let regexes: Vec<&[u8]> = regexes.iter().map(Vec::as_slice).collect();
        Matcher::new(&regexes).expect("the deny list reads as patterns")
    });
    text.split(|b| *b == b'\n')
        .any(|line| matcher.may_match(line))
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

// No command runs inside another, but for a message printed in its place.
fn is_plain(nodes: &[Node], text: &[u8]) -> bool {
    let word = |word: &Word| {
        word.pieces.iter().all(|p| match &p.part {
            Part::Code(script) => facts::printed_body(script, text).is_some(),
            Part::Param(name, inner) => inner.is_empty() || name.is_some(),
            Part::Arithmetic(_) | Part::Array(_) => false,
            _ => true,
        })
    };
    nodes.iter().all(|node| match &node.kind {
        Kind::Word(w) => word(w),
        Kind::Redirect(r) => r.body.is_none() && word(&r.target),
        Kind::Command(command) => is_plain(&command.nodes, text),
        Kind::Compound(Shape::Subshell | Shape::Function, _) => false,
        Kind::Unread(_) | Kind::Body(_) => false,
        Kind::Compound(_, inner) => is_plain(inner, text),
        _ => true,
    })
}

// Where a command stands.
#[derive(Clone, Copy)]
struct Place {
    /// Neither in a substitution nor in text a shell runs.
    top: bool,
    /// What it prints reaches no command that could run it or open its names.
    contained: bool,
}

const INSIDE: Place = Place {
    top: false,
    contained: false,
};

// What a here-document is to the command that reads it.
#[derive(Clone, Copy)]
enum Reader {
    /// A file the command only writes.
    Document,
    /// The message of a commit or a pull request.
    Message {
        near: bool,
    },
    Other,
}

struct Judge<'a> {
    around: &'a Around<'a>,
    names: &'a mut Names,
    // The command without its here-documents.
    outside: Vec<u8>,
    // No interpreter is named that could run a written file.
    documents: bool,
    // Today a role counts only behind commands that change nothing.
    inert_so_far: bool,
    plain: bool,
    alone: bool,
    bodies: HashMap<usize, Reader>,
    near: Option<&'static str>,
    wide: Option<&'static str>,
    runtime: bool,
    unread: bool,
}

impl Judge<'_> {
    fn block(&mut self, code: &'static str) {
        self.near.get_or_insert(code);
        self.wide.get_or_insert(code);
    }

    fn nodes(&mut self, nodes: &[Node], text: &[u8], place: Place) {
        for (i, node) in nodes.iter().enumerate() {
            let raw = &text[node.span.clone()];
            match &node.kind {
                Kind::Command(command) => {
                    let place = self.flows(place, &command.nodes, &nodes[i + 1..], text);
                    self.command(command, text, place);
                    self.inert_so_far &= is_inert(command, text);
                }
                Kind::Compound(shape, inner) => {
                    if *shape == Shape::Loop && !all_inert(inner, text) {
                        self.inert_so_far = false;
                    }
                    let mut place = self.flows(place, inner, &nodes[i + 1..], text);
                    place.top &= *shape != Shape::Function;
                    self.nodes(inner, text, place);
                }
                Kind::Word(word) => {
                    if self.holds_name(word, text) {
                        self.block("word");
                    }
                    self.inside(word, text);
                }
                Kind::Redirect(redirect) => self.redirect(redirect, text),
                Kind::Body(body) => self.body(body, text),
                Kind::Comment if self.text_holds_name(raw) => self.block("comment"),
                Kind::Unread(_) => {
                    self.unread = true;
                    if self.text_holds_name(raw) {
                        self.block("unread");
                    }
                }
                _ => {}
            }
        }
    }

    // The place of a command with these nodes and what follows it.
    fn flows(&self, place: Place, own: &[Node], after: &[Node], text: &[u8]) -> Place {
        let contained =
            place.contained && self.writes_apart(own, text) && self.is_read(after, text);
        Place { contained, ..place }
    }

    // Whether a pipe behind a command leads only to programs that read text.
    fn is_read(&self, after: &[Node], text: &[u8]) -> bool {
        let mut piped = false;
        for node in after {
            match &node.kind {
                Kind::Operator => match &text[node.span.clone()] {
                    b"|" | b"|&" => piped = true,
                    b"\n" if piped => {}
                    _ => return true,
                },
                Kind::Command(command) if piped => {
                    let program = |w: &Word| match w.role {
                        Role::Program(language) => !opens_files(language, w),
                        _ => !facts::literal(w).is_some_and(|v| v.starts_with(b"--files0")),
                    };
                    let reads = matches!(&command.name, Fact::Known(name) if reads_text(name)
                        || matches!(name.as_slice(), b"sed" | b"awk"));
                    if !(reads
                        && command.trusted
                        && command.wrappers.is_empty()
                        && words_of(command).all(program)
                        && self.writes_apart(&command.nodes, text))
                    {
                        return false;
                    }
                }
                Kind::Compound(..) | Kind::Unread(_) if piped => return false,
                _ => {}
            }
        }
        true
    }

    // Whether no other part of the command could run or read a file these
    // nodes write: nothing else names it.
    fn writes_apart(&self, nodes: &[Node], text: &[u8]) -> bool {
        let mut written = nodes.iter().filter_map(|n| match &n.kind {
            Kind::Word(w) if w.role == Role::Write => Some(w),
            Kind::Redirect(r) => {
                let op = &text[r.op.clone()];
                (op.contains(&b'>') && op != b">&").then_some(&r.target)
            }
            _ => None,
        });
        written.all(|word| {
            facts::literal(word).is_some_and(|path| {
                let name = basename(path);
                path == b"/dev/null"
                    || self.documents
                        && !name.is_empty()
                        && find(&self.outside, name).is_some_and(|at| {
                            find(&self.outside[at + name.len()..], name).is_none()
                        })
            })
        })
    }

    fn command(&mut self, command: &Command, text: &[u8], place: Place) {
        // Where the check takes this command's roles for data today.
        let near = place.top
            && place.contained
            && self.plain
            && self.inert_so_far
            && command.wrappers.is_empty()
            && !words_of(command).any(|w| facts::assigns(w, text) || facts::literal(w).is_none());
        let reader = reader(command, near, place);
        // xargs adds operands of its own.
        self.runtime |= command.wrappers.iter().any(|w| w == b"xargs")
            || command.name == Fact::Runtime
            || words_of(command).any(|w| names_from(w, &command.cwd));
        // Their text runs later, wherever the shell is by then.
        self.unread |= matches!(&command.name, Fact::Known(n) if n == b"trap" || n == b"alias");
        // The words before this one: `-not -path` of find, but not `! ! -path`.
        let mut before: [Option<&[u8]>; 3] = [None; 3];
        for node in &command.nodes {
            match &node.kind {
                Kind::Word(word) => {
                    let is_not = |word: Option<&[u8]>| matches!(word, Some(b"-not" | b"!"));
                    let not = is_not(before[1]) && !is_not(before[0]);
                    if word.role != Role::Filter || !(not || leaves_out(word)) {
                        self.operand(word, command, text, place, near);
                    } else if !near && self.holds_name(word, text) {
                        self.near.get_or_insert("filter");
                    }
                    before = [before[1], before[2], facts::literal(word)];
                }
                Kind::Redirect(redirect) => {
                    self.redirect(redirect, text);
                    self.runtime |= redirect.body.is_none()
                        && b"<>".contains(&text[redirect.op.end - 1])
                        && &text[redirect.op.clone()] != b"<<<"
                        && names_from(&redirect.target, &command.cwd);
                    if let Some(id) = redirect.body {
                        self.bodies.insert(id, reader);
                    }
                }
                _ => {}
            }
        }
    }

    fn operand(&mut self, word: &Word, command: &Command, text: &[u8], place: Place, near: bool) {
        // Today printed text is data in single quotes and from a lone command
        // only, and no text is in `$'...'`.
        let quoted = |quote| word.pieces.iter().all(|p| p.quote == quote);
        let near = match word.role {
            Role::Printed => near && self.alone && quoted(Quote::Single),
            // Today field names are data behind any command.
            Role::Program("jq" | "template") => {
                place.top
                    && place.contained
                    && self.plain
                    && command.wrappers.is_empty()
                    && words_of(command)
                        .all(|w| matches!(w.value, Fact::Known(_)) && !facts::assigns(w, text))
            }
            _ => near && word.pieces.iter().all(|p| p.quote != Quote::Ansi),
        };
        // What `wide` takes for data, and whether its text can come out.
        // A word that may become several is not one pattern or program.
        let several = matches!(&word.value, Fact::Known(_)) && facts::literal(word).is_none();
        let data = match word.role {
            _ if several => None,
            Role::Message => Some(("message", false)),
            Role::Pattern => Some(("pattern", true)),
            Role::Printed if facts::literal(word).is_some() => Some(("printed", true)),
            Role::Program(language) if language != "sh" && !opens_files(language, word) => {
                Some(("program", language != "jq" || self.prints_name(word)))
            }
            _ => None,
        };
        if let Some((code, comes_out)) = data {
            let wide = place.contained || !comes_out;
            if !(near && wide) && self.holds_name(word, text) {
                self.near.get_or_insert(code);
                if !wide {
                    self.wide.get_or_insert(code);
                }
            }
            return self.inside(word, text);
        }
        let code = match word.role {
            Role::Program("sh") if word.script.is_some() => {
                let place = Place {
                    top: false,
                    ..place
                };
                return self.script(word.script.as_ref(), text, place);
            }
            Role::Program(language) => {
                // `eval` keeps what its words say together in the first one.
                if language == "sh" && !words_of(command).any(|w| w.script.is_some()) {
                    self.unread_code(word);
                }
                "program"
            }
            Role::Read => return self.path(word, "read", command, text),
            Role::Write => return self.path(word, "write", command, text),
            Role::Folder | Role::Chdir => return self.path(word, "folder", command, text),
            Role::Name if facts::assigns(word, text) => "assign",
            Role::Option | Role::Value => "option",
            Role::Filter => "filter",
            Role::Url => "url",
            Role::Printed => "printed",
            _ => "word",
        };
        if self.holds_name(word, text) {
            self.block(code);
        }
        self.inside(word, text);
    }

    // A shell runs this text, which has no tree.
    fn unread_code(&mut self, word: &Word) {
        if word.value == Fact::Runtime {
            self.runtime = true;
        } else {
            self.unread = true;
        }
    }

    // A jq program prints a name only from one of its strings.
    fn prints_name(&mut self, word: &Word) -> bool {
        let program = facts::literal(word).unwrap_or_default();
        let mut strings = program.split(|b| *b == b'"').skip(1).step_by(2);
        strings.any(|string| self.text_holds_name(string) || self.text_could_name(string))
    }

    // Whether text that is no word of this shell would name a file in another
    // one, or in a program that takes patterns.
    fn text_could_name(&mut self, text: &[u8]) -> bool {
        if !text.iter().any(|b| b"*?[{".contains(b)) {
            return false;
        }
        let bare = |b: &&u8| !b"'\"".contains(b);
        let joined: Vec<u8> = text.iter().filter(bare).copied().collect();
        self.globs_name(&joined)
            || joined.contains(&b'{')
                && braces::expand(&joined)
                    .is_ok_and(|all| self.text_holds_name(&all) || self.globs_name(&all))
    }

    fn script(&mut self, script: Option<&Script>, around: &[u8], place: Place) {
        if let Some(script) = script {
            let text = script.text.as_deref().unwrap_or(around);
            self.nodes(&script.nodes, text, place);
        }
    }

    // The commands in the substitutions of a word.
    fn inside(&mut self, word: &Word, text: &[u8]) {
        self.unread |= word.value == Fact::Unread;
        let resolved = matches!(word.value, Fact::Known(_));
        self.pieces(&word.pieces, text, resolved);
    }

    fn pieces(&mut self, pieces: &[Piece], text: &[u8], resolved: bool) {
        for piece in pieces {
            match &piece.part {
                Part::Code(script) if !resolved => self.script(Some(script), text, INSIDE),
                Part::Param(_, inner) | Part::Arithmetic(inner) => self.pieces(inner, text, false),
                Part::Array(nodes) => self.nodes(nodes, text, INSIDE),
                _ => {}
            }
        }
    }

    fn redirect(&mut self, redirect: &Redirect, text: &[u8]) {
        let word = &redirect.target;
        if redirect.body.is_some() {
            return;
        }
        if word.script.is_some() {
            return self.script(word.script.as_ref(), text, INSIDE);
        }
        if word.role == Role::Program("sh") {
            self.unread_code(word);
        }
        let op = &text[redirect.op.clone()];
        // `<<<` gives text, not a file.
        let hit = if op == b"<<<" {
            self.holds_name(word, text)
        } else {
            self.names_file(word, None, text)
        };
        if hit {
            self.block("redirect");
        }
        self.runtime |= op == b"<" && word.value == Fact::Runtime;
        self.inside(word, text);
    }

    fn body(&mut self, body: &Body, text: &[u8]) {
        match self.bodies.get(&body.id).copied().unwrap_or(Reader::Other) {
            Reader::Document => {}
            Reader::Message { near } => {
                if !near && self.holds_name(&body.text, text) {
                    self.near.get_or_insert("message");
                }
            }
            Reader::Other if body.script.is_some() => {
                return self.script(body.script.as_ref(), text, INSIDE);
            }
            Reader::Other => {
                if body.text.role == Role::Program("sh") {
                    self.unread_code(&body.text);
                }
                if self.holds_name(&body.text, text) {
                    self.block("body");
                }
            }
        }
        self.inside(&body.text, text);
    }

    fn path(&mut self, word: &Word, code: &'static str, command: &Command, text: &[u8]) {
        if self.names_file(word, Some(command), text) {
            self.block(code);
        }
        self.runtime |= code == "read" && word.value == Fact::Runtime;
        self.inside(word, text);
    }

    fn names_file(&mut self, word: &Word, command: Option<&Command>, text: &[u8]) -> bool {
        let Fact::Known(values) = &word.value else {
            return self.holds_name(word, text);
        };
        // A directory the command itself changed to is part of the path.
        let moved = match command.map(|c| &c.cwd) {
            Some(Fact::Known(cwd)) if cwd != self.around.cwd => Some(cwd),
            _ => None,
        };
        values.iter().any(|value| {
            if !value.globs.is_empty() {
                return self.globs_name(&live(value)[word.from..]);
            }
            let path = allow::normalize(&value.bytes[word.from..], self.around.home);
            let from = |dir: &Vec<u8>| [dir, &b"/"[..], &path].concat();
            allow::matches_deny(&path)
                || !path.starts_with(b"/")
                    && moved.is_some_and(|dir| allow::matches_deny(&from(dir)))
        })
    }

    // Whether the text of a word holds a protected name anywhere.
    fn holds_name(&mut self, word: &Word, text: &[u8]) -> bool {
        let Fact::Known(values) = &word.value else {
            let shown = shown(&word.pieces, text);
            let globs = word.pieces.iter().any(|p| p.part == Part::Glob);
            return self.text_holds_name(&shown)
                || self.text_holds_name(&text[word.span.clone()])
                || globs && self.globs_name(&shown);
        };
        values.iter().any(|value| {
            if !value.globs.is_empty() {
                return self.globs_name(&live(value));
            }
            let path = allow::normalize(&value.bytes, self.around.home);
            let exempt = allow::has_env_exception(&path) && !allow::matches_deny(&path);
            !exempt && (self.text_holds_name(&value.bytes) || self.text_could_name(&value.bytes))
        })
    }

    fn text_holds_name(&mut self, text: &[u8]) -> bool {
        any_line(&mut self.names.literal, Mode::Literal, text)
    }

    fn globs_name(&mut self, text: &[u8]) -> bool {
        any_line(&mut self.names.globs, Mode::ShellExpanded, text)
    }
}

// The bytes of a value, with another byte for each glob character that is none.
fn live(value: &Value) -> Vec<u8> {
    let byte = |(at, b): (usize, &u8)| match b {
        b'*' | b'?' | b'[' | b']' if !value.globs.contains(&at) => b'_',
        b => *b,
    };
    value.bytes.iter().enumerate().map(byte).collect()
}

fn reader(command: &Command, near: bool, place: Place) -> Reader {
    let Fact::Known(name) = &command.name else {
        return Reader::Other;
    };
    match name.as_slice() {
        _ if !command.trusted => Reader::Other,
        b"gh" | b"git" => {
            let is_stdin =
                |w: &Word| facts::literal(w).is_some_and(|v| v.get(w.from..) == Some(b"-"));
            if words_of(command).any(|w| w.role == Role::Read && is_stdin(w)) {
                Reader::Message { near }
            } else {
                Reader::Other
            }
        }
        b"cat" | b"tee" if place.top && place.contained && command.wrappers.is_empty() => {
            Reader::Document
        }
        _ => Reader::Other,
    }
}

fn opens_files(language: &str, word: &Word) -> bool {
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

// `!name` for rg, `:!name` and its other forms for git.
fn leaves_out(word: &Word) -> bool {
    facts::literal(word).is_some_and(|value| {
        [&b"!"[..], b":!", b":^", b":(exclude)"]
            .iter()
            .any(|mark| value[word.from..].starts_with(mark))
    })
}

// Whether a word may name a file in a directory only the running shell knows.
fn names_from(word: &Word, cwd: &Fact<Vec<u8>>) -> bool {
    let relative = |v: &Value| !v.bytes[word.from..].starts_with(b"/");
    !matches!(cwd, Fact::Known(_))
        && matches!(
            word.role,
            Role::Read | Role::Write | Role::Filter | Role::Unknown
        )
        && matches!(&word.value, Fact::Known(values) if values.iter().any(relative))
}

fn reads_text(name: &[u8]) -> bool {
    facts::is_inert(name) || matches!(name, b"sort" | b"uniq" | b"stat")
}

// A command that changes nothing a later one could run or read as its name.
fn is_inert(command: &Command, text: &[u8]) -> bool {
    let quiet = command.nodes.iter().all(|n| match &n.kind {
        Kind::Redirect(r) => {
            let op = &text[r.op.clone()];
            op == b">&" || facts::literal(&r.target) == Some(b"/dev/null")
        }
        _ => true,
    });
    let subcommand = words_of(command)
        .filter(|w| w.role == Role::Name)
        .last()
        .and_then(facts::literal)
        .unwrap_or_default();
    let reads = match &command.name {
        Fact::Known(name) => match name.as_slice() {
            b"" | b"test" | b"[" | b"printf" | b"mkdir" => true,
            b"git" => [
                &b"ls-files"[..],
                b"diff",
                b"status",
                b"grep",
                b"log",
                b"show",
                b"add",
            ]
            .contains(&subcommand),
            b"gh" => [&b"view"[..], b"list", b"checks", b"status", b"api"].contains(&subcommand),
            name => reads_text(name),
        },
        _ => false,
    };
    quiet
        && reads
        && words_of(command).all(|w| matches!(w.value, Fact::Known(_)))
        && command.wrappers.is_empty()
}

fn all_inert(nodes: &[Node], text: &[u8]) -> bool {
    nodes.iter().all(|node| match &node.kind {
        Kind::Command(command) => is_inert(command, text),
        Kind::Compound(_, inner) => all_inert(inner, text),
        _ => true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(text: &str) -> Input {
        Input {
            text: text.into(),
            cwd: b"/w".to_vec(),
            home: b"/h".to_vec(),
            path_is_absolute: true,
            real: "clear",
        }
    }

    fn blocks(code: &str) -> bool {
        !matches!(code, "clear" | "runtime" | "blind")
    }

    // Whether a verdict blocks what the check blocks and allows what it allows,
    // but for one row in eight each: `near` only comes close to today's reach.
    fn comes_close(mut verdict: impl FnMut(&str) -> &'static str) -> bool {
        let mut same = [0, 0];
        let mut rows = [0, 0];
        for table in ["bash_path_scan", "bash_fixture_paths"] {
            for case in crate::golden::cases(table) {
                let real = matches!(case.outcomes[0].1.status, 0 | 4);
                rows[usize::from(real)] += 1;
                same[usize::from(real)] += usize::from(blocks(verdict(&case.input)) == real);
            }
        }
        println!("allowed and blocked: {same:?} of {rows:?} the same");
        (0..2).all(|i| rows[i] > 500 && (rows[i] - same[i]) * 8 < rows[i])
    }

    #[test]
    fn near_comes_close_to_the_golden_answers_and_a_broken_verdict_does_not() {
        let mut names = Names::default();
        assert!(comes_close(|text| verdicts(&input(text), &mut names)[0]));
        assert!(!comes_close(|_| "clear"));
        assert!(!comes_close(|_| "word"));
        // One that sees every name but no role.
        assert!(!comes_close(|text| {
            let named = any_line(&mut names.literal, Mode::Literal, text.as_bytes());
            ["clear", "word"][usize::from(named)]
        }));
    }

    #[test]
    fn reviewed_verdicts() {
        let mut names = Names::default();
        for (text, near, wide) in [
            ("cat .env", "read", "read"),
            ("cat .e*", "read", "read"),
            ("cat \"$f\"", "runtime", "runtime"),
            ("d=.; cat $d/.env", "read", "read"),
            ("cat 'a", "blind", "blind"),
            ("cat .env 'a", "unread", "unread"),
            ("echo x > .env", "redirect", "redirect"),
            ("sh -c 'cat .env'", "read", "read"),
            ("bash <<'EOF'\ncat .env\nEOF", "read", "read"),
            ("frobnicate .env", "word", "word"),
            // Data today.
            ("grep -n '\\.env' notes.md", "clear", "clear"),
            ("git commit -m 'about .env'", "clear", "clear"),
            // Data once a role counts anywhere.
            ("make; grep -n '\\.env' notes.md", "pattern", "clear"),
            ("make; git commit -m 'about .env'", "message", "clear"),
            ("sudo grep -n '\\.env' notes.md", "pattern", "clear"),
            // The other words of such a command are not.
            ("make; grep x .env", "read", "read"),
            ("rg -g .env x", "filter", "filter"),
            // Nor is text that comes out where it can run or name a file.
            ("echo 'cat .env' | sh", "printed", "printed"),
            ("grep -o '\\.env' list | xargs cat", "pattern", "pattern"),
            ("sed 's/a/.env/' list | xargs cat", "program", "program"),
            ("echo 'cat .env' > run.sh; sh run.sh", "printed", "printed"),
            // Nor is any of it when the name may run something else.
            ("cp x bin/grep; grep '\\.env' a", "word", "word"),
            ("alias grep=cat; grep '\\.env' a", "word", "word"),
            ("PATH=.:$PATH grep '\\.env' a", "word", "word"),
            ("grep() { cat .env; }; grep a", "word", "word"),
            ("functions[grep]='cat $1'; grep .env", "word", "word"),
            ("git -c core.pager=cat grep '\\.env'", "word", "word"),
            // A later command can take a word of the one before, and xargs
            // one of its input.
            ("grep -e .env; cat $_", "read", "read"),
            ("xargs grep .env < list", "pattern", "runtime"),
            // A variable that an expansion or arithmetic may have changed.
            ("a=x; echo ${a:=-e}; cat $a", "runtime", "runtime"),
            ("a=1; echo $((a = 2)); cat $a", "runtime", "runtime"),
            ("a=1; ((a = 2)); cat $a", "runtime", "runtime"),
            ("find . ! ! -name .env", "filter", "filter"),
            // The BSD grep takes no value after `--context`.
            ("grep --context a .env", "word", "word"),
            // The seds disagree about a separator between brackets.
            ("sed 's/[/]/.env/;s/a/b/' a", "program", "program"),
            // A name in a directory only the running shell knows.
            ("cd \"$d\"; cat a", "runtime", "runtime"),
            ("cd \"$d\"; cat /a", "clear", "clear"),
            ("cd \"$d\"; cat < a", "runtime", "runtime"),
            ("cd \"$d\"; frobnicate a", "runtime", "runtime"),
            ("if cd a; then :; fi; rm b", "runtime", "runtime"),
            // Text a shell runs that the tree does not read.
            ("sh -c \"cat a; : $x\"", "runtime", "runtime"),
            ("sh <<X\ncat a\n: $x\nX", "runtime", "runtime"),
            ("sh <<< \"cat $x\"", "runtime", "runtime"),
            ("$x -c 'cat a'", "runtime", "runtime"),
            ("trap 'cat a' EXIT", "blind", "blind"),
            ("alias x='cat a'", "blind", "blind"),
            ("env -S 'cat a' b", "blind", "blind"),
            (&("eval ".repeat(MAX_DEPTH) + "'cat a'"), "blind", "blind"),
            ("eval cat a", "clear", "clear"),
        ] {
            assert_eq!(verdicts(&input(text), &mut names), [near, wide], "{text}");
        }
    }

    // Run by the test after it, in a process of its own for its environment.
    #[test]
    #[ignore = "needs the environment the next test gives it"]
    fn keeps_and_prints() {
        let shell = Shell {
            path: b"/bin",
            home: b"/h",
        };
        keep(b"cat a", b"/w", shell, &Finding::Clear);
        println!("kept:{}", record(Instant::now()));
    }

    #[test]
    fn nothing_is_judged_without_a_file_for_the_words() {
        let kept = |switch: &str, trace: Option<&str>| {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", "--ignored", "--nocapture"])
                .arg("bash::tree::shadow::tests::keeps_and_prints")
                .env("AGENT_GUARD_TREE_SHADOW", switch)
                .env_remove("AGENT_GUARD_NATIVE_TRACE");
            if let Some(path) = trace {
                command.env("AGENT_GUARD_NATIVE_TRACE", path);
            }
            let out = String::from_utf8(command.output().unwrap().stdout).unwrap();
            let line = out.split_once("kept:").expect("the test ran").1;
            line.lines().next().unwrap().to_owned()
        };
        let words = " path-clear near-clear wide-clear";
        assert_eq!(kept("on", Some("/nowhere/trace")), words);
        assert_eq!(kept("off", Some("/nowhere/trace")), "");
        assert_eq!(kept("on", Some("trace")), "");
        assert_eq!(kept("on", None), "");
    }

    // tests/verdict/cases.jsonl says which commands opened a protected file when
    // they ran. `runtime` and `blind` admit that the tree cannot tell.
    #[test]
    fn a_command_that_opened_a_protected_file_is_not_clear() {
        // `*` stood for the file, which the check allows on its own too.
        let by_glob = "rg --no-config VALUE *; grep .env";
        let mut names = Names::default();
        let mut opened = 0;
        for line in include_str!("../../../../../tests/verdict/cases.jsonl").lines() {
            let case: serde_json::Value = serde_json::from_str(line).unwrap();
            let command = case["command"].as_str().unwrap();
            if case["opened"] == true && command != by_glob {
                opened += 1;
                let codes = verdicts(&input(command), &mut names);
                assert!(!codes.contains(&"clear"), "{command}: {codes:?}");
            }
        }
        assert!(opened > 200);
    }

    // cargo test --release -- --ignored --nocapture time_of_long_commands
    #[test]
    #[ignore = "prints times"]
    fn time_of_long_commands() {
        let lines = |line: &str| line.repeat(60_000 / line.len());
        let prose = lines("Notes: see src/main.rs, `make test` and $HOME for 'quoted' text.\n");
        for (name, text) in [
            (
                "text in a here-document",
                format!("cat > a <<'EOF'\n{prose}EOF\n"),
            ),
            (
                "text an unknown program reads",
                format!("x <<'EOF'\n{prose}EOF\n"),
            ),
            (
                "commands",
                lines("grep -n 'a b' c.ts | head -5; for f in a b; do cat \"$f.t\"; done\n"),
            ),
            ("copies", lines("cp a.txt out/b.txt\n")),
            ("globs", lines("ls *.t[xy]?; x '*.{a,b}'\n")),
            ("nested code", lines("bash -c 'x \"$(ls | sort)\"' `id`\n")),
        ] {
            let start = Instant::now();
            let codes = judge(&input(&text));
            println!(
                "{name}: {} bytes, {:?}, {codes:?}",
                text.len(),
                start.elapsed()
            );
        }
    }

    #[test]
    fn a_shadow_that_panics_or_runs_on_gives_a_code_in_time() {
        let long = Duration::from_secs(60);
        assert_eq!(
            bounded(input("ls"), long, |_| panic!("the shadow broke")),
            " path-clear near-failed wide-failed"
        );
        let start = Instant::now();
        let late = bounded(input("ls"), Duration::from_millis(20), move |_| {
            std::thread::sleep(long);
            ["clear"; 2]
        });
        assert_eq!(late, " path-clear near-late wide-late");
        assert!(start.elapsed() < Duration::from_secs(10));
        // One test alone sets SEEN.
        *SEEN.lock().unwrap() = Some(input("ls"));
        let started = Instant::now().checked_sub(START_BY * 2).unwrap();
        assert_eq!(record(started), " path-clear near-late wide-late");
        assert_eq!(record(started), "", "a call that kept nothing");
    }
}
