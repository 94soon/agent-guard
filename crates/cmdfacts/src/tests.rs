//! The tree as a table to review (golden.txt), and that it covers any text.

use std::path::{Path, PathBuf};

use crate::roles::{HIDDEN, rows};
use crate::tree::{MAX_NODES, read};
use crate::{Command, Disk, Fact, Item, Kind, Node, Part, Piece, Quote, Role, Script, Span, Value};
use crate::{Why, Word, World, visit};

const GOLDEN: &str = include_str!("golden.txt");

struct NoDisk;

impl Disk for NoDisk {
    fn exists(&self, _: &Path) -> bool {
        false
    }

    fn is_folder(&self, _: &Path) -> bool {
        false
    }

    fn list(&self, _: &Path) -> Vec<PathBuf> {
        Vec::new()
    }

    fn real(&self, _: &Path) -> Option<PathBuf> {
        None
    }

    fn top(&self, _: &Path) -> Option<PathBuf> {
        None
    }
}

fn full(text: &[u8]) -> Script {
    let world = World {
        home: b"/h",
        cwd: b"/w",
        path: b"/usr/bin:/bin",
        variable: &|_| None,
        is_placed: &|name| name.ends_with(b".example"),
        names_hold: false,
        disk: &NoDisk,
    };
    crate::read(text, &world)
}

fn quoted(bytes: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(bytes))
}

fn fact<T>(fact: &Fact<T>, show: impl Fn(&T) -> String) -> String {
    match fact {
        Fact::Known(value) => show(value),
        Fact::Runtime => "at run time".into(),
        Fact::Unread => "not read".into(),
    }
}

fn values(values: &[Value]) -> String {
    let one = |v: &Value| {
        let globs = if v.globs.is_empty() { "" } else { " (glob)" };
        quoted(&v.bytes) + globs
    };
    values.iter().map(one).collect::<Vec<_>>().join(" or ")
}

struct Page(String);

impl Page {
    fn line(&mut self, depth: usize, line: String) {
        self.0
            .push_str(&format!("{}{line}\n", "  ".repeat(depth + 1)));
    }

    fn script(&mut self, script: &Script, text: &[u8], depth: usize) {
        self.nodes(&script.nodes, script.text.as_deref().unwrap_or(text), depth);
    }

    fn nodes(&mut self, nodes: &[Node], text: &[u8], depth: usize) {
        for node in nodes {
            let raw = quoted(&text[node.span.clone()]);
            match &node.kind {
                Kind::Blank => {}
                Kind::Comment => self.line(depth, format!("comment {raw}")),
                Kind::Operator => self.line(depth, format!("operator {raw}")),
                Kind::Keyword => self.line(depth, format!("keyword {raw}")),
                Kind::Unread(why) => self.line(depth, format!("unread {raw}: {why:?}")),
                Kind::Word(word) => self.word("word", word, text, depth),
                Kind::Redirect(redirect) => {
                    let start = redirect.fd.start..redirect.op.end;
                    let op = quoted(&text[start]);
                    self.word(&format!("redirect {op}"), &redirect.target, text, depth);
                }
                Kind::Body(body) => {
                    let quoted = if body.quoted { "literal " } else { "" };
                    self.word(&format!("{quoted}body"), &body.text, text, depth);
                    if let Some(script) = &body.script {
                        self.line(depth + 1, "runs".into());
                        self.script(script, text, depth + 2);
                    }
                }
                Kind::Command(command) => {
                    let mut line = format!("command {}", fact(&command.name, |n| quoted(n)));
                    for wrapper in &command.wrappers {
                        line += &format!(" behind {}", quoted(wrapper));
                    }
                    let mut dirs: Vec<_> = command.cwd.dirs.iter().map(|d| quoted(d)).collect();
                    dirs.extend(command.cwd.unsure.then(|| "at run time".into()));
                    line += &format!(" in {}", dirs.join(" or "));
                    if !command.trusted {
                        line += ", name not trusted";
                    }
                    self.line(depth, line);
                    self.nodes(&command.nodes, text, depth + 1);
                }
                Kind::Compound(shape, inner) => {
                    self.line(depth, format!("{shape:?}").to_lowercase());
                    self.nodes(inner, text, depth + 1);
                }
            }
        }
    }

    fn word(&mut self, label: &str, word: &Word, text: &[u8], depth: usize) {
        let mut line = format!("{label} {}", quoted(&text[word.span.clone()]));
        if word.role != Role::Unknown {
            line += &format!(" {:?}", word.role).to_lowercase();
        }
        if word.from > 0 {
            line += &format!(" from {}", word.from);
        }
        line += &format!(" = {}", fact(&word.value, |v| values(v)));
        self.line(depth, line);
        self.pieces(&word.pieces, text, depth + 1);
        if let Some(script) = &word.script {
            self.line(depth + 1, "runs".into());
            self.script(script, text, depth + 2);
        }
    }

    // A word that is one unquoted run of text needs no list of its pieces.
    fn pieces(&mut self, pieces: &[Piece], text: &[u8], depth: usize) {
        if matches!(
            pieces,
            [Piece {
                quote: Quote::None,
                part: Part::Text,
                ..
            }]
        ) {
            return;
        }
        for piece in pieces {
            let raw = quoted(&text[piece.span.clone()]);
            let quote = match piece.quote {
                Quote::None => String::new(),
                quote => format!("{quote:?} ").to_lowercase(),
            };
            match &piece.part {
                Part::Mark => {}
                Part::Param(name, inner) => {
                    let name = name.as_deref().map_or("no plain name".into(), quoted);
                    self.line(depth, format!("- {quote}param {raw}: {name}"));
                    self.pieces(inner, text, depth + 1);
                }
                Part::Code(script) => {
                    self.line(depth, format!("- {quote}code {raw}"));
                    self.script(script, text, depth + 1);
                }
                Part::Arithmetic(inner) => {
                    self.line(depth, format!("- {quote}arithmetic {raw}"));
                    self.pieces(inner, text, depth + 1);
                }
                Part::Array(nodes) => {
                    self.line(depth, format!("- array {raw}"));
                    self.nodes(nodes, text, depth + 1);
                }
                part => {
                    let part = format!("{part:?}").to_lowercase();
                    self.line(depth, format!("- {quote}{part} {raw}"));
                }
            }
        }
    }
}

// Each entry is `$ command`, `> ` before its further lines, then its tree.
#[test]
fn the_golden_trees() {
    let mut page = Page(String::new());
    let mut command: Vec<&str> = Vec::new();
    let mut lines = GOLDEN.lines().peekable();
    while let Some(line) = lines.next() {
        if line.starts_with('#') || line.is_empty() {
            page.0.push_str(&format!("{line}\n"));
        }
        if let Some(text) = line.strip_prefix("$ ").or(line.strip_prefix("> ")) {
            command.push(text);
            page.0.push_str(&format!("{line}\n"));
            if !lines.peek().is_some_and(|next| next.starts_with("> ")) {
                let text = command.join("\n");
                page.nodes(&full(text.as_bytes()).nodes, text.as_bytes(), 0);
                command.clear();
            }
        }
    }
    if let Some(path) = std::env::var_os("TREE_GOLDEN_OUT") {
        std::fs::write(path, &page.0).unwrap();
    }
    for (at, (is, was)) in page.0.lines().zip(GOLDEN.lines()).enumerate() {
        assert_eq!(is, was, "golden.txt line {}", at + 1);
    }
    assert_eq!(page.0.lines().count(), GOLDEN.lines().count());
}

// Panics unless `spans` follow each other from `start` to `end`.
fn follow<'a>(spans: impl Iterator<Item = &'a Span>, whole: &Span) {
    let mut at = whole.start;
    for span in spans {
        assert_eq!(span.start, at, "a gap or an overlap");
        assert!(span.end >= span.start);
        at = span.end;
    }
    assert_eq!(at, whole.end, "the end is missing");
}

fn covers_script(script: &Script, around: &Span) {
    let whole = script.text.as_ref().map_or(around.clone(), |t| 0..t.len());
    covers(&script.nodes, &whole);
}

fn covers(nodes: &[Node], whole: &Span) {
    follow(nodes.iter().map(|n| &n.span), whole);
    for node in nodes {
        match &node.kind {
            Kind::Word(word) => covers_word(word, &node.span),
            Kind::Redirect(r) => {
                assert_eq!((r.fd.start, r.fd.end), (node.span.start, r.op.start));
                assert!(r.op.end <= r.target.span.start);
                covers_word(&r.target, &(r.target.span.start..node.span.end));
            }
            Kind::Body(body) => {
                follow([&body.text.span, &body.end].into_iter(), &node.span);
                covers_word(&body.text, &body.text.span);
                if let Some(script) = &body.script {
                    covers_script(script, &node.span);
                }
            }
            Kind::Command(Command { nodes, .. }) | Kind::Compound(_, nodes) => {
                covers(nodes, &node.span);
            }
            _ => {}
        }
    }
}

fn covers_word(word: &Word, whole: &Span) {
    assert_eq!(&word.span, whole);
    follow(word.pieces.iter().map(|p| &p.span), whole);
    for piece in &word.pieces {
        match &piece.part {
            Part::Code(script) => {
                // The nodes start behind `$(`; a backquoted script has its text.
                let inside = piece.span.start + 2..piece.span.end;
                covers_script(script, &inside);
            }
            Part::Array(nodes) => covers(nodes, &piece.span),
            Part::Param(_, inner) if !inner.is_empty() => {
                let inside = piece.span.start + 2..piece.span.end - 1;
                follow(inner.iter().map(|p| &p.span), &inside);
            }
            _ => {}
        }
    }
    if let Some(script) = &word.script {
        covers_script(script, whole);
    }
}

fn check(text: &str) {
    covers(&full(text.as_bytes()).nodes, &(0..text.len()));
}

const PARTS: [&str; 70] = [
    "cat",
    "a.txt",
    " ",
    " ",
    " ",
    "\n",
    "\n",
    ";",
    "&&",
    "||",
    "|",
    "&",
    "(",
    ")",
    "{ ",
    "; }",
    "'",
    "'b c'",
    "\"",
    "\"d $x\"",
    "$'e\\n'",
    "\\",
    "\\\n",
    "$(",
    "`",
    "$((",
    "))",
    "${x:-",
    "}",
    "$x",
    "<<EOF\n",
    "<<'EOF'\n",
    "<<-EOF\n",
    "\nEOF\n",
    "EOF",
    "<",
    ">",
    ">>",
    "2>&1",
    "&>",
    "<<<",
    "<(",
    "#",
    " # note",
    "if ",
    "; then ",
    "; fi",
    "for i in ",
    "; do ",
    "; done",
    "case x in ",
    "esac",
    ";;",
    "[[ ",
    " ]]",
    "f() ",
    "sh -c ",
    "eval ",
    "sudo ",
    "x=",
    "{a,b}",
    "*",
    "~",
    "é",
    "git ",
    "commit",
    " -m ",
    "gh pr create",
    "sed -e ",
    "jq --arg ",
];

// xorshift: the same commands in every run.
fn commands(count: usize) -> impl Iterator<Item = String> {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    (0..count).map(move |_| {
        let len = 1 + next(24);
        (0..len).map(|_| PARTS[next(PARTS.len())]).collect()
    })
}

#[test]
fn the_tree_covers_any_text() {
    let mut whole = 0;
    for text in commands(60_000) {
        if std::panic::catch_unwind(|| check(&text)).is_err() {
            panic!("{text:?}");
        }
        let tree = read(text.as_bytes());
        whole +=
            usize::from(!matches!(tree.nodes.last(), Some(n) if matches!(n.kind, Kind::Unread(_))));
    }
    // Generated commands that only ever end unread would prove little.
    assert!(whole > 6_000, "{whole} read to the end");
}

#[test]
fn a_gap_in_the_tree_is_noticed() {
    let text = b"cat 'a b' | sort";
    let mut tree = read(text);
    let Kind::Command(command) = &mut tree.nodes[0].kind else {
        panic!("not a command");
    };
    command.nodes.remove(1);
    assert!(std::panic::catch_unwind(|| covers(&tree.nodes, &(0..text.len()))).is_err());
}

// The programs that no run can tell about: they ask for a password, start on
// another machine or talk to an app.
const NEVER_RUN: [&str; 5] = ["sudo", "doas", "ssh", "osascript", "orca"];

// tests/verdict/answers.py says what each command did when it ran. A row counts
// for a command that reads differently without it.
#[test]
fn every_row_has_a_command_that_opened_a_file_and_one_that_did_not() {
    let mut missing = Vec::new();
    for system in ["macos", "linux"] {
        let path = format!(
            "{}/../../tests/verdict/{system}.jsonl",
            env!("CARGO_MANIFEST_DIR")
        );
        let answers = std::fs::read_to_string(path).unwrap();
        let answers: Vec<(String, bool)> = answers
            .lines()
            .filter_map(|line| {
                let answer: serde_json::Value = serde_json::from_str(line).unwrap();
                Some((
                    answer["command"].as_str()?.to_owned(),
                    answer["opened"].as_bool()?,
                ))
            })
            .collect();
        for row in rows() {
            let names = row.commands.split(',');
            if names.clone().all(|name| NEVER_RUN.contains(&name)) {
                continue;
            }
            let counts = |command: &str| {
                names.clone().any(|name| command.contains(name)) && {
                    let with = full(command.as_bytes());
                    HIDDEN.set(Some(row));
                    let without = full(command.as_bytes());
                    HIDDEN.set(None);
                    with != without
                }
            };
            for opened in [true, false] {
                let mut answers = answers.iter().filter(|answer| answer.1 == opened);
                if !answers.any(|(command, _)| counts(command)) {
                    missing.push(format!(
                        "{system} opened={opened}: {} {} {}",
                        row.commands, row.under, row.place
                    ));
                }
            }
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

#[test]
fn commands_in_braces_are_read_and_variables_stay_variables() {
    // The names of the commands, or None if a part is unread.
    let names = |text: &str| {
        check(text);
        let tree = full(text.as_bytes());
        let (mut names, mut is_read) = (Vec::new(), true);
        visit(&tree, text.as_bytes(), &mut |item, _| {
            let Item::Nodes(nodes) = item else { return };
            for node in nodes {
                match &node.kind {
                    Kind::Command(Command {
                        name: Fact::Known(name),
                        ..
                    }) => names.extend(name),
                    Kind::Unread(_) => is_read = false,
                    _ => {}
                }
            }
        });
        names.sort_unstable();
        is_read.then(|| String::from_utf8(names).unwrap())
    };
    for text in [
        "a ${ b; }; c",
        "a \"${\tb; } d\"; c",
        "a ${\nb\n} d; c",
        "a ${ b }; c",
        "a ${|b;}d; c",
        "a ${{x} b }; c",
        "a ${\\\n\\\n b; }; c",
        "a ${ b }}; c",
        "c; a <<E\n${ b; }\nE",
        "a $(( ${ b; } )); c",
        "a `b ${ c; }`",
        "a ${x:-${ b; }}; c",
        "a ${ b ${ c; }; }",
        "a ${ { b; }; c; }",
        "a ${ (b; c) }",
        "a ${ b <<E\n}\nE\nc; }",
    ] {
        assert_eq!(names(text).as_deref(), Some("abc"), "{text}");
    }
    // What cannot be read as commands takes nothing from the rest.
    for text in ["a ${ b ) }; c", "a \"${ b ;; }\"; c", "a ${{ b.d }}; c"] {
        assert_eq!(names(text).as_deref(), Some("ac"), "{text}");
    }
    assert_eq!(names("a ${ b; c"), None);
    for text in [
        "a ${b} ${b:-c d} ${#b} ${!b} ${b: -1} ${b%%|*} ${b%%{*}",
        "a ${(f)b} ${\\\nb}",
        "a '${ b; }' \\${ b",
        "a <<'E'\n${ b; }\nE",
    ] {
        assert!(names(text).is_some_and(|names| names.len() == 1), "{text}");
    }
}

#[test]
fn deep_and_long_commands_end_unread_and_on_a_small_stack() {
    for (text, why) in [
        ("$(".repeat(10_000), Why::Depth),
        ("(".repeat(10_000), Why::Depth),
        ("a ".repeat(MAX_NODES), Why::Size),
        ("${x:-".repeat(10_000), Why::Depth),
    ] {
        let tree = full(text.as_bytes());
        assert_eq!(tree.nodes.last().unwrap().kind, Kind::Unread(why));
        check(&text);
    }
}
