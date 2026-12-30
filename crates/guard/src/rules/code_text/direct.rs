//! Which texts of a command go to an interpreter and to nothing else, in a closed
//! set of shapes. The text is a word of the interpreter, its here-document, or
//! what one plain `cat`, `echo` or `printf` gives it. The error output of the
//! interpreter shows a line that it cannot read, so that may only go to the
//! screen, also through programs that show it. Any other shape is not known.

use std::collections::HashSet;

use cmdfacts::text::{basename, holds, is_one_of};
use cmdfacts::{Command, Fact, Item, Kind, Node, Part, Redirect, Script, Word};
use cmdfacts::{literal, output, visit, words_of};

use super::{Finder, Given, Language};

/// The wrappers that leave the input and the output where they are.
const WRAPPERS: &str = "command time nice noglob sudo doas env timeout gtimeout";

/// The variables that change where a shell or an interpreter writes, or what else
/// the interpreter runs.
const VARIABLES: [&[u8]; 5] = [
    b"BASH_",
    b"NODE_OPTIONS",
    b"BUN_OPTIONS",
    b"PYTHONSTARTUP",
    b"PYTHONINSPECT",
];

pub(super) fn of<'a>(
    script: &'a Script,
    text: &'a [u8],
    finder: &Finder<'a>,
) -> HashSet<*const Word> {
    let mut found = Found {
        finder,
        words: HashSet::new(),
    };
    if !changes_others(script, text) {
        let screen = Shown {
            out: true,
            err: true,
        };
        found.nodes(&script.nodes, text, screen);
    }
    found.words
}

/// Whether the output and the error output end on the screen or nowhere.
#[derive(Clone, Copy)]
struct Shown {
    out: bool,
    err: bool,
}

struct Found<'a, 'f> {
    finder: &'f Finder<'a>,
    words: HashSet<*const Word>,
}

impl<'a> Found<'a, '_> {
    fn nodes(&mut self, nodes: &'a [Node], text: &'a [u8], to: Shown) {
        // The commands and compounds, each with the operator behind it.
        let mut stages: Vec<(&'a Node, &[u8])> = Vec::new();
        for node in nodes {
            match &node.kind {
                Kind::Command(_) | Kind::Compound(..) => stages.push((node, b"")),
                Kind::Operator => {
                    let sign = &text[node.span.clone()];
                    match stages.last_mut() {
                        Some((_, behind)) if behind.is_empty() && sign != b"\n" => *behind = sign,
                        _ => {}
                    }
                }
                // `for x in $(CODE)`
                Kind::Word(word) => self.word(word, text, to.err),
                _ => {}
            }
        }
        // Whether what goes into the stage behind this one ends on the screen.
        let mut next = false;
        for at in (0..stages.len()).rev() {
            let (node, behind) = stages[at];
            let is_piped = is_one_of(behind, "| |&");
            let out = if is_piped { next } else { to.out };
            let to = Shown {
                out,
                err: to.err && (behind != b"|&" || out),
            };
            match &node.kind {
                Kind::Command(command) => {
                    let to = redirected(&command.nodes, text, to);
                    next = to.out && only_shows(command);
                    let is_run = self.command(command, text, to);
                    let is_first = at < 2 || !is_one_of(stages[at - 2].1, "| |&");
                    if is_run && is_first && at > 0 && stages[at - 1].1 == b"|" {
                        if let Kind::Command(before) = &stages[at - 1].0.kind {
                            self.printed(before, text);
                        }
                    }
                }
                Kind::Compound(_, inner) => {
                    next = false;
                    self.nodes(inner, text, redirected(inner, text, to));
                }
                _ => {}
            }
        }
    }

    // Whether the command is an interpreter that reads its input as code.
    fn command(&mut self, command: &'a Command, text: &'a [u8], to: Shown) -> bool {
        for word in words_of(command) {
            self.word(word, text, to.err);
        }
        if !to.err || !command.wrappers.iter().all(|w| is_one_of(w, WRAPPERS)) {
            return false;
        }
        if matches!(&command.name, Fact::Known(name) if is_one_of(name, "sh bash dash zsh ksh")) {
            for script in words_of(command).filter_map(|w| w.script.as_ref()) {
                self.nodes(&script.nodes, script.text.as_deref().unwrap_or(text), to);
            }
        }
        let given = self.finder.interpreter(command, text);
        let Some(given) = given.filter(|given| given.is_known && is_plain(given, command, to))
        else {
            return false;
        };
        for word in &given.code {
            self.words.insert(std::ptr::from_ref(*word));
            // `python3 -c "$(cat <<'E' ...)"`
            for piece in &word.pieces {
                let Part::Code(script) = &piece.part else {
                    continue;
                };
                let around = script.text.as_deref().unwrap_or(text);
                let mut nodes = script.nodes.iter().filter(|node| {
                    !matches!(node.kind, Kind::Body(_) | Kind::Blank)
                        && !matches!(&around[node.span.clone()], b"\n" | b")" | b"`")
                });
                if let (Some(node), None) = (nodes.next(), nodes.next()) {
                    if let Kind::Command(command) = &node.kind {
                        self.printed(command, around);
                    }
                }
            }
        }
        // `python3 -c 'exec(input()); sh()'`: the code decides what reads it.
        let is_run = given.reads_input && given.code.is_empty();
        if is_run {
            self.input(command, text);
        }
        is_run
    }

    // The code in the substitutions of a word.
    fn word(&mut self, word: &'a Word, text: &'a [u8], err: bool) {
        for piece in &word.pieces {
            if let Part::Code(script) = &piece.part {
                let around = script.text.as_deref().unwrap_or(text);
                self.nodes(&script.nodes, around, Shown { out: false, err });
            }
        }
    }

    // What a command prints that does nothing else: `cat <<E`, `echo CODE`.
    fn printed(&mut self, command: &Command, text: &[u8]) {
        let is_input = |r: &Redirect| {
            matches!(&text[r.fd.clone()], b"" | b"0") && text[r.op.clone()].starts_with(b"<<")
        };
        let Fact::Known(name) = &command.name else {
            return;
        };
        if !command.wrappers.is_empty() || !redirects(&command.nodes).all(is_input) {
            return;
        }
        let args: Vec<&Word> = output::after_name(command).collect();
        // `printf -v x CODE`
        let is_option = |w: &&Word| literal(w).is_none_or(|w| w.starts_with(b"-"));
        match &name[..] {
            b"cat" if args.iter().all(|w| literal(w) == Some(b"-")) => self.input(command, text),
            b"printf" if args.first().is_some_and(is_option) => {}
            b"echo" | b"printf" => {
                let args = args.into_iter().map(std::ptr::from_ref);
                self.words.extend(args);
            }
            _ => {}
        }
    }

    // The here-documents and here-strings that are the standard input.
    fn input(&mut self, command: &Command, text: &[u8]) {
        for redirect in redirects(&command.nodes) {
            let body = redirect
                .body
                .and_then(|id| self.finder.bodies.get(&(text.as_ptr(), id)));
            if let Some(body) = body {
                self.words.insert(std::ptr::from_ref(&body.text));
            } else if &text[redirect.op.clone()] == b"<<<" {
                self.words.insert(std::ptr::from_ref(&redirect.target));
            }
        }
    }
}

// Whether all that an interpreter does is known: `node -i` and `deno` without a
// word print what they read, and `python3 manage.py shell` runs that file.
fn is_plain(given: &Given<'_>, command: &Command, to: Shown) -> bool {
    const FOR_JS: &str = "-e -p -pe --eval --print -q --quiet -A --allow-env --no-warnings \
        --input-type=module --input-type=commonjs";
    let is_code = |word: &&&Word| given.code.iter().any(|code| std::ptr::eq(*code, **word));
    // An image of the same name: `docker run --rm node:20 node -e CODE`.
    let names_program = |word: &Word| literal(word).and_then(Language::of_program).is_some();
    let is_image = given.args.first().is_some_and(|w| names_program(w));
    let words: Vec<&Word> = words_of(command).collect();
    let args = given.args.len() - usize::from(is_image);
    let (before, args) = words.split_at(words.len() - args);
    let name = before.last().and_then(|w| literal(w)).map(basename);
    let is_name = |list: &str| name.is_some_and(|name| is_one_of(name, list));
    let is_js = given.language == Language::Js;
    let is_known = |(at, word): (usize, &&Word)| match literal(word) {
        Some(word) if is_js => {
            is_one_of(word, FOR_JS)
                || at == 0 && word == b"eval" && is_name("deno")
                || at == 0 && word == b"run" && is_name("deno bun")
        }
        Some([b'-', letters @ ..]) => letters.iter().all(|b| b"bBcdEIOqsSuvx".contains(b)),
        _ => false,
    };
    let end = |word: &&&Word| is_code(word) || literal(word) == Some(b"-");
    let start = args.iter().take_while(|word| !end(word)).count();
    let is_option = |word: &&Word| literal(word).is_none_or(|word| word.starts_with(b"-"));
    args[..start].iter().enumerate().all(is_known)
        && match args.get(start) {
            None => !is_js || is_name("node nodejs"),
            // `node -e CODE -i` prints the code.
            Some(_) => {
                !is_js
                    || to.out
                    || given.code.is_empty()
                    || !args[start + 1..].iter().any(is_option)
            }
        }
}

fn redirects(nodes: &[Node]) -> impl Iterator<Item = &Redirect> {
    nodes.iter().filter_map(|node| match &node.kind {
        Kind::Redirect(redirect) => Some(redirect),
        _ => None,
    })
}

// Where the output goes behind the redirections. In zsh each one adds a place,
// so that none makes up for the one before it: `2>&1 2>/dev/null | sh`.
fn redirected(nodes: &[Node], text: &[u8], mut to: Shown) -> Shown {
    const UNKNOWN: Shown = Shown {
        out: false,
        err: false,
    };
    for redirect in redirects(nodes) {
        let (fd, op) = (&text[redirect.fd.clone()], &text[redirect.op.clone()]);
        let target = literal(&redirect.target);
        if matches!(op, b"<" | b"<<" | b"<<-" | b"<<<") && matches!(fd, b"" | b"0") {
            continue;
        }
        let is_nowhere = target == Some(b"/dev/null");
        let (out, err, is_shown) = match (fd, op, target) {
            (b"" | b"1", b">" | b">>" | b">|", _) => (true, false, is_nowhere),
            (b"2", b">" | b">>" | b">|", _) => (false, true, is_nowhere),
            (b"", b"&>" | b"&>>", _) => (true, true, is_nowhere),
            (b"" | b"1", b">&", Some(b"2")) => (true, false, to.err),
            (b"2", b">&", Some(b"1")) => (false, true, to.out),
            _ => return UNKNOWN,
        };
        to.out &= is_shown || !out;
        to.err &= is_shown || !err;
    }
    to
}

// Whether a program only shows what it reads: `| head -5`.
fn only_shows(command: &Command) -> bool {
    const SHOWN: &str = "head tail grep egrep jq wc cat";
    let Fact::Known(name) = &command.name else {
        return false;
    };
    // `sort -o a`, `less +!sh`
    let is_simple = |arg: &[u8]| arg.iter().all(|b| b"-nrufRSFX".contains(b));
    let has_more = is_one_of(name, "sort less");
    (has_more || is_one_of(name, SHOWN))
        && command.wrappers.is_empty()
        && output::after_name(command)
            .all(|word| literal(word).is_some_and(|arg| !has_more || is_simple(arg)))
}

// Whether a command gives the ones behind it another output: `exec 2> a`,
// `BASH_XTRACEFD=1`. A command after which a name may run something else, such as
// `eval`, `source` or a function, counts as a renamed program (`Uses`).
fn changes_others(script: &Script, text: &[u8]) -> bool {
    let mut changes = VARIABLES.iter().any(|name| holds(text, name));
    visit(script, text, &mut |item, text| {
        let Item::Nodes(nodes) = item else { return };
        changes |= nodes.iter().any(|node| match &node.kind {
            Kind::Command(command) => {
                command.has_wrapper("exec")
                    || matches!(&command.name, Fact::Known(name) if name == b"exec")
            }
            Kind::Keyword => &text[node.span.clone()] == b"coproc",
            _ => false,
        });
    });
    changes
}
