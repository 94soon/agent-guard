//! Where the code of a JavaScript program stands in a command: whether all that
//! it prints is on the screen, and whether an interpreter that stands alone
//! reads it.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use cmdfacts::text::{basename, holds, is_one_of};
use cmdfacts::{
    Command, Fact, Item, Kind, Node, Part, Piece, Quote, Shape, Word, assigns, literal, visit,
    words_of,
};
use regex::bytes::Regex;

use crate::reading::Reading;

/// The objects that hold the variables of JavaScript.
const OBJECTS: [&[u8]; 4] = [b"process.env", b"import.meta.env", b"Bun.env", b"Deno.env"];

const PROGRAMS: &str = "node nodejs deno bun";

/// The wrappers that leave the output where it is.
const WRAPPERS: &str = "timeout time nice env command";

/// What stands behind a program as an option.
const OPTIONS: &str = "-e -p -pe -ep -c --eval --print";

/// The options that load nothing and leave the code as it is. With any other
/// one nobody knows what the program does: `node -r ./a.js -e CODE`.
const QUIET: &str = "--input-type=module --input-type=commonjs --no-warnings -A -q --quiet \
    --allow-env";

/// The commands that may give those behind them another output, another meaning
/// or a variable.
const CHANGES: &str = "exec eval source . alias export read declare typeset local readonly set \
    setopt shopt trap hash enable";

/// The programs that `-C` sends to another folder.
const MOVED_BY_C: &str = "env tar git make ninja cmake";

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Place {
    /// Whether an interpreter runs the code and nothing else, and the screen
    /// gets all that it prints.
    pub is_shown: bool,
    /// Whether the interpreter stands first in its command, with nothing but
    /// options before the code, and the code of a word has one line.
    pub is_alone: bool,
    /// Where the first quotes of such a word end, also if more stands behind them
    /// or the folder is not known.
    pub first_end: Option<usize>,
    /// Whether no file here has the name of the object with the variables:
    /// `process.env.local`.
    pub is_free: bool,
    /// Whether it stands alone and nothing in the command may have given the name
    /// of the interpreter to another program: `node() { a; }`.
    pub is_certain: bool,
}

/// The words of a command itself. One that another shell reads, or whose output
/// is a part of a command, has the place that is no place.
#[derive(Default)]
pub(crate) struct Places(HashMap<*const Word, Place>);

struct Finder<'a> {
    text: &'a [u8],
    places: HashMap<*const Word, Place>,
    /// Where the quotes start and end, read from the first byte on.
    quotes: HashMap<usize, usize>,
    /// Whether the here-documents may stand alone, and None without one.
    documents: Option<bool>,
    /// Whether the folders that the command works in are known.
    is_placed: bool,
    is_free: bool,
    changes: bool,
}

impl Places {
    pub fn of(reading: &Reading<'_>) -> Self {
        let (script, text) = (&reading.script, reading.text);
        // Only the variables and the subscripts of a call are asked for by place.
        if !holds(text, b".env") && !holds(text, b")[") || script.text.is_some() {
            return Places::default();
        }
        let documents = holds(text, b"<<").then(|| documents_are_clear(text));
        let folders = folders(reading);
        let mut finder = Finder {
            text,
            places: HashMap::new(),
            quotes: HashMap::new(),
            documents,
            is_placed: folders.is_some(),
            is_free: false,
            changes: changes_what_is_shown(&script.nodes, text),
        };
        if documents.is_none() {
            finder.quotes = quotes(text);
            finder.is_free = names_in_strings(text)
                && folders.is_some_and(|all| !all.iter().any(|dir| has_such(dir)));
        }
        finder.nodes(&script.nodes, !finder.changes);
        Places(finder.places)
    }

    pub fn get(&self, word: &Word) -> Place {
        let place = self.0.get(&std::ptr::from_ref(word));
        place.copied().unwrap_or_default()
    }
}

impl Finder<'_> {
    fn nodes(&mut self, nodes: &[Node], is_shown: bool) {
        // The body of each here-document that a program on the screen reads.
        let mut shown_bodies = HashSet::new();
        for (at, node) in nodes.iter().enumerate() {
            let is_shown = is_shown && !is_piped(&nodes[at + 1..], self.text);
            match &node.kind {
                Kind::Command(command) => {
                    let is_shown = is_shown && !redirects(&command.nodes, self.text);
                    let runs = is_shown.then(|| runs_alone(command)).flatten();
                    if runs == Some(None) {
                        shown_bodies.extend(bodies(&command.nodes));
                    }
                    for word in words_of(command) {
                        let is_code = |code: &Word| std::ptr::eq(code, word);
                        self.word(word, runs.flatten().is_some_and(is_code));
                    }
                }
                Kind::Compound(_, inner) => {
                    self.nodes(inner, is_shown && !redirects(inner, self.text));
                }
                Kind::Body(body) => {
                    let is_alone = self.is_placed && self.documents == Some(true);
                    let place = Place {
                        is_shown: shown_bodies.contains(&body.id) && literal(&body.text).is_some(),
                        is_alone,
                        first_end: None,
                        is_free: self.is_free,
                        is_certain: is_alone && !self.changes,
                    };
                    self.places.insert(&body.text, place);
                }
                _ => {}
            }
        }
    }

    fn word(&mut self, word: &Word, is_shown: bool) {
        let first_end = self.first_end(&word.span);
        let is_alone = self.is_placed && first_end.is_some_and(|end| end + 1 == word.span.len());
        let place = Place {
            is_shown,
            is_alone,
            first_end,
            is_free: self.is_free,
            is_certain: is_alone && !self.changes,
        };
        if place != Place::default() {
            self.places.insert(word, place);
        }
        // `diff <(node -p CODE) a`
        for piece in &word.pieces {
            if let Part::Code(script) = &piece.part {
                if self.text[piece.span.clone()].starts_with(b"<(") && script.text.is_none() {
                    self.nodes(&script.nodes, false);
                }
            }
        }
    }

    fn first_end(&self, span: &Range<usize>) -> Option<usize> {
        let word = &self.text[span.clone()];
        let start = word.iter().position(|b| b"'\"".contains(b));
        let is_read = self.documents.is_none() && !word.contains(&b'\n');
        let start = span.start + start.filter(|_| is_read)?;
        let end = self.quotes.get(&start)?;
        runs_code(&self.text[..start]).then(|| end - span.start)
    }
}

// The code that a command gives to an interpreter of JavaScript, if it does
// nothing else: a word, or None within it for the standard input.
fn runs_alone(command: &Command) -> Option<Option<&Word>> {
    let is_wrapper = |word: &&[u8]| {
        is_one_of(word, WRAPPERS) || word[0].is_ascii_digit() || word.starts_with(b"NODE_ENV=")
    };
    let words = words_of(command).map(|w| literal(w).filter(|w| !w.is_empty()));
    let words = words.collect::<Option<Vec<&[u8]>>>()?;
    let before = words.iter().take_while(|word| is_wrapper(word)).count();
    let (program, options) = words[before..].split_first()?;
    let is_deno = *program == b"deno";
    if !is_one_of(program, PROGRAMS) {
        return None;
    }
    let mut is_code = false;
    for (at, word) in options.iter().enumerate() {
        match *word {
            b"eval" if is_deno => is_code = true,
            word if !is_deno && is_one_of(word, OPTIONS) => is_code = true,
            b"-p" if is_deno => {}
            word if is_one_of(word, QUIET) => {}
            b"-" | b"run" if !is_code => {}
            [b'-', ..] => return None,
            _ => {
                let mut behind = options[at + 1..].iter();
                let is_last = is_code && !behind.any(|word| word.starts_with(b"-"));
                return is_last.then(|| words_of(command).nth(before + 1 + at));
            }
        }
    }
    (!is_code).then_some(None)
}

fn is_piped(behind: &[Node], text: &[u8]) -> bool {
    let is_gap = |n: &&Node| n.kind == Kind::Blank || &text[n.span.clone()] == b"\n";
    let next = behind.iter().find(|n| !is_gap(n));
    next.is_some_and(|n| n.kind == Kind::Operator && text[n.span.clone()].starts_with(b"|"))
        && next.is_some_and(|n| &text[n.span.clone()] != b"||")
}

// Whether one of these nodes sends the output to a file.
fn redirects(nodes: &[Node], text: &[u8]) -> bool {
    nodes.iter().any(|node| match &node.kind {
        Kind::Redirect(redirect) if text[redirect.op.clone()].contains(&b'>') => {
            let to = literal(&redirect.target).unwrap_or_default();
            // `2>&1`, where `2> 1` writes a file of that name.
            let is_descriptor = text[redirect.op.clone()].ends_with(b">&")
                && !to.is_empty()
                && to.iter().all(u8::is_ascii_digit);
            !is_one_of(to, "/dev/null /dev/stdout /dev/stderr /dev/tty") && !is_descriptor
        }
        _ => false,
    })
}

fn bodies(nodes: &[Node]) -> impl Iterator<Item = usize> {
    nodes.iter().filter_map(|node| match &node.kind {
        Kind::Redirect(redirect) => redirect.body,
        _ => None,
    })
}

// Whether a command gives the programs behind it another output or meaning, or
// a variable that the guard doesn't know: `exec > a`, `node() { a; }`,
// `NODE_OPTIONS=x node -p CODE`.
fn changes_what_is_shown(nodes: &[Node], text: &[u8]) -> bool {
    nodes.iter().any(|node| match &node.kind {
        Kind::Command(command) => {
            let mut sets = words_of(command).take_while(|w| assigns(w, text));
            sets.any(|w| !text[w.span.clone()].starts_with(b"NODE_ENV="))
                || !matches!(&command.name, Fact::Known(name) if !is_one_of(name, CHANGES))
        }
        Kind::Compound(Shape::Function, _) => true,
        Kind::Compound(_, inner) => changes_what_is_shown(inner, text),
        Kind::Keyword => &text[node.span.clone()] == b"coproc",
        Kind::Unread(_) => true,
        _ => false,
    })
}

// Whether the text before a quote starts a program and gives it code:
// `env node -e `.
fn runs_code(before: &[u8]) -> bool {
    let from = before.iter().rposition(|b| b";|&\n('\"\\$`*?".contains(b));
    if from.is_some_and(|at| b"'\"\\$`*?".contains(&before[at])) {
        return false;
    }
    let part = &before[from.map_or(0, |at| at + 1)..];
    let is_blank = |b: &u8| b" \t".contains(b);
    let words: Vec<&[u8]> = part.split(is_blank).filter(|w| !w.is_empty()).collect();
    let mut words = &words[..];
    let Some(last) = words.last().copied() else {
        return false;
    };
    while let [wrapper, rest @ ..] = words {
        if !is_one_of(wrapper, "env command exec nohup") {
            break;
        }
        let is_skipped = |word: &&[u8]| {
            word.contains(&b'=') && !word.starts_with(b"-")
                || *wrapper == b"env" && word.starts_with(b"-")
        };
        words = &rest[rest.iter().take_while(|w| is_skipped(w)).count()..];
    }
    let [program, options @ ..] = words else {
        return false;
    };
    let is_eval = |word: &[u8]| *program == b"deno" && word == b"eval";
    is_one_of(program, "node nodejs bun deno python python3 ruby perl")
        && !options.is_empty()
        && (is_one_of(last, OPTIONS) || is_eval(last) && part.last().is_some_and(is_blank))
        && options.iter().all(|w| w.starts_with(b"-") || is_eval(w))
}

// The first and the last byte of each quoted part.
fn quotes(text: &[u8]) -> HashMap<usize, usize> {
    let mut quotes = HashMap::new();
    let mut start: Option<usize> = None;
    let mut at = 0;
    while let Some(&c) = text.get(at) {
        match start {
            _ if c == b'\\' && start.is_none_or(|start| text[start] == b'"') => at += 1,
            None if b"'\"".contains(&c) => start = Some(at),
            Some(from) if text[from] == c => {
                quotes.insert(from, at);
                start = None;
            }
            _ => {}
        }
        at += 1;
    }
    quotes
}

// Whether each here-document is the program of an interpreter alone on its
// line, and each of its lines can be read by itself.
fn documents_are_clear(text: &[u8]) -> bool {
    static STARTS: LazyLock<Regex> = LazyLock::new(|| {
        let option = r"-|-[A-Za-z][-A-Za-z0-9=]*";
        let delimiter = r#"'([A-Za-z_]\w*)'|"([A-Za-z_]\w*)"|([A-Za-z_]\w*)"#;
        Regex::new(&format!(
            r"(?-u)^[ \t]*(?:(?:node|nodejs|python[0-9.]*)(?:[ \t]+(?:{option}))*|(?:bun|deno)(?:[ \t]+(?:{option}|run))*)[ \t]*<<(-)?[ \t]*(?:{delimiter})[ \t]*$"
        ))
        .expect("a pattern")
    });
    let mut end: Option<(&[u8], bool)> = None;
    for line in text.split(|b| *b == b'\n') {
        if let Some((delimiter, is_indented)) = end {
            let start = line
                .iter()
                .take_while(|b| is_indented && **b == b'\t')
                .count();
            if &line[start..] == delimiter {
                end = None;
            } else if line.contains(&b'/') && holds(line, b".env") || ends_in_a_string(line) {
                return false;
            }
        } else if holds(line, b"<<") {
            let Some(found) = STARTS.captures(line) else {
                return false;
            };
            let name = found.get(2).or(found.get(3)).or(found.get(4));
            let name = name.map_or(&b""[..], |name| name.as_bytes());
            end = Some((name, found.get(1).is_some()));
        }
    }
    end.is_none()
}

fn ends_in_a_string(line: &[u8]) -> bool {
    let mut quote = None;
    let mut at = 0;
    while let Some(&c) = line.get(at) {
        match quote {
            Some(_) if c == b'\\' => at += 1,
            Some(open) if open == c => quote = None,
            None if b"'\"`".contains(&c) => quote = Some(c),
            _ => {}
        }
        at += 1;
    }
    quote.is_some()
}

// Whether a part of a word says itself what it is, and no running shell.
fn is_in_the_text(piece: &Piece, text: &[u8]) -> bool {
    match piece.part {
        Part::Code(_) => b"<>".contains(&text[piece.span.start]),
        Part::Param(..) | Part::Arithmetic(_) | Part::Unsure => false,
        _ => piece.quote != Quote::Ansi,
    }
}

// Whether a string may start with the object that holds the variables. Only then
// a folder has to be read, which may be a large one.
pub(crate) fn names_in_strings(text: &[u8]) -> bool {
    let mut parts = text.split(|b| b"'\"".contains(b)).skip(1);
    parts.any(|part| OBJECTS.iter().any(|name| part.starts_with(name)))
}

// Whether a file in a folder has the name of such an object. A folder that
// can't be read may have one.
pub(crate) fn has_such(dir: &Path) -> bool {
    let Ok(mut entries) = std::fs::read_dir(dir) else {
        return true;
    };
    entries.any(|entry| {
        entry.map_or(true, |entry| {
            let name = entry.file_name();
            OBJECTS.iter().any(|object| {
                let start = name.as_bytes().get(..object.len());
                start.is_some_and(|start| start.eq_ignore_ascii_case(object))
            })
        })
    })
}

// The folders that a command works in, if the whole command can be read, and
// stays where it is or goes to one folder that is there.
fn folders(reading: &Reading<'_>) -> Option<Vec<PathBuf>> {
    let mut is_known = true;
    let mut targets: Vec<(Vec<u8>, bool)> = Vec::new();
    visit(&reading.script, reading.text, &mut |item, text| {
        let nodes = match item {
            Item::Nodes(nodes) => nodes,
            Item::Piece(piece) => {
                is_known &= is_in_the_text(piece, text);
                return;
            }
        };
        let is_inner = !std::ptr::eq(text.as_ptr(), reading.text.as_ptr());
        for node in nodes {
            let Kind::Command(command) = &node.kind else {
                continue;
            };
            let is_home = |w: &Word| w.pieces.iter().any(|p| p.part == Part::Tilde);
            let words: Vec<&[u8]> = words_of(command)
                .map(|w| literal(w).filter(|_| !is_home(w)).unwrap_or_default())
                .collect();
            let known = targets.len();
            match goes_to(&words) {
                Some(found) => targets.extend(found),
                None => is_known = false,
            }
            is_known &= !(is_inner && targets.len() > known);
        }
    });
    let now = reading.world.folder();
    match &targets[..] {
        _ if !is_known => None,
        [] => Some(vec![now.into()]),
        [(target, is_cd)] => {
            let to = now.join(OsStr::from_bytes(target));
            (may_lead(target, *is_cd) && to.is_dir()).then(|| vec![now.into(), to])
        }
        _ => None,
    }
}

// The folders that these words lead to, each with whether `cd` does it. None
// where that is not clear.
fn goes_to(words: &[&[u8]]) -> Option<Vec<(Vec<u8>, bool)>> {
    let mut found = Vec::new();
    let mut owner: &[u8] = b"";
    let mut words = words.iter().copied();
    if matches!(words.clone().next(), Some(b"." | b"source")) {
        return None;
    }
    while let Some(word) = words.next() {
        let name = basename(word);
        let option = word.splitn(2, |b| *b == b'=').next().unwrap_or(word);
        let is_moved = |letter: u8| match letter {
            b'C' => is_one_of(owner, MOVED_BY_C),
            b'D' => owner == b"sudo",
            _ => false,
        };
        match word {
            _ if is_one_of(name, "cd pushd") => found.push((words.next()?.to_vec(), true)),
            _ if is_one_of(name, "popd chroot") || option == b"-execdir" => return None,
            _ if name == b"sudo" || is_one_of(name, MOVED_BY_C) => owner = name,
            _ if is_one_of(option, "--chdir --directory") => {
                let value = word.get(option.len() + 1..).or_else(|| words.next())?;
                found.push((value.to_vec(), false));
            }
            [b'-', letter, value @ ..] if is_moved(*letter) => {
                let value = Some(value).filter(|value| !value.is_empty());
                found.push((value.or_else(|| words.next())?.to_vec(), false));
            }
            _ => {}
        }
    }
    Some(found)
}

fn may_lead(target: &[u8], is_cd: bool) -> bool {
    let is_plain = target.first().is_some_and(|b| !b"-+=~".contains(b))
        && !target.iter().any(|b| b"*?[{<> \t\n".contains(b));
    let is_direct = (target.starts_with(b"/") || target.starts_with(b"./"))
        && !target.split(|b| *b == b'/').any(|part| part == b"..");
    is_plain && (is_direct || !is_cd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::Lists;
    use crate::world::World;

    fn places(text: &str) -> Vec<(bool, bool)> {
        let nothing = |_: &[u8]| None;
        let world = World {
            home: b"/nowhere",
            cwd: b"/",
            path: b"/usr/bin:/bin",
            variable: &nothing,
        };
        let lists = Lists::default();
        let reading = Reading::new(text.as_bytes(), &world, &lists);
        let places = Places::of(&reading);
        let mut found = Vec::new();
        visit(&reading.script, reading.text, &mut |item, around| {
            let Item::Nodes(nodes) = item else { return };
            for node in nodes {
                let word = match &node.kind {
                    Kind::Word(word) => word,
                    Kind::Body(body) => &body.text,
                    _ => continue,
                };
                if holds(&around[word.span.clone()], b".env") {
                    let place = places.get(word);
                    found.push((place.is_shown, place.is_alone));
                }
            }
        });
        found
    }

    #[test]
    fn code_stands_alone_where_only_an_interpreter_and_its_options_are_before_it() {
        for (text, is_alone) in [
            ("node -e CODE", true),
            ("node --input-type=module -p CODE a", true),
            ("deno eval -p CODE | head", true),
            ("env -i A=1 bun --print CODE > a", true),
            ("true && nohup node -pe\"x.env.A\"", true),
            ("cd /usr && node -e CODE", true),
            ("make -C /usr; node -e CODE", true),
            ("if true; then\nnode -e CODE\nfi", true),
            ("diff <(node -e CODE) a", true),
            ("node -e CODE; deno eval CODE", true),
            ("python3 -c CODE; ruby -e CODE", true),
            ("python3 -m a -c CODE", false),
            ("php -r CODE", false),
            ("cd usr && node -e CODE", false),
            ("cd /nowhere && node -e CODE", false),
            ("cd /usr && cd /bin && node -e CODE", false),
            ("cd; node -e CODE", false),
            ("popd; node -e CODE", false),
            ("cd ~; node -e CODE", false),
            ("node -e CODE; echo $?", false),
            ("a=$(date); node -e CODE", false),
            ("echo $'a'; node -e CODE", false),
            ("tar -Ca -xf b; node -e CODE", false),
            ("env --chdir=a ls; node -e CODE", false),
            ("bash -c 'cd /usr'; node -e CODE", false),
            (". ./a; node -e CODE", false),
            ("node CODE", false),
            ("node -r a -e CODE", false),
            ("A=1 node -e CODE", false),
            ("node -e '\nx.env.A'", false),
            ("env A='b' node -e CODE", false),
            ("env A=* node -e CODE", false),
            ("env A=$b node -e CODE", false),
            ("timeout 5 node -e CODE", false),
            ("/usr/bin/node -e CODE", false),
            ("if node -e CODE; then ls; fi", false),
            ("a=$(node -e CODE)", false),
            ("bash -c \"node -e 'x.env.A'\"", false),
            ("node -e 'a' -e CODE", false),
            ("# it's\nnode -e CODE", false),
            ("echo $((1 << 2)); node -e CODE", false),
        ] {
            let found = places(&text.replace("CODE", "'x.env.A'"));
            // The word around `<(` holds the text too, and has no place.
            let any = found.iter().any(|(_, alone)| *alone);
            assert_eq!(any, is_alone, "{text}: {found:?}");
            assert!(!found.is_empty(), "{text}");
        }
    }

    #[test]
    fn code_stands_alone_behind_a_folder_only_with_a_plain_name() {
        let top = std::env::temp_dir().join(format!("agent-guard-place.{}", std::process::id()));
        for (name, is_alone) in [("ab", true), ("a b", false), ("a[1]", false)] {
            let folder = top.join(name);
            std::fs::create_dir_all(&folder).unwrap();
            let text = format!("cd '{}' && node -e 'x.env.A'", folder.display());
            assert_eq!(places(&text), [(true, is_alone)], "{text}");
        }
        std::fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn a_document_stands_alone_where_each_line_of_it_is_clear() {
        for (text, is_alone) in [
            ("node <<'E'\nx.env.A\nE\n", true),
            ("ls\nbun run - << E\nx.env.A\n'\\'' / 1\nE\nls\n", true),
            ("node <<-\"E\"\n\tx.env.A\n\tE\n", true),
            ("node <<'E' > a\nx.env.A\nE\n", false),
            ("cat <<'E'\nx.env.A\nE\n", false),
            ("node <<'E'\nx.env.A / 2\nE\n", false),
            ("node <<'E'\n// it's\nx.env.A\nE\n", false),
            ("node <<E\nx.env.A + `a`\nE\n", false),
            ("node <<'E'\nx.env.A\n", false),
            ("node <<'E'\nx.env.A\n E\n", false),
            ("node <<'E'\nx.env.A\nF\n", false),
        ] {
            let found = places(text);
            assert_eq!(found.len(), 1, "{text}");
            assert_eq!(found[0].1, is_alone, "{text}");
        }
    }

    #[test]
    fn the_screen_gets_what_a_program_prints_that_nothing_reads() {
        for (text, is_shown) in [
            ("timeout 5 node -p CODE", true),
            ("cd a && bun -e CODE 2>&1 || true", true),
            ("NODE_ENV=x node -p CODE 2>/dev/null", true),
            ("env NODE_ENV=x nice node --no-warnings -p CODE a", true),
            ("deno eval -p CODE", true),
            ("deno run - <<'E'\nx.env.A\nE\n", true),
            ("for a in 1 2; do node -p CODE; done", true),
            ("node <<'E' && ls\nx.env.A\nE\n", true),
            ("node -r ./a.js -p CODE", false),
            ("node -p CODE -r ./a.js", false),
            ("node --import ./a.js -p CODE", false),
            ("node a.js CODE", false),
            ("node a.js <<'E'\nx.env.A\nE\n", false),
            ("node -p 1 <<'E'\nx.env.A\nE\n", false),
            ("node <<E\nx.env.A $a\nE\n", false),
            ("NODE_OPTIONS='-r ./a.js' node -p CODE", false),
            ("env NODE_OPTIONS=-r=./a.js node -p CODE", false),
            ("env -S 'a' node -p CODE", false),
            ("./node -p CODE", false),
            ("PATH=. node -p CODE", false),
            ("alias node=a; node -p CODE", false),
            ("node() { a; }; node -p CODE", false),
            ("wc <(timeout 5 node -p CODE)", false),
            ("node -p CODE | cat", false),
            ("{ node -p CODE; } |& cat", false),
            ("node -p CODE > a", false),
            ("(node -p CODE) > a", false),
            ("node -p CODE >&2", true),
            ("node -p CODE 2>& 1", true),
            ("node -p CODE 2> 1", false),
            ("node -p CODE 2>> 1", false),
            ("node -p CODE 2>| 2", false),
            ("node -p CODE &> 1", false),
            ("node -p CODE 2> '1'", false),
            ("{ node -p CODE; } 2> 20261230", false),
            ("node <<'E' 2> 1\nx.env.A\nE\n", false),
            ("node --require=./a.js -p CODE", false),
            ("node --import=./a.mjs -p CODE", false),
            ("node --env-file=a.txt -p CODE", false),
            ("bun --preload=./a.ts -p CODE", false),
            ("NODE_OPTIONS='-r ./a.js'; node -p CODE", false),
            ("exec > a; node -p CODE", false),
            ("coproc node -p CODE", false),
            ("API_TOKEN=x node -p CODE", false),
            ("export API_TOKEN=x; node -p CODE", false),
            ("read API_TOKEN; node -p CODE", false),
            ("sudo node -p CODE", false),
            ("docker exec a node -p CODE", false),
            ("a=$(node -p CODE)", false),
            ("node <<'E' > a\nx.env.A\nE\n", false),
            ("cat > a.js <<'E'\nx.env.A\nE\nnode a.js", false),
            ("f() { node -p CODE; }; f > a", false),
        ] {
            let found = places(&text.replace("CODE", "'x.env.A'"));
            let all = found.iter().all(|(shown, _)| *shown == is_shown);
            assert!(!found.is_empty() && all, "{text}: {found:?}");
        }
    }
}
