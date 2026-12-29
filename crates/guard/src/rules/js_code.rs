//! A JavaScript program with its strings and its brackets told apart, and
//! whether it only uses names that open no file.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use cmdfacts::text::{is_name_byte, is_one_of};

use crate::rules::program_text::end_of_literal;

const KEYWORDS: &str = "const let var function return if else for of in while do break continue \
    switch case default new typeof instanceof void delete throw try catch finally class extends \
    super async await yield static get set null true false undefined NaN Infinity";

/// The global names that only work on values, print them or wait.
const PLAIN: &str = "console JSON Math String Number Boolean Array Object Date RegExp Map Set \
    WeakMap WeakSet Symbol BigInt Promise Error TypeError RangeError SyntaxError Intl parseInt \
    parseFloat isNaN isFinite encodeURIComponent decodeURIComponent encodeURI decodeURI escape \
    unescape atob btoa Buffer URL URLSearchParams TextEncoder TextDecoder structuredClone \
    setTimeout setInterval setImmediate clearTimeout clearInterval queueMicrotask performance \
    crypto util path os url assert Uint8Array Int32Array Float64Array ArrayBuffer DataView";

/// The names that open a file or start a program, also where they are a member
/// or a variable of the program.
const OPENING: &str =
    "fs child_process cluster inspector module net repl v8 vm wasi worker_threads";

/// What of `process` opens nothing.
const OF_PROCESS: &str = "argv env stdout stderr stdin exit exitCode platform version versions \
    arch pid title uptime hrtime memoryUsage nextTick";

/// The longest list of parameters that is read.
const MOST_PARAMETERS: usize = 400;

/// Stands for each byte of a string, a pattern or the text of a template.
const TEXT: u8 = b'"';

pub(crate) const NONE: usize = usize::MAX;

/// A program with its brackets.
pub(crate) struct Code {
    /// The program with [`TEXT`] for its literals and blanks for its comments.
    pub plain: Vec<u8>,
    /// The bracket that is open at each byte.
    pub open: Vec<usize>,
    /// The other one of each pair of brackets.
    pub pairs: HashMap<usize, usize>,
    /// Where the template of each `${` starts.
    pub templates: HashMap<usize, usize>,
}

impl Code {
    // None where a quote or a bracket has no end.
    pub fn of(text: &[u8]) -> Option<Self> {
        let mut code = Code {
            plain: text.to_vec(),
            open: vec![NONE; text.len()],
            pairs: HashMap::new(),
            templates: HashMap::new(),
        };
        let mut stack: Vec<usize> = Vec::new();
        // The template whose text goes on here.
        let mut template = None;
        let mut before = b'(';
        let mut at = 0;
        while let Some(&c) = text.get(at) {
            let around = stack.last().copied().unwrap_or(NONE);
            let rest = &text[at..];
            let len = match c {
                _ if template.is_some() => match rest {
                    [b'\\', _, ..] => 2,
                    [b'$', b'{', ..] => {
                        code.open[at..at + 2].fill(around);
                        code.plain[at] = TEXT;
                        code.templates.insert(at + 1, template.take()?);
                        stack.push(at + 1);
                        before = b'(';
                        at += 2;
                        continue;
                    }
                    _ => {
                        template = template.filter(|_| c != b'`');
                        1
                    }
                },
                b'`' => {
                    template = Some(at);
                    1
                }
                b'\'' | b'"' => end_of_literal(text, at)? - at,
                b'/' if matches!(rest.get(1), Some(b'/' | b'*')) => {
                    let len = if rest[1] == b'/' {
                        memchr::memchr(b'\n', rest)
                    } else {
                        memchr::memmem::find(&rest[2..], b"*/").map(|len| len + 4)
                    };
                    let len = len.unwrap_or(rest.len());
                    code.plain[at..at + len].fill(b' ');
                    code.open[at..at + len].fill(around);
                    at += len;
                    continue;
                }
                b'/' if b"(,=:[!&|?;{}>".contains(&before) => end_of_literal(text, at)? - at,
                _ => {
                    if b")]}".contains(&c) {
                        let start = stack.pop()?;
                        code.pairs.extend([(start, at), (at, start)]);
                        template = code.templates.get(&start).copied();
                    }
                    code.open[at] = stack.last().copied().unwrap_or(NONE);
                    if b"([{".contains(&c) {
                        stack.push(at);
                    }
                    if !c.is_ascii_whitespace() {
                        before = c;
                    }
                    at += 1;
                    continue;
                }
            };
            code.plain[at..at + len].fill(TEXT);
            code.open[at..at + len].fill(around);
            before = TEXT;
            at += len;
        }
        (stack.is_empty() && template.is_none()).then_some(code)
    }

    /// The name of what is called at this bracket: `a.b(c).d`.
    pub fn callee(&self, open: usize) -> Range<usize> {
        let end = self.plain[..open].trim_ascii_end().len();
        let mut at = end;
        while let Some(before) = at.checked_sub(1) {
            match self.plain[before] {
                b if is_name_byte(b) || b"$.?".contains(&b) => at = before,
                b')' | b']' if self.plain[at..end].starts_with(b".") => at = self.pairs[&before],
                _ => break,
            }
        }
        at..end
    }

    /// Whether every name of the program is its own one, or one that opens no
    /// file and starts nothing.
    pub fn is_plain(&self) -> bool {
        let names = self.names();
        let own = self.own(&names);
        names.iter().all(|name| {
            let word = &self.plain[name.clone()];
            let after = self.after(name);
            let (is_member, is_key) = (self.is_member(name), after.starts_with(b":"));
            if word == b"process" {
                let of = after.strip_prefix(b".").unwrap_or_default();
                let of = &of[..of.iter().take_while(|b| is_part(**b)).count()];
                return !is_member && is_one_of(of, OF_PROCESS);
            }
            !is_one_of(word, OPENING)
                && (is_member
                    || is_key
                    || is_one_of(word, KEYWORDS)
                    || is_one_of(word, PLAIN)
                    || own.contains(word))
        })
    }

    fn names(&self) -> Vec<Range<usize>> {
        let mut names = Vec::new();
        let mut at = 0;
        while at < self.plain.len() {
            let len = self.plain[at..].iter().take_while(|b| is_part(**b)).count();
            // `1e5`, and the flags of `/x/gi`
            let is_name =
                !self.plain[at].is_ascii_digit() && (at == 0 || self.plain[at - 1] != TEXT);
            if len > 0 && is_name {
                names.push(at..at + len);
            }
            at += len.max(1);
        }
        names
    }

    fn before(&self, name: &Range<usize>) -> &[u8] {
        self.plain[..name.start].trim_ascii_end()
    }

    fn after(&self, name: &Range<usize>) -> &[u8] {
        self.plain[name.end..].trim_ascii_start()
    }

    fn is_member(&self, name: &Range<usize>) -> bool {
        let before = self.before(name);
        before.ends_with(b".") && !before.ends_with(b"...")
    }

    // The names that the program itself gives to something.
    fn own(&self, names: &[Range<usize>]) -> HashSet<&[u8]> {
        let mut own = HashSet::new();
        for name in names {
            let (before, after) = (self.before(name), self.after(name));
            let is_given = after.starts_with(b"=") && !after.starts_with(b"==");
            if declares(before, "const let var function class")
                || is_given && (after.starts_with(b"=>") || before.ends_with(b","))
            {
                own.insert(&self.plain[name.clone()]);
            }
        }
        for (&start, &end) in &self.pairs {
            if start > end || end - start > MOST_PARAMETERS {
                continue;
            }
            let (before, inner) = (&self.plain[..start], &self.plain[start + 1..end]);
            let before = before.trim_ascii_end();
            let after = self.plain[end + 1..].trim_ascii_start();
            let has_parameters = self.plain[start] == b'('
                && (after.starts_with(b"=>")
                    || declares(before, "function catch")
                    || declares(without_name(before), "function"));
            // A value that stands for a missing one is no name of its own.
            let takes = has_parameters || declares(before, "const let var");
            if !takes || inner.contains(&b'=') {
                continue;
            }
            let first = names.partition_point(|name| name.start < start);
            let inner = names[first..].iter().take_while(|name| name.end <= end);
            let is_key = |name: &&Range<usize>| self.after(name).starts_with(b":");
            own.extend(
                inner
                    .filter(|name| !is_key(name))
                    .map(|name| &self.plain[name.clone()]),
            );
        }
        own
    }
}

fn is_part(b: u8) -> bool {
    is_name_byte(b) || b == b'$' || !b.is_ascii()
}

fn without_name(text: &[u8]) -> &[u8] {
    let len = text.iter().rev().take_while(|b| is_part(**b)).count();
    text[..text.len() - len].trim_ascii_end()
}

// Whether a text ends with one of these words.
fn declares(before: &[u8], words: &str) -> bool {
    let len = before.iter().rev().take_while(|b| is_part(**b)).count();
    let (rest, word) = before.split_at(before.len() - len);
    is_one_of(word, words) && !rest.ends_with(b".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_plain_where_it_only_uses_names_that_open_nothing() {
        for text in [
            "console.log(process.argv[1])",
            "const { a, b: c } = JSON.parse(x => x); console.log(a, c)",
            "function f(row, [a, b]) { return row.key + a / b } console.log(f({ key: 1 }, []))",
            "let a = 1, b = 2; for (const n of [a, b]) console.log(n, /x/gi)",
            "try { f = 1 } catch (e) { console.error(e.message) }"
                .replace("f = 1", "let f = 1")
                .as_str(),
            "process.stdout.write(`${process.env.PORT} fs`)",
        ] {
            assert!(Code::of(text.as_bytes()).unwrap().is_plain(), "{text}");
        }
        for text in [
            "const { readFileSync } = fs",
            "fs?.readFile(a)",
            "const f = fs",
            "const { a } = this.fs",
            "const { fs } = {}",
            "const p = process",
            "const { a } = process",
            "process.binding(1)",
            "globalThis.x",
            "load(1)",
            "((a = load) => a)()",
            "x => y",
        ] {
            assert!(!Code::of(text.as_bytes()).unwrap().is_plain(), "{text}");
        }
    }
}
