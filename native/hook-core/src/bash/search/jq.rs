//! What the awk programs of bin/lib/bash-paths.sh read of a jq call, in this
//! process: a command can hold thousands of calls, and one awk for each took
//! most of a minute.

use crate::bash::text::{find, has, is_name_byte};

// Interpolations in one another past this many are not followed: the text
// keeps every name.
const MAX_DEPTH: usize = 100;

fn starts_name(b: Option<&u8>) -> bool {
    b.is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
}

fn in_name(b: Option<&u8>) -> bool {
    b.is_some_and(|b| is_name_byte(*b))
}

// The end of the run of name bytes from `at` on.
fn name_end(text: &[u8], at: usize) -> usize {
    at + text[at..].iter().take_while(|b| is_name_byte(**b)).count()
}

/// The programs of the jq calls in a command.
#[derive(Default)]
pub(super) struct Calls {
    /// Where each stands, without its quotes.
    pub programs: Vec<(usize, usize)>,
    pub sources: bool,
    pub moves: bool,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Reading {
    #[default]
    Start,
    Options,
    Operand,
    After,
    Other,
    Bad,
}

// One level of `$(`.
#[derive(Default)]
struct Level {
    reading: Reading,
    values: u8,
    skips: bool,
    after_command: bool,
    has_words: bool,
    // The word: its text, how many parts it has, what the last one is in (`u`
    // for no quote), and what it holds.
    word: Option<Vec<u8>>,
    parts: usize,
    part: u8,
    literal: bool,
    splits: bool,
    redirects: bool,
    escapes: bool,
    assigns: bool,
    // The open quote, and what the last quotes held.
    quote: u8,
    quoted: (usize, usize),
    program: (usize, usize),
    parens: usize,
}

impl Level {
    fn begin(&mut self) -> &mut Vec<u8> {
        if self.word.is_none() {
            (self.parts, self.part) = (0, 0);
            (self.literal, self.splits, self.redirects) = (true, false, false);
            (self.escapes, self.assigns) = (false, false);
        }
        self.word.get_or_insert_default()
    }

    fn unquoted(&mut self) {
        if self.part != b'u' {
            self.parts += 1;
            self.part = b'u';
        }
    }

    fn takes(&mut self, option: &[u8]) -> bool {
        match option {
            b"--indent" | b"-L" => self.values = 1,
            b"--arg" | b"--argjson" | b"--slurpfile" | b"--rawfile" => self.values = 2,
            [b'-', b'L', _, ..] => {}
            [b'-', b'-', long @ ..] => {
                const LONG: &str = "null-input raw-input slurp compact-output raw-output \
                    raw-output0 join-output ascii-output sort-keys color-output \
                    monochrome-output tab unbuffered stream stream-errors seq exit-status args \
                    jsonargs";
                return long.is_empty() || LONG.split(' ').any(|name| name.as_bytes() == long);
            }
            [b'-', short @ ..] => {
                return !short.is_empty() && short.iter().all(|b| b"nRscrjaSCMe".contains(b))
            }
            _ => return false,
        }
        true
    }
}

impl Calls {
    /// bash_neutralize_jq_env_members's reader. None for a command it does not
    /// follow.
    pub(super) fn of(text: &[u8]) -> Option<Calls> {
        let mut calls = Calls::default();
        let mut outer: Vec<Level> = Vec::new();
        let mut level = Level::default();
        let mut i = 0;
        // Past the `${...}` at `i`; its text may hold no quote or nesting.
        let brace = |i: usize| {
            let inner = &text[i + 2..];
            let end = inner.iter().position(|b| *b == b'}')?;
            let plain = !inner[..end].iter().any(|b| b"\"'`$\\{(".contains(b));
            plain.then_some(i + 2 + end)
        };
        while let Some(&c) = text.get(i) {
            let next = text.get(i + 1);
            let at = i;
            i += 1;
            if level.quote == b'\'' {
                if c == b'\'' {
                    (level.quote, level.quoted.1) = (0, at);
                } else {
                    level.begin().push(c);
                }
                continue;
            }
            if level.quote == b'"' {
                match c {
                    b'"' => (level.quote, level.quoted.1) = (0, at),
                    b'\\' => {
                        level.escapes = true;
                        level.begin().extend(next);
                        i += 1;
                    }
                    b'$' => {
                        (level.escapes, level.literal) = (true, false);
                        match next {
                            Some(b'(') => {
                                i += 1;
                                outer.push(std::mem::take(&mut level));
                            }
                            Some(b'{') => i = brace(at)? + 1,
                            _ => {}
                        }
                    }
                    _ => level.begin().push(c),
                }
                continue;
            }
            match c {
                b' ' | b'\t' => calls.end_word(&mut level)?,
                b'\n' | b';' => calls.end_command(&mut level)?,
                b'#' if level.word.is_none() => {
                    let rest = &text[i..];
                    i += rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
                }
                b'|' | b'&' => {
                    let ends = level.word.as_ref().and_then(|w| w.last());
                    let joins = level.redirects
                        && (ends == Some(&b'>') || c == b'&' && ends == Some(&b'<'));
                    if joins {
                        level.begin().push(c);
                    } else if c == b'&' && next == Some(&b'>') {
                        level.begin().push(c);
                        level.unquoted();
                        level.redirects = true;
                    } else {
                        calls.end_command(&mut level)?;
                    }
                }
                b'(' => {
                    calls.end_word(&mut level)?;
                    if level.reading == Reading::Options && !level.has_words {
                        return None;
                    }
                    calls.end_command(&mut level)?;
                    level.parens += 1;
                }
                b')' => {
                    calls.end_command(&mut level)?;
                    if level.parens > 0 {
                        level.parens -= 1;
                    } else {
                        level = outer.pop()?;
                    }
                }
                b'\'' | b'"' => {
                    level.begin();
                    level.parts += 1;
                    (level.part, level.quote, level.quoted.0) = (c, c, i);
                }
                _ => {
                    level.begin();
                    level.unquoted();
                    match c {
                        b'\\' => {
                            level.begin().extend(next);
                            i += 1;
                            continue;
                        }
                        b'$' => {
                            (level.literal, level.splits) = (false, true);
                            match next {
                                Some(b'(') => {
                                    i += 1;
                                    outer.push(std::mem::take(&mut level));
                                }
                                Some(b'{') => i = brace(at)? + 1,
                                _ => {}
                            }
                            continue;
                        }
                        _ => {}
                    }
                    let word = level.begin();
                    let first = word.is_empty();
                    let is_name =
                        c == b'=' && starts_name(word.first()) && name_end(word, 0) == word.len();
                    word.push(c);
                    match c {
                        b'=' => {
                            level.assigns |= level.parts == 1 && is_name;
                            level.literal &= !first;
                        }
                        b'~' => level.literal &= !first,
                        b'*' | b'?' | b'[' => level.splits = true,
                        b'{' | b'}' => {
                            let alone = next.is_none_or(|b| b" \t\n;&|)".contains(b));
                            level.splits |= !(first && alone);
                        }
                        b'<' | b'>' => level.redirects = true,
                        _ => {}
                    }
                }
            }
        }
        if level.quote != 0 || !outer.is_empty() {
            return None;
        }
        calls.end_command(&mut level)?;
        Some(calls)
    }

    fn end_word(&mut self, level: &mut Level) -> Option<()> {
        let Some(word) = level.word.take() else {
            return Some(());
        };
        let word = word.as_slice();
        let plain = level.parts == 1 && level.part == b'u' && level.literal && !level.splits;
        match level.reading {
            Reading::Start => {
                if plain {
                    match word {
                        b"{" | b"}" | b"!" | b"then" | b"do" | b"else" | b"elif" | b"if"
                        | b"while" | b"until" | b"time" => return Some(()),
                        b"eval" | b"alias" | b"trap" | b"function" | b"case" => return None,
                        _ => {}
                    }
                }
                if level.assigns {
                    let name = &word[..name_end(word, 0)];
                    if has(&name.to_ascii_uppercase(), "PATH") {
                        level.reading = Reading::Other;
                    }
                    return Some(());
                }
                self.sources |= matches!(word, b"." | b"source");
                // A command name that is an expansion may be cd too.
                self.moves |=
                    matches!(word, b"cd" | b"pushd" | b"popd") || !level.literal || level.splits;
                if plain && word == b"command" && !level.after_command {
                    level.after_command = true;
                    return Some(());
                }
                let dirs: [&[u8]; 5] = [
                    b"",
                    b"/usr/bin/",
                    b"/bin/",
                    b"/usr/local/bin/",
                    b"/opt/homebrew/bin/",
                ];
                level.reading = match word.strip_suffix(b"jq") {
                    Some(dir) if plain && dirs.contains(&dir) => Reading::Options,
                    _ if has(word, "jq") => return None,
                    _ => Reading::Other,
                };
            }
            Reading::Other if has(word, "jq") => return None,
            Reading::Other | Reading::Bad => {}
            reading => {
                level.has_words = true;
                let is_option = word.len() > 1 && word[0] == b'-';
                if std::mem::take(&mut level.skips) {
                } else if level.redirects {
                    level.skips = word.last().is_some_and(|b| b"<>&|".contains(b));
                } else if level.splits {
                    level.reading = Reading::Bad;
                } else if level.values > 0 {
                    level.values -= 1;
                } else if !level.literal {
                    level.reading = Reading::Bad;
                } else if reading == Reading::After || reading == Reading::Options && is_option {
                    if reading == Reading::Options && word == b"--" {
                        level.reading = Reading::Operand;
                    } else if is_option && !level.takes(word) {
                        level.reading = Reading::Bad;
                    }
                } else if level.parts == 1 && level.part != b'u' && !level.escapes {
                    (level.program, level.reading) = (level.quoted, Reading::After);
                } else {
                    level.reading = Reading::Bad;
                }
            }
        }
        Some(())
    }

    fn end_command(&mut self, level: &mut Level) -> Option<()> {
        self.end_word(level)?;
        if level.reading == Reading::After {
            self.programs.push(level.program);
        }
        (level.reading, level.values, level.skips) = (Reading::Start, 0, false);
        (level.after_command, level.has_words) = (false, false);
        Some(())
    }
}

// The closing quote of the string that opens at `at`.
fn string_end(text: &[u8], at: usize, depth: usize) -> Option<usize> {
    let mut i = at + 1;
    while let Some(b) = text.get(i) {
        match b {
            b'"' => return Some(i),
            b'\\' if text.get(i + 1) == Some(&b'(') => i = paren_end(text, i + 2, depth + 1)?,
            b'\\' => i += 1,
            _ => {}
        }
        i += 1;
    }
    None
}

// The `)` for a `(` just before `at`. A comment can hide one up to its line end.
fn paren_end(text: &[u8], at: usize, depth: usize) -> Option<usize> {
    if depth > MAX_DEPTH {
        return None;
    }
    let (mut i, mut open) = (at, 1);
    while let Some(b) = text.get(i) {
        match b {
            b'#' => return None,
            b'"' => i = string_end(text, i, depth)?,
            b'(' => open += 1,
            b')' => open -= 1,
            _ => {}
        }
        if open == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

// `[ "NAME" ]` at the start of `text`.
fn reads_one(text: &[u8]) -> bool {
    let past_spaces = |t: &'_ [u8]| t.iter().take_while(|b| **b == b' ').count();
    let inner = || {
        let open = text.strip_prefix(b"[")?;
        let name = open[past_spaces(open)..].strip_prefix(b"\"")?;
        let end = starts_name(name.first()).then(|| name_end(name, 0))?;
        let close = name[end..].strip_prefix(b"\"")?;
        close[past_spaces(close)..].starts_with(b"]").then_some(())
    };
    inner().is_some()
}

/// jq_filter_without_field_names, with `env_only` for its second argument.
pub(super) fn without_field_names(filter: &[u8], env_only: bool) -> Vec<u8> {
    let mut whole = false;
    let out = strip(filter, env_only, &mut whole, 0);
    if whole {
        filter.to_vec()
    } else {
        out
    }
}

fn strip(t: &[u8], env_only: bool, whole: &mut bool, depth: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chain = false;
    let mut i = 0;
    while let Some(&c) = t.get(i) {
        let before = i.checked_sub(1).map(|at| t[at]);
        let apart = before.is_none_or(|b| !is_name_byte(b) && !b"$.".contains(&b));
        let rest = &t[i..];
        if c == b'#' {
            out.extend(rest);
            break;
        }
        if c == b'"' {
            out.push(c);
            i += 1;
            while let Some(&b) = t.get(i).filter(|b| **b != b'"') {
                if b == b'\\' && t.get(i + 1) == Some(&b'(') {
                    let Some(end) = paren_end(t, i + 2, depth + 1) else {
                        return t.to_vec();
                    };
                    out.extend(b"\\(");
                    out.extend(strip(&t[i + 2..end], env_only, whole, depth + 1));
                    out.push(b')');
                    i = end + 1;
                } else {
                    let len = 1 + usize::from(b == b'\\');
                    out.extend(&t[i..t.len().min(i + len)]);
                    i += len;
                }
            }
            out.extend(t.get(i));
            i += 1;
            chain = false;
            continue;
        }
        if env_only {
            // A chain past the name (`env.A.b`) or a path-like left side
            // (`x/env.A`) keeps its text; any other use of env or $ENV than
            // reading one named variable keeps the whole filter.
            if rest.starts_with(b"env") && !in_name(rest.get(3)) && apart {
                if rest.get(3) == Some(&b'.') && starts_name(rest.get(4)) {
                    let end = name_end(rest, 4);
                    let path = before.is_some_and(|b| b"/~-".contains(&b));
                    if rest.get(end) != Some(&b'.') && !path {
                        out.extend(b"env");
                        i += end;
                        continue;
                    }
                } else if !reads_one(&rest[3..]) {
                    *whole = true;
                }
            }
            if rest.starts_with(b"$ENV") && !in_name(rest.get(4)) {
                let member = rest.get(4) == Some(&b'.') && starts_name(rest.get(5));
                *whole |= !member && !reads_one(&rest[4..]);
            }
            out.push(c);
            i += 1;
            continue;
        }
        if rest.starts_with(b"env.") && starts_name(rest.get(4)) && apart {
            // The builtin env object: its member names are variables.
            out.extend(b"env");
            i += 3;
            chain = true;
        } else if c == b'$' && starts_name(rest.get(1)) {
            // A variable holds a value, never a file.
            let end = name_end(rest, 1);
            out.extend(&rest[..end]);
            i += end;
            chain = true;
        } else if c == b'.' && starts_name(rest.get(1)) && (chain || apart) {
            if !chain {
                out.push(b'.');
            }
            i += name_end(rest, 1);
            chain = true;
        } else {
            chain = false;
            out.push(c);
            i += 1;
        }
    }
    out
}

fn blank(b: &u8) -> bool {
    b" \t".contains(b)
}

/// program_text_residual's bare suffixes for jq: each of `suffixes` that
/// cannot be the end of a name the program builds is `_`.
pub(super) fn without_suffixes(text: &[u8], suffixes: &[u8]) -> Vec<u8> {
    let changes_dir = || {
        let mut rest = text;
        while let Some(at) = find(rest, b"cd") {
            let before = at.checked_sub(1).map(|at| rest[at]);
            if !in_name(before.as_ref()) && rest.get(at + 2).is_some_and(blank) {
                return true;
            }
            // `c` stays, for what stands before the next one.
            rest = &rest[at + 1..];
        }
        false
    };
    if ["chdir", "cwd", "pushd"].iter().any(|w| has(text, w)) || changes_dir() {
        return text.to_vec();
    }
    let mut text = text.to_vec();
    for suffix in suffixes.split(|b| *b == b' ').filter(|s| !s.is_empty()) {
        let (mut out, mut rest) = (Vec::new(), text.as_slice());
        while let Some(at) = find(rest, suffix) {
            out.extend(&rest[..at]);
            rest = &rest[at + suffix.len()..];
            if is_no_name(&out, rest) {
                out.push(b'_');
            } else {
                out.extend(suffix);
            }
        }
        out.extend(rest);
        text = out;
    }
    text
}

// mention_ok, for a suffix between these two.
fn is_no_name(head: &[u8], tail: &[u8]) -> bool {
    const QUOTES: &[u8] = b"'\"`";
    let (before, after) = (head.last(), tail.first());
    if before.is_some_and(|b| b.is_ascii_alphanumeric() || b"]_./~*?-".contains(b))
        || after.is_some_and(|b| b.is_ascii_alphanumeric() || b"[_.*?-".contains(b))
    {
        return false;
    }
    if before == Some(&b'\\') {
        return true;
    }
    let left = |t: &[u8]| t.iter().rposition(|b| !blank(b)).map_or(0, |at| at + 1);
    let right = |t: &[u8]| t.iter().position(|b| !blank(b)).unwrap_or(t.len());
    if before.is_some_and(|b| QUOTES.contains(b)) {
        if after != before {
            return false;
        }
        let (head, tail) = (&head[..head.len() - 1], &tail[1..]);
        let (head, tail) = (&head[..left(head)], &tail[right(tail)..]);
        const TESTS: [&[u8]; 8] = [
            b"endswith(",
            b"endsWith(",
            b"end_with?(",
            b"ends_with(",
            b"hasSuffix(",
            b"HasSuffix(",
            b"==",
            b"!=",
        ];
        return TESTS.iter().any(|test| head.ends_with(test))
            || tail.starts_with(b"==")
            || tail.starts_with(b"!=");
    }
    let (head, tail) = (&head[..left(head)], &tail[right(tail)..]);
    head.last().is_some_and(|b| !QUOTES.contains(b))
        && tail.first().is_some_and(|b| !QUOTES.contains(b))
}

/// program_text_literals for jq: `text` with each string that is a path of
/// `keeps`, and each glob in a string, made `_`. None where it changes nothing
/// or cannot follow the program, of which `original` is the source.
pub(super) fn without_literals(
    text: &[u8],
    original: &[u8],
    keeps: impl Fn(&[u8]) -> bool,
) -> Option<Vec<u8>> {
    // jq reads a file only through these.
    if has(original, "import") || has(original, "include") {
        return None;
    }
    let (mut out, mut changed) = (Vec::new(), false);
    let mut i = 0;
    while let Some(&c) = text.get(i) {
        i += 1;
        if c == b'#' {
            return None;
        }
        out.push(c);
        if c != b'"' {
            continue;
        }
        let start = i;
        while *text.get(i)? != b'"' {
            if text[i] != b'\\' {
                i += 1;
                continue;
            }
            i += 2;
            if text.get(i - 1) != Some(&b'(') {
                continue;
            }
            // An interpolation with no quote and no comment.
            let mut open = 1;
            while open > 0 {
                match text.get(i)? {
                    b'"' | b'#' => return None,
                    b'(' => open += 1,
                    b')' => open -= 1,
                    _ => {}
                }
                i += 1;
            }
        }
        let body = &text[start..i];
        let is_path = |b: &u8| is_name_byte(*b) || b"./-".contains(b);
        let is_glob = |b: &u8| b"*?[".contains(b);
        if !body.is_empty() && body.iter().all(is_path) {
            if keeps(body) {
                changed = true;
                out.push(b'_');
            } else {
                out.extend(body);
            }
        } else {
            changed |= body.iter().any(is_glob);
            out.extend(body.iter().map(|b| if is_glob(b) { b'_' } else { *b }));
        }
        out.push(b'"');
        i += 1;
    }
    changed.then_some(out)
}
