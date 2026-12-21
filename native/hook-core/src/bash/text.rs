//! What the ports of the deny-pattern step share: how the shell's `$(...)` and
//! `awk` see a text, the small matchers their regexes stand for, and the two
//! environment checks of the shell that they ask.

use super::words::git_command_records;

// A command substitution: NUL bytes are dropped and trailing newlines go.
pub(crate) fn captured(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.retain(|b| *b != 0);
    while bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    bytes
}

// `$(git_command_records TEXT [gate])`.
pub(crate) fn records_of(text: &[u8], gate: bool) -> Vec<u8> {
    captured(git_command_records(text, gate))
}

// The records awk reads from `printf '%s\n' "$text"`.
pub(crate) fn lines(text: &[u8]) -> Vec<&[u8]> {
    text.split(|b| *b == b'\n').collect()
}

// awk's split(text, a, "\n"): an empty text has no element.
pub(crate) fn split_lines(text: &[u8]) -> Vec<&[u8]> {
    if text.is_empty() {
        Vec::new()
    } else {
        lines(text)
    }
}

pub(crate) fn find(text: &[u8], word: &[u8]) -> Option<usize> {
    if word.is_empty() {
        return Some(0);
    }
    text.windows(word.len()).position(|w| w == word)
}

pub(crate) fn has(text: &[u8], word: &str) -> bool {
    find(text, word.as_bytes()).is_some()
}

pub(crate) fn has_any(text: &[u8], set: &[u8]) -> bool {
    text.iter().any(|b| set.contains(b))
}

// How many times `word` occurs, one after another.
pub(crate) fn count(text: &[u8], word: &[u8]) -> usize {
    let (mut rest, mut found) = (text, 0);
    while let Some(at) = find(rest, word) {
        found += 1;
        rest = &rest[at + word.len()..];
    }
    found
}

pub(crate) fn is_one_of(word: &[u8], list: &str) -> bool {
    list.split(' ').any(|item| item.as_bytes() == word)
}

pub(crate) fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

// The length of /^[A-Za-z_][A-Za-z0-9_]*/ at the start of `text`.
pub(crate) fn name_len(text: &[u8]) -> usize {
    match text.first() {
        Some(b) if b.is_ascii_alphabetic() || *b == b'_' => {
            text.iter().take_while(|b| is_name_byte(**b)).count()
        }
        _ => 0,
    }
}

// /^[A-Za-z_][A-Za-z0-9_]*=/
pub(crate) fn is_assignment(word: &[u8]) -> bool {
    let name = name_len(word);
    name > 0 && word.get(name) == Some(&b'=')
}

// What follows the last `/`.
pub(crate) fn basename(word: &[u8]) -> &[u8] {
    word.rsplit(|b| *b == b'/').next().unwrap_or(word)
}

pub(crate) fn trim_blanks(mut text: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = text {
        text = rest;
    }
    text
}

// /^-[A-Za-z]*[set]/
pub(crate) fn short_flag_holds(word: &[u8], set: &[u8]) -> bool {
    word.strip_prefix(b"-").is_some_and(|letters| {
        letters
            .iter()
            .take_while(|b| b.is_ascii_alphabetic())
            .any(|b| set.contains(b))
    })
}

// AWK_PLAIN_WORD: a literal word, or one whose expansions are bare parameter
// references.
pub(crate) fn plain_word(kind: &[u8], value: &[u8]) -> bool {
    if kind == b"0" {
        return true;
    }
    kind == b"4" && !has_subscript(value) && !has_any(&without_parameters(value), b"$`")
}

// /\$[A-Za-z_][A-Za-z0-9_]*\[/
pub(crate) fn has_subscript(text: &[u8]) -> bool {
    (0..text.len()).any(|i| {
        if text[i] != b'$' {
            return false;
        }
        let name = name_len(&text[i + 1..]);
        name > 0 && text.get(i + 1 + name) == Some(&b'[')
    })
}

// gsub of /\$\{NAME\}/ and then of /\$NAME/ with nothing.
pub(crate) fn without_parameters(text: &[u8]) -> Vec<u8> {
    let braced = without(text, |rest| {
        let inner = rest.strip_prefix(b"${")?;
        let name = name_len(inner);
        (name > 0 && inner.get(name) == Some(&b'}')).then_some(name + 3)
    });
    without(&braced, |rest| {
        let name = name_len(rest.strip_prefix(b"$")?);
        (name > 0).then_some(name + 1)
    })
}

fn without(text: &[u8], matched: impl Fn(&[u8]) -> Option<usize>) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match matched(&text[i..]) {
            Some(len) => i += len,
            None => {
                out.push(text[i]);
                i += 1;
            }
        }
    }
    out
}

// The process environment the step reads.
#[derive(Clone, Copy)]
pub(crate) struct Shell<'a> {
    pub path: &'a [u8],
    pub home: &'a [u8],
}

impl Shell<'_> {
    // path_entries_absolute: no empty and no relative PATH entry.
    pub(crate) fn path_entries_absolute(&self) -> bool {
        self.path
            .split(|b| *b == b':')
            .all(|e| e.first() == Some(&b'/'))
    }

    // home_is_plain_path: one absolute word with no glob, blank or `..` step.
    pub(crate) fn home_is_plain_path(&self) -> bool {
        self.home.first() == Some(&b'/')
            && self
                .home
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"_./@%+,:-".contains(b))
            && !self.home.split(|b| *b == b'/').any(|part| part == b"..")
    }

    // AWK_INERT_COMMAND with data-inert-commands.sh's list.
    pub(crate) fn inert_command(&self, word: &[u8]) -> bool {
        is_one_of(word, INERT_COMMANDS) && (word != b"cd" || self.path_entries_absolute())
    }
}

pub(crate) const INERT_COMMANDS: &str = "grep egrep fgrep ls cat head tail wc cut tr echo true false pwd cd jq diff comm basename dirname date sleep";
