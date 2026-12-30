//! Finds the values that stand before a `&` inside of a found one.
//!
//! A value behind a name has with it what follows a `&`, which can be the next
//! parameter of an address, as in `?token=VALUE&download`. A command can print
//! `VALUE` a second time without that.

use std::ops::Range;
use std::sync::LazyLock;

use memchr::memchr_iter;
use regex::bytes::Regex;
use secret_filter::{Class, FindOptions, Found, Origin};

use super::{Error, Scanner};

/// A `&` as it stands, or percent-encoded once or more.
static AMPERSAND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("&|%(?:25)*26").expect("the pattern can be read"));

/// About how many bytes before and behind a value are read with it, up to the end of a
/// line. Fewer are slower: `secret-filter` searches a short text in another way than a
/// long one, and has to prepare that first.
const BYTES_AROUND: usize = 8 << 10;

/// A part of a found value: its place, and where the `&` behind it ends.
type Part = (Range<usize>, usize);

impl Scanner {
    /// What stands before the first `&` in each of the `found` values, if it is found
    /// as a value alone too.
    pub(crate) fn find_parts(&self, text: &[u8], found: &[Found]) -> Result<Vec<Found>, Error> {
        let parts = parts(text, found);
        if parts.is_empty() {
            return Ok(Vec::new());
        }
        // `&&` ends a value. One search tells it for all, however many there are.
        let (apart, chunks) = set_apart(text, &parts);
        let mut alone = self.find_built_in(&apart, &FindOptions::default())?;
        let place = |at: usize| {
            let next = chunks.partition_point(|chunk| chunk.0 <= at);
            let (start, in_text) = chunks[next - 1];
            in_text + at - start
        };
        alone.retain_mut(|item| {
            (item.start, item.end) = (place(item.start), place(item.end));
            let part = (item.start, item.end);
            parts
                .binary_search_by_key(&part, |(part, _)| (part.start, part.end))
                .is_ok()
        });
        Ok(alone)
    }
}

/// The parts in their order, each once.
fn parts(text: &[u8], found: &[Found]) -> Vec<Part> {
    let goes_on = |item: &&Found| item.origin == Origin::SecretFilter && item.class != Class::Key;
    let some = || found.iter().filter(goes_on);
    let Some(first) = some().map(|item| item.start).min() else {
        return Vec::new();
    };
    // All of them at once: thousands of values can lie in each other.
    let all: Vec<Range<usize>> = AMPERSAND
        .find_iter(&text[first..])
        .map(|sign| first + sign.start()..first + sign.end())
        .collect();
    // An encoded text was also read as it stands.
    let plain = all.iter().filter(|sign| text[sign.start] == b'&');
    let plain: Vec<Range<usize>> = plain.cloned().collect();
    let mut parts = Vec::new();
    for signs in [all, plain] {
        parts.extend(some().filter_map(|item| {
            let next = signs.partition_point(|sign| sign.start <= item.start);
            let sign = signs.get(next).filter(|sign| sign.start < item.end)?;
            Some((item.start..sign.start, sign.end))
        }));
    }
    parts.sort_unstable_by_key(|(part, _)| (part.start, part.end));
    parts.dedup();
    parts
}

/// The lines around the parts with one more `&` behind each part, and where its pieces
/// begin there and in `text`.
fn set_apart(text: &[u8], parts: &[Part]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let breaks: Vec<usize> = memchr_iter(b'\n', text).collect();
    let mut near: Vec<Range<usize>> = Vec::new();
    for (part, _) in parts {
        let above = breaks.partition_point(|at| at + BYTES_AROUND < part.start);
        let below = breaks.partition_point(|at| *at < part.end + BYTES_AROUND);
        let start = above.checked_sub(1).map_or(0, |line| breaks[line] + 1);
        let end = breaks.get(below).map_or(text.len(), |at| at + 1);
        match near.last_mut() {
            Some(lines) if start <= lines.end => lines.end = lines.end.max(end),
            _ => near.push(start..end),
        }
    }
    let mut signs: Vec<usize> = parts.iter().map(|(_, end)| *end).collect();
    signs.sort_unstable();
    signs.dedup();
    let mut signs = signs.into_iter().peekable();
    let (mut apart, mut chunks) = (Vec::new(), Vec::new());
    for lines in near {
        let mut at = lines.start;
        while let Some(end) = signs.next_if(|end| *end <= lines.end) {
            chunks.push((apart.len(), at));
            apart.extend_from_slice(&text[at..end]);
            apart.push(b'&');
            at = end;
        }
        chunks.push((apart.len(), at));
        apart.extend_from_slice(&text[at..lines.end]);
    }
    (apart, chunks)
}
