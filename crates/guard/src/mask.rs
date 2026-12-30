//! Takes the secrets out of what a tool printed.

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::ops::Range;

use regex::Regex;
use secret_filter::{Found, Origin, secret_values};
use serde_json::{Map, Value};

use crate::secrets::{Error, Scanner, readable};
use crate::starts::Starts;
use crate::tools::is_figma_key;

/// What stands in the place of a secret.
pub const MASK: &str = "[REDACTED]";

/// Values that are secret wherever they stand in an output.
///
/// It has no `Debug`, so that no message can hold them.
#[derive(Default)]
pub struct KnownValues {
    /// The names of the variables that have the first of the values, in the same
    /// order.
    variables: Vec<String>,
    values: Vec<String>,
}

impl KnownValues {
    /// The values of the variables whose names mean a secret. Short and common
    /// values, paths and plain addresses are left out, because an output has them
    /// for other reasons too.
    pub fn of_variables(variables: impl IntoIterator<Item = (OsString, OsString)>) -> Self {
        let text = |text: OsString| text.to_string_lossy().into_owned();
        let all: Vec<(String, String)> = variables
            .into_iter()
            .map(|(name, value)| (text(name), text(value)))
            .collect();
        let secrets = secret_values(all.iter().map(|(name, value)| (&**name, &**value)));
        let (variables, values) = secrets
            .iter()
            .map(|secret| (secret.name.to_owned(), secret.value.to_owned()))
            .unzip();
        KnownValues { variables, values }
    }

    /// Tells what gave each secret away.
    fn sources(&self, found: &[Found]) -> Sources {
        let mut variables = BTreeSet::new();
        let mut places = Vec::new();
        for item in found {
            let names = item.literals.iter().filter_map(|i| self.variables.get(*i));
            for name in names {
                variables.insert(name);
                places.push(item.start..item.end);
            }
        }
        // A rule often finds the value of a variable too.
        let places = merge(places);
        let is_apart = |item: &&Found| {
            let next = places.partition_point(|place| place.end <= item.start);
            places.get(next).is_none_or(|place| item.end <= place.start)
        };
        let rules: BTreeSet<&str> = found
            .iter()
            .filter(is_apart)
            .map(|item| match item.origin {
                Origin::Literal => "env-file-value",
                _ => &*item.rule,
            })
            .collect();
        // Also what a rule found at the same place counts here.
        let is_variable = |item: &Found| {
            let mut literals = item.literals.iter();
            literals.len() > 0 && literals.all(|i| *i < self.variables.len())
        };
        Sources {
            only_variables: !found.is_empty() && found.iter().all(is_variable),
            variables: variables.into_iter().cloned().collect(),
            rules: rules.into_iter().map(str::to_owned).collect(),
        }
    }
}

/// Adds values that belong to no variable.
impl Extend<String> for KnownValues {
    fn extend<T: IntoIterator<Item = String>>(&mut self, values: T) {
        self.values.extend(values);
    }
}

/// What the search for secrets in an output knows about its call.
#[derive(Default)]
pub struct Known<'a> {
    pub values: KnownValues,
    /// The paths that the model gave to the tool. The host compares them.
    pub paths: &'a [&'a str],
    /// The tool belongs to Figma, where the key of a file opens nothing.
    pub is_figma: bool,
}

/// What became of a result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    Unchanged,
    Masked,
    /// A word that the host checks had to go. It may drop the new result and
    /// show the old one.
    Refusable,
}

/// What gave the secrets in an output away. It holds names and no value.
#[derive(Debug, PartialEq)]
pub struct Sources {
    /// The variables whose values stand in the output.
    pub variables: Vec<String>,
    /// The rules that found something else than these values. The rule
    /// `env-file-value` stands for a value of a `.env` file.
    pub rules: Vec<String>,
    /// Whether nothing in the output would be masked without the values of
    /// variables.
    pub only_variables: bool,
}

impl Scanner {
    /// The text without its secrets, or `None` if it holds none.
    pub fn mask_text(
        &self,
        text: &[u8],
        known: &KnownValues,
    ) -> Result<Option<(Vec<u8>, Sources)>, Error> {
        let found = self.find_in_output(text, &known.values)?;
        let parts = self.find_parts(text, &found)?;
        let ranges = with_copies(text, &found, &parts, known)?;
        Ok((!ranges.is_empty()).then(|| (replace(text, 0, &ranges), known.sources(&found))))
    }

    /// Masks the secrets in the strings of a result.
    ///
    /// The names of fields stay, because two of them could become the same one,
    /// and so do the bytes of images.
    pub fn mask_result(
        &self,
        result: &mut Value,
        known: &Known<'_>,
    ) -> Result<(Outcome, Sources), Error> {
        let mut leaves = Vec::new();
        collect(result, &mut Vec::new(), &[], known, &mut leaves);
        // One search over all strings also finds a key that is cut into lines.
        let texts: Vec<&str> = leaves.iter().map(|leaf| leaf.text.as_str()).collect();
        let joined = texts.join("\n");
        let mut found = self.find_in_output(joined.as_bytes(), &known.values.values)?;
        if known.is_figma {
            let field = Regex::new(r#""(?:fileKey|file_key)"\s*:\s*"[A-Za-z0-9]{22}""#).unwrap();
            let fields: Vec<_> = field
                .find_iter(&joined)
                .map(|field| field.range())
                .collect();
            found.retain(|item| !lies_in_one(&fields, item.start, item.end));
        }
        let parts = self.find_parts(joined.as_bytes(), &found)?;
        let ranges = with_copies(joined.as_bytes(), &found, &parts, &known.values)?;

        let mut start = 0;
        let outcome = change(leaves, |text| {
            let offset = start;
            start += text.len() + 1;
            // A NUL can cut a secret in two.
            if text.contains('\0') {
                return MASK.to_owned();
            }
            let masked = replace(text.as_bytes(), offset, &ranges);
            // A range that ends inside of a character leaves a part of it.
            String::from_utf8(masked).unwrap_or_else(|_| MASK.to_owned())
        });
        let mut sources = known.values.sources(&found);
        sources.only_variables &= !joined.contains('\0');
        Ok((outcome, sources))
    }
}

/// Masks every string of a result that could not be checked.
pub fn withhold(result: &mut Value) -> Outcome {
    let mut leaves = Vec::new();
    let nothing = Known::default();
    collect(result, &mut Vec::new(), &[], &nothing, &mut leaves);
    change(leaves, |text| match text {
        "" => String::new(),
        _ => MASK.to_owned(),
    })
}

struct Leaf<'a> {
    text: &'a mut String,
    place: Place,
}

#[derive(Clone, Copy, PartialEq)]
enum Place {
    Text,
    /// A field that the host reads as one of a few words, with another text.
    Word,
    /// What the host has to get back as it is.
    Fixed,
}

fn change(leaves: Vec<Leaf<'_>>, mut mask: impl FnMut(&str) -> String) -> Outcome {
    let mut outcome = Outcome::Unchanged;
    for leaf in leaves {
        let masked = mask(leaf.text);
        if leaf.place == Place::Fixed || masked == *leaf.text {
            continue;
        }
        *leaf.text = masked;
        if leaf.place == Place::Word {
            outcome = Outcome::Refusable;
        } else if outcome == Outcome::Unchanged {
            outcome = Outcome::Masked;
        }
    }
    outcome
}

enum Step<'a> {
    Key(&'a str),
    Index,
}

// `image` leads to the bytes of an image, which no rule can read.
fn collect<'a>(
    value: &'a mut Value,
    path: &mut Vec<Step<'a>>,
    image: &[&str],
    known: &Known<'_>,
    out: &mut Vec<Leaf<'a>>,
) {
    match value {
        Value::Object(members) => {
            let image = if image.is_empty() {
                image_in(members)
            } else {
                image
            };
            for (key, member) in members.iter_mut() {
                let inside = match image {
                    [first, rest @ ..] if first == key => rest,
                    _ => &[],
                };
                let holds_figma_key =
                    || member.as_str().is_some_and(|text| is_figma_key(key, text));
                if image == [key.as_str()] || known.is_figma && holds_figma_key() {
                    continue;
                }
                path.push(Step::Key(key));
                collect(member, path, inside, known, out);
                path.pop();
            }
        }
        Value::Array(items) => {
            path.push(Step::Index);
            for item in items {
                collect(item, path, &[], known, out);
            }
            path.pop();
        }
        Value::String(text) => {
            let is_own = || {
                matches!(path.last(), Some(Step::Key("filePath" | "notebook_path")))
                    && known.paths.contains(&text.as_str())
            };
            let place = match host_word(path, text) {
                Some(true) => Place::Fixed,
                _ if is_own() => Place::Fixed,
                Some(false) => Place::Word,
                None => Place::Text,
            };
            out.push(Leaf { text, place });
        }
        _ => {}
    }
}

/// Where a block holds an image or a PDF file, if it is one. The hosts and the
/// protocols have a shape each.
fn image_in(block: &Map<String, Value>) -> &'static [&'static str] {
    let is_image = |kind: &Value| {
        matches!(
            kind.as_str(),
            Some("image/png" | "image/jpeg" | "image/gif" | "image/webp" | "application/pdf")
        )
    };
    let field = |name: &str| block.get(name).unwrap_or(&Value::Null);
    let (source, file) = (field("source"), field("file"));
    match field("type").as_str() {
        Some("image" | "document")
            if source["type"] == "base64" && is_image(&source["media_type"]) =>
        {
            &["source", "data"]
        }
        Some("image") if is_image(&file["type"]) => &["file", "base64"],
        Some("pdf") => &["file", "base64"],
        Some("image") if is_image(field("mimeType")) => &["data"],
        _ if is_image(field("mediaType")) => &["base64"],
        _ => &[],
    }
}

/// Whether the host reads the field at `path` as one of a few words, and then
/// whether `text` is one of them. They come from the output schemas of the tools
/// of Claude Code and from the content blocks of its API.
fn host_word(path: &[Step<'_>], text: &str) -> Option<bool> {
    use Step::{Index, Key};
    let words: &[&str] = match path {
        // The value of a script is its own.
        [Key("result"), _, ..] => return None,
        [Key("stoppedBy")] => &["user", "refusal"],
        [Key("neverRan")] => &["person", "other"],
        [Key("status")] => &["inline", "forked"],
        [Key("gitDiff"), Key("status")] => &["modified", "added"],
        [Key("provenance"), Index, Key("authority")] => &[
            "human-principal",
            "human-other",
            "peer-agent",
            "world-event",
        ],
        [Key("gitOperation"), Key(_), Key("kind")] => &["committed", "amended", "cherry-picked"],
        [Key("gitOperation"), Key(_), Key("action")] => &[
            "merged",
            "rebased",
            "created",
            "edited",
            "commented",
            "closed",
            "reopened",
            "ready",
            "draft",
            "auto-merge-enabled",
            "auto-merge-disabled",
        ],
        [
            ..,
            Key(
                "type" | "media_type" | "mimeType" | "mediaType" | "encoding" | "mode"
                | "cell_type",
            ),
        ] => &[
            "text",
            "image",
            "document",
            "search_result",
            "browser_state",
            "tool_reference",
            "tool_use",
            "tool_result",
            "thinking",
            "redacted_thinking",
            "base64",
            "url",
            "file",
            "content",
            "pdf",
            "image/png",
            "image/jpeg",
            "image/gif",
            "image/webp",
            "application/pdf",
            "text/plain",
            "notebook",
            "parts",
            "file_unchanged",
            "create",
            "update",
            "files_with_matches",
            "count",
            "code",
            "markdown",
        ],
        _ => return None,
    };
    Some(words.contains(&text))
}

/// Whether all of `start..end` lies in one of the fields, which stand in their order.
fn lies_in_one(fields: &[Range<usize>], start: usize, end: usize) -> bool {
    let next = fields.partition_point(|field| field.end < end);
    fields.get(next).is_some_and(|field| field.start <= start)
}

/// Adds every other place where one of the found values stands. A command often
/// prints a value a second time without the name that gave it away. The places of
/// the `known` values are all there already. The `parts` of the found values can
/// stand alone in another place too.
fn with_copies<'a>(
    text: &[u8],
    found: &'a [Found],
    parts: &'a [Found],
    known: &KnownValues,
) -> Result<Vec<Range<usize>>, Error> {
    let mut ranges = merge(found.iter().map(|item| item.start..item.end).collect());
    let is_known = |item: &Found| {
        let value = &text[item.start..item.end];
        let mut literals = item.literals.iter();
        literals.any(|i| known.values[*i].as_bytes() == value)
    };
    let to_read = |found: &'a [Found]| {
        (found.iter().zip(readable(found)))
            .filter(|(item, is_readable)| *is_readable && !is_known(item))
            .map(|(item, _)| item)
    };
    let found: Vec<&Found> = to_read(found).collect();
    // Two rules can take another part of one value each.
    let values =
        (found.iter().copied().chain(to_read(parts))).map(|item| &text[item.start..item.end]);
    let is_word = |value: &[u8]| value.iter().all(u8::is_ascii_alphabetic);
    let is_short_mix = |value: &[u8]| {
        let has = |kind: fn(&u8) -> bool| value.iter().any(kind);
        value.len() >= 4 && has(u8::is_ascii_alphabetic) && has(u8::is_ascii_digit)
    };
    let mut values: Vec<&[u8]> = values
        .filter(|value| {
            is_distinct(value) || is_word(value) && value.len() >= 8 || is_short_mix(value)
        })
        .collect();
    values.sort_unstable();
    // A short word is too ordinary to look for, unless the two words behind it
    // are there again too: then it begins a value of several words. Two words
    // are not enough, as `token = match self` shows.
    let own: HashSet<Range<usize>> = found
        .iter()
        .filter_map(|item| {
            let mut end = item.end;
            for _ in 0..2 {
                let next = text[end..].strip_prefix(b" ")?;
                let len = next.iter().take_while(|b| b.is_ascii_alphabetic()).count();
                end += (len > 0).then_some(1 + len)?;
            }
            let phrase = item.start..end;
            let is_new = values.binary_search(&&text[phrase.clone()]).is_err();
            (is_new && is_word(&text[item.start..item.end])).then_some(phrase)
        })
        .collect();
    values.extend(own.iter().map(|phrase| &text[phrase.clone()]));
    values.sort_unstable();
    values.dedup();
    if values.is_empty() {
        return Ok(ranges);
    }
    let wanted = wanted(&values);
    let search = Starts::new(&values)?;
    // The longest copy at a place covers the shorter ones there.
    let copies = search.longest(text).filter_map(|(start, mut number)| {
        let is_apart = starts_apart(text, start);
        loop {
            let range = start..start + values[number].len();
            let value = &wanted[number];
            let is_copy = value.is_rare || is_apart && ends_apart(text, range.end);
            // The rules did not take the other words where they found the first.
            number = match is_copy {
                true if !own.contains(&range) => return Some(range),
                true => value.shorter?,
                // This value is not rare, so none that it begins with is.
                false if !is_apart => return None,
                false => value.shorter_apart?,
            };
        }
    });
    ranges.extend(copies);
    Ok(merge(ranges))
}

/// What decides whether a place of a value is a copy of it.
struct Wanted {
    /// It counts also inside of a longer name.
    is_rare: bool,
    /// The number of the longest other value that this one begins with.
    shorter: Option<usize>,
    /// The same, but only of those that end before the end of a name.
    shorter_apart: Option<usize>,
}

/// `values` is sorted and holds none twice.
fn wanted(values: &[&[u8]]) -> Vec<Wanted> {
    let mut all: Vec<Wanted> = Vec::with_capacity(values.len());
    for (number, value) in values.iter().enumerate() {
        let mut shorter = number.checked_sub(1);
        while let Some(other) = shorter.filter(|other| !value.starts_with(values[*other])) {
            shorter = all[other].shorter;
        }
        let shorter_apart = shorter.and_then(|other| {
            let is_apart = ends_apart(value, values[other].len());
            if is_apart {
                Some(other)
            } else {
                all[other].shorter_apart
            }
        });
        all.push(Wanted {
            is_rare: value.len() >= 6 && value.iter().any(u8::is_ascii_digit),
            shorter,
            shorter_apart,
        });
    }
    all
}

/// Whether a value is unlikely to be an ordinary word: eight bytes or more, and
/// two of letters, digits and other characters.
pub(crate) fn is_distinct(value: &[u8]) -> bool {
    let kinds = [
        value.iter().any(u8::is_ascii_alphabetic),
        value.iter().any(u8::is_ascii_digit),
        value.iter().any(|b| !b.is_ascii_alphanumeric()),
    ];
    value.len() >= 8 && kinds.iter().filter(|kind| **kind).count() >= 2
}

fn in_name(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || b"_-".contains(b)
}

/// Whether no letter, digit, `_` or `-` stands behind the end of a value.
fn ends_apart(text: &[u8], end: usize) -> bool {
    !text.get(end).is_some_and(in_name)
}

/// Whether no letter, digit, `_` or `-` stands before the start of a value. A
/// value of words, such as `my-service`, is otherwise part of a longer name. The
/// letter of an escape like `\n` does not count, nor an option such as `-p`, nor
/// the `-` of a default as in `${NAME:-value}`.
fn starts_apart(text: &[u8], start: usize) -> bool {
    let before = &text[..start];
    match before {
        [.., b':', b'-'] => true,
        [.., b'\\', letter] | [.., b' ' | b'\t' | b'\n', b'-', letter] => {
            letter.is_ascii_alphabetic() || !in_name(letter)
        }
        [name @ .., b'-'] => {
            let is_part = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
            let start = name.iter().rposition(|b| !is_part(b));
            start.is_some_and(|at| name[..=at].ends_with(b"${") && at + 1 < name.len())
        }
        _ => !before.last().is_some_and(in_name),
    }
}

/// Sorts the ranges and joins those that overlap.
fn merge(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.retain(|range| !range.is_empty());
    ranges.sort_unstable_by_key(|range| (range.start, range.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.start < last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    merged
}

/// Masks the ranges. `text` starts at `offset` in the text that they count from,
/// and one can begin or end outside of it.
fn replace(text: &[u8], offset: usize, ranges: &[Range<usize>]) -> Vec<u8> {
    let end = offset + text.len();
    let first = ranges.partition_point(|range| range.end <= offset);
    let mut out = Vec::with_capacity(text.len());
    let mut copied = 0;
    for range in ranges[first..].iter().take_while(|range| range.start < end) {
        let start = range.start.max(offset) - offset;
        out.extend_from_slice(&text[copied..start]);
        out.extend_from_slice(MASK.as_bytes());
        copied = range.end.min(end) - offset;
    }
    out.extend_from_slice(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use secret_filter_fake::{fake, seed};
    use serde_json::json;

    use super::*;
    use crate::tests::assert_in_proportion;

    fn with_zone_rule() -> Scanner {
        let mut scanner = Scanner::default();
        let rule = "version = 1\n[[rules]]\nid = \"zone\"\nregex = 'zone=(\\S+)'\n";
        scanner.add_rules("secrets.toml".into(), rule).unwrap();
        scanner
    }

    // Values that begin with or contain each other are the slow case of a search.
    #[test]
    fn many_different_values_take_no_longer_if_they_contain_each_other() {
        let scanner = with_zone_rule();
        let known = KnownValues::default();
        let text = |count: usize, word: fn(usize) -> String| {
            let words: Vec<String> = (0..count).map(word).collect();
            format!("password: must be set, {}", words.join(" "))
        };
        // About 1 MB each. No word of the first text contains another one.
        let texts = [
            text(100_000, |n| format!("item{n:05}")),
            text(100_000, |n| format!("item{n}")),
            text(1_000, |n| "ab".repeat(8 + n)),
            text(1_000, |n| "a1".repeat(8 + n)),
            text(4_000, |n| "A".repeat(16 + n % 500)),
            // At most places of the first word stand all the others, and none
            // of them ends there.
            text(1_000, |n| {
                let times = if n == 0 { 300_000 } else { 8 + n };
                format!("zone={}", "a+".repeat(times))
            }),
        ];
        let mut times = [std::time::Duration::MAX; 6];
        for _ in 0..3 {
            for (text, time) in texts.iter().zip(&mut times) {
                let start = std::time::Instant::now();
                let masked = scanner.mask_text(text.as_bytes(), &known).unwrap();
                *time = start.elapsed().min(*time);
                let (masked, _) = masked.expect("the words look like values");
                let masked = String::from_utf8(masked).unwrap();
                let rest = masked.replace(MASK, "").replace("zone=", "");
                assert!(rest.trim_end().ends_with(" be set,"));
            }
        }
        let apart = times[0];
        assert!(times.iter().all(|time| *time < apart * 6), "{times:?}");
    }

    /// Masks `zone=VALUE` for each value and, in the last line, `copies`, where
    /// no name stands before a value. Gives that line. A made value may end in a
    /// word such as `key`, and a rule reads what stands behind `key, ` as a value
    /// with its full stop. So no comma stands before another value.
    fn copies_masked(values: &[&str], copies: &str) -> String {
        let text = format!("zone={}\n{copies}", values.join("\nzone="));
        let masked = with_zone_rule().mask_text(text.as_bytes(), &KnownValues::default());
        let masked = String::from_utf8(masked.unwrap().unwrap().0).unwrap();
        let rest = masked.strip_prefix(&*format!("zone={MASK}\n").repeat(values.len()));
        rest.expect("each value with a name is masked").to_owned()
    }

    /// A value with a digit. Without one, only a copy that stands apart goes.
    fn made(number: u32) -> String {
        fake("generic-api-key", seed() + number).value().to_owned()
    }

    #[test]
    fn values_in_each_other_take_time_in_proportion_and_the_last_has_copies() {
        let (scanner, value) = (Scanner::default(), made(0));
        assert_in_proportion(1_500, |names| {
            let line = format!("{}token:{value}", "token:7&".repeat(names));
            let masked = scanner.mask_text(format!("{line}\ngot {value}").as_bytes(), &{
                KnownValues::default()
            });
            let (masked, _) = masked.unwrap().expect("the line holds secrets");
            assert!(masked.ends_with(b"\ngot [REDACTED]"), "seed {}", seed());
        });
    }

    #[test]
    fn what_stands_before_an_ampersand_has_copies_too() {
        // Two kinds of signs at the end, whatever the seed gives.
        let (scanner, value) = (Scanner::default(), format!("{}7x", made(0)));
        let known = KnownValues::default();
        let masked = |text: &str| {
            let masked = scanner.mask_text(text.as_bytes(), &known).unwrap();
            // Empty if it holds no secret, which no line here may be.
            String::from_utf8(masked.map_or(Vec::new(), |(text, _)| text)).unwrap()
        };
        for line in [
            "GET /files/7?token=VALUE&download HTTP/1.1",
            "https://h.example/files/7?token=VALUE&inline&page=1",
            "https://h.example/files/7?token=VALUE&inline&raw&download#top",
            "https://h.example/files/7?token=VALUE&...",
            r#"{"url":"https://h.example/f?access_token=VALUE&raw","status":200}"#,
            r#"{"url":"https://h.example/f?access_token=VALUE\u0026raw","status":200}"#,
            "next=https%3A%2F%2Fh.example%2Fcb%3Ftoken%3DVALUE%26download",
            "next=https%253A%252F%252Fh.example%252Fcb%253Ftoken%253DVALUE%2526inline%2526raw",
            "https://h.example/files/7?token=VALUE%26inline&raw",
            r#"{"url":"https://h.example/login?next=%2Fcb%3Ftoken%3DVALUE\u0026embed"}"#,
            r#"{"url":"https://h.example/login?next=%2Fcb%3Ftoken%3DVALUE\U0026embed"}"#,
            r#"{"m":"{\"url\":\"/login?next=%2Fcb%3Ftoken%3DVALUE\\u0026embed\"}"}"#,
            r#"{"url":"https://h.example/login?next=%2Fcb%3Ftoken%3DVALUE\x26embed"}"#,
            r"next=%2Fcb%3Ftoken\u003dVALUE\u002526embed",
            "next=%2Flogin%3Fnext%3D%252Fcb%253Ftoken%253DVALUE%5Cu0026embed",
            "next=%2Flogin%3Fnext%3D%252Fcb%253Ftoken%253DVALUE%5c%5cu0026embed",
            "sent token: VALUE&next",
            "token:VALUE&page:2",
            "password:\nVALUE&next",
        ] {
            let other = format!("?token={}&raw{}", made(1), "\nline".repeat(20));
            for before in ["", &other] {
                let text = line.replace("VALUE", &value);
                let masked = masked(&format!(
                    "{before}\n{text}\n\nThe next part\n\n\nsession {value} opened"
                ));
                let copy = masked.ends_with("\nsession [REDACTED] opened");
                assert!(copy, "{line}, seed {}", seed());
            }
        }
        let url = format!("https://h.example/files/7?token={value}&download");
        let mut result = json!([url, ["one", "two"], format!("session {value} opened")]);
        scanner.mask_result(&mut result, &Known::default()).unwrap();
        assert_eq!(result[2], "session [REDACTED] opened", "seed {}", seed());

        // The whole value has copies too, and so has one with an encoded `&` of its own.
        let two = format!("{value}%26{}", made(1));
        for (value, copy) in [
            (&value, &format!("{value}&download")),
            (&two, &two),
            (&two, &value),
        ] {
            let line = format!("GET /files/7?token={value}&download");
            let masked = masked(&format!(
                "{line}\n\nThe next part\n\n\nsession {copy} opened"
            ));
            let is_masked = masked.ends_with("\nsession [REDACTED] opened");
            assert!(is_masked, "seed {}", seed());
        }

        // What is no value alone has no copies.
        for (line, word) in [
            ("password: required&x9", "required"),
            (
                "signing_key: /etc/app/settings.conf&x9",
                "/etc/app/settings.conf",
            ),
        ] {
            let masked = masked(&format!("{line}\n\nThe next part\n\n\nread {word} again"));
            assert!(masked.ends_with(&format!("\nread {word} again")), "{line}");
        }
    }

    #[test]
    fn many_figma_fields_take_time_in_proportion() {
        assert_in_proportion(10_000, |count| {
            let fields: Vec<_> = (0..count).map(|n| n * 40..n * 40 + 30).collect();
            let starts = std::hint::black_box(0..count).map(|n| n * 40 + 5);
            assert!(starts.clone().all(|at| lies_in_one(&fields, at, at + 25)));
            assert!(!starts.clone().any(|at| lies_in_one(&fields, at, at + 26)));
        });
    }

    #[test]
    fn a_copy_in_another_line_without_a_name_goes() {
        let [a, b] = [0, 1].map(made);
        let masked = copies_masked(&[&a, &b], &format!("got {b}; {a}.\nx{a}x {b},"));
        let expected = "got [REDACTED]; [REDACTED].\nx[REDACTED]x [REDACTED],";
        assert!(masked == expected, "seed {}", seed());
    }

    #[test]
    fn a_value_that_is_part_of_another_goes_and_so_does_the_other() {
        let [a, b, c] = [0, 1, 2].map(made);
        let whole = format!("{a}{b}{c}");
        let copies = format!("got {whole}; {b}.\n{a}{b} {b}{c} {b},");
        for values in [[&*whole, &*b], [&*b, &*whole]] {
            let masked = copies_masked(values.as_slice(), &copies);
            let first = "got [REDACTED]; [REDACTED].";
            let expected = format!("{first}\n{a}[REDACTED] [REDACTED]{c} [REDACTED],");
            assert!(masked == expected, "seed {}", seed());
        }
    }

    #[test]
    fn values_that_start_alike_go_as_a_whole() {
        let [a, b, c] = [0, 1, 2].map(made);
        let [ab, ac] = [&b, &c].map(|end| format!("{a}{end}"));
        let copies = format!("got {a}; {ab}; {ac}.\n{ac}{ab},");
        let masked = copies_masked(&[&ab, &a, &ac], &copies);
        let expected = "got [REDACTED]; [REDACTED]; [REDACTED].\n[REDACTED][REDACTED],";
        assert!(masked == expected, "seed {}", seed());
        // The longer one is a part of a name here, and the shorter one is not.
        let values = [
            "quiet-harbor",
            "quiet-harbor/apple",
            "quiet-harbor/east",
            "quiet-harbor/east-side",
        ];
        for (copies, expected) in [
            ("quiet-harbor/east-side", "[REDACTED]"),
            ("quiet-harbor/east-sides", "[REDACTED]/east-sides"),
            ("quiet-harbor/easts", "[REDACTED]/easts"),
            ("quiet-harbors/east", "quiet-harbors/east"),
            ("a-quiet-harbor/east", "a-quiet-harbor/east"),
        ] {
            assert_eq!(copies_masked(&values, copies), expected);
        }
    }

    #[test]
    fn a_copy_goes_also_where_a_rule_took_only_its_first_word() {
        let mut scanner = Scanner::default();
        let rules = "version = 1\n[[rules]]\nid = \"zone\"\nregex = 'zone=([a-z]+)'\n\
            [[rules]]\nid = \"area\"\nregex = 'area=\"([a-z ]+)\"'\n";
        scanner.add_rules("secrets.toml".into(), rules).unwrap();
        let text = b"zone=quiet harbor red sun\narea=\"quiet harbor\"";
        let masked = scanner.mask_text(text, &KnownValues::default());
        let (masked, _) = masked.unwrap().unwrap();
        let expected = "zone=[REDACTED] red sun\narea=\"[REDACTED]\"";
        assert_eq!(String::from_utf8(masked).unwrap(), expected);
    }

    #[test]
    fn values_that_overlap_go_as_a_whole() {
        let [a, b, c, d] = [0, 1, 2, 3].map(made);
        let [ab, bc, cd] = [[&a, &b], [&b, &c], [&c, &d]].map(|[x, y]| format!("{x}{y}"));
        let copies = format!("got {a}{b}{c}; {a}{b}{c}{d}.\n{bc}{d} {ab}{ab},");
        let masked = copies_masked(&[&ab, &bc, &cd], &copies);
        let expected = "got [REDACTED]; [REDACTED].\n[REDACTED] [REDACTED][REDACTED],";
        assert!(masked == expected, "seed {}", seed());
    }

    #[test]
    fn nuls_beside_a_value_stay() {
        let text = b"password: must be item12 \0\0\0\0 b";
        let masked = Scanner::default().mask_text(text, &KnownValues::default());
        let (masked, _) = masked.unwrap().expect("the word looks like a value");
        assert!(masked.ends_with(b" \0\0\0\0 b"));
    }

    fn mask(result: &Value, known: &Known<'_>) -> (Outcome, Value) {
        let mut result = result.clone();
        let (outcome, _) = Scanner::default().mask_result(&mut result, known).unwrap();
        (outcome, result)
    }

    #[test]
    fn a_secret_goes_wherever_it_stands_and_the_rest_stays() {
        let token = fake("github-pat", seed());
        let token = token.value();
        let result = json!({
            "stdout": format!("a\nGH={token} b"),
            "lines": [format!("{token}x"), "plain", 3, null, true],
            "nul": "a\0b",
        });
        let (outcome, masked) = mask(&result, &Known::default());
        assert_eq!(outcome, Outcome::Masked);
        assert_eq!(masked["stdout"], "a\nGH=[REDACTED] b");
        assert!(!masked.to_string().contains(token), "seed {}", seed());
        assert_eq!(masked["lines"][1], "plain");
        assert_eq!(masked["nul"], "[REDACTED]");

        let clean = json!({"stdout": "a", "n": [1, "b"]});
        let same = (Outcome::Unchanged, clean.clone());
        assert_eq!(mask(&clean, &Known::default()), same);
    }

    #[test]
    fn a_value_goes_a_second_time_without_its_name() {
        let text = fake("generic-api-key", seed());
        let value = text.value();
        let both = format!("{}\nagain {value}.", text.text);
        let nothing = KnownValues::default();
        let masked = Scanner::default().mask_text(both.as_bytes(), &nothing);
        let masked = masked.unwrap();
        let masked = String::from_utf8(masked.unwrap().0).unwrap();
        assert!(!masked.contains(value), "seed {}", seed());
        assert!(masked.ends_with("again [REDACTED]."), "seed {}", seed());
    }

    #[test]
    fn a_known_value_goes_from_an_output_without_any_rule() {
        let mut known = Known::default();
        known.values.extend(["quiet-harbor-7".to_owned()]);
        let result = json!("seed quiet-harbor-7 quiet-harbor");
        let (_, masked) = mask(&result, &known);
        assert_eq!(masked, "seed [REDACTED] quiet-harbor");
    }

    #[test]
    fn the_value_of_a_variable_goes_in_any_shape_and_beside_any_text() {
        for shape in ["strong-password", "word", "passphrase", "hex-key", "uuid"] {
            let value = fake(shape, seed());
            let value = value.value();
            for name in ["DB_PASSWORD", "STRIPE_KEY", "AWS_CREDENTIALS"] {
                let known = Known {
                    values: KnownValues::of_variables([(name.into(), value.into())]),
                    ..Known::default()
                };
                let result = json!([
                    value,
                    format!("x{value}y"),
                    format!("error: token: {value}")
                ]);
                let (_, masked) = mask(&result, &known);
                let shows = masked.to_string().contains(value);
                assert!(!shows, "{shape} {name}, seed {}", seed());
            }
        }
    }

    #[test]
    fn a_value_inside_of_another_one_and_one_of_two_lines_go_as_a_whole() {
        let login = fake("url-login", seed());
        let block = fake("assigned-block", seed());
        assert_eq!(block.text.trim().lines().count(), 2);
        let known = Known {
            values: KnownValues::of_variables([
                ("LOGIN_PASSWORD".into(), login.value().into()),
                ("ADDRESS_SECRET".into(), login.text.as_str().into()),
                ("BLOCK_SECRET".into(), block.text.as_str().into()),
            ]),
            ..Known::default()
        };
        let result = json!([login.text, login.value(), block.text.trim()]);
        let (_, masked) = mask(&result, &known);
        assert!(masked == json!([MASK, MASK, MASK]), "seed {}", seed());
    }

    #[test]
    fn the_sources_name_each_variable_and_the_rules_that_found_more() {
        let [word, other] = [0, 1].map(|i| fake("word", seed() + i).value().to_owned());
        let token = fake("github-pat", seed()).value().to_owned();
        let variables = [
            ("OTHER_TOKEN", &word),
            ("APP_TOKEN", &word),
            ("GITHUB_TOKEN", &token),
        ];
        let variables = variables.map(|(name, value)| (name.into(), value.into()));
        let mut known = Known {
            values: KnownValues::of_variables(variables),
            ..Known::default()
        };
        known.values.extend([other.clone()]);
        for (text, names, rules, only_variables) in [
            ("nothing", &[][..], &[][..], false),
            (&word, &["APP_TOKEN", "OTHER_TOKEN"], &[], true),
            (
                &format!("{word} a\0b"),
                &["APP_TOKEN", "OTHER_TOKEN"],
                &[],
                false,
            ),
            // A rule finds this one too.
            (&token, &["GITHUB_TOKEN"], &[], false),
            (&other, &[], &["env-file-value"], false),
            (
                &format!("{word} {other}"),
                &["APP_TOKEN", "OTHER_TOKEN"],
                &["env-file-value"],
                false,
            ),
        ] {
            let found = Scanner::default().mask_result(&mut json!(text), &known);
            let (_, sources) = found.unwrap();
            assert_eq!(sources.variables, names, "seed {}", seed());
            assert_eq!(sources.rules, rules, "seed {}", seed());
            assert_eq!(sources.only_variables, only_variables, "{names:?}");
        }
    }

    #[test]
    fn a_value_of_words_goes_only_where_it_is_no_part_of_a_name() {
        let nothing = KnownValues::default();
        let mut scanner = Scanner::default();
        let rule = "version = 1\n[[rules]]\nid = \"zone\"\nregex = 'zone=([a-z0-9-]+)'\n";
        scanner.add_rules("secrets.toml".into(), rule).unwrap();
        for (value, copies, expected) in [
            ("quiet-harbor", "(quiet-harbor)", "([REDACTED])"),
            ("quiet-harbor", r"a\nquiet-harbor", r"a\n[REDACTED]"),
            ("quiet-harbor", "quiet-harbor-east", "quiet-harbor-east"),
            ("quiet-harbor", "quiet-harbor_x", "quiet-harbor_x"),
            ("quiet-harbor", "the-quiet-harbor", "the-quiet-harbor"),
            ("quiet-harbor", "nquiet-harbor", "nquiet-harbor"),
            ("quiet-harbor", "-pquiet-harbor", "-p[REDACTED]"),
            ("quiet-harbor", "x-pquiet-harbor", "x-pquiet-harbor"),
            ("quiet-harbor", "${A:-quiet-harbor}", "${A:-[REDACTED]}"),
            ("quiet-harbor", "${A_1-quiet-harbor}", "${A_1-[REDACTED]}"),
            ("quietharbor", "got quietharbor.", "got [REDACTED]."),
            ("quietharbor", "quietharbors", "quietharbors"),
            ("quiet", "quiet", "quiet"),
            ("harbor7", "a xharbor7_", "a x[REDACTED]_"),
            ("oak7", "a oak7.", "a [REDACTED]."),
            ("oak7", "-poak7", "-p[REDACTED]"),
            ("oak7", "oak72 xoak7", "oak72 xoak7"),
            ("ab7", "ab7", "ab7"),
            ("quiet-harbor-7", "x-quiet-harbor-7x", "x-[REDACTED]x"),
        ] {
            let text = format!("zone={value} {copies}");
            let masked = scanner.mask_text(text.as_bytes(), &nothing).unwrap();
            let (masked, _) = masked.unwrap();
            let expected = format!("zone=[REDACTED] {expected}");
            assert_eq!(String::from_utf8(masked).unwrap(), expected);
        }
        for (copies, expected) in [
            ("(quiet harbor red)", "([REDACTED])"),
            ("a quiet harbor reds", "a quiet harbor reds"),
            ("a quiet harbor", "a quiet harbor"),
            ("b=\"quiet harbor red sun\"", "b=\"[REDACTED] sun\""),
        ] {
            let text = format!("zone=quiet harbor red sun\n{copies}");
            let masked = scanner.mask_text(text.as_bytes(), &nothing).unwrap();
            let (masked, _) = masked.unwrap();
            let expected = format!("zone=[REDACTED] harbor red sun\n{expected}");
            assert_eq!(String::from_utf8(masked).unwrap(), expected);
        }
    }

    #[test]
    fn ranges_that_touch_are_masked_each_and_those_outside_not() {
        assert_eq!(
            merge(vec![4..6, 0..2, 2..4, 5..8, 9..9]),
            [0..2, 2..4, 4..8]
        );
        assert_eq!(replace(b"abcd", 2, &[0..2, 3..4, 6..8]), b"a[REDACTED]cd");
    }

    /// Fails unless only strings differ.
    fn assert_same_shape(before: &Value, after: &Value, label: &str) {
        match (before, after) {
            (Value::String(_), Value::String(_)) => {}
            (Value::Array(before), Value::Array(after)) => {
                assert_eq!(before.len(), after.len(), "{label}");
                for (before, after) in before.iter().zip(after) {
                    assert_same_shape(before, after, label);
                }
            }
            (Value::Object(before), Value::Object(after)) => {
                assert!(before.keys().eq(after.keys()), "{label}");
                for (before, after) in before.values().zip(after.values()) {
                    assert_same_shape(before, after, label);
                }
            }
            _ => assert_eq!(before, after, "{label}"),
        }
    }

    #[test]
    fn a_result_of_claude_code_keeps_what_the_host_checks() {
        let token = fake("github-pat", seed());
        let text = include_str!("claude-outputs.json").replace("{{SECRET}}", token.value());
        let outputs: Value = serde_json::from_str(&text).unwrap();
        for case in outputs["cases"].as_array().unwrap() {
            let label = case["label"].as_str().unwrap();
            let output = &case["output"];
            let inputs = case["tool_input"].as_object().unwrap();
            let paths: Vec<&str> = inputs.values().filter_map(Value::as_str).collect();
            let known = Known {
                paths: &paths,
                ..Known::default()
            };
            let (_, masked) = mask(output, &known);
            let mut withheld = output.clone();
            withhold(&mut withheld);
            for result in [&masked, &withheld] {
                assert!(!result.to_string().contains(token.value()), "{label}");
                assert_same_shape(output, result, label);
                for word in case["words"].as_array().unwrap() {
                    let mut pointer = String::new();
                    for step in word.as_array().unwrap() {
                        pointer.push('/');
                        pointer += &step.as_str().map_or(step.to_string(), str::to_owned);
                    }
                    assert!(output.pointer(&pointer).is_some(), "{label} {pointer}");
                    assert_eq!(
                        output.pointer(&pointer),
                        result.pointer(&pointer),
                        "{label}"
                    );
                }
            }
            for path in ["/filePath", "/file/filePath"] {
                assert_eq!(output.pointer(path), masked.pointer(path), "{label}");
            }
        }
    }

    #[test]
    fn a_withheld_result_keeps_the_shape_that_the_host_checks() {
        let mut result = json!({
            "type": "text",
            "mode": "secret plan",
            "file": {"filePath": "/w/a", "content": "x", "numLines": 1},
            "gitDiff": {"status": "added"},
            "empty": "",
            "result": {"type": "text"},
            "images": [
                {"type": "image", "source":
                    {"type": "base64", "media_type": "image/png", "data": "iVBO"}},
                {"type": "image", "data": "iVBO", "mimeType": "image/png"},
                {"type": "image", "data": "text", "mimeType": "text/plain"},
                {"type": "pdf", "file": {"base64": "JVBE", "filePath": "/w/b"}},
                {"base64": "iVBO", "mediaType": "image/webp"},
                {"type": "image", "file": {"type": "image/gif", "base64": "R0lG"}},
                {"type": "image", "source":
                    {"type": "base64", "media_type": "text/plain", "data": "text"}},
                {"type": "document", "source":
                    {"type": "text", "media_type": "application/pdf", "data": "text"}},
                {"type": "image", "file": {"type": "text/plain", "base64": "text"}},
                {"base64": "text", "mediaType": "text/plain"},
            ],
        });
        assert_eq!(withhold(&mut result), Outcome::Refusable);
        let expected = json!({
            "type": "text",
            "mode": "[REDACTED]",
            "file": {"filePath": "[REDACTED]", "content": "[REDACTED]", "numLines": 1},
            "gitDiff": {"status": "added"},
            "empty": "",
            "result": {"type": "[REDACTED]"},
            "images": [
                {"type": "image", "source":
                    {"type": "base64", "media_type": "image/png", "data": "iVBO"}},
                {"type": "image", "data": "iVBO", "mimeType": "image/png"},
                {"type": "image", "data": "[REDACTED]", "mimeType": "text/plain"},
                {"type": "pdf", "file": {"base64": "JVBE", "filePath": "[REDACTED]"}},
                {"base64": "iVBO", "mediaType": "image/webp"},
                {"type": "image", "file": {"type": "image/gif", "base64": "R0lG"}},
                {"type": "image", "source":
                    {"type": "base64", "media_type": "text/plain", "data": "[REDACTED]"}},
                {"type": "document", "source":
                    {"type": "text", "media_type": "application/pdf", "data": "[REDACTED]"}},
                {"type": "image", "file": {"type": "text/plain", "base64": "[REDACTED]"}},
                {"base64": "[REDACTED]", "mediaType": "text/plain"},
            ],
        });
        assert_eq!(result, expected);
    }

    #[test]
    fn the_key_of_a_figma_file_stays_in_its_own_field() {
        let key = fake("generic-api-key", seed());
        let key: String = key
            .value()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        let key = &key.repeat(2)[..22];
        let result = json!({
            "fileKey": key,
            "text": format!(r#"{{"file_key": "{key}"}}"#),
            "note": format!("api_key={key}"),
        });
        let known = Known {
            is_figma: true,
            ..Known::default()
        };
        let (_, masked) = mask(&result, &known);
        assert_eq!(masked["fileKey"], key);
        assert_eq!(masked["note"], "api_key=[REDACTED]", "seed {}", seed());
        let mut plain = result.clone();
        plain["note"] = "".into();
        let (outcome, _) = mask(&plain, &known);
        assert_eq!(outcome, Outcome::Unchanged, "seed {}", seed());
    }

    #[test]
    fn only_what_lies_in_the_figma_field_stays() {
        let known = Known {
            is_figma: true,
            ..Known::default()
        };
        let text = r#"zone=quiet-harbor "fileKey": "abcabcabcabcabcabcabca" zone=quiet-harbor"#;
        for (regex, expected) in [
            ("[abc]{22}", text.to_owned()),
            ("zone=([a-z-]+)", text.replace("quiet-harbor", MASK)),
            (
                "[abc]{22}\" zone",
                text.replace("abcabcabcabcabcabcabca\" zone", MASK),
            ),
        ] {
            let mut scanner = Scanner::default();
            let rule = format!("version = 1\n[[rules]]\nid = \"x\"\nregex = '{regex}'\n");
            scanner.add_rules("secrets.toml".into(), &rule).unwrap();
            let mut result = json!({ "text": text });
            scanner.mask_result(&mut result, &known).unwrap();
            assert_eq!(result["text"], expected, "{regex}");
        }
    }

    #[test]
    fn a_field_beside_the_bytes_of_an_image_is_no_part_of_it() {
        let source = json!({"type": "base64", "media_type": "image/png", "data": "iVBO"});
        let mut result = json!({"type": "image", "source": source, "note": {"data": "text"}});
        withhold(&mut result);
        assert_eq!(result["source"]["data"], "iVBO");
        assert_eq!(result["note"]["data"], MASK);
    }

    #[test]
    fn a_path_that_the_model_gave_stays() {
        let token = fake("github-pat", seed());
        let path = format!("/w/{}", token.value());
        let result = json!({"filePath": path, "content": path});
        let known = Known {
            paths: &[&path],
            ..Known::default()
        };
        let (_, masked) = mask(&result, &known);
        assert_eq!(masked["filePath"], path);
        assert_eq!(masked["content"], "/w/[REDACTED]", "seed {}", seed());
    }
}
