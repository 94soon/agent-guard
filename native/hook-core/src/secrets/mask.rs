//! Replaces the secrets in a text or in the strings of a JSON value.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::ops::Range;
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use secret_filter::{Class, Found, Origin};
use serde::Deserialize;
use serde_json::{json, Value};

use super::exceptions::Exceptions;
use super::{Error, Scanner};
use crate::bash::env_write::env_name_is_secretish;

const MASK: &str = "[REDACTED]";

/// What stands for a secret in the text that [`rewrite`] suggests.
const PLACEHOLDER: &str = "AGENT_GUARD_REDACTED";

/// The largest file that [`rewrite`] reads.
const FILE_LIMIT: u64 = 10 << 20;

/// How deep a JSON value may be nested. The parser and the walk below recurse.
const DEPTH_LIMIT: usize = 1024;

/// Masks the secrets in `input` and leaves every other byte as it is.
pub(super) fn text(scanner: &Scanner, input: &[u8], known: &[String]) -> Result<Vec<u8>, Error> {
    let known: Vec<&str> = known.iter().map(String::as_str).collect();
    let found = scanner.find_in_output(input, &known)?;
    let ranges = with_copies(
        input,
        found.iter().map(|item| item.start..item.end).collect(),
    )?;
    Ok(replace(input, 0, &ranges, MASK))
}

/// The values that `command` printed without their names, when it is `printenv`
/// with names that stand for a secret.
///
/// # Errors
///
/// Fails for a value that is not UTF-8, which the search cannot look for.
pub(super) fn printed_values(command: &[OsString]) -> Result<Vec<String>, Error> {
    let mut words = command.iter().map(|word| word.to_string_lossy());
    let program = words.next().unwrap_or_default();
    if program.rsplit('/').next() != Some("printenv") {
        return Ok(Vec::new());
    }
    let mut values = Vec::new();
    for name in words.filter(|name| env_name_is_secretish(name.as_bytes())) {
        let Some(value) = std::env::var_os(&*name) else {
            continue;
        };
        let value = value
            .into_string()
            .map_err(|_| format!("the value of {name} is not UTF-8"))?;
        // The shell that captured the output dropped its last line breaks.
        let value = value.trim_end_matches('\n');
        if value.len() >= 4 {
            values.push(value.to_owned());
        }
    }
    Ok(values)
}

/// What [`json`] masked.
pub(super) struct Masked {
    pub(super) json: Vec<u8>,
    /// Each found value once, as `{"value": "", "family": ""}`.
    pub(super) values: Vec<Value>,
}

/// Masks the secrets in the strings of one JSON value.
///
/// Object keys stay, because two of them could become the same one, and so do
/// the words that the host checks, as `"type": "text"`. A value without a secret
/// comes back byte for byte.
pub(super) fn json(
    scanner: &Scanner,
    input: &[u8],
    known: &[String],
    exceptions: &mut Exceptions,
) -> Result<Masked, Error> {
    let mut value = parse(input)?;
    let mut leaves = Vec::new();
    collect_strings(&mut value, &mut Vec::new(), &mut leaves);
    // One search over all strings also finds a key block that is cut into lines.
    let joined = leaves
        .iter()
        .map(|leaf| leaf.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let known: Vec<&str> = known.iter().map(String::as_str).collect();
    let mut found = scanner.find_in_output(joined.as_bytes(), &known)?;
    exceptions.apply(joined.as_bytes(), &mut found);
    let ranges = with_copies(
        joined.as_bytes(),
        found.iter().map(|item| item.start..item.end).collect(),
    )?;
    let values = values_with_family(&joined, &ranges, &found);

    let mut changed = false;
    let mut start = 0;
    for leaf in leaves {
        let end = start + leaf.text.len();
        if !leaf.fixed {
            // A NUL can cut a secret in two.
            let masked = if leaf.text.contains('\0') {
                MASK.to_owned()
            } else {
                let masked = replace(leaf.text.as_bytes(), start, &ranges, MASK);
                String::from_utf8(masked).map_err(|_| "a finding splits a character")?
            };
            changed |= masked != *leaf.text;
            *leaf.text = masked;
        }
        start = end + 1;
    }
    let json = if changed {
        serde_json::to_vec(&value).map_err(|_| "the masked JSON cannot be written")?
    } else {
        input.to_vec()
    };
    Ok(Masked { json, values })
}

/// The masked values with what found each of them: the words of [`family`],
/// joined by `+`.
fn values_with_family(text: &str, ranges: &[Range<usize>], found: &[Found]) -> Vec<Value> {
    let mut families: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for item in found {
        let at = ranges.partition_point(|range| range.end <= item.start);
        if let Some(value) = ranges.get(at).and_then(|range| text.get(range.clone())) {
            families.entry(value).or_default().insert(family(item));
        }
    }
    families
        .into_iter()
        .map(|(value, names)| {
            let names: Vec<&str> = names.into_iter().collect();
            json!({"value": value, "family": names.join("+")})
        })
        .collect()
}

/// A fixed word for the kind of rule. The ID of a rule is not one, because users
/// name their own rules.
fn family(found: &Found) -> &'static str {
    match (found.origin, found.class) {
        (Origin::Config, _) => "user-rule",
        (Origin::Literal, _) => "known-value",
        (_, Class::Key) => "key",
        (_, Class::Assigned) => "assigned",
        (_, Class::Guess) => "guess",
    }
}

/// The new text of an edit, and the text it replaces.
#[derive(Deserialize)]
struct Edit {
    texts: Vec<String>,
    kept: Vec<String>,
}

/// Replaces each secret in the text that a tool wants to write, so that the
/// agent can send it again.
///
/// Answers with the new texts and how many places changed, or with the reason
/// why there is no new text. A value that the edit replaces, or that the file
/// already holds, has to stay: the placeholder would destroy it.
pub(super) fn rewrite(
    scanner: &Scanner,
    input: &[u8],
    file: Option<&Path>,
) -> Result<Vec<u8>, Error> {
    let edit: Edit = serde_json::from_slice(input).map_err(|_| "the edit cannot be read")?;
    let joined = edit.texts.join("\n");
    let text = joined.as_bytes();
    let ranges = merge(
        scanner
            .find_in_input(text)?
            .iter()
            .map(|item| item.start..item.end)
            .collect(),
    );
    let refuse = |why: &str| Ok(json!({"why": why}).to_string().into_bytes());
    if ranges.is_empty() {
        return refuse("no value was found to replace");
    }
    let holds = |hay: &[u8], needle: &str| memchr::memmem::find(hay, needle.as_bytes()).is_some();
    let values: Vec<&str> = ranges.iter().map(|range| &joined[range.clone()]).collect();
    if values
        .iter()
        .any(|value| edit.kept.iter().any(|kept| kept.contains(value)))
    {
        return refuse("a found value is in the text the edit replaces");
    }
    let glued =
        |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || b"_+/-".contains(b));
    if ranges
        .iter()
        .any(|range| glued(text[..range.start].last()) || glued(text.get(range.end)))
    {
        return refuse("a found value is part of a longer word");
    }
    if let Some(file) = file.filter(|file| fs::symlink_metadata(file).is_ok()) {
        let mut disk = Vec::new();
        let read = fs::metadata(file)
            .ok()
            .filter(|meta| meta.is_file())
            .and_then(|_| {
                fs::File::open(file)
                    .ok()?
                    .take(FILE_LIMIT + 1)
                    .read_to_end(&mut disk)
                    .ok()
            });
        if read.is_none_or(|size| size as u64 > FILE_LIMIT) {
            return refuse("the file on disk could not be checked for the values");
        }
        // As it is, and as a JSON string holds it (a notebook).
        if values.iter().any(|value| {
            let quoted = Value::from(*value).to_string();
            holds(&disk, value) || holds(&disk, &quoted[1..quoted.len() - 1])
        }) {
            return refuse("the file already holds a found value");
        }
    }
    let mut start = 0;
    let mut texts = Vec::new();
    for item in &edit.texts {
        let masked = replace(item.as_bytes(), start, &ranges, PLACEHOLDER);
        texts.push(String::from_utf8(masked).map_err(|_| "a finding splits a character")?);
        start += item.len() + 1;
    }
    if !scanner
        .find_in_input(texts.join("\n").as_bytes())?
        .is_empty()
    {
        return refuse("secret-like values remain after the replacement");
    }
    Ok(json!({"texts": texts, "places": ranges.len()})
        .to_string()
        .into_bytes())
}

fn parse(input: &[u8]) -> Result<Value, Error> {
    let (mut depth, mut deepest, mut quoted, mut escaped) = (0usize, 0, false, false);
    for b in input {
        match b {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'{' | b'[' if !quoted => depth += 1,
            b'}' | b']' if !quoted => depth = depth.saturating_sub(1),
            _ => {}
        }
        deepest = deepest.max(depth);
    }
    if deepest > DEPTH_LIMIT {
        return Err("the JSON is nested too deep".into());
    }
    let mut parser = serde_json::Deserializer::from_slice(input);
    parser.disable_recursion_limit();
    let value = Value::deserialize(&mut parser).map_err(|_| "the input is not JSON")?;
    parser
        .end()
        .map_err(|_| "the input is more than one JSON value")?;
    Ok(value)
}

struct Leaf<'a> {
    text: &'a mut String,
    /// Whether this is a word of the host that has to stay.
    fixed: bool,
}

enum Step<'a> {
    Key(&'a str),
    Index,
}

fn collect_strings<'a>(value: &'a mut Value, path: &mut Vec<Step<'a>>, out: &mut Vec<Leaf<'a>>) {
    match value {
        Value::Object(members) => {
            for (key, member) in members.iter_mut() {
                path.push(Step::Key(key));
                collect_strings(member, path, out);
                path.pop();
            }
        }
        Value::Array(items) => {
            for item in items {
                path.push(Step::Index);
                collect_strings(item, path, out);
                path.pop();
            }
        }
        Value::String(text) => {
            let fixed = is_type_word(path, text) || is_schema_word(path, text);
            out.push(Leaf { text, fixed });
        }
        _ => {}
    }
}

/// The words of a content block that the host compares. `JQ_SHAPE_SAFE_WALK` in
/// `bin/agent-guard` holds the same list, for the masks that `jq` makes.
fn is_type_word(path: &[Step], text: &str) -> bool {
    matches!(
        path.last(),
        Some(Step::Key(
            "type" | "media_type" | "mimeType" | "mediaType" | "encoding" | "mode" | "cell_type"
        ))
    ) && matches!(
        text,
        "text"
            | "image"
            | "document"
            | "search_result"
            | "browser_state"
            | "tool_reference"
            | "tool_use"
            | "tool_result"
            | "thinking"
            | "redacted_thinking"
            | "base64"
            | "url"
            | "file"
            | "content"
            | "pdf"
            | "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "application/pdf"
            | "text/plain"
            | "notebook"
            | "parts"
            | "file_unchanged"
            | "create"
            | "update"
            | "files_with_matches"
            | "count"
            | "code"
            | "markdown"
    )
}

/// The words that the output schemas of Claude Code allow at one place only, as
/// `host_enum_word` in `JQ_SHAPE_SAFE_WALK` reads them.
fn is_schema_word(path: &[Step], text: &str) -> bool {
    use Step::{Index, Key};
    match path {
        [Key("stoppedBy")] => matches!(text, "user" | "refusal"),
        [Key("neverRan")] => matches!(text, "person" | "other"),
        [Key("status")] => matches!(text, "inline" | "forked"),
        [Key("gitDiff"), Key("status")] => matches!(text, "modified" | "added"),
        [Key("provenance"), Index, Key("authority")] => matches!(
            text,
            "human-principal" | "human-other" | "peer-agent" | "world-event"
        ),
        [Key("gitOperation"), Key(_), Key("kind")] => {
            matches!(text, "committed" | "amended" | "cherry-picked")
        }
        [Key("gitOperation"), Key(_), Key("action")] => matches!(
            text,
            "merged"
                | "rebased"
                | "created"
                | "edited"
                | "commented"
                | "closed"
                | "reopened"
                | "ready"
                | "draft"
                | "auto-merge-enabled"
                | "auto-merge-disabled"
        ),
        _ => false,
    }
}

/// Adds every other place where one of the found values stands, and joins the
/// ranges that overlap. A command often prints a value a second time without the
/// name that gave it away.
fn with_copies(text: &[u8], found: Vec<Range<usize>>) -> Result<Vec<Range<usize>>, Error> {
    let mut ranges = merge(found);
    let mut values: Vec<&[u8]> = ranges
        .iter()
        .map(|range| &text[range.clone()])
        .filter(|value| is_distinct(value))
        .collect();
    values.sort_unstable();
    values.dedup();
    if values.is_empty() {
        return Ok(ranges);
    }
    // Not a DFA, the default for few values: for a long value that repeats
    // itself, the time to build one grows with the square of the length.
    let search = AhoCorasick::builder()
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .build(&values)
        .map_err(|_| "there are too many values to mask")?;
    let copies: Vec<_> = search
        .find_overlapping_iter(text)
        .map(|copy| copy.range())
        .filter(|range| {
            text[range.clone()].iter().any(u8::is_ascii_digit) || stands_alone(text, range)
        })
        .collect();
    ranges.extend(copies);
    Ok(merge(ranges))
}

/// Whether a value is unlikely to be an ordinary word: eight bytes or more, and
/// two of letters, digits and other characters. `known_env_values` in
/// `bin/lib/masking.sh` uses the same rule.
fn is_distinct(value: &[u8]) -> bool {
    let kinds = [
        value.iter().any(u8::is_ascii_alphabetic),
        value.iter().any(u8::is_ascii_digit),
        value.iter().any(|b| !b.is_ascii_alphanumeric()),
    ];
    value.len() >= 8 && kinds.iter().filter(|kind| **kind).count() >= 2
}

/// Whether no letter, digit, `_` or `-` touches the range. A value of words,
/// such as `my-service`, is otherwise part of a longer name. The letter of an
/// escape like `\n` does not count.
fn stands_alone(text: &[u8], range: &Range<usize>) -> bool {
    let in_name = |b: &u8| b.is_ascii_alphanumeric() || b"_-".contains(b);
    let before = &text[..range.start];
    let escape = matches!(before, [.., b'\\', letter] if letter.is_ascii_alphabetic());
    (escape || !before.last().is_some_and(in_name)) && !text.get(range.end).is_some_and(in_name)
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

/// Puts `mask` in the place of the ranges. `text` starts at `offset` in the text
/// that the ranges count from, and a range can begin or end outside of it.
fn replace(text: &[u8], offset: usize, ranges: &[Range<usize>], mask: &str) -> Vec<u8> {
    let end = offset + text.len();
    let first = ranges.partition_point(|range| range.end <= offset);
    let mut out = Vec::with_capacity(text.len());
    let mut copied = 0;
    for range in ranges[first..].iter().take_while(|range| range.start < end) {
        let start = range.start.max(offset) - offset;
        out.extend_from_slice(&text[copied..start]);
        out.extend_from_slice(mask.as_bytes());
        copied = range.end.min(end) - offset;
    }
    out.extend_from_slice(&text[copied..]);
    out
}
