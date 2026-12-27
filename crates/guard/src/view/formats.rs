//! Reads the lines of each format. None stands for what the reader does not
//! know, because part of a value could then look like a key or a comment.

use std::str::Lines;

use serde_json::Value as Json;

use super::{Line, Value};

const BLANKS: [char; 2] = [' ', '\t'];

fn kept(line: &str) -> Line {
    Line {
        before: line.to_owned(),
        ..Line::default()
    }
}

fn comment(line: &str) -> Line {
    Line {
        is_comment: true,
        ..kept(line)
    }
}

// `value` is the end of `line`.
fn valued(line: &str, value: &str, path: String, is_ambiguous: bool) -> Line {
    Line {
        value: Some(Value {
            text: value.to_owned(),
            path,
            is_ambiguous,
            is_json: false,
        }),
        ..kept(&line[..line.len() - value.len()])
    }
}

/// Splits a text that starts with a quote behind the closing one. A backslash
/// escapes in double quotes, and in YAML two single quotes stand for one.
fn split_quoted(text: &str, doubles: bool) -> Option<(&str, &str)> {
    let quote = text.chars().next()?;
    let mut chars = text.char_indices().skip(1).peekable();
    while let Some((at, c)) = chars.next() {
        if c == '\\' && quote == '"' {
            chars.next();
        } else if c == quote {
            if doubles && quote == '\'' && chars.next_if(|(_, next)| *next == quote).is_some() {
                continue;
            }
            return Some(text.split_at(at + 1));
        }
    }
    None
}

fn is_quote(c: char) -> bool {
    c == '"' || c == '\''
}

/// Whether nothing but a comment follows a quoted value.
fn ends_value(rest: &str) -> bool {
    let trimmed = rest.trim_start_matches(BLANKS);
    trimmed.is_empty() || trimmed.starts_with('#') && trimmed.len() < rest.len()
}

pub fn dotenv(line: &str) -> Option<Line> {
    let start = line.trim_start_matches(BLANKS);
    if start.is_empty() || start.starts_with('#') {
        return Some(comment(line));
    }
    let exported = start.strip_prefix("export").and_then(|rest| {
        let name = rest.trim_start_matches(BLANKS);
        (name.len() < rest.len()).then_some(name)
    });
    // `export = x` sets a variable of this name.
    let assignment = exported.filter(|rest| !rest.starts_with('='));
    let (name, value) = assignment.unwrap_or(start).split_once('=')?;
    let name = name.trim_end_matches(BLANKS);
    let is_letter = |c: char| c.is_ascii_alphabetic() || c == '_';
    let is_name = name.starts_with(is_letter)
        && name
            .chars()
            .all(|c| is_letter(c) || c.is_ascii_digit() || c == '.');
    if !is_name {
        return None;
    }
    let value = value.trim_start_matches(BLANKS);
    if value.is_empty() {
        return Some(kept(line));
    }
    dotenv_value(value)?;
    Some(valued(line, value, name.to_owned(), name.contains('.')))
}

/// What a value stands for. A shell that sources the file can go on in the next
/// line after a backslash, an open quote, an expansion or `<<`, also when that
/// line looks like a comment, so a value with one of them is not read.
pub fn dotenv_value(value: &str) -> Option<&str> {
    if value.ends_with('\\') {
        return None;
    }
    let (word, inner) = if value.starts_with(is_quote) {
        let (quoted, rest) = split_quoted(value, false)?;
        if !ends_value(rest) {
            return None;
        }
        let inner = &quoted[1..quoted.len() - 1];
        (if quoted.starts_with('"') { inner } else { "" }, inner)
    } else {
        let end = [" #", "\t#"]
            .iter()
            .filter_map(|mark| value.find(mark))
            .min();
        let word = &value[..end.unwrap_or(value.len())];
        if word.contains(['"', '\'', '\\', '(', '<']) {
            return None;
        }
        (word, word.trim_end_matches(BLANKS))
    };
    let expands = ["`", "$(", "${", "$["]
        .iter()
        .any(|mark| word.contains(mark));
    (!expands).then_some(inner)
}

pub fn ini<'a>(lines: Lines<'a>, colons: bool) -> Option<Vec<Line>> {
    let mut section = "";
    let read = |line: &'a str| {
        let is_blank = line.trim_start_matches(BLANKS).is_empty();
        if is_blank || line.starts_with([';', '#']) {
            return Some(comment(line));
        }
        // It goes on with the value above.
        if line.starts_with(BLANKS) {
            return None;
        }
        if let Some(rest) = line.strip_prefix('[') {
            section = rest.trim_end_matches(BLANKS).strip_suffix(']')?;
            let is_name = !section.is_empty() && !section.contains(['[', ']']);
            return is_name.then(|| kept(line));
        }
        let (key, value) = line.split_once('=')?;
        let key = key.trim_end_matches(BLANKS);
        // Most readers also split at a `:`, and a part of this key is then value.
        if key.is_empty() || !colons && key.contains(':') || value.ends_with('\\') {
            return None;
        }
        let value = value.trim_start_matches(BLANKS);
        if value.is_empty() {
            return Some(kept(line));
        }
        let is_ambiguous = section.contains('.') || key.contains('.');
        Some(valued(line, value, joined(section, key), is_ambiguous))
    };
    lines.map(read).collect()
}

fn joined(path: &str, key: &str) -> String {
    match path {
        "" => key.to_owned(),
        path => format!("{path}.{key}"),
    }
}

/// Whether a key could read as more than one, or as the number of an item.
fn is_ambiguous(key: &str) -> bool {
    key.contains('.') || key.bytes().all(|b| b.is_ascii_digit())
}

pub fn json(text: &str) -> Option<Vec<Line>> {
    let document: Json = serde_json::from_str(text).ok()?;
    if !document.is_object() && !document.is_array() {
        return None;
    }
    let mut lines = Vec::new();
    add_json(&document, "", &Place::default(), "", &mut lines).then_some(lines)
}

#[derive(Default)]
struct Place {
    path: String,
    is_ambiguous: bool,
    depth: usize,
}

/// Adds a value the way `jq` prints it. `label` is its key and `end` the comma
/// after it. False for a key that would break the list of paths.
fn add_json(value: &Json, label: &str, at: &Place, end: &str, lines: &mut Vec<Line>) -> bool {
    let line = |text: &str| kept(&format!("{}{text}", "  ".repeat(at.depth)));
    let (open, close, items): (_, _, Vec<(String, bool, &Json)>) = match value {
        Json::Object(members) => {
            let items = members.iter();
            let items = items.map(|(key, item)| (key.clone(), true, item));
            ("{", "}", items.collect())
        }
        Json::Array(items) => {
            let items = items.iter().enumerate();
            let items = items.map(|(at, item)| (at.to_string(), false, item));
            ("[", "]", items.collect())
        }
        scalar => {
            lines.push(Line {
                value: Some(Value {
                    text: scalar.to_string(),
                    path: at.path.clone(),
                    is_ambiguous: at.is_ambiguous,
                    is_json: true,
                }),
                after: end.to_owned(),
                ..line(label)
            });
            return true;
        }
    };
    if items.is_empty() {
        lines.push(line(&format!("{label}{open}{close}{end}")));
        return true;
    }
    lines.push(line(&format!("{label}{open}")));
    let last = items.len() - 1;
    for (index, (key, is_named, item)) in items.iter().enumerate() {
        if key.contains(|c: char| c.is_control()) {
            return false;
        }
        let label = match is_named {
            true => format!("{}: ", Json::from(key.as_str())),
            false => String::new(),
        };
        let place = Place {
            path: joined(&at.path, key),
            is_ambiguous: at.is_ambiguous || *is_named && is_ambiguous(key),
            depth: at.depth + 1,
        };
        let end = if index == last { "" } else { "," };
        if !add_json(item, &label, &place, end, lines) {
            return false;
        }
    }
    lines.push(line(&format!("{close}{end}")));
    true
}

pub fn yaml(lines: Lines<'_>) -> Option<Vec<Line>> {
    let mut reader = Yaml {
        open: Vec::new(),
        pending: Some(Default::default()),
        is_started: false,
    };
    lines.map(|line| reader.line(line)).collect()
}

/// Reads YAML by its indentation. The open mappings and sequences are a stack.
struct Yaml {
    open: Vec<Open>,
    /// The path of what has no value yet and may get a mapping or a sequence:
    /// the document at first, and then a key.
    pending: Option<(String, bool)>,
    is_started: bool,
}

struct Open {
    column: usize,
    is_sequence: bool,
    path: String,
    is_ambiguous: bool,
    items: usize,
}

impl Yaml {
    fn line(&mut self, line: &str) -> Option<Line> {
        let rest = line.trim_start_matches(' ');
        if rest.is_empty() || rest.starts_with('#') {
            return Some(comment(line));
        }
        let column = line.len() - rest.len();
        if rest.starts_with('\t') {
            return None;
        }
        if column == 0 {
            if rest.trim_end_matches(' ') == "---" && !self.is_started {
                self.is_started = true;
                return Some(kept(line));
            }
            let is_mark = |mark| rest.strip_prefix(mark).is_some_and(ends_word);
            if is_mark("---") || is_mark("...") || rest.starts_with('%') {
                return None;
            }
        }
        self.is_started = true;
        let Some(item) = rest.strip_prefix('-').filter(|rest| ends_word(rest)) else {
            let (key, value) = yaml_key(rest)?;
            return self.member(line, column, &key, value);
        };
        self.enter(column, true)?;
        let list = self.open.last()?;
        let path = joined(&list.path, &list.items.to_string());
        let is_ambiguous = list.is_ambiguous;
        let item = item.trim_start_matches(' ');
        let is_list = item.strip_prefix('-').is_some_and(ends_word);
        if item.is_empty() || item.starts_with('#') || is_list {
            return None;
        }
        match yaml_key(item) {
            Some((key, value)) => {
                self.pending = Some((path, is_ambiguous));
                self.member(line, line.len() - item.len(), &key, value)
            }
            None => is_scalar(item).then(|| valued(line, item, path, is_ambiguous)),
        }
    }

    fn member(&mut self, line: &str, column: usize, key: &str, value: &str) -> Option<Line> {
        self.enter(column, false)?;
        let map = self.open.last()?;
        let path = joined(&map.path, key);
        let is_ambiguous = map.is_ambiguous || is_ambiguous(key);
        if value.is_empty() || value.starts_with('#') {
            self.pending = Some((path, is_ambiguous));
            return Some(kept(line));
        }
        is_scalar(value).then(|| valued(line, value, path, is_ambiguous))
    }

    /// Goes to the mapping or sequence that has an entry in this column. A
    /// deeper column has to belong to a key without a value, and a sequence may
    /// start in the column of its key.
    fn enter(&mut self, column: usize, is_sequence: bool) -> Option<()> {
        while let Some(last) = self.open.last() {
            let below = self.open.len().checked_sub(2).map(|at| &self.open[at]);
            let ends = last.column > column
                || last.column == column
                    && last.is_sequence
                    && !is_sequence
                    && below.is_some_and(|below| below.column == column);
            if !ends {
                break;
            }
            self.open.pop();
            self.pending = None;
        }
        let pending = self.pending.take();
        if let Some(last) = self.open.last_mut().filter(|last| last.column == column) {
            if last.is_sequence == is_sequence {
                last.items += 1;
                return Some(());
            }
            if !is_sequence {
                return None;
            }
        }
        let (path, is_ambiguous) = pending?;
        self.open.push(Open {
            column,
            is_sequence,
            path,
            is_ambiguous,
            items: 0,
        });
        Some(())
    }
}

/// What a plain text of YAML does not start with here. Each means something else,
/// at least before a blank.
const MARKS: [char; 16] = [
    '|', '>', '{', '}', '[', ']', '&', '*', '!', '%', '@', '`', ',', '?', ':', '#',
];

/// Whether a mark such as `-` ends here.
fn ends_word(rest: &str) -> bool {
    rest.is_empty() || rest.starts_with(' ')
}

/// Splits `key: value` into the name of the key and the value. None for another
/// text, and for a key that has more than a name.
fn yaml_key(text: &str) -> Option<(String, &str)> {
    let (key, value) = if text.starts_with(is_quote) {
        let (quoted, rest) = split_quoted(text, true)?;
        let inner = &quoted[1..quoted.len() - 1];
        let key = match quoted.starts_with('"') {
            true if inner.contains('\\') => return None,
            true => inner.to_owned(),
            false => inner.replace("''", "'"),
        };
        (key, rest.strip_prefix(':').filter(|rest| ends_word(rest))?)
    } else {
        let split = text.split_once(": ");
        let (key, value) = split.or_else(|| Some((text.strip_suffix(':')?, "")))?;
        let key = key.trim_end_matches(' ');
        let is_name = !matches!(key, "" | "<<") && !key.contains(" #") && !key.starts_with(MARKS);
        (is_name.then(|| key.to_owned())?, value)
    };
    Some((key, value.trim_start_matches(' ')))
}

/// Whether a value is one plain or quoted text on this line.
fn is_scalar(value: &str) -> bool {
    if value.starts_with(is_quote) {
        return split_quoted(value, true).is_some_and(|(_, rest)| ends_value(rest));
    }
    let text = value.split(" #").next().unwrap_or(value);
    !value.starts_with(MARKS)
        && !value.strip_prefix('-').is_some_and(ends_word)
        && !text.contains(": ")
        && !text.ends_with(':')
}
