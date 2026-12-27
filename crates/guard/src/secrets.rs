//! Finds secret values with `secret-filter`.
//!
//! Each place acts on other findings:
//!
//! | Place | Findings |
//! |---|---|
//! | A prompt | all of them |
//! | Tool output, which is masked | those of [`Class::Key`] and [`Class::Assigned`] |
//! | A command, an edit and the repository | those of the rules of gitleaks, of the user, and in [`OWN_RULES_THAT_BLOCK`] |
//!
//! Personal data, which only an added rule finds, is masked in output and passes
//! everywhere else.
//!
//! The rules of a rule file run after the built-in ones and apart from them, so
//! that a slow one, or one that finds too much, takes away nothing that a
//! built-in one found.

mod config;

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::ops::Range;
use std::path::Path;
use std::time::{Duration, Instant};

use secret_filter::{Class, Filter, FindOptions, Found, MAX_INPUT_BYTES, Origin};

use crate::lockfile::Kind;

/// Why a check did not finish. It never means that nothing was found.
#[derive(Debug)]
pub struct Error(String);

impl Error {
    pub(crate) fn new(why: impl fmt::Display) -> Self {
        Error(why.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// The file that names findings to ignore, in the format of gitleaks.
const IGNORE_FILE: &str = ".gitleaksignore";

/// The heuristic rules that releases before 4.0 had. Users wrote these names
/// into ignore files and exceptions, where each now stands for every rule that
/// judges a value by the text around it.
const OLD_HEURISTIC_RULES: [&str; 3] = [
    "generic-api-key",
    "agent-guard-reference-id-concatenation",
    "agent-guard-idempotency-key-concatenation",
];

/// The rules of `secret-filter` itself that block a command, an edit or a
/// commit. Its other ones find too many made-up values in tests and documents
/// for that. These three were rules of Agent Guard before, and always blocked.
const OWN_RULES_THAT_BLOCK: [&str; 3] = [
    "generic-joined-idempotency-key",
    "generic-joined-reference-id",
    "vendor-token",
];

/// How a larger text is cut: the size of a piece, and what two pieces share.
const PIECE_BYTES: usize = MAX_INPUT_BYTES / 2;
const PIECE_OVERLAP: usize = 1 << 20;

// Whether `named`, a rule in an ignore file, means the rule of this finding.
fn names_rule(named: &str, found: &Found) -> bool {
    named == found.rule
        || named == "agent-guard-vendor-token-shape" && found.rule == "vendor-token"
        || OLD_HEURISTIC_RULES.contains(&named) && found.class != Class::Key
}

fn blocks(found: &Found) -> bool {
    match found.origin {
        Origin::SecretFilter => OWN_RULES_THAT_BLOCK.contains(&&*found.rule),
        _ => found.class != Class::Personal,
    }
}

fn is_checksum(text: &[u8], path: Option<&str>, found: &Found) -> bool {
    let lockfile = path.and_then(Kind::of);
    lockfile.is_some_and(|kind| kind.is_checksum(text, found.start, found.end))
}

/// Where a secret value is.
#[derive(Clone, Debug, PartialEq)]
pub struct Secret {
    /// Empty for the message of a commit.
    pub path: String,
    pub line: usize,
    pub rule: String,
}

impl Secret {
    pub(crate) fn new(path: &str, found: &Found) -> Self {
        Secret {
            path: path.to_owned(),
            line: found.line,
            rule: found.rule.to_string(),
        }
    }
}

/// The entry of `.gitleaksignore` that lets it pass.
impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.path, self.rule, self.line)
    }
}

/// How much new text of a repository is looked through, unless the user says
/// more. A second is enough for it.
pub const NEW_BYTES: usize = 100 << 20;

/// The rules to search with.
pub struct Scanner {
    /// A repository with more new text than this is not looked through.
    pub most_new_bytes: usize,
    filter: Filter,
    // The built-in rules, when the user's configuration goes without them.
    // Output is masked by them all the same.
    for_output: Option<Filter>,
    // The rule files, each with its name.
    added: Vec<(String, Filter)>,
}

impl Default for Scanner {
    /// The built-in rules alone.
    fn default() -> Self {
        Scanner {
            most_new_bytes: NEW_BYTES,
            filter: Filter::builtin(),
            for_output: None,
            added: Vec::new(),
        }
    }
}

impl Scanner {
    /// The rules of the gitleaks configuration `file`, which has the built-in
    /// ones too if it sets `extend.useDefault`.
    ///
    /// `trusted` tells whether the working directory may choose the rules. For a
    /// hook it may not, because the agent can write there.
    pub fn with_config(file: &Path, trusted: bool) -> Result<Self, Error> {
        let layers = config::Layers::read(file, trusted)?;
        let texts: Vec<&str> = layers.texts.iter().map(String::as_str).collect();
        let filter = Filter::with_configs(&texts).map_err(|error| {
            let file = file.display();
            Error(format!(
                "the gitleaks config {file} cannot be used: {error}"
            ))
        })?;
        Ok(Scanner {
            most_new_bytes: NEW_BYTES,
            filter,
            for_output: (!layers.has_default_rules).then(Filter::builtin),
            added: Vec::new(),
        })
    }

    /// Adds the rules of a rule file with the content `text`, or tells every line
    /// of it that is wrong.
    pub fn add_rules(&mut self, file: String, text: &str) -> Result<(), String> {
        let filter = Filter::from_rule_file(text).map_err(|error| {
            let issues = error.issues().iter();
            let issues: Vec<String> = issues
                .map(|issue| format!("line {}: {}", issue.line, issue.message))
                .collect();
            issues.join("; ")
        })?;
        self.added.push((file, filter));
        Ok(())
    }

    // Searches with every rule file, also after one that did not finish.
    fn find_added(
        &self,
        text: &[u8],
        options: &FindOptions<'_>,
        found: &mut Vec<Found>,
    ) -> Result<(), Error> {
        let mut result = Ok(());
        for (file, filter) in &self.added {
            match find(filter, text, options) {
                Ok(more) => found.extend(more),
                Err(e) => result = Err(Error(format!("the rules of {file}: {e}"))),
            }
        }
        result
    }

    /// Finds the secrets that block a command or an edit of the file `path`. An
    /// allow comment in it hides nothing, because the agent wrote it.
    pub fn find_in_input(&self, text: &[u8], path: Option<&str>) -> Result<Vec<Found>, Error> {
        let options = FindOptions::default();
        let is_wrong = |item: &Found| blocks(item) && !is_checksum(text, path, item);
        let mut found = find(&self.filter, text, &options)?;
        found.retain(is_wrong);
        if found.is_empty() {
            let added = self.find_added(text, &options, &mut found);
            found.retain(is_wrong);
            if found.is_empty() {
                added?;
            }
        }
        Ok(found)
    }

    /// Finds the secrets of every class in what the user wrote.
    pub fn find_in_prompt(&self, text: &[u8]) -> Result<Vec<Found>, Error> {
        let options = FindOptions::default();
        let mut found = find(&self.filter, text, &options)?;
        if found.is_empty() {
            let added = self.find_added(text, &options, &mut found);
            found.retain(|item| item.class != Class::Personal);
            if found.is_empty() {
                added?;
            }
        }
        Ok(found)
    }

    /// Finds the secrets that are masked, and every place of the `known` values.
    pub fn find_in_output(&self, text: &[u8], known: &[&str]) -> Result<Vec<Found>, Error> {
        let options = FindOptions {
            literals: known,
            ..FindOptions::default()
        };
        let mut found = find(&self.filter, text, &options)?;
        if let Some(filter) = &self.for_output {
            found.extend(find(filter, text, &FindOptions::default())?);
        }
        self.find_added(text, &FindOptions::default(), &mut found)?;
        found.retain(|item| item.class != Class::Guess);
        Ok(found)
    }

    /// Finds the secrets that block a commit in the content of a repository,
    /// but for those on a line with an allow comment and those in `ignored`.
    /// `lines` has the number of each line in the file, if the text is only a
    /// part of it.
    ///
    /// The rules of the rule files take their time from `for_added`. Whether they
    /// finished comes apart, because the findings count also if they did not.
    pub fn find_in_repository(
        &self,
        text: &[u8],
        path: Option<&str>,
        lines: &[usize],
        ignored: &IgnoreList,
        for_added: &mut Duration,
    ) -> Result<(Vec<Found>, Result<(), Error>), Error> {
        let options = FindOptions {
            // The rules leave the lockfiles out by their path, for the checksums.
            path: path.filter(|path| Kind::of(path).is_none()),
            honor_allow_comments: true,
            ..FindOptions::default()
        };
        let mut found = find(&self.filter, text, &options)?;
        let start = Instant::now();
        let options = FindOptions {
            time_limit: *for_added,
            ..options
        };
        let added = self.find_added(text, &options, &mut found);
        *for_added = for_added.saturating_sub(start.elapsed());
        for item in &mut found {
            item.line = lines.get(item.line - 1).copied().unwrap_or(item.line);
        }
        found.retain(|item| {
            blocks(item)
                && !is_checksum(text, path, item)
                && !ignored.covers(path.unwrap_or_default(), item)
        });
        Ok((found, added))
    }

    /// Whether the rules leave a file out by its path.
    pub fn excludes_path(&self, path: &str) -> Result<bool, Error> {
        let excludes = self.filter.excludes_path(path);
        excludes.map_err(|error| Error(format!("{path}: {error}")))
    }
}

fn find(filter: &Filter, text: &[u8], options: &FindOptions<'_>) -> Result<Vec<Found>, Error> {
    let search = |text| {
        let found = filter.find(text, options);
        found.map_err(|error| Error(error.to_string()))
    };
    if text.len() <= MAX_INPUT_BYTES {
        return search(text);
    }
    let mut found = Vec::new();
    for piece in pieces(text) {
        let lines = memchr::memchr_iter(b'\n', &text[..piece.start]).count();
        found.extend(search(&text[piece.clone()])?.into_iter().map(|item| Found {
            start: item.start + piece.start,
            end: item.end + piece.start,
            line: item.line + lines,
            ..item
        }));
    }
    found.sort_by(|a, b| (a.start, a.end, &a.rule).cmp(&(b.start, b.end, &b.rule)));
    found.dedup();
    Ok(found)
}

// Cuts a text that is too large for one search, at line breaks if it has any.
fn pieces(text: &[u8]) -> Vec<Range<usize>> {
    let after_newline = |range: Range<usize>| {
        memchr::memrchr(b'\n', &text[range.clone()]).map(|at| range.start + at + 1)
    };
    let mut pieces = Vec::new();
    let mut start = 0;
    while text.len() - start > PIECE_BYTES {
        let limit = start + PIECE_BYTES;
        let end = after_newline(limit - PIECE_OVERLAP..limit).unwrap_or(limit);
        pieces.push(start..end);
        let back = end - PIECE_OVERLAP;
        start = after_newline(back - PIECE_OVERLAP..back).unwrap_or(back);
    }
    pieces.push(start..text.len());
    pieces
}

/// The entries of `.gitleaksignore` files, each `path:rule:line`.
#[derive(Default)]
pub struct IgnoreList {
    entries: Vec<(String, String, usize)>,
}

impl IgnoreList {
    /// Reads the ignore file of each folder that has one.
    pub fn read(folders: &[&Path]) -> Result<Self, Error> {
        let mut list = IgnoreList::default();
        for folder in folders {
            let file = folder.join(IGNORE_FILE);
            match fs::read(&file) {
                Ok(text) => list.add(&String::from_utf8_lossy(&text)),
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
                Err(e) => return Err(Error(format!("{} cannot be read: {e}", file.display()))),
            }
        }
        Ok(list)
    }

    // Entries that name a commit have one field more, and nothing here has a
    // commit.
    fn add(&mut self, text: &str) {
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            let fields: Vec<&str> = line.split(':').collect();
            if let [path, rule, line] = fields[..] {
                if let Ok(line) = line.parse() {
                    let path = path.replace('\\', "/");
                    self.entries.push((path, rule.to_owned(), line));
                }
            }
        }
    }

    fn covers(&self, path: &str, found: &Found) -> bool {
        self.entries.iter().any(|(file, rule, line)| {
            file == path && *line == found.line && names_rule(rule, found)
        })
    }
}

#[cfg(test)]
mod tests;
