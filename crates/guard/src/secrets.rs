//! Finds secret values with `secret-filter`.
//!
//! Each place acts on other findings:
//!
//! | Place | Findings |
//! |---|---|
//! | A prompt, and tool output, which is masked | all of them |
//! | A command, an edit and the repository | those of the rules of gitleaks, of the user, and in `OWN_RULES_THAT_BLOCK` |
//!
//! Personal data, which only an added rule finds, is masked in output and passes
//! everywhere else.
//!
//! The rules of a rule file run after the built-in ones and apart from them, so
//! that a slow one, or one that finds too much, takes away nothing that a
//! built-in one found.

mod config;
mod parts;
mod prose;

use std::cmp::Reverse;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::ops::Range;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use secret_filter::{Class, Filter, FindOptions, Found, MAX_INPUT_BYTES, Origin};

use crate::lockfile::{Checksums, Kind};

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

/// Rules for a value that does not stand right behind its name. They act as
/// those of `secret-filter` with the class `Guess` do, but block no edit.
fn beside_names() -> Filter {
    // The words of the names, with what may stand before and behind them.
    const NAME: &str = r"[\w.-]*(?:passw(?:or)?d|passphrase|db[_-]?pass|secret|token|(?:secret|session|api|access|private|signing|encryption)[_-]?key|credential|bearer|webhook|[_-](?:pat|pwd))(?:[_-][a-z0-9]+)*";
    const KEYWORDS: &str = r#"["passw", "passphrase", "dbpass", "db_pass", "db-pass", "secret", "token", "sessionkey", "session_key", "session-key", "apikey", "api_key", "api-key", "accesskey", "access_key", "access-key", "privatekey", "private_key", "private-key", "signingkey", "signing_key", "signing-key", "encryptionkey", "encryption_key", "encryption-key", "credential", "bearer", "webhook", "_pat", "-pat", "_pwd", "-pwd"]"#;
    // The way to a word in the same line or the two below it.
    const NEARBY: &str = r"[^\n]{0,160}?(?:\n[^\n]{0,80}?){0,2}(?:^|[^\w@#$%^&*!+/.=-])";
    // A word that looks like a value.
    const MIXED: &str = r"((?:[\w@#$%^&*!+./=-]*(?:[a-z][\w@#$%^&*!+.=-]*[0-9]|[0-9][\w@#$%^&*!+.=-]*[a-z]|[a-z0-9][@#$%^&*!][a-z0-9])[\w@#$%^&*!+/=-]*)|[a-z]{3,}[@#$%^*]+|[@#$%^*]+[a-z]{3,}|(?-i:[A-Za-z]*(?:[a-z][A-Z]{2}|[a-z][A-Z][a-z][A-Z])[A-Za-z]*)|#[0-9]{7,}|[0-9](?:\.?[0-9]){3,})(?:[^\w@#$%^&*+/-]|$)";
    // The sounds between the vowels of a word: one, or some that stand together in English.
    const SOUNDS: &str = "(?:b(?:[dhjlmpqrst]|cl|gr|str)|c(?:[chklrst]|gr|hn|kgr|kl|kp|ks|kst|kt|kw|tl|tr|ts)|d(?:[bdgjlmnrsvw]|dl|dr)|f(?:[flrst]|tw)|g(?:[ghlmnrs]|gl|gr|hl|ht|htl|nm)|k[bfmns]|l(?:[cdfghklnprstv]|dl|dr|ds|gr|lb|ls|pf|ph|th|thz|ts)|m(?:[bdmps]|ns|pl|pr|pt|pts)|n(?:[bcdfghjklmnrstvw]|ch|chr|cl|cr|ct|dl|dp|dr|ds|gl|gr|gs|gth|kn|sf|sh|sl|sp|st|str|th|tl|tm|tr|ts|tt)|p(?:[cdhlmprst]|gr|hs|pl|pr|str|ts)|r(?:[bcdfghklmnprstvw]|ch|dc|dl|dpr|ds|dw|kd|kfl|kl|ks|lp|ms|ns|ph|pr|sc|sh|st|tc|th|tm|tpr|ts|wr)|s(?:[chklmnprstw]|ch|cr|hb|pl|sf|sl|sw|tgr|tl|tn|tr|ts)|t(?:[bcfhlprstw]|ch|hm|hr|tl|tr)|w(?:[hlnrs]|nl|nw)|x(?:[chmpt]|cl|pl|pr|tr|ts)|[b-df-hj-np-tv-z])";
    let word = format!("(?:{SOUNDS}?(?:[aeiouy]{{1,3}}{SOUNDS})*[aeiouy]{{1,3}}{SOUNDS}?)");
    let rules = include_str!("secrets/beside-names.toml")
        .replace("ALLOWED", include_str!("secrets/no-values.toml"))
        .replace("SAID", &word)
        .replace("NEARBY", NEARBY)
        .replace("MIXED", MIXED)
        .replace("KEYWORDS", KEYWORDS)
        .replace("NAME", NAME);
    Filter::with_configs(&[&rules]).expect("the rules of this crate can be read")
}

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

/// Whether a built-in rule judged a value by the text around it.
pub(crate) fn is_guess(found: &Found) -> bool {
    found.origin != Origin::RuleFile && found.class != Class::Key
}

/// How many found values over the start of a long one leave it unread.
const MOST_OVER: usize = 16;
const LONG_VALUE: usize = 100;

/// Tells for each finding whether its value may be read once more.
///
/// Thousands of values can lie in each other, each up to the end of a long line, as
/// in `token:a&token:b&`. To read every one would take the square of its length. So
/// a long value does not count where `MOST_OVER` others go on over its start, and all
/// that count hold each byte of the text only so many times.
pub(crate) fn readable(found: &[Found]) -> Vec<bool> {
    let place = |at: usize| (found[at].start, Reverse(found[at].end));
    let mut order: Vec<usize> = (0..found.len()).collect();
    order.sort_by_key(|at| place(*at));
    let mut readable = vec![true; found.len()];
    // The ends of the long values that count and go on.
    let mut over: Vec<usize> = Vec::with_capacity(MOST_OVER);
    let mut last = None;
    for at in order {
        let Found { start, end, .. } = found[at];
        // Two rules can find one value.
        if let Some(last) = last.filter(|last| place(*last) == place(at)) {
            readable[at] = readable[last];
            continue;
        }
        last = Some(at);
        if end - start > LONG_VALUE {
            over.retain(|end| *end > start);
            readable[at] = over.len() < MOST_OVER;
            if readable[at] {
                over.push(end);
            }
        }
    }
    readable
}

/// Where a secret value is.
#[derive(Clone, Debug, PartialEq)]
pub struct Secret {
    /// Empty for the message of a commit or a tag.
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
const NEW_BYTES: usize = 100 << 20;

/// The rules to search with.
pub struct Scanner {
    /// A repository with more new text than this is not looked through.
    pub most_new_bytes: usize,
    filter: Filter,
    // The files that the user's configuration itself leaves out.
    left_out: Option<Filter>,
    beside_names: OnceLock<Filter>,
    // The built-in rules, when the user's configuration goes without them.
    // Output is masked by them all the same.
    for_output: Option<Filter>,
    // The rule files, each with its name.
    added: Vec<(String, Filter)>,
    /// The text of every file that the rules come from.
    pub(crate) sources: Vec<String>,
}

impl Default for Scanner {
    /// The built-in rules alone.
    fn default() -> Self {
        Scanner {
            most_new_bytes: NEW_BYTES,
            filter: Filter::builtin(),
            left_out: None,
            beside_names: OnceLock::new(),
            for_output: None,
            added: Vec::new(),
            sources: Vec::new(),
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
        let filter = |texts: &[&str]| {
            Filter::with_configs(texts).map_err(|error| {
                let file = file.display();
                Error(format!(
                    "the gitleaks config {file} cannot be used: {error}"
                ))
            })
        };
        Ok(Scanner {
            most_new_bytes: NEW_BYTES,
            filter: filter(&texts)?,
            left_out: Some(filter(&[&layers.left_out])?),
            beside_names: OnceLock::new(),
            for_output: (!layers.has_default_rules).then(Filter::builtin),
            added: Vec::new(),
            sources: layers.texts,
        })
    }

    /// Adds the rules of a rule file with the content `text`, or tells every line
    /// of it that is wrong.
    pub fn add_rules(&mut self, file: String, text: &str) -> Result<(), String> {
        let filter = added_filter(text)?;
        self.sources.push(format!("{file}\n{text}"));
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
    pub(crate) fn find_in_input(
        &self,
        text: &[u8],
        path: Option<&str>,
    ) -> Result<Vec<Found>, Error> {
        let (found, added) = self.search_input(text, path)?;
        if found.is_empty() {
            added?;
        }
        Ok(found)
    }

    /// The same, but an error also if only the added rules did not finish.
    pub(crate) fn find_all_in_input(
        &self,
        text: &[u8],
        path: Option<&str>,
    ) -> Result<Vec<Found>, Error> {
        let (found, added) = self.search_input(text, path)?;
        added.map(|()| found)
    }

    // What the added rules did comes apart.
    fn search_input(
        &self,
        text: &[u8],
        path: Option<&str>,
    ) -> Result<(Vec<Found>, Result<(), Error>), Error> {
        let options = FindOptions::default();
        let mut found = find(&self.filter, text, &options)?;
        let added = self.find_added(text, &options, &mut found);
        let mut checksums = path.and_then(|path| Checksums::of(path, text));
        let mut is_checksum =
            |item: &Found| (checksums.as_mut()).is_some_and(|sums| sums.hold(item.start, item.end));
        found.retain(|item| blocks(item) && !is_checksum(item));
        found.sort_by_key(|item| item.start);
        Ok((found, added))
    }

    /// Finds the secrets of every class in what the user wrote.
    pub(crate) fn find_in_prompt(&self, text: &[u8]) -> Result<Vec<Found>, Error> {
        let options = FindOptions::default();
        let mut found = find(&self.filter, text, &options)?;
        if found.is_empty() {
            found = find(self.beside_names.get_or_init(beside_names), text, &options)?;
        }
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
    pub(crate) fn find_in_output(
        &self,
        text: &[u8],
        known: &[String],
    ) -> Result<Vec<Found>, Error> {
        let known: Vec<&str> = known.iter().map(String::as_str).collect();
        let options = FindOptions {
            literals: &known,
            ..FindOptions::default()
        };
        let mut found = self.find_built_in(text, &options)?;
        self.find_added(text, &FindOptions::default(), &mut found)?;
        Ok(found)
    }

    /// The same without the rules of the rule files.
    fn find_built_in(&self, text: &[u8], options: &FindOptions<'_>) -> Result<Vec<Found>, Error> {
        let mut found = find(&self.filter, text, options)?;
        if let Some(filter) = &self.for_output {
            found.extend(find(filter, text, &FindOptions::default())?);
        }
        let beside_names = self.beside_names.get_or_init(beside_names);
        found.extend(find(beside_names, text, &FindOptions::default())?);
        Ok(found)
    }

    /// Finds the secrets that block a commit in the content of a repository,
    /// but for those on a line with an allow comment and those in `ignored`.
    /// `lines` has the number of each line in the file, if the text is only a
    /// part of it.
    ///
    /// The rules of the rule files take their time from `for_added`. Whether they
    /// finished comes apart, because the findings count also if they did not.
    pub(crate) fn find_in_repository(
        &self,
        text: &[u8],
        path: Option<&str>,
        lines: &[usize],
        ignored: &IgnoreList,
        for_added: &mut Duration,
    ) -> Result<(Vec<Found>, Result<(), Error>), Error> {
        // The rules leave the lockfiles out by their path, for the checksums.
        let given = path.filter(|path| Kind::of(path).is_none());
        let mut options = FindOptions {
            path: given,
            honor_allow_comments: true,
            ..FindOptions::default()
        };
        // A file is judged by what is in it, and only the user leaves one out.
        if let Some(path) = given {
            if self.excludes_path(path)? && !self.is_left_out_by_user(path)? {
                options.path = None;
            }
        }
        let mut found = find(&self.filter, text, &options)?;
        let start = Instant::now();
        let options = FindOptions {
            path: given,
            time_limit: *for_added,
            ..options
        };
        let added = self.find_added(text, &options, &mut found);
        *for_added = for_added.saturating_sub(start.elapsed());
        for item in &mut found {
            item.line = lines.get(item.line - 1).copied().unwrap_or(item.line);
        }
        let mut checksums = path.and_then(|path| Checksums::of(path, text));
        let mut is_checksum =
            |item: &Found| (checksums.as_mut()).is_some_and(|sums| sums.hold(item.start, item.end));
        found.retain(|item| {
            blocks(item) && !is_checksum(item) && !ignored.covers(path.unwrap_or_default(), item)
        });
        Ok((found, added))
    }

    /// Whether the rules leave a file out by its path. For a lockfile whose checksums
    /// are known, only the user can say so.
    pub(crate) fn excludes_path(&self, path: &str) -> Result<bool, Error> {
        match Kind::of(path) {
            Some(_) => self.is_left_out_by_user(path),
            None => excludes(&self.filter, path),
        }
    }

    fn is_left_out_by_user(&self, path: &str) -> Result<bool, Error> {
        let own = self.left_out.as_ref().map(|own| excludes(own, path));
        own.unwrap_or(Ok(false))
    }
}

fn excludes(filter: &Filter, path: &str) -> Result<bool, Error> {
    let excludes = filter.excludes_path(path);
    excludes.map_err(|error| Error(format!("{path}: {error}")))
}

fn added_filter(text: &str) -> Result<Filter, String> {
    Filter::from_rule_file(text).map_err(|error| {
        let issues = error.issues().iter();
        let issues: Vec<String> = issues
            .map(|issue| format!("line {}: {}", issue.line, issue.message))
            .collect();
        issues.join("; ")
    })
}

/// A rule of a rule file, for the one who wrote it.
pub struct Explained {
    pub id: String,
    pub does: &'static str,
    /// Whether it takes too long to run in a hook.
    pub is_slow: bool,
}

/// Tells what each rule of a rule file does, or every line of it that is wrong.
pub fn explain_rules(text: &str) -> Result<Vec<Explained>, String> {
    /// An ordinary rule needs a thirtieth of it for the sample.
    const SLOW: Duration = Duration::from_millis(5);
    let filter = added_filter(text)?;
    // Many places where a match could begin, in the length of a long output.
    let letters = ('a'..='z').chain('A'..='Z').chain('0'..='9');
    let sample = letters.collect::<String>().repeat(640);
    let times = || filter.time_rules(sample.as_bytes(), &FindOptions::default());
    let file: toml::Table = toml::from_str(text).map_err(|e| e.message().to_owned())?;
    let rules = file.get("rules").and_then(|rules| rules.as_array());
    let class = |id: &str| {
        let rule = rules?.iter().find(|rule| rule["id"].as_str() == Some(id))?;
        rule.get("class")?.as_str()
    };
    // Another program can take the time of one run.
    let explained = times()
        .into_iter()
        .zip(times())
        .map(|(item, again)| Explained {
            does: match class(&item.rule) {
                Some("personal") => "masks in output, and lets pass everywhere else",
                Some("guess") => "blocks in commands, prompts, edits and commits",
                _ => "masks in output, and blocks in commands, prompts, edits and commits",
            },
            is_slow: item.error.is_some() || item.time.min(again.time) > SLOW,
            id: item.rule.to_string(),
        });
    Ok(explained.collect())
}

fn find(filter: &Filter, text: &[u8], options: &FindOptions<'_>) -> Result<Vec<Found>, Error> {
    let search = |text| {
        let found = filter.find(text, options);
        let mut found = found.map_err(|error| Error(error.to_string()))?;
        let mut values = prose::Values::default();
        let mut beside = Vec::new();
        let mut readable = readable(&found).into_iter();
        found.retain(|item| {
            let is_readable = readable.next().expect("one for each finding");
            let says_no_value = is_readable && prose::says_no_value(text, item, &mut values);
            // The name can belong to a value further on in its line.
            beside.extend(values.take_beside().into_iter().map(|word| Found {
                start: word.start,
                end: word.end,
                ..item.clone()
            }));
            !says_no_value
        });
        found.extend(beside);
        Ok(found)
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
#[derive(Debug, Default)]
pub(crate) struct IgnoreList {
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
