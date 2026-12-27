//! Finds and masks secrets with the `secret-filter` crate.
//!
//! The hook core calls [`Scanner`] directly. The shell CLI runs the same code
//! as `agent-guard-hook secrets COMMAND`, described at [`run`].
//!
//! Each place acts on other findings:
//!
//! | Place | Findings |
//! |---|---|
//! | A prompt | all of them |
//! | Tool output, which is masked | those of [`Class::Key`] and [`Class::Assigned`] |
//! | A command, an edit and the repository | those of the rules of gitleaks, of the user, and in [`CRATE_RULES_THAT_BLOCK`] |

mod config;
mod exceptions;
mod files;
mod mask;
#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::LazyLock;

use secret_filter::{Class, Filter, FindOptions, Found, Origin, MAX_INPUT_BYTES};

use config::Layers;
use exceptions::Exceptions;

/// Why a check did not finish. It never means that nothing was found.
pub(crate) type Error = String;

/// Nothing was found.
const EXIT_CLEAN: i32 = 0;
/// At least one secret was found.
const EXIT_FOUND: i32 = 1;
/// The check did not finish.
const EXIT_UNAVAILABLE: i32 = 3;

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

/// The rules of the crate that block a command, an edit or a commit, as those of
/// gitleaks and of the user do.
///
/// Its other rules find too many made-up values in tests and documents for that.
/// These three were rules of Agent Guard before the crate had them, and they
/// blocked from the start.
const CRATE_RULES_THAT_BLOCK: [&str; 3] = [
    "generic-joined-idempotency-key",
    "generic-joined-reference-id",
    "vendor-token",
];

/// How a larger text is cut: the size of a piece, and what two pieces share.
const PIECE_BYTES: usize = MAX_INPUT_BYTES / 2;
const PIECE_OVERLAP: usize = 1 << 20;

/// Whether `named`, a rule in an ignore file or an exception, means the rule
/// that made this finding.
fn names_rule(named: &str, found: &Found) -> bool {
    named == found.rule
        || (named == "agent-guard-vendor-token-shape" && found.rule == "vendor-token")
        || (OLD_HEURISTIC_RULES.contains(&named) && found.class != Class::Key)
}

/// Whether the filter was made with the rules of the crate. The crate cannot be
/// asked for its rules, but the paths that it always skips come with them.
fn has_builtin_rules(filter: &Filter) -> bool {
    filter.excludes_path("node_modules") == Ok(true)
}

fn blocks(found: &Found) -> bool {
    found.origin != Origin::SecretFilter || CRATE_RULES_THAT_BLOCK.contains(&&*found.rule)
}

/// The scanner of the hook core. A call with a configuration of the user goes to
/// the CLI.
pub(crate) static SCANNER: LazyLock<Scanner> = LazyLock::new(Scanner::builtin);

/// The rules to search with.
pub(crate) struct Scanner {
    filter: Filter,
    /// The rules of the crate, when the user's configuration goes without them.
    /// Output is masked by them all the same.
    output_filter: Option<Filter>,
}

impl Scanner {
    /// The rules of the crate alone.
    fn builtin() -> Scanner {
        Scanner {
            filter: Filter::builtin(),
            output_filter: None,
        }
    }

    /// The rules of the gitleaks configuration `file`, which has those of the
    /// crate too if it sets `extend.useDefault`. See [`Layers::read`] for
    /// `trusted`.
    fn with_config(file: &Path, trusted: bool) -> Result<Scanner, Error> {
        let layers = Layers::read(file, trusted)?;
        let texts: Vec<&str> = layers.texts.iter().map(String::as_str).collect();
        let filter = Filter::with_configs(&texts)
            .map_err(|e| format!("the gitleaks config {} cannot be used: {e}", file.display()))?;
        if layers.has_default_rules && !has_builtin_rules(&filter) {
            return Err("the built-in rules are missing".into());
        }
        Ok(Scanner {
            filter,
            output_filter: (!layers.has_default_rules).then(Filter::builtin),
        })
    }

    /// Finds the secrets that block a command or an edit.
    ///
    /// Its author is not trusted, so an allow comment in it hides nothing.
    pub(crate) fn find_in_input(&self, text: &[u8]) -> Result<Vec<Found>, Error> {
        let mut found = find(&self.filter, text, &FindOptions::default())?;
        found.retain(blocks);
        Ok(found)
    }

    /// Finds the secrets of every class in what the user wrote.
    pub(crate) fn find_in_prompt(&self, text: &[u8]) -> Result<Vec<Found>, Error> {
        find(&self.filter, text, &FindOptions::default())
    }

    /// Finds the secrets of the classes that are masked, and every place of the
    /// `known` values.
    pub(crate) fn find_in_output(&self, text: &[u8], known: &[&str]) -> Result<Vec<Found>, Error> {
        let options = FindOptions {
            literals: known,
            ..FindOptions::default()
        };
        let mut found = find(&self.filter, text, &options)?;
        if let Some(filter) = &self.output_filter {
            found.extend(find(filter, text, &FindOptions::default())?);
        }
        found.retain(|item| item.class != Class::Guess);
        Ok(found)
    }

    /// Finds the secrets that block a commit in the repository's own content,
    /// except those on a line with an allow comment and those in `ignored`.
    pub(crate) fn find_in_repository(
        &self,
        text: &[u8],
        path: Option<&str>,
        ignored: &IgnoreList,
    ) -> Result<Vec<Found>, Error> {
        let options = FindOptions {
            path,
            honor_allow_comments: true,
            ..FindOptions::default()
        };
        let mut found = find(&self.filter, text, &options)?;
        found.retain(|item| blocks(item) && !ignored.covers(path.unwrap_or_default(), item));
        Ok(found)
    }
}

fn find(filter: &Filter, text: &[u8], options: &FindOptions) -> Result<Vec<Found>, Error> {
    let search = |text| filter.find(text, options).map_err(|e| e.to_string());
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

/// Cuts a text that is too large for one search, at line breaks if it has any.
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
///
/// Entries that name a commit are kept too, but nothing here has a commit.
#[derive(Default)]
pub(crate) struct IgnoreList {
    entries: Vec<(String, String, usize)>,
}

impl IgnoreList {
    /// Reads the ignore file of each folder that has one.
    pub(crate) fn read(folders: &[&Path]) -> Result<IgnoreList, Error> {
        let mut list = IgnoreList::default();
        for folder in folders {
            let file = folder.join(IGNORE_FILE);
            match fs::read(&file) {
                Ok(text) => list.add(&String::from_utf8_lossy(&text)),
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
                Err(e) => return Err(format!("{} cannot be read: {e}", file.display())),
            }
        }
        Ok(list)
    }

    fn add(&mut self, text: &str) {
        for line in text.lines().map(str::trim) {
            let fields: Vec<&str> = line.split(':').collect();
            if let ([path, rule, line], false) = (&fields[..], line.starts_with('#')) {
                if let Ok(line) = line.parse() {
                    self.entries
                        .push((path.replace('\\', "/"), (*rule).to_owned(), line));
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

/// One finding as `path:rule:line`, the form an ignore file takes, and what the
/// rule looks for. The value is never part of it.
pub(crate) fn describe(path: &str, found: &Found) -> String {
    let path: String = path
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    format!("{path}:{}:{}  {}", found.rule, found.line, found.name)
}

/// The options that stand before a command. The text of [`run`] explains them.
#[derive(Default)]
struct Options {
    config: Option<OsString>,
    exceptions: Option<OsString>,
    report: Option<OsString>,
    known: Option<OsString>,
    values: Option<OsString>,
}

impl Options {
    /// Reads the options and returns them with the words of the command.
    fn parse(mut args: &[OsString]) -> Result<(Options, &[OsString]), Error> {
        let mut options = Options::default();
        while let [name, rest @ ..] = args {
            let slot = match name.as_bytes() {
                b"--config" => &mut options.config,
                b"--exceptions" => &mut options.exceptions,
                b"--report" => &mut options.report,
                b"--known" => &mut options.known,
                b"--values" => &mut options.values,
                _ => break,
            };
            let [value, rest @ ..] = rest else {
                return Err(format!("{} needs a value", name.to_string_lossy()));
            };
            *slot = Some(value.clone());
            args = rest;
        }
        Ok((options, args))
    }

    fn scanner(&self, trusted: bool) -> Result<Scanner, Error> {
        match &self.config {
            Some(file) => Scanner::with_config(Path::new(file), trusted),
            None => Ok(Scanner::builtin()),
        }
    }

    fn exceptions(&self) -> Result<Exceptions, Error> {
        match &self.exceptions {
            Some(file) => Exceptions::read(Path::new(file)),
            None => Ok(Exceptions::default()),
        }
    }

    /// Tells the caller which exceptions took part, so that it can record them.
    fn write_report(&self, exceptions: &Exceptions) -> Result<(), Error> {
        match &self.report {
            Some(file) => fs::write(file, exceptions.report())
                .map_err(|e| format!("the exception report cannot be written: {e}")),
            None => Ok(()),
        }
    }
}

/// Runs `[OPTION...] COMMAND` and returns the exit status.
///
/// | Command | Input | Output |
/// |---|---|---|
/// | `find input` | a command or an edit | findings that block it |
/// | `find prompt` | what the user wrote | findings of every class |
/// | `find output` | text for the agent | findings that are masked |
/// | `find repository` | content of the work tree | findings that the repository does not ignore |
/// | `scan-path PATH` | none | findings in the files under a path |
/// | `mask json` | one JSON value | the value with secrets in its strings masked |
/// | `mask text COMMAND...` | output of the command | the same bytes with secrets masked |
/// | `rewrite [FILE]` | `{"texts": [], "kept": []}` | `{"texts": [], "places": N}` or `{"why": ""}` |
/// | `names NAME...` | none | the names that stand for a secret |
///
/// `--config FILE` adds a gitleaks configuration. `--exceptions FILE` takes the
/// user's exceptions, and `--report FILE` receives those that were used.
/// `--known FILE` lists values to mask wherever they stand, one on each line.
/// `--values FILE` receives the values that `mask json` found, as a JSON array.
///
/// `find` and `scan-path` exit with 0 and print `clean`, or exit with 1 and
/// print one line for each finding. The word tells a finished check from a
/// program that ended without checking. Every command exits with 3 and says why
/// on standard error when it could not finish.
pub(crate) fn run(args: &[OsString]) -> i32 {
    match command(args) {
        Ok((status, output)) => {
            if std::io::stdout().lock().write_all(&output).is_ok() {
                return status;
            }
            eprintln!("the result could not be written");
        }
        Err(why) => eprintln!("{why}"),
    }
    EXIT_UNAVAILABLE
}

fn command(args: &[OsString]) -> Result<(i32, Vec<u8>), Error> {
    let (options, args) = Options::parse(args)?;
    let words: Vec<&str> = args.iter().map_while(|arg| arg.to_str()).collect();
    match words[..] {
        ["find", place] => {
            let mut exceptions = options.exceptions()?;
            let scanner = options.scanner(place == "repository")?;
            let text = read_input()?;
            let mut found = match place {
                "input" => scanner.find_in_input(&text)?,
                "prompt" => scanner.find_in_prompt(&text)?,
                "output" => scanner.find_in_output(&text, &[])?,
                "repository" => scanner.find_in_repository(
                    &text,
                    None,
                    &IgnoreList::read(&[Path::new(".")])?,
                )?,
                _ => return Err(format!("unknown place {place}")),
            };
            exceptions.apply(&text, &mut found);
            options.write_report(&exceptions)?;
            Ok(verdict(
                found.iter().map(|item| describe("", item)).collect(),
            ))
        }
        ["scan-path", ..] => {
            let [path] = &args[1..] else {
                return Err("scan-path takes one path".into());
            };
            let config = options.config.as_deref().map(Path::new);
            files::scan(&options.scanner(true)?, Path::new(path), config).map(verdict)
        }
        ["mask", form, ..] => {
            let mut exceptions = options.exceptions()?;
            let mut known = match &options.known {
                Some(file) => fs::read_to_string(file)
                    .map_err(|e| format!("the known values cannot be read: {e}"))?
                    .lines()
                    .filter(|line| !line.is_empty())
                    .map(str::to_owned)
                    .collect(),
                None => Vec::new(),
            };
            let scanner = options.scanner(false)?;
            let output = match form {
                "json" => {
                    let masked = mask::json(&scanner, &read_input()?, &known, &mut exceptions)?;
                    if let Some(file) = &options.values {
                        fs::write(file, serde_json::Value::from(masked.values).to_string())
                            .map_err(|e| format!("the found values cannot be written: {e}"))?;
                    }
                    masked.json
                }
                "text" => {
                    known.extend(mask::printed_values(&args[2..])?);
                    mask::text(&scanner, &read_input()?, &known)?
                }
                _ => return Err(format!("unknown form {form}")),
            };
            options.write_report(&exceptions)?;
            Ok((EXIT_CLEAN, output))
        }
        ["rewrite", ..] => {
            let file = args.get(1).map(Path::new);
            let output = mask::rewrite(&options.scanner(false)?, &read_input()?, file)?;
            Ok((EXIT_CLEAN, output))
        }
        ["names", ..] => {
            let mut output = Vec::new();
            for name in &args[1..] {
                if crate::bash::env_write::env_name_is_secretish(name.as_bytes()) {
                    output.extend_from_slice(name.as_bytes());
                    output.push(b'\n');
                }
            }
            Ok((EXIT_CLEAN, output))
        }
        _ => Err("unknown secrets command".into()),
    }
}

fn verdict(findings: Vec<String>) -> (i32, Vec<u8>) {
    if findings.is_empty() {
        (EXIT_CLEAN, b"clean\n".to_vec())
    } else {
        (EXIT_FOUND, (findings.join("\n") + "\n").into_bytes())
    }
}

fn read_input() -> Result<Vec<u8>, Error> {
    let mut text = Vec::new();
    std::io::stdin()
        .lock()
        .read_to_end(&mut text)
        .map_err(|e| format!("the input cannot be read: {e}"))?;
    Ok(text)
}
