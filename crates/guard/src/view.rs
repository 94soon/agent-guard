//! Shows a settings file without its values: the keys, the comments and the
//! structure stay.
//!
//! The name of the file alone tells its format. Each format is read by a part of
//! its grammar in which every value ends on its own line. A file that uses more
//! than that has no view.

mod formats;

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use cmdfacts::text::basename;

use crate::lists::{Lists, Patterns};
use crate::mask::{KnownValues, MASK, is_distinct};
use crate::secrets::Scanner;

const MOST_FILE_BYTES: u64 = 64 * 1024;
/// The hosts move a longer answer of a hook to a file or cut it.
const MOST_VIEW_BYTES: usize = 6144;
/// No key has this name, so a pattern that matches it matches nearly any key.
const NO_KEY: &[u8] = b"AGENT_GUARD_PROBE_KEY_7F3A";

/// A settings file, line by line.
#[derive(Debug)]
pub struct View {
    lines: Vec<Line>,
}

#[derive(Debug, Default)]
struct Line {
    /// The whole line, or what stands before its value.
    before: String,
    value: Option<Value>,
    after: String,
    is_comment: bool,
}

#[derive(Debug)]
struct Value {
    /// As it is written.
    text: String,
    /// The keys that lead to it, joined by `.`.
    path: String,
    /// Another value could have the same path, because a key has a `.` in it or
    /// looks like the number of an item.
    is_ambiguous: bool,
    is_json: bool,
}

/// What the user says about views.
#[derive(Default)]
pub struct ViewRules {
    /// What no view may show, with the name of the file it is from.
    hidden: Vec<(String, Patterns)>,
    /// The paths of the values that it shows.
    shown: Patterns,
}

impl ViewRules {
    /// Adds the patterns of a file, one a line, for text that no view shows.
    pub fn hide(&mut self, file: &str, text: &str) -> Result<(), String> {
        self.hidden.push((file.to_owned(), patterns(file, text)?));
        Ok(())
    }

    /// Takes the patterns for the paths of the values to show. One has to match
    /// a whole path.
    pub fn show(&mut self, file: &str, text: &str) -> Result<(), String> {
        let patterns = patterns(file, text)?;
        if let Some(line) = patterns.line_in(NO_KEY) {
            return Err(format!("{file} line {line}: it matches nearly any key"));
        }
        self.shown = patterns;
        Ok(())
    }

    fn hides(&self, text: &str) -> Option<(&str, usize)> {
        self.hidden.iter().find_map(|(file, patterns)| {
            let line = patterns.line_in(text.as_bytes())?;
            Some((file.as_str(), line))
        })
    }
}

fn patterns(file: &str, text: &str) -> Result<Patterns, String> {
    let patterns = Patterns::read(text)
        .map_err(|line| format!("{file} line {line}: it is no regular expression"))?;
    match patterns.line_in(b"") {
        Some(line) => Err(format!("{file} line {line}: it matches an empty text")),
        None => Ok(patterns),
    }
}

impl View {
    /// Reads a file, or tells why it has no view.
    pub fn read(file: &Path) -> Result<Self, String> {
        // A link can have the name of another format.
        let real = file.canonicalize().map_err(|e| e.to_string())?;
        let format = Format::of(&real).ok_or("its name tells no format that has a view")?;
        // Opening a pipe would wait.
        if !real.is_file() {
            return Err("it is not a file".to_owned());
        }
        let mut text = String::new();
        let open = File::open(&real).map_err(|e| e.to_string())?;
        let read = open.take(MOST_FILE_BYTES + 1).read_to_string(&mut text);
        read.map_err(|e| e.to_string())?;
        if text.len() as u64 > MOST_FILE_BYTES {
            return Err("it is larger than 64 KiB".to_owned());
        }
        let lines = format.lines(&text);
        let lines = lines.ok_or("it uses more of its format than a view can read")?;
        Ok(View { lines })
    }

    /// The file with a mark in the place of every value.
    pub fn masked(&self) -> String {
        let lines = self.lines.iter();
        lines.map(|line| line.with(line.mark()) + "\n").collect()
    }

    /// The path of each value.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        let values = self.lines.iter().filter_map(|line| line.value.as_ref());
        values.map(|value| value.path.as_str())
    }

    /// The view for an agent: without any other secret, and with the values that
    /// the user wants to show.
    pub fn for_agent(&self, rules: &ViewRules, scanner: &Scanner) -> Result<String, String> {
        let mut out = String::new();
        for line in &self.lines {
            if let Some(value) = line.shown_by(rules) {
                out += &line.with(value);
            } else if line.is_comment {
                let mut text = line.before.clone();
                for (_, patterns) in &rules.hidden {
                    text = patterns.replace(&text, MASK);
                }
                out += &text;
            } else {
                let mut parts = [&line.before, &line.after].into_iter();
                if let Some((file, number)) = parts.find_map(|part| rules.hides(part)) {
                    return Err(format!(
                        "line {number} of {file} matches a key, which a view shows"
                    ));
                }
                out += &line.with(line.mark());
            }
            out.push('\n');
        }
        let masked = scanner.mask_text(out.as_bytes(), &KnownValues::default());
        if let Some((masked, _)) = masked.map_err(|e| e.to_string())? {
            out = String::from_utf8(masked).map_err(|e| e.to_string())?;
        }
        match out.len() <= MOST_VIEW_BYTES {
            true => Ok(out),
            false => Err("it is too large to show here".to_owned()),
        }
    }
}

impl Line {
    fn with(&self, value: &str) -> String {
        [&self.before, value, &self.after].concat()
    }

    fn mark(&self) -> &'static str {
        match &self.value {
            None => "",
            Some(value) if value.is_json => "\"[REDACTED]\"",
            Some(_) => MASK,
        }
    }

    fn shown_by(&self, rules: &ViewRules) -> Option<&str> {
        let value = self.value.as_ref()?;
        let shown = !value.is_ambiguous
            && rules.shown.match_whole(value.path.as_bytes())
            && rules.hides(&self.with(&value.text)).is_none();
        shown.then_some(&value.text)
    }
}

/// The file that a command shows and does nothing else with, as in `cat PATH`.
pub(crate) fn shown_by_command(command: &str) -> Option<&str> {
    let blanks = [' ', '\t'];
    let rest = command.trim_matches(blanks).strip_prefix("cat")?;
    let mut path = rest.trim_start_matches(blanks);
    if path.len() == rest.len() {
        return None;
    }
    match path.strip_prefix("--").filter(|p| p.starts_with(blanks)) {
        Some(after) => path = after.trim_start_matches(blanks),
        None if path.starts_with('-') => return None,
        None => {}
    }
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "._/~+@-".contains(c);
    let is_home = path.strip_prefix('~').is_none_or(|p| p.starts_with('/'));
    (is_home && !matches!(path, "" | "-") && path.chars().all(is_plain)).then_some(path)
}

/// The values in the files of variables in a folder that are secret wherever
/// they stand. Words, numbers and short values are not, because an output has
/// them for other reasons too.
pub(crate) fn known_values(folder: &Path, lists: &Lists) -> Vec<String> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    let files = entries.map(|entry| entry.path()).filter(|file| {
        let name = file.file_name().unwrap_or_default().as_encoded_bytes();
        Format::of(file) == Some(Format::Dotenv) && lists.protects(name) && !file.is_symlink()
    });
    let lines = files
        .filter_map(|file| View::read(&file).ok())
        .flat_map(|view| view.lines);
    let values = lines.filter_map(|line| {
        let value = formats::dotenv_value(&line.value?.text)?.to_owned();
        let is_secret = is_distinct(value.as_bytes()) && value.parse::<f64>().is_err();
        is_secret.then_some(value)
    });
    values.collect()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Format {
    Json,
    Yaml,
    Ini,
    /// Only here a key may have a `:`.
    Npmrc,
    Dotenv,
}

impl Format {
    /// The first one that fits, so `.env.json` is JSON.
    fn of(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        let folder = path
            .parent()
            .map(|p| basename(p.as_os_str().as_encoded_bytes()));
        let ends = |ends: &[&str]| ends.iter().any(|end| name.ends_with(end));
        let is_dotenv = |stem: &str| {
            let rest = name.strip_prefix(stem);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        };
        Some(match name {
            _ if ends(&[".json"]) => Format::Json,
            _ if ends(&[".yaml", ".yml"]) => Format::Yaml,
            ".npmrc" => Format::Npmrc,
            ".pypirc" => Format::Ini,
            _ if ends(&[".ini", ".cfg", ".cnf", ".conf"]) => Format::Ini,
            "credentials" | "config" => (folder == Some(b".aws")).then_some(Format::Ini)?,
            // A program of the shell, which has values that no line shows.
            _ if ends(&[".envrc"]) => return None,
            _ if ends(&[".env"]) => Format::Dotenv,
            _ if [".env", ".flaskenv", ".dev.vars"]
                .into_iter()
                .any(is_dotenv) =>
            {
                Format::Dotenv
            }
            _ => return None,
        })
    }

    fn lines(self, text: &str) -> Option<Vec<Line>> {
        if self == Format::Json {
            return formats::json(text);
        }
        // Some readers end a line at these too, and what follows could then be a
        // value that this one takes for a comment.
        let ends_line =
            |c: char| c.is_control() && c != '\t' || matches!(c, '\u{2028}' | '\u{2029}');
        let lines = text.lines();
        if lines.clone().any(|line| line.contains(ends_line)) {
            return None;
        }
        match self {
            Format::Yaml => formats::yaml(lines),
            Format::Dotenv => lines.map(formats::dotenv).collect(),
            _ => formats::ini(lines, self == Format::Npmrc),
        }
    }
}

#[cfg(test)]
mod tests;
