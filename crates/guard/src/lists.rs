//! The names of protected files, and which `.env` names are no such file.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use cmdfacts::glob::{bracket, fits};
use cmdfacts::text::basename;
use regex::bytes::{NoExpand, Regex};

use crate::matcher::Matcher;
use crate::names::Mode;
use crate::repository;

const PROTECTED_FILES: &str = include_str!("protected-names.txt");

/// The entries an exempt name is no match for.
const RELAXED: [&str; 9] = [
    ".env*",
    "*.env",
    "*.env.*",
    "*.envrc",
    "*.envrc.*",
    "env.*",
    "envrc.*",
    ".flaskenv.*",
    ".dev.vars.*",
];

/// More links than this lead nowhere, as for the system.
const MOST_LINKS: usize = 40;

/// The files that no command may open.
#[derive(Debug)]
pub struct Lists {
    protected: Vec<Entry>,
    /// Whether a file may be read while the last commit holds it as it is.
    pub allows_committed: bool,
    /// Whether `.ENV` is `.env`, as it is on most disks of a Mac.
    pub in_any_case: bool,
    /// Whether a command may not read a protected file by a glob or a `find`
    /// that names none, as in `cat *`.
    pub also_unnamed: bool,
}

/// A name, or the end of a path. `*` stands for any text and `?` for one
/// character.
#[derive(Debug)]
struct Entry {
    name: String,
    /// Patterns for a path with a `/` put before it: the entry at its end, and
    /// above something.
    itself: String,
    above: String,
    /// The added rule it comes from, for the message.
    rule: Option<String>,
}

impl Default for Lists {
    fn default() -> Self {
        Lists::new(PROTECTED_FILES)
    }
}

impl Lists {
    /// Reads a list of shell patterns, one a line. A bracket stands for any one
    /// character here.
    pub fn new(protected: &str) -> Self {
        let lines = protected
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'));
        let entry = |line| {
            let name = without_brackets(line);
            Entry {
                itself: format!("*/{name}"),
                above: format!("*/{name}/*"),
                name,
                rule: None,
            }
        };
        Lists {
            protected: lines.map(entry).collect(),
            allows_committed: true,
            in_any_case: true,
            also_unnamed: true,
        }
    }

    /// Whether it protects nothing.
    pub fn is_empty(&self) -> bool {
        self.protected.is_empty()
    }

    /// Also protects the files of another list, which an added rule names.
    pub(crate) fn add(&mut self, files: Lists, rule: &str) {
        let of_rule = |entry| Entry {
            rule: Some(rule.to_owned()),
            ..entry
        };
        self.protected
            .extend(files.protected.into_iter().map(of_rule));
    }

    /// The added rule that an entry comes from.
    pub(crate) fn rule_of(&self, name: &str) -> Option<&str> {
        let entry = self.protected.iter().find(|entry| entry.name == name);
        entry?.rule.as_deref()
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.protected.iter().map(|entry| entry.name.as_str())
    }

    /// Whether a path is a protected file or lies below a protected folder.
    pub(crate) fn protects(&self, path: &[u8]) -> bool {
        let rooted = [b"/", path].concat();
        let exempt = is_exempt(&rooted);
        let rooted = self.folded(&rooted);
        self.protected.iter().any(|entry| {
            self.fits(&entry.above, &rooted)
                || self.fits(&entry.itself, &rooted)
                    && !(exempt && RELAXED.contains(&entry.name.as_str()))
        })
    }

    // A text as the names of the list are compared with it.
    fn folded<'t>(&self, text: &'t [u8]) -> Cow<'t, [u8]> {
        match self.in_any_case && text.iter().any(u8::is_ascii_uppercase) {
            true => text.to_ascii_lowercase().into(),
            false => text.into(),
        }
    }

    // `text` is folded.
    fn fits(&self, pattern: &str, text: &[u8]) -> bool {
        fits(&self.folded(pattern.as_bytes()), text)
    }

    /// Finds the names, in any case, that a protected path can end with.
    pub(crate) fn last_names(&self) -> Matcher {
        let last = |entry: &str| Mode::Path.pattern(entry.rsplit('/').next().unwrap_or(entry));
        let patterns = self.names().map(|entry| format!("^{}$", last(entry)));
        let matcher = Matcher::new(patterns).expect("an entry makes a pattern");
        matcher.in_any_case()
    }

    /// Whether an entry with a folder in it, such as `.aws/config`, names a path.
    pub(crate) fn names_folder(&self, path: &[u8]) -> bool {
        let rooted = [b"/", path].concat();
        let rooted = self.folded(&rooted);
        let mut entries = self.protected.iter().filter(|e| e.name.contains('/'));
        entries.any(|entry| {
            let patterns = [&entry.above, &entry.itself];
            patterns.iter().any(|p| self.fits(p, &rooted))
        })
    }

    /// Whether a name is only the ending of protected ones: `.p8`, and not `.env`.
    pub(crate) fn is_only_ending(&self, name: &[u8]) -> bool {
        let name = self.folded(name);
        let mut fitting = self
            .names()
            .filter(|entry| self.fits(entry, &name))
            .peekable();
        let is_ending = |entry: &str| entry.strip_prefix('*').map(str::as_bytes) == Some(&*name);
        fitting.peek().is_some() && fitting.all(is_ending)
    }

    /// Whether a file of this name is protected in some folder only.
    pub(crate) fn needs_folder(&self, path: &[u8]) -> bool {
        let name = self.folded(basename(path));
        let mut entries = self.names().filter_map(|entry| entry.rsplit_once('/'));
        entries.any(|(_, last)| self.fits(last, &name))
    }

    /// Whether the last commit holds a file as it is now, so that a protected
    /// name hides nothing. An entry with a folder in it stays protected, and so
    /// does a name with a link or a `..` in it.
    pub(crate) fn is_committed(&self, path: &[u8], folder: &Path, programs: &[u8]) -> bool {
        let Ok(folder) = folder.canonicalize() else {
            return false;
        };
        let file = folder.join(OsStr::from_bytes(path));
        self.allows_committed
            && !self.names_folder(path)
            && !self.names_folder(file.as_os_str().as_bytes())
            && file.canonicalize().is_ok_and(|real| real == file)
            && file.is_file()
            && repository::states(programs, &folder, &[&file])
                .is_some_and(|states| states[0].is_committed)
    }

    /// What `protects` finds in a path with a `/` put before it: in one whose
    /// name is exempt, or in one whose name is not.
    pub(crate) fn matcher(&self, exempt: bool) -> Matcher {
        let pattern = |entry: &Entry| {
            let relaxed = exempt && RELAXED.contains(&entry.name.as_str());
            let end = if relaxed { "/" } else { "(/|$)" };
            format!("/{}{end}", Mode::Path.pattern(&entry.name))
        };
        let matcher = Matcher::new(self.protected.iter().map(pattern));
        let matcher = matcher.expect("an entry makes a pattern");
        match self.in_any_case {
            true => matcher.in_any_case(),
            false => matcher,
        }
    }

    /// Whether neither an exempt name nor the file it leads to is protected.
    pub(crate) fn is_safe(&self, path: &[u8], cwd: &Path) -> bool {
        !self.protects(path)
            && real_path(cwd.join(OsStr::from_bytes(path)))
                .is_none_or(|real| !self.protects(real.as_os_str().as_bytes()))
    }
}

/// The regular expressions of the user that block a command.
#[derive(Default)]
pub struct Patterns {
    /// Each with the number of its line.
    lines: Vec<(usize, Regex)>,
}

impl Patterns {
    /// Reads one expression a line, or tells the number of a line that is none.
    pub fn read(text: &str) -> Result<Self, usize> {
        let mut lines = Vec::new();
        for (at, line) in text.lines().enumerate() {
            let start = line.trim_start();
            if !start.is_empty() && !start.starts_with('#') {
                lines.push((at + 1, Regex::new(line).map_err(|_| at + 1)?));
            }
        }
        Ok(Patterns { lines })
    }

    /// The first line whose expression is in a line of `text`.
    pub(crate) fn line_in(&self, text: &[u8]) -> Option<usize> {
        let held = |pattern: &Regex| {
            text.split(|b| *b == b'\n')
                .any(|line| pattern.is_match(line))
        };
        let mut lines = self.lines.iter();
        lines.find(|(_, p)| held(p)).map(|(number, _)| *number)
    }

    /// Whether an expression matches all of a text.
    pub(crate) fn match_whole(&self, text: &[u8]) -> bool {
        let is_whole = |pattern: &Regex| pattern.find(text).is_some_and(|m| m.len() == text.len());
        self.lines.iter().any(|(_, pattern)| is_whole(pattern))
    }

    /// Puts `mark` in the place of every match.
    pub(crate) fn replace(&self, text: &str, mark: &str) -> String {
        let mut out = text.as_bytes().to_vec();
        for (_, pattern) in &self.lines {
            out = pattern
                .replace_all(&out, NoExpand(mark.as_bytes()))
                .into_owned();
        }
        // An expression can match a part of a character.
        String::from_utf8_lossy(&out).into_owned()
    }
}

// The entry as it is written in a shell `case`, with `?` for each bracket.
fn without_brackets(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(first) = rest.chars().next() {
        let len = match bracket(rest.as_bytes()) {
            Some(len) => {
                out.push('?');
                len
            }
            None => {
                out.push(first);
                first.len_utf8()
            }
        };
        rest = &rest[len..];
    }
    out
}

// Where a path leads, also when its last link points to a file that is not
// there yet. None for a path without a file or link.
fn real_path(mut path: PathBuf) -> Option<PathBuf> {
    for _ in 0..MOST_LINKS {
        if let Ok(real) = fs::canonicalize(&path) {
            return Some(real);
        }
        let target = fs::read_link(&path).ok()?;
        path = path.parent()?.join(target);
        if !path.exists() && !path.is_symlink() {
            return Some(path);
        }
    }
    None
}

/// Whether a name is a template of an environment file, or code such as
/// `env.d.ts`.
pub(crate) fn is_exempt(path: &[u8]) -> bool {
    let name = basename(path);
    is_template(name) || is_source_module(name)
}

fn is_template(name: &[u8]) -> bool {
    let bare = name.strip_prefix(b".").unwrap_or(name);
    let starts = ["example", "sample", "template"];
    if starts.iter().any(|marker| {
        let rest = bare.strip_prefix(marker.as_bytes());
        matches!(rest, Some(b".env" | b".envrc"))
    }) {
        return true;
    }
    let ends = ["example", "sample", "template", "dist", "tpl", "tmpl"];
    let marked = ends
        .iter()
        .find_map(|marker| name.strip_suffix(marker.as_bytes()));
    let Some([stem @ .., b'.' | b'_' | b'-']) = marked else {
        return false;
    };
    let stems = [
        "",
        ".env",
        ".env.*",
        "env",
        "env.*",
        ".envrc",
        ".envrc.*",
        "envrc",
        "envrc.*",
        "*.env",
        "*.envrc",
        ".flaskenv",
        ".flaskenv.*",
        ".dev.vars",
        ".dev.vars.*",
    ];
    stems.iter().any(|known| fits(known.as_bytes(), stem))
}

fn is_source_module(name: &[u8]) -> bool {
    let code = [
        "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "rb", "go", "rs", "java", "kt", "kts",
        "swift",
    ];
    let last_dot = |name: &[u8]| name.iter().rposition(|b| *b == b'.');
    let Some(dot) = last_dot(name) else {
        return false;
    };
    let (stem, extension) = (&name[..dot], &name[dot + 1..]);
    let is_env = |stem: &[u8]| {
        matches!(stem, b"env" | b"envrc")
            || stem.len() > 4 && stem.ends_with(b".env")
            || stem.len() > 6 && stem.ends_with(b".envrc")
    };
    let shorter = &stem[..last_dot(stem).unwrap_or(stem.len())];
    code.iter().any(|c| c.as_bytes() == extension) && (is_env(stem) || is_env(shorter))
}

/// A path as it is written, with the home folder in place of `~`.
pub(crate) fn normalize(path: &[u8], home: &[u8]) -> Vec<u8> {
    let path = path.strip_prefix(b"file://").unwrap_or(path);
    let home = if home.is_empty() { &b"/"[..] } else { home };
    let mut out = match path.strip_prefix(b"~") {
        Some([]) => home.to_vec(),
        Some([b'/', rest @ ..]) => [home, b"/", rest].concat(),
        _ => path.to_vec(),
    };
    while out.starts_with(b"./") {
        out.drain(..2);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Folder;

    #[test]
    fn a_path_is_protected_by_its_name_or_by_a_folder_above_it() {
        let lists = Lists::default();
        let mut matchers = [false, true].map(|exempt| lists.matcher(exempt));
        for (path, protected) in [
            (".env", true),
            ("a/.env.local", true),
            ("/h/a/prod.env", true),
            (".env.example", false),
            ("a/.env.local.tpl", false),
            ("example.env", false),
            ("src/env.d.ts", false),
            ("env.py", false),
            ("env.txt", true),
            (".env.example/x", true),
            (".env/x", true),
            ("a/id_rsa", true),
            ("id_rsa.pub", false),
            ("a/.ssh/id_x", true),
            ("x/.aws/config", true),
            ("aws/config", false),
            ("a.pem.txt", false),
            ("/proc/1/environ", true),
            ("notes.md", false),
        ] {
            assert_eq!(lists.protects(path.as_bytes()), protected, "{path}");
            // The same wherever the path is split.
            let rooted = [b"/", path.as_bytes()].concat();
            let matcher = &mut matchers[usize::from(is_exempt(path.as_bytes()))];
            for at in 0..=rooted.len() {
                let place = matcher.after(&matcher.start(), &rooted[..at]);
                let held = matcher.matches_after(&place, &rooted[at..]);
                assert_eq!(held, protected, "{path} at {at}");
            }
        }
    }

    #[test]
    fn a_list_of_the_user_holds_shell_patterns() {
        let lists = Lists::new("# names\n\nvault-?.txt\nbox[0-9].db\n비밀*\n");
        for (path, protected) in [
            ("vault-1.txt", true),
            ("vault-é.txt", true),
            ("vault- .txt", true),
            ("vault-/.txt", false),
            ("vault-12.txt", false),
            ("a/box7.db", true),
            ("box.db", false),
            ("비밀.txt", true),
            (".env", false),
        ] {
            assert_eq!(lists.protects(path.as_bytes()), protected, "{path}");
        }
        // `box[0-9].db` is no pattern for the matcher.
        let mut matcher = lists.matcher(false);
        for (path, protected) in [("/vault- .txt", true), ("/vault-/.txt", false)] {
            let start = matcher.start();
            assert_eq!(matcher.matches_after(&start, path.as_bytes()), protected);
        }
    }

    #[test]
    fn a_pattern_of_the_user_is_told_by_its_line() {
        let patterns = Patterns::read("# mine\n\n^drop[[:space:]]+table$\nx\\.y\n").unwrap();
        for (text, line) in [
            ("a\ndrop  table\nb", Some(3)),
            ("drop table x", None),
            ("x.y", Some(4)),
            ("xzy", None),
        ] {
            assert_eq!(patterns.line_in(text.as_bytes()), line, "{text}");
        }
        assert_eq!(Patterns::read("a\n(b\n").err(), Some(2));
    }

    #[test]
    fn a_template_that_links_to_a_protected_file_is_not_safe() {
        let folder = Folder::new("links");
        for name in [".env", "plain", ".env.tpl"] {
            folder.write(name);
        }
        folder.link(".env", ".env.example");
        folder.link("plain", ".env.sample");
        folder.link("tls.key", ".env.dist");
        folder.link(".env.dist", ".env.template");
        let lists = Lists::default();
        for (name, safe) in [
            (".env.example", false),
            (".env.sample", true),
            (".env.tpl", true),
            // No file has this name yet.
            (".env.dist", false),
            (".env.template", false),
            (".env.tmpl", true),
        ] {
            assert_eq!(
                lists.is_safe(name.as_bytes(), folder.path()),
                safe,
                "{name}"
            );
        }
    }
}
