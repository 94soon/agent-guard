//! Finds the names of protected files in text: as they are written, and as a
//! shell would make them of a glob.

use cmdfacts::Word;
use cmdfacts::braces;
use cmdfacts::glob::bracket;
use cmdfacts::text::{find, holds};

use crate::lists::Lists;
use crate::matcher::Matcher;
use crate::rules::code_text::Language;

/// The names of the folder with the user's own settings, and of the one with what
/// the checks of changed files remember, in lower case.
const SETTINGS: [&[u8]; 4] = [
    b"agent-guard/checked-files",
    b"agent-guard/policies",
    b"agent-guard/settings",
    b".config/agent-guard",
];

/// How an entry of the list is looked for.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    /// In a path of its own.
    Path,
    /// In a command, as it is written.
    Literal,
    /// In a command, also as a glob, or in parts of one.
    Glob,
    /// The same without a `*` for a single character.
    Starless,
}

const ANY: &str = r"[^[:space:]<>|;&`$()]*";
const ONE: &str = r"[^[:space:]<>|;&`$()/]";
const GAP: &str = r"\*([^[:space:]<>|;&`$()/]*\*)?";

impl Mode {
    /// The regular expression for one entry, without what may stand around it.
    pub fn pattern(self, entry: &str) -> String {
        let one = |ch| match (self, ch) {
            (Mode::Path, '*') => ".*".into(),
            (Mode::Path, '?') => "[^/]".into(),
            (_, '*') => ANY.into(),
            (_, '?') => ONE.into(),
            _ => escaped(ch),
        };
        match self {
            Mode::Path | Mode::Literal => entry.chars().map(one).collect(),
            Mode::Glob | Mode::Starless => glob_pattern(entry, self),
        }
    }

    // The regular expression that finds the entry in a command.
    fn in_command(self, entry: &str) -> String {
        let name = self.pattern(entry);
        let before = match self {
            Mode::Literal => r"[^[:alnum:]_./~-]",
            _ => r"[^[:alnum:][_./~-]",
        };
        format!("(^|{before})({name}|{ANY}/{name})([^[:alnum:]_.-]|$)")
    }

    fn matcher(self, lists: &Lists) -> Matcher {
        self.matcher_of(lists.names(), lists.in_any_case)
    }

    fn matcher_of<'a>(self, entries: impl Iterator<Item = &'a str>, in_any_case: bool) -> Matcher {
        let patterns = entries.map(|entry| self.in_command(entry));
        let matcher = Matcher::new(patterns).expect("an entry makes a pattern");
        match in_any_case {
            true => matcher.in_any_case(),
            false => matcher,
        }
    }
}

fn escaped(ch: char) -> String {
    if r"\.^$+*?()[]{}|".contains(ch) {
        format!(r"\{ch}")
    } else {
        ch.into()
    }
}

// A letter or digit that stands there itself, or in a bracket.
fn pin(ch: char) -> String {
    format!(r"({ch}|\[[^]]*{ch}[^]]*\])")
}

// What a glob can have in place of a character.
fn glob_char(ch: char) -> String {
    let literal = escaped(ch);
    match ch {
        '*' => ANY.into(),
        '?' => format!(r"({ONE}|\[[^]]+\])"),
        // No glob stands for a `/`, nor for the dot a name starts with.
        '/' | '.' => literal,
        _ => {
            let bracket = if ch.is_ascii_alphabetic() {
                r"\[[^]]*[^]0-9-][^]]*\]"
            } else {
                r"\[[^]]+\]"
            };
            format!(r"({literal}|\?|\*|{bracket})")
        }
    }
}

// Any first part of these, possibly none.
fn prefixes(parts: &[String]) -> String {
    let open = parts
        .iter()
        .fold(String::new(), |out, part| out + "(" + part);
    open + &")?".repeat(parts.len())
}

// Any last part of these, possibly none.
fn suffixes(parts: &[String]) -> String {
    parts
        .iter()
        .fold(String::new(), |out, part| format!("({out}{part})?"))
}

// An entry with a glob for its characters, or with one `*` for a part of a name
// in it. That name has to say at least one of its letters.
fn glob_pattern(entry: &str, mode: Mode) -> String {
    let entry: Vec<char> = entry.chars().collect();
    let n = entry.len();
    // c: the entry character; t: the same, but an entry `*` matches only
    // stars; p: c with the first letter of each name pinned.
    let (mut c, mut t, mut p) = (Vec::new(), Vec::new(), Vec::new());
    let (mut full, mut named, mut pinned) = (String::new(), 0, false);
    for &ch in &entry {
        let one = glob_char(ch);
        let mut lead = one.clone();
        if ch == '/' {
            pinned = false;
        } else if !pinned && ch.is_ascii_alphanumeric() {
            pinned = true;
            named += 1;
            lead = pin(ch);
        }
        if mode == Mode::Starless {
            full += &one.replacen(r"|\*|", "|", 1);
        } else {
            full += &one;
        }
        t.push(if ch == '*' {
            r"\**".into()
        } else {
            one.clone()
        });
        c.push(one);
        p.push(lead);
    }

    let mut alternatives = String::new();
    let mut a = 0;
    for b in 0..=n {
        if b < n && entry[b] != '/' {
            continue;
        }
        let start = std::mem::replace(&mut a, b + 1);
        if b == start {
            continue;
        }
        let name = &entry[start..b];
        let first = name.iter().position(char::is_ascii_alphanumeric);
        let last = name.iter().rposition(char::is_ascii_alphanumeric);
        let dot = entry[start] == '.';
        let (before, after) = (p[..start].concat(), p[b..].concat());
        let tails = suffixes(&c[start..b]);
        // The leading dot of a name is in every prefix.
        let from = start + usize::from(dot);
        let heads = c[start..from].concat() + &prefixes(&c[from..b]);
        if named > usize::from(first.is_some()) {
            alternatives += &format!("|{before}{heads}{GAP}{tails}{after}");
            continue;
        }
        let (Some(first), Some(last)) = (first.map(|at| start + at), last.map(|at| start + at))
        else {
            continue;
        };
        let end = first.max(start + 1);
        if end < b {
            let head = p[start..=end].concat() + &prefixes(&c[end + 1..b]);
            alternatives += &format!("|{before}{head}{GAP}{tails}{after}");
        }
        if dot {
            let tail = suffixes(&t[start..last]) + &pin(entry[last]) + &t[last + 1..b].concat();
            alternatives += &format!("|{before}{heads}{GAP}{tail}{after}");
        }
    }
    format!("({full}{alternatives})")
}

/// Looks for what may not stand where a command opens or runs it: a protected
/// name, the folder with the user's settings, or any other text. What it looks
/// with is built when it is needed.
pub(crate) struct Names<'a> {
    pub lists: &'a Lists,
    /// Whether a shell reads the text that is looked at now, for sure.
    pub is_script: bool,
    /// The language of that text, where it is code.
    pub language: Option<Language>,
    // Instead of the protected names.
    other: Option<Look<'a>>,
    literal: Option<Matcher>,
    globs: Option<Matcher>,
}

/// Whether a text holds it, and whether it is sure that a shell reads the text.
type Look<'a> = Box<dyn FnMut(Seen<'_>, bool) -> bool + 'a>;

/// A text that may name a file or run.
pub(crate) enum Seen<'t> {
    /// With its language, where it is code.
    Text(&'t [u8], Option<Language>),
    /// Words of a script that only its shell knows, with the text of the script.
    Words(&'t [&'t Word], &'t [u8]),
}

impl<'a> Names<'a> {
    pub fn new(lists: &'a Lists) -> Self {
        Names {
            lists,
            is_script: false,
            language: None,
            other: None,
            literal: None,
            globs: None,
        }
    }

    pub fn of_settings(lists: &'a Lists) -> Self {
        Names::of_text(lists, |seen, _| {
            let Seen::Text(text, _) = seen else {
                return false;
            };
            let text = text.to_ascii_lowercase();
            SETTINGS.iter().any(|name| holds(&text, name))
        })
    }

    pub fn of_text(lists: &'a Lists, look: impl FnMut(Seen<'_>, bool) -> bool + 'a) -> Self {
        Names {
            other: Some(Box::new(look)),
            ..Names::new(lists)
        }
    }

    /// Whether these are the names of protected files.
    pub fn are_protected(&self) -> bool {
        self.other.is_none()
    }

    /// Whether a shell that reads this text, and nothing else, runs what is
    /// looked for. No protected name is.
    pub fn runs(&mut self, text: &[u8]) -> bool {
        let line = [text, b"\n"].concat();
        let line = Seen::Text(&line, None);
        self.other.as_mut().is_some_and(|look| look(line, true))
    }

    /// Whether what is looked for is in the text that the shell makes of these
    /// words. No protected name is.
    pub fn in_words(&mut self, words: &[&Word], text: &[u8]) -> bool {
        let is_script = self.is_script;
        let words = Seen::Words(words, text);
        self.other
            .as_mut()
            .is_some_and(|look| look(words, is_script))
    }

    pub fn literal(&mut self, text: &[u8]) -> bool {
        if let Some(look) = &mut self.other {
            return look(Seen::Text(text, self.language), self.is_script);
        }
        let lists = self.lists;
        let all = || Mode::Literal.matcher(lists);
        self.literal.get_or_insert_with(all).is_in(text)
    }

    pub fn globs(&mut self, text: &[u8]) -> bool {
        if self.other.is_some() {
            return self.literal(text);
        }
        let lists = self.lists;
        let all = || Mode::Glob.matcher(lists);
        let globs = self.globs.get_or_insert_with(all);
        let mut held =
            |text: &[u8]| globs.is_in(text) && lists.names().any(|entry| lists.says(entry, text));
        held(text) || without_classes(text).is_some_and(|text| held(&text))
    }

    /// Whether text holds a protected name, as it is or as some other shell or
    /// program would read it: without its quotes, or as a pattern.
    pub fn held(&mut self, text: &[u8]) -> bool {
        self.held_as_written(text)
            || text.contains(&b'{')
                && braces::expand(&unquoted(text))
                    .is_ok_and(|all| self.literal(&all) || self.globs(&all))
    }

    /// The same without the names only a brace expansion would make.
    pub fn held_as_written(&mut self, text: &[u8]) -> bool {
        if self.literal(text) {
            return true;
        }
        if !text.iter().any(|b| b"*?[{\\'\"".contains(b)) {
            return false;
        }
        let joined = unquoted(text);
        self.literal(&joined) || self.globs(&joined)
    }
}

impl Lists {
    /// The first entry of the list that `text` names, to tell the user.
    pub fn entry_in(&self, text: &[u8]) -> Option<&str> {
        let joined = unquoted(text);
        let expanded = braces::expand(&joined).unwrap_or_default();
        [text, &joined, &expanded].into_iter().find_map(|text| {
            let named = |entry: &&str| {
                let mut literal = Mode::Literal.matcher_of([*entry].into_iter(), self.in_any_case);
                literal.is_in(text) || self.says(entry, text)
            };
            self.names().find(named)
        })
    }

    // Whether a glob in `text` stands for `entry` with more than `*` for each of
    // its characters: `?.*` is no protected name.
    fn says(&self, entry: &str, text: &[u8]) -> bool {
        let one = |mode: Mode| mode.matcher_of([entry].into_iter(), self.in_any_case);
        let mut globs = one(Mode::Glob);
        if !globs.is_in(text) {
            return false;
        }
        if one(Mode::Starless).is_in(text) {
            return true;
        }
        let words = text.split(|b| b" \t\n\x0b\x0c\r<>|;&`$()".contains(b));
        let has_letter = |word: &[u8]| {
            let is_letter = |b: &u8| {
                b.is_ascii_alphanumeric()
                    && match self.in_any_case {
                        true => entry.bytes().any(|e| e.eq_ignore_ascii_case(b)),
                        false => entry.as_bytes().contains(b),
                    }
            };
            word.iter().any(is_letter)
        };
        let mut alone = words.filter(|word| globs.is_in(word)).peekable();
        // A bracket can hold what splits the words.
        alone.peek().is_none() || alone.any(has_letter)
    }
}

pub(crate) fn unquoted(text: &[u8]) -> Vec<u8> {
    let bare = |b: &&u8| !b"'\"\\".contains(b);
    text.iter().filter(bare).copied().collect()
}

// `text` with `?` for each bracket that holds a `[:alpha:]` or starts with `]`,
// which the patterns do not read.
fn without_classes(text: &[u8]) -> Option<Vec<u8>> {
    let starts = ["[[:", "[[.", "[[=", "[![", "[^[", "[]", "[!]"];
    if !starts.iter().any(|s| find(text, s.as_bytes()).is_some()) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let end = text[at..].iter().position(|b| b" \t\n/".contains(b));
        let part = &text[at..end.map_or(text.len(), |end| at + end)];
        let len = bracket(part);
        out.push(len.map_or(text[at], |_| b'?'));
        at += len.unwrap_or(1);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_found_as_it_is_written_and_as_a_glob() {
        let lists = Lists::default();
        let mut names = Names::new(&lists);
        for (text, held) in [
            ("see .env here", true),
            ("a/tls.key,b", true),
            ("process.env.HOME", true),
            ("x.envy", false),
            ("see [.env] here", true),
            ("cat .aws?config", false),
            ("cat .e*", true),
            ("cat .en?", true),
            ("cat .[e]nv", true),
            ("cat .e\"n\"v", true),
            ("cat .e\\nv", true),
            ("cat i?_rsa", true),
            ("cat id_[[:alpha:]]sa", true),
            ("cat .{env,x}", true),
            ("cat {.en?,x}", true),
            ("cat .{en?,x}", true),
            ("cat {.enx,x}", false),
            ("cat .aws/c*", true),
            ("a.* b", false),
            ("ls *", false),
            ("ls ?.*", false),
            ("notes.md", false),
        ] {
            assert_eq!(names.held(text.as_bytes()), held, "{text}");
        }
    }

    #[test]
    fn the_first_entry_a_text_names_is_told() {
        let lists = Lists::default();
        for (text, entry) in [
            ("cat a/.env.local", Some(".env*")),
            ("cat tls.key", Some("*.key")),
            ("cat i\"d\"_rsa", Some("id_rsa")),
            ("cat {tls.pem,b}", Some("*.pem")),
            ("cat i?_rsa", Some("id_rsa")),
            ("ls", None),
        ] {
            assert_eq!(lists.entry_in(text.as_bytes()), entry, "{text}");
        }
    }

    #[test]
    fn an_entry_of_the_user_is_found_as_a_glob_too() {
        let lists = Lists::new("vault-?.txt\n비밀.db\nq/z\nq/.zz9\nw\n");
        let mut names = Names::new(&lists);
        for (text, held) in [
            ("cat vault-1.txt", true),
            ("cat vault-[12].txt", true),
            ("cat vault-1.t?t", true),
            ("cat vau*", true),
            ("cat 비밀.db", true),
            ("cat 비?.db", true),
            ("cat q/z", true),
            ("cat [q]/z", true),
            ("cat q/.*9", true),
            ("cat w", true),
            ("cat vault.txt", false),
        ] {
            assert_eq!(names.held(text.as_bytes()), held, "{text}");
        }
    }
}
