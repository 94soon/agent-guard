//! Finds the files that a prompt names with `@`. Claude Code adds their content
//! to the conversation without a tool call.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// The paths that Claude Code would read for `text`, sent from `folder`: a name
/// stands after a blank, a full-width mark or at the start, and goes on to its
/// last word character, or to the end of its quotes.
pub fn mentions(text: &str, folder: &Path, home: &Path) -> BTreeSet<PathBuf> {
    let after_mark = |word: &'_ str| {
        let mut signs = word.match_indices('@').map(|(at, _)| at);
        signs.find(|at| *at == 0 || word[..*at].ends_with(is_mark))
    };
    let mut names: Vec<&str> = text
        .split(is_blank)
        .filter_map(|word| after_mark(word).map(|at| &word[at + 1..]))
        .map(|name| name.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
        .collect();
    let mut is_open = false;
    for (at, part) in text.split('"').enumerate() {
        if is_open {
            names.push(part);
        }
        is_open = part.strip_suffix('@').is_some_and(|before| {
            at == 0 && before.is_empty() || before.ends_with(|c| is_blank(c) || is_mark(c))
        });
    }
    let mut paths = BTreeSet::new();
    for name in names {
        // A `#` starts a line number, or is a part of the name.
        let head = name.split('#').next().unwrap_or_default();
        for name in [name, head] {
            let name = name.trim_matches(is_blank);
            if name.is_empty() {
                continue;
            }
            let path = match name.strip_prefix('~') {
                Some("") => home.to_owned(),
                Some(rest) if rest.starts_with('/') => home.join(&rest[1..]),
                _ => folder.join(name),
            };
            paths.insert(without_dots(&path));
        }
    }
    paths
}

// `..` goes by name, before any link.
fn without_dots(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => _ = out.pop(),
            Component::CurDir => {}
            part => out.push(part),
        }
    }
    out
}

fn is_mark(c: char) -> bool {
    matches!(c, '\u{3001}' | '\u{3002}' | '\u{ff01}' | '\u{ff1f}')
}

// `\s` of JavaScript.
fn is_blank(c: char) -> bool {
    c == '\u{feff}' || c.is_whitespace() && c != '\u{85}'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_after_an_at_sign_are_the_ones_claude_code_reads() {
        for (text, expected) in [
            ("look at @.env please", &["/w/.env"][..]),
            ("@a/b.key", &["/w/a/b.key"]),
            ("see @../x.pem, and @~/y.key.", &["/h/y.key", "/x.pem"]),
            ("@/etc/a.key?", &["/etc/a.key"]),
            ("mail me@x.key", &[]),
            ("그 파일、@tls.key", &["/w/tls.key"]),
            ("@\"my files/a.key\" x", &["/w/\"my", "/w/my files/a.key"]),
            ("see @\"b c.key\"", &["/w/\"b", "/w/b c.key"]),
            ("、@\"b c.key\"", &["/w/\"b", "/w/b c.key"]),
            ("a@\"b c.key\"", &[]),
            ("\"x@\"b c.key\"", &[]),
            ("@\"~\"", &["/h"]),
            ("@~x/y.key", &["/w/~x/y.key"]),
            ("@a.key#L3-4", &["/w/a.key", "/w/a.key#L3-4"]),
            ("no names", &[]),
        ] {
            let paths = mentions(text, Path::new("/w"), Path::new("/h"));
            let expected: BTreeSet<PathBuf> = expected.iter().map(PathBuf::from).collect();
            assert_eq!(paths, expected, "{text}");
        }
    }
}
