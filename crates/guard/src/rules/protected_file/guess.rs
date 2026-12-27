//! What a name can be that only the running shell puts together: `src/*.ts`, or
//! `x-$(date +%F)`. A guess says too much where it is not sure, never too little.

use std::collections::HashSet;

use cmdfacts::glob::meets;
use cmdfacts::text::find;

/// A part of a word between two characters that no written name here holds: in
/// lower case, with `*` for what is not in the text.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Guess {
    like: Vec<u8>,
    // What is not in the text comes from outside the command.
    outside: bool,
}

/// None for a word that can be anything.
pub(super) type Guesses = Option<HashSet<Guess>>;

/// Whether a name is made of characters that mean nothing to a shell and that
/// every disk keeps as they are. Of another name nothing is sure.
pub(super) fn is_plain(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|b| is_plain_byte(*b))
}

fn is_plain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._-".contains(&b)
}

/// The guesses for a text, where `*` and `?` stand for what is not known.
pub(super) fn guesses(like: &[u8], outside: bool) -> Guesses {
    // A shell, or a program that gets the word, can make another name of these.
    let is_open = |b: &u8| !b.is_ascii() || b"$`\\{}[]()'\"^#".contains(b);
    let finds = [&b"xargs"[..], b"-exec", b"read "];
    if like.iter().any(is_open) || finds.iter().any(|f| find(like, f).is_some()) {
        return None;
    }
    let parts = like.split(|b| !is_plain_byte(*b) && !b"*?".contains(b));
    let parts = parts.filter(|part| !part.is_empty());
    let guess = |part: &[u8]| Guess {
        like: part.to_ascii_lowercase(),
        outside,
    };
    let mut all: HashSet<Guess> = parts.map(guess).collect();
    // `+` alone is a name too, of those of which nothing is sure.
    if all.is_empty() && !like.is_empty() {
        all.insert(guess(like));
    }
    Some(all)
}

pub(super) fn join(all: &mut Guesses, more: Guesses) {
    match (all.as_mut(), more) {
        (Some(all), Some(more)) => all.extend(more),
        _ => *all = None,
    }
}

impl Guess {
    /// Whether this can be the file of a name in lower case, where `*` stands
    /// for what is not in the text, or None for one that is not there at all.
    pub fn fits(&self, name: Option<&[u8]>) -> bool {
        let Some(name) = name.filter(|name| !name.is_empty()) else {
            return self.like.iter().any(|b| b"*?".contains(b));
        };
        if !name.iter().all(|b| is_plain_byte(*b) || *b == b'*') {
            return true;
        }
        // `-fNAME` holds a name too.
        let starts = if self.like.starts_with(b"-") {
            self.like.len()
        } else {
            1
        };
        (0..starts).any(|at| {
            let like = &self.like[at..];
            if self.outside && like.iter().all(|b| *b == b'*') {
                // A date, a commit, a branch or a system: `7`, `main` or `v1.2`,
                // but not `notes.md`.
                let dot = name.iter().rposition(|b| *b == b'.');
                return !dot
                    .is_some_and(|at| name[at + 1..].first().is_some_and(u8::is_ascii_alphabetic));
            }
            meets(like, name)
        })
    }

    /// Whether nothing of it is in the text, and all from outside the command.
    pub fn is_outside(&self) -> bool {
        self.outside && self.like.iter().all(|b| *b == b'*')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guess_fits_every_name_it_can_be() {
        let fits = |like: &str, outside, name: &str| {
            guesses(like.as_bytes(), outside)
                .is_none_or(|all| all.iter().any(|g| g.fits(Some(name.as_bytes()))))
        };
        for (like, outside, name) in [
            ("src/*.md", false, "notes.md"),
            ("*.MD", false, "notes.md"),
            ("*/notes.md", false, "notes.md"),
            ("n?tes*", false, "notes.md"),
            ("[n]*.ts", false, "notes.md"),
            ("*", false, "notes.md"),
            ("a,b:*.md", false, "notes.md"),
            ("-f*.md", false, "notes.md"),
            ("-fnotes.md", false, "notes.md"),
            ("sh notes.md", false, "notes.md"),
            ("sh $x", false, "notes.md"),
            ("ls | xargs sh", false, "notes.md"),
            ("*.md", true, "notes.md"),
            ("no*", true, "notes.md"),
            ("x:*", true, "2026-12-26"),
            ("*", true, "deadbeef"),
            ("*", true, "main"),
            ("*", true, "arm64"),
            ("x:*", true, "release-1.2"),
            ("*.ts", false, "a b.md"),
            ("*.ts", false, "caf\u{e9}.md"),
            // Not a plain name.
            ("sh a+b.md", false, "a+b.md"),
            ("a,b.md", false, "a,b.md"),
            ("+", false, "+"),
            ("test", false, "a+b.md"),
            // Partly in the text.
            ("sh notes.md", false, "*tes.md"),
            ("sh notes.md", false, "no*"),
            ("-fnotes.md", false, "no*"),
            ("n*", false, "*.md"),
            ("*", true, "*"),
        ] {
            assert!(fits(like, outside, name), "{like} {name}");
        }
        for (like, outside, name) in [
            ("src/*.ts", false, "notes.md"),
            ("dist/*.js", false, "notes.md"),
            ("*notes*", false, "note.md"),
            ("x:*", true, "notes.md"),
            ("-j*", true, "notes.md"),
            ("*/bin:*", true, "notes.md"),
            ("x-*.tgz", true, "notes.md"),
            ("sh other.md", false, "notes.md"),
            ("test", false, "*.md"),
            ("sh other.md", false, "no*"),
            ("*", true, "*.md"),
            ("", false, "a+b.md"),
        ] {
            assert!(!fits(like, outside, name), "{like} {name}");
        }
        let one = guesses(b"*", true).unwrap();
        assert!(one.iter().all(|g| g.fits(None) && g.is_outside()));
        let known = guesses(b"test", false).unwrap();
        assert!(!known.iter().any(|g| g.fits(None) || g.fits(Some(b""))));
        let part = guesses(b"x*", true).unwrap();
        assert!(!part.iter().any(Guess::is_outside));
    }
}
