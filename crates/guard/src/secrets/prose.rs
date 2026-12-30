//! Tells words that say something about a secret from its value.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::{Captures, Regex};
use secret_filter::{Class, Found, Origin};

/// How many lines below a value may hold the real one.
const LINES_BELOW: usize = 2;
/// How much of the text beside a value is read to tell its place in a sentence. A
/// long line can hold thousands of names, and each would read all of it.
const PLACE_BYTES: usize = 1024;

/// What can stand in the place of a value. Folders and names are made of words,
/// because longer ones can be random letters.
static WORDS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"(?x)^(?:
            (?:~|\.{1,2})?(?:/(?:v[0-9]{1,2}|id_ed25519|\.?[A-Za-z]{1,15}(?:[._-](?:[A-Za-z]{1,15}|[0-9]{1,2})){0,4})){2,8}
            | (?:GET|PUT|POST|PATCH|DELETE|HEAD)\x20
              (?:/(?:v[0-9]{1,2}|\{[A-Za-z_]{1,15}\}|:?[A-Za-z]{1,15}(?:[_-][A-Za-z]{1,15}){0,4})){2,8}
            | _?(?:present|unknown)_?
        )$",
    )
});
/// The end of a quoted value, or of its line.
static ENDS: LazyLock<Regex> =
    LazyLock::new(|| pattern(r#"^(?:["'`)\]]|[ \t]*[.,;]?[ \t]*\r?(?:\n|$))"#));
/// The first word of a sentence about a secret.
static FIRST: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"(?x)^(?:
            must|should|shall|may|might|can|cannot|will|would|is|was|has|needs|when
            | [A-Z0-9]{1,5}[A-Z]-[0-9]{1,6}[^\x00-\x7F]{0,4}
        )$",
    )
});
/// A name in quotes, as in JSON.
static QUOTED: LazyLock<Regex> = LazyLock::new(|| pattern(r#"["'`][ \t]*:[ \t]*$"#));
static MORE_WORDS: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^[ \t]+\p{L}+[ \t]+(?:\p{L}|[0-9]{1,4}[ \t])"));
/// `setClientSecret: PROJ-42` and a sentence in a script that puts no space there.
static TICKET: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"[a-z0-9]Secret`?[ \t]*:[ \t]*[A-Z0-9]{1,9}[A-Z]-[0-9]{1,6}[^\x00-\x7F]{5,}$")
});
/// The words after a status that no passphrase has.
static SENTENCE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"^[ \t]+(?:[a-z]{1,15}[ \t]+){0,6}(?:is|are|was|be|not|the|of|to|in|on|or|an?|by|for|has)[ \t\r\n]",
    )
});
/// The parameters of an arrow function that gives an object back.
static PARAMETERS: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?:\(([^()]*)\)|([\w$]+))[ \t]*=>[ \t]*\([ \t]*\{[^(){}]*$"));
/// The start of a file. Behind `=`, other words between slashes can be a value.
static ROOT: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"^(?:[^/]|/(?:run|etc|var|home|Users|opt|srv|tmp|mnt|secrets|usr)/)")
});
static ASSIGNS: LazyLock<Regex> = LazyLock::new(|| pattern(r#"=[ \t]*\\?["'`]?$"#));
/// `error: token: `, where a program says what is wrong with the token.
static STATUS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r#"(?i)(?:^|[ \t\r])(?:error|warning|info|note|debug|fatal|hint)[ \t]*:[ \t]*[\w.-]+[ \t]*:[ \t]*["'`]?$"#,
    )
});
/// What it says then: a word, a time, or a sentence.
static SAYS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"(?x)^(?:
            [A-Za-z]?[a-z]{1,15}(?:-[a-z]{1,15})?
            | (?:[0-9]{4}-[0-9]{2}-[0-9]{2}T?)?(?:[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?
            | [A-Za-z]{2,15}(?:\x20(?:[A-Za-z]{1,15}|[0-9]{1,4})){2,}
        )$",
    )
});
/// What looks like a value for `VALUE`: a time, or the number of a version.
static TIME: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?Z?|\bv[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}\b",
    )
});
static COMMIT: LazyLock<Regex> = LazyLock::new(|| pattern(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\.$"));
static NAMES_COMMIT: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"(?i)[ \t](?:commit|sha|rev|revision|merge|head|tree)[ \t]*:[ \t]{1,3}$")
});
/// A word that can be a value.
static VALUE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"[A-Za-z]{16}|[a-z][A-Z]{2}|[a-z][A-Z][a-z][A-Z]|[A-Za-z][0-9]|[0-9][A-Za-z]|[0-9]{5}|[A-Za-z0-9][@#$%^&*!+][A-Za-z0-9]",
    )
});

/// Capital and small letters mixed as in no word, and as in no two joined ones.
static MIXED: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"[a-z][A-Z]{2}|[A-Z]{2}[a-z]|[A-Z][a-z][A-Z]|[a-z][A-Z](?:[^A-Za-z]|$)")
});
/// Joined words, and letters that nobody can say.
static JOINED: LazyLock<Regex> = LazyLock::new(|| pattern("[a-z][A-Z]"));
static UNSPOKEN: LazyLock<Regex> = LazyLock::new(|| pattern("(?i)[b-df-hj-np-tv-xz]{5}"));

fn pattern(text: &str) -> Regex {
    Regex::new(text).expect("the pattern can be read")
}

/// Where the words of a text are that look like a value. It reads each part of the
/// text once, however many names stand in front of it.
#[derive(Default)]
pub struct Values {
    /// By the place where the reading started: the end of the line, and the last word.
    read: BTreeMap<usize, (usize, Option<usize>)>,
    /// The words in the line of a name that was found, each once.
    beside: Vec<Range<usize>>,
    /// Up to where the words are in `beside`.
    taken: usize,
}

impl Values {
    /// The words that stand behind the last name, if a sentence about it goes on there.
    pub fn take_beside(&mut self) -> Vec<Range<usize>> {
        std::mem::take(&mut self.beside)
    }

    /// Whether one stands behind `at` in its line, or in the `LINES_BELOW` next ones.
    /// `takes` keeps those of its line for `take_beside`.
    fn are_behind(&mut self, text: &[u8], mut at: usize, takes: bool) -> bool {
        for below in 0..=LINES_BELOW {
            let before = self.read.range(..=at).next_back();
            let known = before.map(|(_, line)| *line).filter(|(end, _)| at <= *end);
            let (end, last) = known.unwrap_or_else(|| {
                let end = memchr::memchr(b'\n', &text[at..]).map_or(text.len(), |n| at + n);
                let line = without_times(&text[at..end]);
                let last = VALUE.find_iter(&line).last().map(|word| at + word.start());
                self.read.insert(at, (end, last));
                (end, last)
            });
            if last.is_some_and(|last| last >= at) {
                if takes && below == 0 && self.taken < end {
                    self.beside = words(&without_times(&text[at..end]), at);
                    self.taken = end;
                }
                return true;
            }
            if end == text.len() {
                return false;
            }
            at = end + 1;
        }
        false
    }
}

fn without_times(line: &[u8]) -> Cow<'_, [u8]> {
    TIME.replace_all(line, |time: &Captures<'_>| vec![b' '; time[0].len()])
}

/// The whole words of a line that look like a value. The line begins at `start`.
fn words(line: &[u8], start: usize) -> Vec<Range<usize>> {
    let is_end = |b: &u8| b.is_ascii_whitespace() || b"\"'`,;|&<>(){}[]\\".contains(b);
    let mut words: Vec<Range<usize>> = Vec::new();
    let mut done = 0;
    for value in VALUE.find_iter(line) {
        if value.start() < done {
            continue;
        }
        let first = line[done..value.start()].iter().rposition(is_end);
        let first = first.map_or(done, |at| done + at + 1);
        let last = line[value.end()..].iter().position(is_end);
        done = last.map_or(line.len(), |at| value.end() + at);
        words.push(start + first..start + done);
    }
    words
}

/// Whether what stands behind a secret name is a sentence, a path or a commit id.
///
/// It is only that if nothing near it looks like a value, because the name can
/// belong to that one.
pub fn says_no_value(text: &[u8], found: &Found, values: &mut Values) -> bool {
    let value = &text[found.start..found.end];
    let first = found.start.saturating_sub(PLACE_BYTES);
    let line = memchr::memrchr(b'\n', &text[first..found.start]).map_or(first, |at| first + at + 1);
    let before = &text[line..found.start];
    if found.rule == "generic-api-key" && found.origin == Origin::Gitleaks {
        return COMMIT.is_match(value) && NAMES_COMMIT.is_match(before);
    }
    if found.origin != Origin::SecretFilter || found.class == Class::Key {
        return false;
    }
    let after = &text[found.end..text.len().min(found.end + PLACE_BYTES)];
    if found.rule == "generic-named-value" && is_parameter(before, value) {
        return true;
    }
    let says = SAYS.is_match(value) && STATUS.is_match(before);
    let goes_on = FIRST.is_match(value)
        && before.trim_ascii_end().ends_with(b":")
        && MORE_WORDS.is_match(after);
    let is_sentence =
        || goes_on || says && SENTENCE.is_match(after) || TICKET.is_match(&text[line..found.end]);
    // With a number, a path in quotes or of random letters can be the value.
    let is_random = |part| MIXED.is_match(part) || JOINED.is_match(part) && UNSPOKEN.is_match(part);
    let can_be_value = || {
        value.iter().any(u8::is_ascii_digit)
            && !value.ends_with(b"/id_ed25519")
            && (matches!(before.last(), Some(b'"' | b'\''))
                || value.split(|b| *b == b'/').any(is_random))
    };
    // Words behind an open path can be a password with blanks.
    let is_alone = || {
        let is_file = ROOT.is_match(value) || !ASSIGNS.is_match(before);
        (WORDS.is_match(value) && is_file && !can_be_value() || says) && ENDS.is_match(after)
    };
    let takes = goes_on && value != b"cannot" && !QUOTED.is_match(before);
    (is_alone() || is_sentence()) && !values.are_behind(text, found.end, takes)
}

/// Whether a value is a parameter of the function that `before` begins, or a member
/// of one. `secret-filter` cannot tell, because its patterns compare no two words.
/// In quotes it is a text.
fn is_parameter(before: &[u8], value: &[u8]) -> bool {
    if matches!(before.last(), Some(b'"' | b'\'' | b'`')) {
        return false;
    }
    let name = value.split(|b| *b == b'.').next();
    PARAMETERS.captures(before).is_some_and(|found| {
        let parameters = found.get(1).or(found.get(2)).expect("one of them matches");
        let mut parameters = parameters.as_bytes().split(|b| *b == b',');
        parameters.any(|parameter| Some(parameter.trim_ascii()) == name)
    })
}

#[cfg(test)]
mod tests {
    use crate::secrets::Scanner;
    use crate::secrets::tests::values;

    #[test]
    fn what_a_status_line_says_of_a_secret_is_no_value() {
        let scanner = Scanner::default();
        let passes = |text: &str| scanner.find_in_prompt(text.as_bytes()).unwrap().is_empty();
        let (value, mixed) = values();
        let ends = [
            "not-found",
            "Missing",
            "2026-01-02",
            "2026-01-02T03:04:05",
            "2026-01-02T03:04:05Z",
            "2026-01-02T03:04:05.678+00:00",
            "03:04:05",
            "\"must be at least 12 characters\"",
            "\"expired in 2026 already\"",
        ];
        for level in ["error", "WARNING", "2026-01-02T03:04:05Z fatal"] {
            for end in ends {
                let text = format!("{level}: api_key: {end}");
                assert!(passes(&text), "{text}");
                assert!(passes(&format!("{text}\n{text}")), "{text}");
                assert!(!passes(&format!("{text} {}", value.value())), "{text}");
                assert!(!passes(&format!("{text}\n{}", mixed.value())), "{text}");
            }
            for value in [value.value(), mixed.value()] {
                assert!(!passes(&format!("{level}: api_key: {value}")));
            }
        }
    }

    #[test]
    fn words_about_a_secret_pass_and_a_value_near_them_does_not() {
        let scanner = Scanner::default();
        let passes = |text: &str| scanner.find_in_prompt(text.as_bytes()).unwrap().is_empty();
        let (value, mixed) = values();
        for text in [
            "API_TOKEN=~/keys/api_token",
            "API_TOKEN=/run/secrets/api_token",
            "`API_TOKEN=../keys/api-token.txt`",
            "API_TOKEN=/run/secrets/a\nDB_PASSWORD=/run/secrets/b",
            "- login client secret: must be rotated monthly and never logged",
            "- setClientSecret: AUTH-1234 인수 조건을 따른다.",
            "- setClientSecret: 12A-3456의 인수 조건을 따른다.",
            "client secret: `PUT /v1/clients/{id}/secret` must store the new value",
            "secret: present",
            "API_TOKEN=_unknown_",
            "API_TOKEN=your-token",
        ] {
            assert!(passes(text), "{text}");
            for more in [" VALUE", "\nVALUE", "\n\nVALUE"] {
                for value in [value.value(), mixed.value()] {
                    let more = more.replace("VALUE", value);
                    assert!(!passes(&format!("{text}{more}")), "{text} with a value");
                }
            }
        }
        for text in [
            "password: AUTH-1234",
            "API_TOKEN=/quietharbor",
            "API_TOKEN=/run/quietharborstonebridge",
            "API_TOKEN=/run/secrets/api_token quiet harbor stone",
            "client secret: must",
            "client secret: `PUT /v1/quietharborstonebridge`",
            "passphrase: correct horse battery staple",
        ] {
            assert!(!passes(text), "{text}");
        }
    }

    #[test]
    fn a_commit_id_may_end_a_sentence() {
        let scanner = Scanner::default();
        let id = "0123456789abcdef0123456789abcdef01234567";
        let passes = |text: &str| {
            let found = scanner.find_in_input(text.as_bytes(), None);
            found.unwrap().is_empty()
        };
        assert!(passes(&format!("The token fix commit: {id}.")));
        assert!(!passes(&format!("The token: {id}.")));
        assert!(!passes(&format!("The token fix commit: {id}.x")));
    }
}
