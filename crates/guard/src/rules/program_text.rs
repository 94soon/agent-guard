//! What in program text names no file, although it reads like a protected name:
//! a member of an object (`row.key`, `process.env.PORT`), and in a program that
//! opens nothing also a regular expression, or a file ending that it compares.

use std::borrow::Cow;
use std::cell::LazyCell;
use std::ops::Range;

use cmdfacts::text::{holds, is_name_byte, is_one_of, name_len};

use crate::lists::{Lists, is_exempt};
use crate::rules::code_text::Language;
use crate::rules::js_code::Code;
use crate::rules::secret_command::names_secret;

/// The words with which a program can open a file, start another one or run a
/// text, as parts of its names.
const OPENING_PYTHON: &str = "import exec eval compile __ getattr globals locals vars modules \
    breakpoint open frame";
const OPENING_JS: &str =
    "require import binding module eval Function constructor global child Deno Bun setEngine";

/// The modules that only work on values.
const PLAIN_MODULES: &str = "sys re json string math itertools collections functools textwrap \
    unicodedata html";

/// What gives back every variable, asked of the object that holds them.
pub(crate) const WHOLE: &str = "toObject valueOf toString toLocaleString toJSON constructor __proto__ \
    __defineGetter__ __defineSetter__ __lookupGetter__ __lookupSetter__ entries keys values items \
    copy";

/// What Ruby asks of `ENV`. On a disk that does not tell the cases apart
/// `ENV.fetch` may be the name of a file too.
const ASKED_OF_ENV: &str = "fetch to_h to_hash to_a each each_pair each_key each_value keys values \
    values_at include? has_key? member? value? has_value? delete delete_if keep_if select filter \
    reject map filter_map flat_map collect find find_all detect sort sort_by group_by partition \
    count size length any? all? none? empty? store update replace merge! slice except clear dup \
    clone inspect to_s assoc rassoc invert reduce inject sum min_by max_by first zip";

/// Any text without the dot of `ENV.fetch`, where no path or string holds it.
pub(crate) fn without_env_calls(text: &[u8]) -> Cow<'_, [u8]> {
    let mut out = Cow::Borrowed(text);
    for at in memchr::memmem::find_iter(text, b"ENV.") {
        let before = text[..at].last();
        let is_part = |b: &u8| is_name_byte(*b) || b"./-~$\\'\"`".contains(b);
        let rest = &text[at + 4..];
        let len = name_len(rest);
        let len = len + usize::from(rest.get(len).is_some_and(|b| b"?!".contains(b)));
        if !before.is_some_and(is_part) && is_one_of(&rest[..len], ASKED_OF_ENV) {
            out.to_mut()[at + 3] = b' ';
        }
    }
    out
}

/// A program without its members, or None where its quoting is not clear.
pub(crate) fn without_members(text: &[u8], language: Language) -> Option<Vec<u8>> {
    Some(rewrite(text, &literals(text, language)?, <[u8]>::to_vec))
}

/// Any text without the members that it calls with no argument (`cert.pem()`),
/// for no shell opens a file by that word, and without the dot behind `the env.`
/// where a sentence ends. A name that `is_file` stays.
pub(crate) fn without_calls(text: &[u8], is_file: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let is_all_file = LazyCell::new(|| is_file(text));
    for (at, c) in text.iter().enumerate() {
        out.push(*c);
        let rest = &text[at + 1..];
        let start = |is_part: &dyn Fn(&u8) -> bool| {
            let before = out.iter().rposition(|b| !is_part(b));
            before.map_or(0, |at| at + 1)
        };
        if rest.starts_with(b"()") {
            let start = start(&|b| is_name_byte(*b) || *b == b'.');
            let name = &out[start..];
            let mut parts = name.split(|b| *b == b'.');
            let is_member = |part: &[u8]| {
                name_len(part) == part.len()
                    && !part.is_empty()
                    && !is_one_of(part, "env environ ENV")
            };
            if !(start > 0 && b"$/~-".contains(&out[start - 1]))
                && name.contains(&b'.')
                && parts.all(is_member)
                && !is_file(name)
                && !*is_all_file
            {
                out.truncate(start);
            }
        } else if *c == b'.' && rest.first().is_none_or(u8::is_ascii_whitespace) {
            let start = start(&|b| !b.is_ascii_whitespace());
            let mut before = out[..start]
                .trim_ascii_end()
                .rsplit(u8::is_ascii_whitespace);
            if is_one_of(&out[start..], "env. envrc.")
                && before.next().is_some_and(|word| {
                    word.last().is_some_and(u8::is_ascii_lowercase) && word[0] != b'-'
                })
            {
                out.pop();
            }
        }
    }
    out
}

/// A program without what it only compares or prints. None where it may open a
/// file, or that is not clear.
pub(crate) fn if_it_opens_nothing(
    text: &[u8],
    language: Language,
    lists: &Lists,
) -> Option<Vec<u8>> {
    if may_open(text, language) {
        return None;
    }
    let plain = |literal: &[u8]| {
        let body = &literal[1..literal.len() - 1];
        let is_path = |b: &u8| b.is_ascii_alphanumeric() || b"_./-".contains(b);
        if body.iter().all(is_path) && is_exempt(body) {
            return Vec::new();
        }
        without_endings(literal, lists)
    };
    Some(rewrite(text, &literals(text, language)?, plain))
}

pub(crate) fn may_open(text: &[u8], language: Language) -> bool {
    let holds_any = |text: &[u8], words: &str| {
        let mut words = words.split_ascii_whitespace();
        words.any(|word| holds(text, word.as_bytes()))
    };
    match language {
        Language::Python => text
            .split(|b| b";\n".contains(b))
            .any(|line| !imports_plain_modules(line) && holds_any(line, OPENING_PYTHON)),
        Language::Js => {
            holds_any(text, OPENING_JS) || !Code::of(text).is_some_and(|code| code.is_plain(text))
        }
        _ => true,
    }
}

// `import json, sys`, `import json as j`
fn imports_plain_modules(line: &[u8]) -> bool {
    line.trim_ascii()
        .strip_prefix(b"import ")
        .is_some_and(|names| {
            names.split(|b| *b == b',').all(|name| {
                let mut words = name
                    .split(u8::is_ascii_whitespace)
                    .filter(|w| !w.is_empty());
                words.next().is_some_and(|w| is_one_of(w, PLAIN_MODULES))
                    && match (words.next(), words.next(), words.next()) {
                        (None, ..) => true,
                        (Some(b"as"), Some(name), None) => name_len(name) == name.len(),
                        _ => false,
                    }
            })
        })
}

// The text with `plain` of its literals, and with its code without members.
fn rewrite(text: &[u8], literals: &[Range<usize>], plain: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    for literal in literals {
        members(text, at..literal.start, &mut out);
        out.extend(plain(&text[literal.clone()]));
        at = literal.end;
    }
    members(text, at..text.len(), &mut out);
    out
}

// Adds the code in this part of a text without its members. The object with all
// variables keeps its name, but where one of them is asked for.
fn members(text: &[u8], code: Range<usize>, out: &mut Vec<u8>) {
    let mut at = code.start;
    while at < code.end {
        let c = text[at];
        let rest = &text[at + 1..];
        let len = if c == b'.' { name_len(rest) } else { 0 };
        let is_member = len > 0
            && at > code.start
            && (is_name_byte(text[at - 1]) || b")]".contains(&text[at - 1]));
        let (name, behind) = rest.split_at(len);
        // `const { env } = process; env.API_KEY`
        let is_of_env = text[code.start..at]
            .strip_suffix(b"env")
            .is_some_and(|before| {
                !before
                    .last()
                    .is_some_and(|b| is_name_byte(*b) || b"$.".contains(b))
            });
        let is_kept = match is_of_env {
            true => names_secret(name) || gets_secret(&text[at..]),
            false if name == b"env" => gets_secret(behind) || !asks_one(behind),
            false => is_one_of(name, "environ ENV") && !asks_one(behind),
        };
        if is_member && !is_kept {
            at += 1 + len;
            continue;
        }
        // An index or a product is no pattern of file names.
        out.push(if b"*?[]".contains(&c) { b' ' } else { c });
        at += 1;
    }
}

// `.get("API_KEY")`
fn gets_secret(behind: &[u8]) -> bool {
    let asked = behind.strip_prefix(b".get(").and_then(|rest| rest.get(1..));
    asked.is_some_and(|asked| names_secret(&asked[..name_len(asked)]))
}

// Whether what stands behind the object with all variables takes one of them.
fn asks_one(behind: &[u8]) -> bool {
    let (rest, close): (_, &[u8]) = match behind {
        [b'.', rest @ ..] => (rest, b""),
        [b'[', b'\'', rest @ ..] => (rest, b"']"),
        [b'[', b'"', rest @ ..] => (rest, b"\"]"),
        _ => return false,
    };
    let (name, behind) = rest.split_at(name_len(rest));
    let is_call = behind[close.len().min(behind.len())..].starts_with(b"(");
    !name.is_empty()
        && behind.starts_with(close)
        && !is_one_of(name, WHOLE)
        && !names_secret(name)
        && (!is_call || is_one_of(name, "get has set delete"))
}

// Where the strings and the regular expressions of a program stand, with their
// quotes. None where a comment, a template or a division may hide a quote.
fn literals(text: &[u8], language: Language) -> Option<Vec<Range<usize>>> {
    let is_python = match language {
        Language::Python => true,
        Language::Js => false,
        _ => return None,
    };
    let mut found = Vec::new();
    let mut at = 0;
    // The last byte that is no blank.
    let mut before = b'(';
    while let Some(&c) = text.get(at) {
        let end = match c {
            b'\'' | b'"' => {
                let is_triple = text[at..].starts_with(&[c; 3]);
                let from = text[..at].iter().rposition(|b| !is_name_byte(*b));
                let prefix = &text[from.map_or(0, |from| from + 1)..at];
                if is_python && (is_triple || prefix.iter().any(|b| b"fFtT".contains(b))) {
                    return None;
                }
                end_of_literal(text, at)?
            }
            b'/' if !is_python && b"(,=:[!&|?;".contains(&before) => end_of_literal(text, at)?,
            b'#' if is_python => return None,
            b'/' | b'`' if !is_python => return None,
            b'\\' => return None,
            // `e["n"]v` is no code.
            _ if is_name_byte(c) && at > 0 && b"'\"]".contains(&text[at - 1]) => return None,
            _ => {
                if !c.is_ascii_whitespace() {
                    before = c;
                }
                at += 1;
                continue;
            }
        };
        found.push(at..end);
        before = c;
        at = end;
    }
    Some(found)
}

pub(crate) fn end_of_literal(text: &[u8], start: usize) -> Option<usize> {
    let mut in_class = false;
    let mut at = start + 1;
    loop {
        match *text.get(at)? {
            b'\\' => at += 1,
            b'\n' => return None,
            c if c == text[start] && !in_class => return Some(at + 1),
            b'[' if text[start] == b'/' => in_class = true,
            b']' => in_class = false,
            _ => {}
        }
        at += 1;
    }
}

// A literal without the endings (`.p8`) that alone are no protected name, and
// with no pattern of file names in it.
fn without_endings(literal: &[u8], lists: &Lists) -> Vec<u8> {
    let mut out = Vec::with_capacity(literal.len());
    let mut at = 0;
    while let Some(&c) = literal.get(at) {
        let ending = &literal[at..at + 1 + name_len(&literal[at + 1..])];
        let is_alone = c == b'.'
            && !out
                .last()
                .is_some_and(|b| is_name_byte(*b) || b"./~-*?]".contains(b))
            && !literal
                .get(at + ending.len())
                .is_some_and(|b| b".-*?[".contains(b));
        if is_alone && lists.is_only_ending(ending) {
            at += ending.len();
            continue;
        }
        out.push(if b"*?[]".contains(&c) { b'_' } else { c });
        at += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_goes_and_a_string_stays() {
        use Language::{Js, Python};
        for (text, language, left) in [
            ("f(x.key, 'a.key')", Python, "f(x, 'a.key')"),
            ("d['a']['b'].c()", Python, "d 'a'  'b' ()"),
            ("process.env.PORT", Js, "process"),
            ("process.env['PORT']", Js, "process 'PORT' "),
            ("process.env.API_KEY", Js, "process.env"),
            ("f(env.PORT, env.API_KEY)", Js, "f(env, env.API_KEY)"),
            (
                "env.get('A') + env.get('API_KEY')",
                Js,
                "env('A') + env.get('API_KEY')",
            ),
            ("Deno.env.get('API_KEY')", Js, "Deno.env('API_KEY')"),
            ("process.env[k]", Js, "process.env k "),
            ("Deno.env.get('A')", Js, "Deno('A')"),
            ("Deno.env.toObject()", Js, "Deno.env()"),
            ("f(process.env)", Js, "f(process.env)"),
            ("process.env.keys()", Js, "process.env()"),
            ("Deno.env['toObject']()", Js, "Deno.env 'toObject' ()"),
            ("f(/['/]/, b.key)", Js, "f(/['/]/, b)"),
        ] {
            let found = without_members(text.as_bytes(), language).unwrap();
            assert_eq!(String::from_utf8(found).unwrap(), left, "{text}");
        }
        for (text, language) in [
            ("a / b.key", Js),
            ("a.key # it's", Python),
            ("f(f'{x.key}')", Python),
            ("open('''a.key''')", Python),
            ("e[\"n\"]v.key", Python),
            ("a\\.key", Js),
            ("a.key", Language::Ruby),
        ] {
            assert_eq!(without_members(text.as_bytes(), language), None, "{text}");
        }
    }

    #[test]
    fn a_call_without_arguments_and_the_end_of_a_sentence_name_no_file() {
        for (text, left) in [
            ("a.key(); b.key", "(); b.key"),
            ("w.cfg.key().length", "().length"),
            ("there.key()", "there.key()"),
            ("x.env()", "x.env()"),
            ("a.key(N)", "a.key(N)"),
            ("dir/a.key() $a.key()", "dir/a.key() $a.key()"),
            ("see the env. It", "see the env It"),
            ("env. x.env. ", "env. x.env. "),
            (" env. -c env.", " env. -c env."),
        ] {
            let found = without_calls(text.as_bytes(), |name| name == b"there.key");
            assert_eq!(String::from_utf8(found).unwrap(), left, "{text}");
        }
    }

    #[test]
    fn a_program_that_may_open_a_file_keeps_its_strings() {
        use Language::{Js, Perl, Python};
        for (text, language) in [
            ("import json, sys; import re as r\nf(r)", Python),
            ("process.argv.map(f => f.key)", Js),
        ] {
            assert!(!may_open(text.as_bytes(), language), "{text}");
        }
        for (text, language) in [
            ("import json, os", Python),
            ("import re.x", Python),
            ("from json import x", Python),
            ("open(x)", Python),
            ("sys.modules", Python),
            ("fs.readFileSync(x)", Js),
            ("process.getBuiltinModule('x')", Js),
            ("process['x']", Js),
            ("x", Perl),
        ] {
            assert!(may_open(text.as_bytes(), language), "{text}");
        }
    }

    #[test]
    fn an_ending_alone_names_no_file() {
        let lists = Lists::default();
        for (literal, left) in [
            ("'.p8'", "''"),
            ("'keys (.p8) stay'", "'keys () stay'"),
            ("/\\.key$/", "/\\$/"),
            ("'a.p8'", "'a.p8'"),
            ("'.env'", "'.env'"),
            ("'id_*'", "'id__'"),
        ] {
            let found = without_endings(literal.as_bytes(), &lists);
            assert_eq!(String::from_utf8(found).unwrap(), left, "{literal}");
        }
    }
}
