//! What in program text names no file, although it reads like a protected name:
//! a member of an object (`row.key`), and in a program that opens nothing also a
//! pattern, or a file ending that it compares.

use std::borrow::Cow;
use std::cell::LazyCell;
use std::ops::Range;
use std::sync::LazyLock;

use cmdfacts::text::{holds, is_name_byte, is_one_of, name_len};
use regex::bytes::Regex;

use crate::rules::code_text::Language;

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

/// The modules that only work on values.
const PLAIN: &str = "sys|re|json|string|math|itertools|collections|functools|textwrap|unicodedata";

static IMPORTS: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r"import[ \t]+(?:{PLAIN})(?:[ \t]*,[ \t]*(?:{PLAIN}))*"
    ))
});

static WHOLE_IMPORTS: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r"import[ \t]+(?:{PLAIN}|html)(?:[ \t]*,[ \t]*(?:{PLAIN}|html))*[ \t]*;"
    ))
});

/// With these a program can open a file, start another one or run a text.
static OPENS_PYTHON: LazyLock<Regex> = LazyLock::new(|| {
    regex("import|exec|eval|compile|__|getattr|globals|locals|vars|modules|breakpoint|open")
});
static OPENS_JS: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"require|import|binding|module|eval|Function|global|child|process\.[a-z]*[A-Z(]")
});

fn regex(text: &str) -> Regex {
    Regex::new(&format!("(?-u){text}")).expect("the pattern can be read")
}

/// Which names in a program are files.
pub(crate) trait Files {
    /// Whether a name is only the ending of protected ones, and no file.
    fn is_only_ending(&self, name: &[u8]) -> bool;
    /// Whether a name is one that is not protected, wherever it leads to.
    fn is_harmless(&self, name: &[u8]) -> bool;
}

/// A program of one line without what names no file in it.
pub(crate) fn what_may_name_a_file(code: &[u8], language: Language, files: &impl Files) -> Vec<u8> {
    let left = without_endings(code, language, files);
    let left = without_members(&left, language).unwrap_or(left);
    if may_open(code, language, &WHOLE_IMPORTS) {
        return left;
    }
    without_patterns(&left, language, files).unwrap_or(left)
}

fn may_open(code: &[u8], language: Language, imports: &Regex) -> bool {
    match language {
        Language::Python => {
            let code = [code, b";"].concat();
            OPENS_PYTHON.is_match(&imports.replace_all(&code, &b";"[..]))
        }
        _ => OPENS_JS.is_match(code),
    }
}

// A program that opens nothing and reads no names, without the endings (`.p8`)
// that it only compares or talks about.
fn without_endings(code: &[u8], language: Language, files: &impl Files) -> Vec<u8> {
    static MOVES: LazyLock<Regex> =
        LazyLock::new(|| regex(r"chdir|cwd|pushd|(?:^|[^A-Za-z0-9_])cd[ \t]"));
    const COMPARED: [&str; 8] = [
        "endswith(",
        "endsWith(",
        "end_with?(",
        "ends_with(",
        "hasSuffix(",
        "HasSuffix(",
        "==",
        "!=",
    ];
    let reads = holds(code, b"stdin") || language == Language::Python && holds(code, b"input");
    if reads || MOVES.is_match(code) || may_open(code, language, &IMPORTS) {
        return code.to_vec();
    }
    let is_quote = |b: Option<&u8>| b.is_some_and(|b| b"'\"`".contains(b));
    let is_mentioned = |at: usize, end: usize| {
        let (head, tail) = (&code[..at], &code[end..]);
        let (before, after) = (head.last(), tail.first());
        let is_part = |b: &u8, more: &[u8]| is_name_byte(*b) || more.contains(b);
        if before.is_some_and(|b| is_part(b, b"]./~*?-"))
            || after.is_some_and(|b| is_part(b, b"[.*?-"))
        {
            return false;
        }
        if is_quote(before) {
            let tail = tail.get(1..).unwrap_or_default().trim_ascii_start();
            let head = head[..at - 1].trim_ascii_end();
            return before == after
                && (COMPARED.iter().any(|end| head.ends_with(end.as_bytes()))
                    || tail.starts_with(b"==")
                    || tail.starts_with(b"!="));
        }
        let (head, tail) = (head.trim_ascii_end(), tail.trim_ascii_start());
        before == Some(&b'\\')
            || !head.is_empty()
                && !tail.is_empty()
                && !is_quote(head.last())
                && !is_quote(tail.first())
    };
    let mut out = Vec::with_capacity(code.len());
    let mut at = 0;
    while let Some(c) = code.get(at) {
        if *c == b'.' {
            let end = at + 1 + name_len(&code[at + 1..]);
            if is_mentioned(at, end) && files.is_only_ending(&code[at..end]) {
                out.push(b'_');
                at = end;
                continue;
            }
        }
        out.push(*c);
        at += 1;
    }
    out
}

// None where the quoting is not clear, or with the object that holds the
// variables, of which the names stay.
fn without_members(code: &[u8], language: Language) -> Option<Vec<u8>> {
    static ENV: LazyLock<Regex> =
        LazyLock::new(|| regex(r"(?:^|[^A-Za-z0-9_])(?:env|environ|ENV)(?:[^A-Za-z0-9_]|$)"));
    let is_name = |at: usize| code.get(at).is_some_and(|b| is_name_byte(*b));
    let strings = strings(code, language)?;
    if ENV.is_match(code) || strings.iter().any(|string| is_name(string.end)) {
        return None;
    }
    let mut out = Vec::with_capacity(code.len());
    let mut at = 0;
    let end = code.len()..code.len();
    for string in strings.into_iter().chain(std::iter::once(end)) {
        while at < string.start {
            let is_member = code[at] == b'.'
                && name_len(code.get(at + 1..at + 2).unwrap_or_default()) > 0
                && at > 0
                && (is_name(at - 1) || b"])".contains(&code[at - 1]));
            if code[at] == b']' && is_name(at + 1) {
                return None;
            }
            if is_member {
                at += 1 + name_len(&code[at + 1..]);
            } else {
                out.push(code[at]);
                at += 1;
            }
        }
        out.extend(&code[string.clone()]);
        at = string.end;
    }
    Some(out)
}

// A program without the patterns in its strings, and without the strings that
// are names that are not protected.
fn without_patterns(code: &[u8], language: Language, files: &impl Files) -> Option<Vec<u8>> {
    let mut out = code.to_vec();
    for string in strings(code, language)?.into_iter().rev() {
        let body = string.start + 1..string.end - 1;
        let is_path = |b: &u8| b.is_ascii_alphanumeric() || b"_./-".contains(b);
        if !body.is_empty() && code[body.clone()].iter().all(is_path) {
            if files.is_harmless(&code[body.clone()]) {
                out.splice(body, *b"_");
            }
        } else {
            for b in out[body].iter_mut().filter(|b| b"*?[".contains(b)) {
                *b = b'_';
            }
        }
    }
    Some(out)
}

// Where the strings of a program stand, with their quotes. None where a comment, a
// template, a regular expression or a division may hide a quote, or where a
// string may hold code.
fn strings(code: &[u8], language: Language) -> Option<Vec<Range<usize>>> {
    let is_python = language == Language::Python;
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(c) = code.get(at) {
        match c {
            b'\'' | b'"' => {
                let holds_code = matches!(&code[..at], [.., b'f' | b'F' | b't' | b'T'])
                    || matches!(&code[..at], [.., b'f' | b'F' | b't' | b'T', b'r' | b'R']);
                if is_python && (holds_code || code[at..].starts_with(&[*c; 3])) {
                    return None;
                }
                let end = end_of_literal(code, at)?;
                found.push(at..end);
                at = end;
            }
            b'#' if is_python => return None,
            b'/' | b'`' if !is_python => return None,
            _ => at += 1,
        }
    }
    Some(found)
}

/// What a program holds that reads as a pattern of file names and is none.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Held {
    Globs,
    Subscripts,
}

impl Held {
    pub(crate) fn taken_from(self, code: &[u8]) -> Vec<u8> {
        let plain = |b: &u8| if b"[]*?".contains(b) { 1 } else { *b };
        match self {
            Self::Globs => code.iter().map(plain).collect(),
            Self::Subscripts => without_subscripts(code).unwrap_or_else(|| code.to_vec()),
        }
    }
}

/// The programs of Python and JavaScript in single quotes from which nothing
/// takes a pattern of file names, by the place where the quote stands. None of
/// them where a part of the line may do so.
pub(crate) fn unexpanded(line: &[u8]) -> Vec<(usize, Held)> {
    /// What may run a text or list files, anywhere in the line.
    static MAY_EXPAND: LazyLock<Regex> = LazyLock::new(|| {
        let names = "sh|bash|zsh|dash|ksh|ash|csh|tcsh|fish|eval|source|xargs|read|mapfile\
            |readarray|alias|function|os";
        let parts = "ssh|system|popen|Popen|subprocess|spawn|exec|child_process|glob|fnmatch\
            |listdir|iterdir|scandir|walk|pathlib|Path|shutil|fileinput|__import__|importlib\
            |compile|getattr|globals|builtins";
        regex(&format!(
            r"(?:^|[^[:alnum:]_.-])(?:{names})(?:[^[:alnum:]_.-]|$)|{parts}|<<|\$\(|`|<\(|>\(|[A-Za-z_][A-Za-z0-9_]*[[:space:]]*\(\)[[:space:]]*[{{(]|(?:^|[[:space:];&|(])PATH=|\\[[:space:]]*[;&|(]|(?:^|[[:space:];&|(])\.(?:[[:space:]]|$)"
        ))
    });
    static OPENS: LazyLock<Regex> = LazyLock::new(|| {
        regex(r"open|File|ReadStream|readdir|readDir|Glob|Bun\.file|getline|ARGV")
    });
    static LOADS: LazyLock<Regex> =
        LazyLock::new(|| regex("require|import|binding|mainModule|getBuiltinModule|module"));
    let is_filter = |bar: &usize| {
        let reader = line[bar + 1..].trim_ascii_start();
        let is_part = |b: &&u8| is_name_byte(**b) || **b == b'-';
        let len = reader.iter().take_while(is_part).count();
        let filters = "wc head tail sort uniq tr cut nl grep column";
        is_one_of(&reader[..len], filters)
    };
    let first_bar = pipes(line).next().unwrap_or(line.len());
    let last_reader = pipes(line).filter(|bar| !is_filter(bar)).last();
    let last_sign = line.iter().rposition(|b| b";&<>".contains(b));
    let mut found = Vec::new();
    let mut quote = None;
    let mut at = 0;
    while let Some(c) = line.get(at) {
        let next = line.get(at + 1);
        match quote {
            Some(b'\'') if *c == b'\'' => quote = None,
            Some(b'\'') => {}
            _ if *c == b'\\' => at += 1,
            Some(b'"') if *c == b'"' => quote = None,
            Some(b'$') if *c == b'\'' => quote = None,
            Some(_) => {}
            None if *c == b'#' && (at == 0 || b" \t;&|(".contains(&line[at - 1])) => break,
            None if *c == b'$' && next == Some(&b'\'') => {
                quote = Some(b'$');
                at += 1;
            }
            None if *c == b'\'' => {
                quote = Some(b'\'');
                let len = memchr::memchr(b'\'', &line[at + 1..]);
                if let Some((starts, len)) = Starts::behind(&line[..at]).zip(len) {
                    let code = &line[at + 1..at + 1 + len];
                    let end = at + 1 + len;
                    let is_kept = OPENS.is_match(code)
                        || last_reader.is_some_and(|bar| bar > end)
                        || match starts {
                            Starts::Python => first_bar < at || !imports_plain_modules(code),
                            Starts::Js => first_bar < at || LOADS.is_match(code),
                            Starts::Awk => pipes(code).next().is_some(),
                            Starts::Jq => false,
                        };
                    if !is_kept || starts == Starts::Python {
                        // Another command could run what the program writes.
                        if last_sign.is_some_and(|sign| sign > end) {
                            return Vec::new();
                        }
                        match starts {
                            Starts::Python if is_kept => found.push((at, Held::Subscripts)),
                            Starts::Python | Starts::Js => found.push((at, Held::Globs)),
                            Starts::Awk | Starts::Jq => {}
                        }
                        quote = None;
                        at = end;
                    }
                }
            }
            None if *c == b'"' => quote = Some(b'"'),
            None => {}
        }
        at += 1;
    }
    if quote.is_some() || !found.is_empty() && MAY_EXPAND.is_match(line) {
        return Vec::new();
    }
    found
}

// Where each `|` of a line stands. Of `|||` the first two are one sign.
fn pipes(line: &[u8]) -> impl Iterator<Item = usize> {
    let mut at = 0;
    std::iter::from_fn(move || {
        loop {
            at += memchr::memchr(b'|', line.get(at..)?)? + 1;
            if line.get(at) != Some(&b'|') {
                return Some(at - 1);
            }
            at += 1;
        }
    })
}

/// What a command starts whose program is its next word.
#[derive(Clone, Copy, PartialEq)]
enum Starts {
    Python,
    Js,
    Jq,
    Awk,
}

impl Starts {
    fn behind(before: &[u8]) -> Option<Self> {
        static START: LazyLock<Regex> = LazyLock::new(|| {
            regex(
                r#"(?:^|[;&|(])[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*=[^ \t]*[ \t]+)*(?:(?P<python>python[0-9.]*(?:[ \t]+-[A-Za-z]+)*[ \t]+-c)|(?P<js>(?:node|nodejs|bun)(?:[ \t]+-[A-Za-z][-A-Za-z0-9=]*)*[ \t]+(?:-e|-p|-pe|-ep|--eval|--print))|(?P<jq>jq(?:[ \t]+(?:-[nrjcsSaCMeR]+|--(?:raw-output|compact-output|slurp|null-input|exit-status|sort-keys|join-output|raw-input|ascii-output|tab)))*)|(?:awk|gawk|mawk)(?:[ \t]+-F[^ \t'"]+)*)[ \t]+$"#,
            )
        });
        let is_blank = |b: &u8| b" \t".contains(b);
        before.last().filter(|b| is_blank(b))?;
        // Only the words that can belong to the command, for a line may hold many.
        let mut start = before.len() + 1;
        let mut has_name = false;
        for word in before.rsplit(is_blank) {
            start -= word.len() + 1;
            let is_setting = word.get(name_len(word)) == Some(&b'=');
            if has_name && !word.is_empty() && !is_setting {
                break;
            }
            has_name |= !word.is_empty() && word[0] != b'-';
        }
        let found = START.captures(&before[start..])?;
        let is = |name| found.name(name).is_some();
        Some(match () {
            () if is("python") => Self::Python,
            () if is("js") => Self::Js,
            () if is("jq") => Self::Jq,
            () => Self::Awk,
        })
    }
}

// Whether all that a program of Python imports only works on values.
fn imports_plain_modules(code: &[u8]) -> bool {
    static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
        let name = "[A-Za-z_][A-Za-z0-9_]*";
        let list = |one: &str| {
            let one = format!(r"[ \t]*(?:{one})(?:[ \t]+as[ \t]+{name})?[ \t]*");
            format!("{one}(?:,{one})*")
        };
        let (modules, names) = (list(PLAIN), list(name));
        regex(&format!(
            r"^[ \t]*(?:import[ \t]{modules}|from[ \t]+(?:{PLAIN})[ \t]+import[ \t]{names})$"
        ))
    });
    static NAMED: LazyLock<Regex> =
        LazyLock::new(|| regex("(?:^|[^A-Za-z0-9_])import(?:[^A-Za-z0-9_]|$)"));
    let mut parts = code.split(|b| *b == b';');
    parts.all(|part| IMPORT.is_match(part) || !NAMED.is_match(part))
}

// A program of Python with nothing that reads as a pattern in `row["id"]["n"]`.
fn without_subscripts(code: &[u8]) -> Option<Vec<u8>> {
    let mut out = code.to_vec();
    let (mut at, mut is_open) = (0, false);
    while let Some(c) = code.get(at) {
        match c {
            b'#' => return None,
            b'"' if matches!(&code[..at], [.., b'f' | b'F' | b't' | b'T'])
                || matches!(&code[..at], [.., b'f' | b'F' | b't' | b'T', b'r' | b'R']) =>
            {
                return None;
            }
            b'"' => {
                let quote = if code[at..].starts_with(b"\"\"\"") {
                    3
                } else {
                    1
                };
                at += quote;
                while !code[at..].starts_with(&b"\"\"\""[..quote]) {
                    at += 1 + usize::from(code.get(at)? == &b'\\');
                    code.get(at)?;
                }
                at += quote;
                continue;
            }
            b'[' if code.get(at + 1) == Some(&b'"') => {
                is_open = true;
                out[at] = 1;
            }
            b']' if is_open => {
                is_open = false;
                out[at] = 1;
            }
            _ => {}
        }
        at += 1;
    }
    (!is_open).then_some(out)
}

/// A program without the brackets of `load(f)['a']['b']`, which read as a pattern.
/// Those in its strings stay, and None where a string may start unseen.
pub(crate) fn without_subscripts_of_calls(code: &[u8], language: Language) -> Option<Vec<u8>> {
    static SUBSCRIPTS: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"\)(?:\[(?:'[\w-]+'|"[\w-]+"|\w+)\])+"#));
    // An HTML comment and a first line `#!` hide quotes in JavaScript.
    let hides = |c: &[u8]| holds(code, c);
    if !matches!(language, Language::Python | Language::Js)
        || hides(b"<!--")
        || hides(b"-->")
        || hides(b"#!")
    {
        return None;
    }
    let mut strings = strings(code, language)?.into_iter().peekable();
    let mut out = code.to_vec();
    for found in SUBSCRIPTS.find_iter(code) {
        while strings.next_if(|s| s.end <= found.start()).is_some() {}
        if strings.peek().is_none_or(|s| s.start > found.start()) {
            for b in out[found.range()].iter_mut().filter(|b| b"[]".contains(b)) {
                *b = 1;
            }
        }
    }
    Some(out)
}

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

#[cfg(test)]
mod tests {
    use super::*;

    struct Disk;

    impl Files for Disk {
        fn is_only_ending(&self, name: &[u8]) -> bool {
            name == b".p8"
        }

        fn is_harmless(&self, name: &[u8]) -> bool {
            name == b"env.ts"
        }
    }

    #[test]
    fn a_member_an_ending_and_a_pattern_name_no_file() {
        use Language::{Js, Python};
        for (text, language, left) in [
            ("f(x.key, 'a.key')", Python, "f(x, 'a.key')"),
            ("d['a'].c()", Python, "d['a']()"),
            ("f(process.env, x.key)", Js, "f(process.env, x.key)"),
            ("a / b.key", Js, "a / b.key"),
            ("a.key # it's", Python, "a.key # it's"),
            ("f(f'{x.key}')", Python, "f(f'{x.key}')"),
            ("f('''a''', x.key)", Python, "f('''a''', x.key)"),
            ("e['n']v.key", Python, "e['n']v.key"),
            ("x.endswith('.p8')", Python, "x('_')"),
            ("f('.p8' == x)", Js, "f('_' == x)"),
            ("f('.p8')", Js, "f('.p8')"),
            ("f('keys (.p8) stay')", Js, "f('keys (_) stay')"),
            ("open('.p8' == x)", Python, "open('.p8' == x)"),
            ("f('id_*', 'env.ts')", Python, "f('id__', '_')"),
            ("import re; f('id_*')", Python, "import re; f('id__')"),
            ("import os; f('id_*')", Python, "import os; f('id_*')"),
            ("import re.x; f('id_*')", Python, "import re; f('id_*')"),
            ("require('fs'); f('id_*')", Js, "require('fs'); f('id_*')"),
        ] {
            let found = what_may_name_a_file(text.as_bytes(), language, &Disk);
            assert_eq!(String::from_utf8(found).unwrap(), left, "{text}");
        }
    }

    #[test]
    fn subscripts_behind_a_call_are_no_pattern() {
        use Language::{Js, Python};
        let left = |text: &str, language| {
            let code = without_subscripts_of_calls(text.as_bytes(), language)?;
            Some(String::from_utf8(code).unwrap().replace('\u{1}', "_"))
        };
        for (text, code) in [
            ("f(x)['a'][\"b-c\"][0][i].d", "f(x)_'a'__\"b-c\"__0__i_.d"),
            ("f(g(x)['a'])['b']", "f(g(x)_'a'_)_'b'_"),
            ("f(x)['a.b']['c']", "f(x)['a.b']['c']"),
            ("f(x)['a']['.b']['c']", "f(x)_'a'_['.b']['c']"),
            ("f(x) ['a']", "f(x) ['a']"),
            ("x['a']['b']", "x['a']['b']"),
            ("'f(x)[a]', f(x)[a]", "'f(x)[a]', f(x)_a_"),
            ("f(x)[a], 'f(x)[a]'", "f(x)_a_, 'f(x)[a]'"),
            ("\"f(x)['a'][b]\"", "\"f(x)['a'][b]\""),
            ("'\\'f(x)[a]', f(')')['a']", "'\\'f(x)[a]', f(')')_'a'_"),
            ("'f(x)'['a']", "'f(x)'['a']"),
        ] {
            assert_eq!(left(text, Python).as_deref(), Some(code), "{text}");
            assert_eq!(left(text, Js).as_deref(), Some(code), "{text}");
        }
        for (text, language) in [
            ("f(x)['a']; it's", Python),
            ("f(x)['a'] # b", Python),
            ("f(x)['a'], f'b'", Python),
            ("f(x)['a'], Rb'b', fR\"b\"", Python),
            ("f(x)['a'], '''b'''", Python),
            ("f(x)['a'], \"\"\"b\"\"\"", Python),
            ("f(x)['a', 'b\nc'", Python),
            ("f(x)['a'] // b", Js),
            ("f(x)['a'] /* b */", Js),
            ("f(x)['a'], /b/", Js),
            ("f(x)['a'], `b`", Js),
            ("f(x)['a'] <!-- b", Js),
            ("f(x)['a']\n--> b", Js),
            ("#!b\nf(x)['a']", Js),
            ("f(x)['a']", Language::Ruby),
        ] {
            assert_eq!(left(text, language), None, "{text}");
        }
    }

    #[test]
    fn a_program_that_nothing_expands_holds_no_pattern() {
        let left = |line: &str| {
            let (at, held) = unexpanded(line.as_bytes()).pop()?;
            let code = line[at + 1..].split('\'').next()?;
            let left = held.taken_from(code.as_bytes());
            Some(String::from_utf8(left).unwrap().replace('\u{1}', "_"))
        };
        for (line, code) in [
            ("node -e 'f(/id[a]*/)'", Some("f(/id_a__/)")),
            ("A=1 bun -p 'f(/a?/)' || ls | wc", Some("f(/a_/)")),
            ("python3 -u -c 'f(\"a*\")' | head", Some("f(\"a_\")")),
            (
                "python3 -c 'open(x[\"a\"], \"b*\")'",
                Some("open(x_\"a\"_, \"b*\")"),
            ),
            (
                "python3 -c 'import yaml; f(\"a*\")'",
                Some("import yaml; f(\"a*\")"),
            ),
            ("node -e 'require(\"a*\")'", None),
            ("node -e 'f(/a*/)' | sh", None),
            ("node -e 'f(/a*/)' | jq .", None),
            ("node -e 'f(/a*/)' > b", None),
            ("ls | node -e 'f(/a*/)'", None),
            ("timeout 5 node -e 'f(/a*/)'", None),
            ("ls 'a'; A=1 node -e 'f(/a*/)'", Some("f(/a_/)")),
            ("jq -r '.a' b; node -e 'f(/a*/)'", None),
            ("jq '.a' b | sh; node -e 'f(/a*/)'", None),
            ("awk '{print}' b; node -e 'f(/a*/)'", None),
            ("awk '/a|b/' b; node -e 'f(/a*/)'", None),
            ("awk '/a||b/' b | node -e 'f(/a*/)'", None),
            (
                "awk '/a[|]/' b; python3 -c 'f(x[\"a\"])'",
                Some("f(x_\"a\"_)"),
            ),
            ("node -e 'f(/a*/)' \"b", None),
            ("node -e 'f(/a*/)' $'a\\' b' # it's", Some("f(/a_/)")),
        ] {
            assert_eq!(left(line).as_deref(), code, "{line}");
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
}
