//! Finds the commands that code of another language starts:
//! `os.system("cd x; make")`, `spawn("make", ["x"])`, `%x(make)`.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::bytes::Regex;

/// How far the arguments of all calls are followed, for each byte of the code.
const FURTHEST: usize = 16;

static STARTS: LazyLock<Regex> = LazyLock::new(|| {
    let names = "system|exec(?:File)?(?:Sync)?|exec[lv]p?e?|[pP]open[23e]*|spawn(?:Sync|[lv]p?e?)?\
        |run|call|check_call|check_output|getoutput|getstatusoutput|shell_exec|passthru\
        |capture2e?|capture3|pipeline(?:_[rw]+)?|proc_open|create_subprocess_(?:shell|exec)|Command";
    let call = format!(r#"\b(?:{names}|os\.execute|do shell script)[ \t]*[("'`\[]"#);
    // Perl starts what stands beside a `|` in the arguments of `open`.
    let others = r#"\bopen(?P<pipe>[ \t(])|(?:\bqx[ \t]*|%x)(?P<quoted>[({\[</|!])"#;
    // awk: `"make" | getline x` and `print x | "make"`.
    let awk = r#""(?P<from>(?:[^"\\]|\\.)*)"[ \t]*\|&?[ \t]*getline\b|\bprintf?\b[^\n;{}|]*\|[ \t]*"(?P<to>(?:[^"\\]|\\.)*)""#;
    Regex::new(&format!("{call}|{others}|{awk}")).expect("the pattern can be read")
});

/// Whether a command names a file with code, which any program may run:
/// `uv run a.py`.
pub fn names_code(command: &[u8]) -> bool {
    static FILES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\.(?:py|rb|pl|php|lua|[cm]?[jt]s)\b").expect("the pattern can be read")
    });
    FILES.is_match(command)
}

/// A command in code, and whether the code starts it for sure.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Started {
    pub text: Vec<u8>,
    pub is_sure: bool,
}

/// What the code starts, or None if there is too much of it to follow.
pub fn of(code: &[u8]) -> Option<Vec<Started>> {
    let mut found = Vec::new();
    let mut left = code.len().saturating_mul(FURTHEST).max(1 << 16);
    let mut names: HashSet<Vec<u8>> = HashSet::new();
    for call in STARTS.captures_iter(code) {
        let end = call.get(0).map_or(0, |all| all.end());
        if let Some(command) = call.name("from").or(call.name("to")) {
            found.push(unescaped(command.as_bytes()));
        } else if let Some(open) = call.name("quoted") {
            let close = match open.as_bytes()[0] {
                b'(' => b')',
                b'{' => b'}',
                b'[' => b']',
                b'<' => b'>',
                same => same,
            };
            let rest = &code[end..];
            let len = rest.iter().position(|b| *b == close);
            let len = len.unwrap_or(rest.len());
            left = left.checked_sub(len)?;
            found.push(rest[..len].to_vec());
        } else {
            // A quote or a bracket is the first argument itself.
            let is_open = code[..end].ends_with(b"(");
            let is_pipe = call.name("pipe").is_some();
            let from = if is_open || is_pipe { end } else { end - 1 };
            let args = Args::of(&code[from..], is_open);
            left = left.checked_sub(args.len)?;
            if !is_pipe {
                names.extend(args.names.iter().cloned());
            }
            found.extend(args.commands(is_pipe));
        }
    }
    let sure = |text| Started {
        text,
        is_sure: true,
    };
    let mut found: Vec<Started> = found.into_iter().map(sure).collect();
    if !names.is_empty() {
        // The command is in a variable, so it may be any text of the code.
        found.extend(texts(code, &names));
    }
    Some(found)
}

/// The texts among the arguments of a call.
#[derive(Default)]
struct Args {
    /// Those that stand by themselves, each with its place among all.
    plain: Vec<Vec<u8>>,
    /// The first list of texts.
    list: Vec<Vec<u8>>,
    /// Whether the call starts with a list.
    list_first: bool,
    /// The names in the first argument, up to a text.
    names: Vec<Vec<u8>>,
    len: usize,
}

impl Args {
    fn of(code: &[u8], is_open: bool) -> Self {
        let mut args = Args::default();
        let mut around: Vec<u8> = Vec::new();
        let mut lists = 0;
        let mut at = 0;
        let mut is_first = true;
        while let Some(&c) = code.get(at) {
            match c {
                b'"' | b'\'' | b'`' => {
                    let (text, len) = quoted(&code[at..]);
                    at += len;
                    is_first = false;
                    match around.iter().any(|b| *b != b'(') {
                        false => args.plain.push(text),
                        true if lists == 1 && !around.contains(&b'{') => args.list.push(text),
                        true => {}
                    }
                    continue;
                }
                b'(' | b'[' | b'{' => {
                    if c == b'[' && args.list.is_empty() {
                        lists = 1;
                        args.list_first |= args.plain.is_empty();
                    }
                    around.push(c);
                }
                b')' | b']' | b'}' => {
                    if around.pop().is_none() {
                        break;
                    }
                    if c == b']' && !args.list.is_empty() {
                        lists = 2;
                    }
                }
                // Without a parenthesis the line ends the call.
                b';' | b'\n' if !is_open && around.is_empty() => break,
                b',' if around.is_empty() => is_first = false,
                _ => {
                    // `f"..."` is a text too.
                    let rest = &code[at..];
                    let name = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
                    let len = rest.iter().take_while(|b| name(b)).count();
                    // `%w[make x]` and `qw(make x)` are lists.
                    let is_ruby = code[..at].ends_with(b"%");
                    let start = match rest {
                        [b'q', b'w', b'(' | b'[', ..] => Some(3),
                        [b'w', b'(' | b'[', ..] if is_ruby => Some(2),
                        _ => None,
                    };
                    if let Some(start) = start {
                        let close = if rest[start - 1] == b'[' { b']' } else { b')' };
                        let end = rest.iter().position(|b| *b == close);
                        let words = &rest[start..end.unwrap_or(rest.len())];
                        let words = words.split(u8::is_ascii_whitespace);
                        let words = words.filter(|word| !word.is_empty());
                        args.list.extend(words.map(<[u8]>::to_vec));
                        args.list_first |= args.plain.is_empty();
                        at += end.map_or(rest.len(), |end| end + 1);
                        is_first = false;
                        continue;
                    }
                    let is_prefix = matches!(rest.get(len), Some(b'"' | b'\'')) && len < 3;
                    // `args=`
                    let is_key = rest.get(len) == Some(&b'=');
                    if is_first && len > 0 && !is_prefix && !is_key {
                        args.names.push(rest[..len].to_vec());
                    }
                    at += len.max(1);
                    continue;
                }
            }
            at += 1;
        }
        args.len = at;
        args
    }

    fn commands(self, is_pipe: bool) -> Vec<Vec<u8>> {
        if is_pipe {
            let trim = |text: &Vec<u8>| {
                let text = text.trim_ascii();
                let text = text.strip_prefix(b"|").or(text.strip_suffix(b"|"))?;
                Some(text.to_vec())
            };
            let is_started = self.plain.iter().any(|text| trim(text).is_some());
            let texts = self.plain.iter().filter(|text| *text != b"-|");
            let texts: Vec<_> = texts
                .map(|text| trim(text).unwrap_or(text.clone()))
                .collect();
            return if is_started {
                vec![texts.join(&b' ')]
            } else {
                Vec::new()
            };
        }
        let mut found = Vec::new();
        if !self.list.is_empty() {
            found.push(line(&self.list));
            if let Some(first) = self.plain.first().filter(|_| !self.list_first) {
                found.push([&first[..], b" ", &line(&self.list)].concat());
            }
        } else if let Some(first) = self.plain.first() {
            found.push(first.clone());
        }
        if self.plain.len() > 1 {
            // `"make " + x + " y"`, and `execlp("make", "make", "y")`.
            found.push(self.plain.join(&b' '));
            found.push(line(&self.plain));
            found.push(line(&self.plain[1..]));
        }
        found
    }
}

// The words of a list as a shell would get them.
fn line(words: &[Vec<u8>]) -> Vec<u8> {
    let plain = |b: &u8| b.is_ascii_alphanumeric() || b"_./:=@%+-".contains(b);
    let word = |word: &Vec<u8>| match word.iter().all(plain) {
        true => word.clone(),
        false => {
            let inner: Vec<&[u8]> = word.split(|b| *b == b'\'').collect();
            [b"'", &inner.join(&br"'\''"[..])[..], b"'"].concat()
        }
    };
    let words: Vec<_> = words.iter().map(word).collect();
    words.join(&b' ')
}

// The text that starts here with its quote, and how long it is there.
fn quoted(code: &[u8]) -> (Vec<u8>, usize) {
    let quote = code[0];
    let three = [quote; 3];
    let mark = if code.starts_with(&three) {
        &three[..]
    } else {
        &code[..1]
    };
    let mut at = mark.len();
    while at < code.len() && !code[at..].starts_with(mark) {
        at += if code[at] == b'\\' { 2 } else { 1 };
    }
    let end = at.min(code.len());
    let len = (end + mark.len()).min(code.len());
    (unescaped(&code[mark.len().min(end)..end]), len)
}

fn unescaped(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.iter();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => out.extend(match bytes.next() {
                Some(b'n') => Some(b'\n'),
                Some(b't') => Some(b'\t'),
                next => next.copied(),
            }),
            byte => out.push(*byte),
        }
    }
    out
}

// Every text of the code that may be a command: what one of these variables
// gets for sure, and any other of more than one word or list of texts.
fn texts(code: &[u8], names: &HashSet<Vec<u8>>) -> Vec<Started> {
    let gets = |before: &[u8]| {
        let name = before.trim_ascii_end().strip_suffix(b"=")?.trim_ascii_end();
        let is_name = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
        let start = name
            .iter()
            .rposition(|b| !is_name(b))
            .map_or(0, |at| at + 1);
        names.contains(&name[start..]).then_some(())
    };
    let mut found = Vec::new();
    // The texts of a list, and whether one of the variables gets it.
    let mut list: Option<(Vec<Vec<u8>>, bool)> = None;
    let mut at = 0;
    while let Some(&c) = code.get(at) {
        // The one in `it's` starts no text, but the one in `f'...'` does.
        let is_inner = match code[..at] {
            [.., a, b] if b.is_ascii_alphabetic() => a.is_ascii_alphanumeric(),
            [.., b] => b.is_ascii_digit(),
            [] => false,
        };
        match c {
            b'"' | b'\'' | b'`' if c != b'\'' || !is_inner => {
                let (text, len) = quoted(&code[at..]);
                let is_long = len > 1 && code[at + 1..].starts_with(&[c, c]);
                let is_open = !is_long && c != b'`' && code[at..at + len].contains(&b'\n');
                if is_open {
                    at += 1;
                    continue;
                }
                if let Some((list, _)) = &mut list {
                    list.push(text.clone());
                }
                let is_sure = gets(&code[..at]).is_some();
                if is_sure || text.iter().any(u8::is_ascii_whitespace) {
                    found.push(Started { text, is_sure });
                }
                at += len;
                continue;
            }
            b'[' => list = Some((Vec::new(), gets(&code[..at]).is_some())),
            b']' => {
                let list = list
                    .take()
                    .filter(|(list, is_sure)| *is_sure || list.len() > 1);
                found.extend(list.map(|(list, is_sure)| Started {
                    text: line(&list),
                    is_sure,
                }));
            }
            _ => {}
        }
        at += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{Started, of};

    #[test]
    fn code_starts_the_commands_in_its_calls() {
        let cases: [(&str, &[&str]); 24] = [
            (r#"os.system("a; b")"#, &["a; b"]),
            (r#"os.system('a "b"')"#, &["a \"b\""]),
            (r#"x = getoutput(f"a {b}")"#, &["a {b}"]),
            (r#"run("""a "b" c""")"#, &["a \"b\" c"]),
            (r#"run(["a", "b c"], text=True)"#, &["a 'b c'"]),
            (r#"run(args=["a", "b"])"#, &["a b"]),
            (r#"spawn("a", ["b", "c"], {x: ["d"]})"#, &["b c", "a b c"]),
            (r#"execSync("a", {x: ["d"]})"#, &["a"]),
            (r#"execlp("a", "a", "b")"#, &["a", "a a b", "a a b", "a b"]),
            (r#"system "a b"; c "d""#, &["a b"]),
            ("puts %x(a b)", &["a b"]),
            ("print qx{a b}", &["a b"]),
            (r#"open(F, "a b |")"#, &["a b "]),
            (r#"open(my $f, "-|", "a", "b")"#, &["a b"]),
            (r#"open("a", "w")"#, &[]),
            (r#""a \"b\"" | getline x"#, &["a \"b\""]),
            (r#"print "x" | "a b""#, &["a b"]),
            ("system(*%w[a b])", &["a b"]),
            ("system(qw(a b));", &["a b"]),
            (r#"do shell script "a b""#, &["a b"]),
            (r#"os.execute("a")"#, &["a"]),
            (r#"cursor.execute("a")"#, &[]),
            ("def run(): pass", &[]),
            (r#"system("a"#, &["a"]),
        ];
        for (code, expected) in cases {
            let found = of(code.as_bytes()).unwrap();
            assert!(found.iter().all(|one| one.is_sure), "{code}: {found:?}");
            assert_eq!(said(&found), expected, "{code}");
        }
    }

    #[test]
    fn a_command_in_a_variable_may_be_any_text() {
        let cases: [(&str, &[&str], bool); 7] = [
            ("c = 'a'; run(c)", &["a"], true),
            ("s.c = 'a'; run(split(s.c))", &["a"], true),
            ("c = ['a', 'b']\nrun(c, x=1)", &["a b"], true),
            ("for c in ['a b', 'c']: run(c)", &["a b", "'a b' c"], false),
            ("if c == 'a': run(c) # it's\nx('b c')", &["b c"], false),
            ("d = 'a'; run(c)", &[], false),
            ("x('b c')", &[], false),
        ];
        for (code, expected, is_sure) in cases {
            let found = of(code.as_bytes()).unwrap();
            assert!(
                found.iter().all(|one| one.is_sure == is_sure),
                "{code}: {found:?}"
            );
            assert_eq!(said(&found), expected, "{code}");
        }
    }

    #[test]
    fn code_with_too_many_open_calls_is_not_followed() {
        assert_eq!(of("run(".repeat(10_000).as_bytes()), None);
        assert!(of("run('a b');".repeat(100_000).as_bytes()).is_some());
    }

    fn said(found: &[Started]) -> Vec<&str> {
        let texts = found.iter().map(|one| std::str::from_utf8(&one.text));
        texts.collect::<Result<_, _>>().unwrap()
    }
}
