//! Finds the commands that code of another language starts:
//! `os.system("cd x; make")`, `spawn("make", ["x"])`, `%x(make)`.

use std::cell::OnceCell;
use std::collections::HashSet;
use std::sync::LazyLock;

use cmdfacts::text::{holds, is_name_byte, is_one_of};
use regex::bytes::Regex;

use super::spread::names_secret;
use crate::rules::code_text::Language;

/// How far the arguments of all calls are followed, for each byte of the code.
const FURTHEST: usize = 16;

static STARTS: LazyLock<Regex> = LazyLock::new(|| {
    let names = "system|exec(?:File)?(?:Sync)?|exec[lv]p?e?|[pP]open[23e]*|spawn(?:Sync|[lv]p?e?)?\
        |posix_spawnp?|run|call|check_call|check_output|getoutput|getstatusoutput|shell_exec|passthru\
        |capture2e?|capture3|pipeline(?:_[rw]+)?|proc_open|create_subprocess_(?:shell|exec)|Command";
    let call = format!(r#"\b(?:(?P<name>{names})|os\.execute|do shell script)[ \t]*[("'`\[]"#);
    // Perl starts what stands beside a `|` in the arguments of `open`.
    let others = r#"\bopen(?P<pipe>[ \t(])|(?:\bqx[ \t]*|%x)(?P<quoted>[({\[</|!])"#;
    // awk: `"make" | getline x` and `print x | "make"`.
    let awk = r#""(?P<from>(?:[^"\\]|\\.)*)"[ \t]*\|&?[ \t]*getline\b|\bprintf?\b[^\n;{}|]*\|[ \t]*"(?P<to>(?:[^"\\]|\\.)*)"|\b(?P<variable>\w+)[ \t]*\|&?[ \t]*getline\b"#;
    Regex::new(&format!("{call}|{others}|{awk}")).expect("the pattern can be read")
});

/// A command in code.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Started {
    pub text: Vec<u8>,
    /// Whether the code starts it for sure.
    pub is_sure: bool,
    /// Whether a shell reads it.
    pub has_shell: bool,
}

/// The modules that start programs, by the names that the code gives them, and
/// what it takes out of them.
#[derive(Default)]
struct Modules {
    names: HashSet<Vec<u8>>,
    functions: HashSet<Vec<u8>>,
    /// Whether every `x.run` starts one, as with nox and fabric.
    any_run: bool,
}

impl Modules {
    fn of(code: &[u8], language: Language) -> Self {
        static NAMED: LazyLock<Regex> = LazyLock::new(|| {
            const MODULE: &str = "subprocess|(?:node:)?child_process";
            const CALL: &str =
                r"(?:exec\w*|spawn\w*|run|call|check_\w+|get\w*output|[pP]open|system)";
            let patterns = [
                r"\bsubprocess\s+as\s+(?P<a>\w+)".to_string(),
                format!(
                    r#"\b(?P<b>\w+)\s*=[^\n;=]*(?:import\w*|require)\s*\(\s*["'](?:{MODULE})["']\s*\)\s*(?:[;,\n]|$)"#
                ),
                format!(r#"\bimport\s+(?:\*\s+as\s+)?(?P<c>\w+)\s+from\s+["'](?:{MODULE})["']"#),
                r"\bfrom\s+subprocess\s+import\s+(?P<list>\([^)]*\)|[^\n;]*)".to_string(),
                r"\b(?:exec|spawn)(?:File)?(?:Sync)?\s*(?::|\bas\b)\s*(?P<d>\w+)".to_string(),
                r"\b(?P<e>\w+)\s*=\s*(?:\w+\.)*promisify\s*\(".to_string(),
                format!(r"\b(?P<f>\w+)\s*=\s*(?:\w+\.)+{CALL}\s*(?:[;\n]|$)"),
            ];
            Regex::new(&patterns.join("|")).expect("the pattern can be read")
        });
        let mut modules = Modules::default();
        if ![&b"subprocess"[..], b"child_process", b"promisify", b"os."]
            .iter()
            .any(|word| holds(code, word))
        {
            modules.any_run = language == Language::Python && names_a_runner(code);
            return modules;
        }
        modules
            .names
            .extend([b"subprocess".to_vec(), b"child_process".to_vec()]);
        for named in NAMED.captures_iter(code) {
            let get = |name| named.name(name).map(|m| m.as_bytes().to_vec());
            modules
                .names
                .extend(["a", "b", "c"].into_iter().filter_map(get));
            modules
                .functions
                .extend(["d", "e", "f"].into_iter().filter_map(get));
            let list = named.name("list").map_or(&b""[..], |m| m.as_bytes());
            // `run as r` names r.
            for one in list.split(|b| b",()".contains(b)) {
                let name = one
                    .rsplit(|b| !is_name_byte(*b))
                    .find(|word| !word.is_empty());
                modules.functions.extend(name.map(<[u8]>::to_vec));
                if one.trim_ascii() == b"*" {
                    modules
                        .functions
                        .extend([b"run".to_vec(), b"call".to_vec()]);
                }
            }
        }
        modules.any_run = language == Language::Python && names_a_runner(code);
        modules
    }

    // Whether a call of this name, behind this text, starts a program. `run`,
    // `call` and `exec` are names of other things too.
    fn starts(&self, name: &[u8], before: &[u8], language: Language) -> bool {
        use Language::{Awk, Js, Lua, Make, Other, Perl, Php, Python, Ruby};
        let before = [&b"."[..], b"->", b"::"]
            .iter()
            .find_map(|mark| before.strip_suffix(*mark));
        let is_of_module = before.is_some_and(|before| {
            let line = before
                .rsplit(|b| b"\n;".contains(b))
                .next()
                .unwrap_or(before);
            let start = line.iter().rposition(|b| !is_name_byte(*b));
            let word = &line[start.map_or(0, |at| at + 1)..];
            self.names.contains(word)
                || is_one_of(word, "Kernel Process cp childProcess")
                || line.ends_with(b")")
                    && ["subprocess", "child_process", "getRuntime"]
                        .iter()
                        .any(|module| holds(line, module.as_bytes()))
        });
        match name {
            b"run" | b"call" => {
                before.is_none() && self.functions.contains(name)
                    || language == Python
                        && (is_of_module || name == b"run" && before.is_some() && self.any_run)
            }
            b"exec" => match language {
                Js | Ruby | Perl | Php | Other => before.is_none() || is_of_module,
                Python | Lua | Awk | Make => false,
            },
            b"Command" => language == Js && before.is_some_and(|b| b.ends_with(b"Deno")),
            // A name of prompts, among others.
            b"system" | b"popen" => language != Js,
            _ if name.starts_with(b"pipeline") => language == Ruby,
            _ => language != Make,
        }
    }
}

fn names_a_runner(code: &[u8]) -> bool {
    static RUNNERS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:import|from)\b[^\n;]*\b(?:nox|invoke|fabric|pexpect)\b")
            .expect("the pattern can be read")
    });
    RUNNERS.is_match(code)
}

// The recipes of a Makefile as a shell gets them: `$(X)` is `${X}` there, and
// `$$` is `$`.
fn recipes(code: &[u8]) -> Started {
    let mut text = Vec::with_capacity(code.len());
    let mut at = 0;
    while let Some(byte) = code.get(at) {
        at += 1;
        text.push(*byte);
        if *byte == b'\t' {
            // `@curl x`: the line is not shown.
            let marks = code[at..].iter().take_while(|b| b"@+-".contains(b));
            at += marks.count();
        }
        if *byte != b'$' {
            continue;
        }
        if code.get(at) == Some(&b'$') {
            at += 1;
        } else if let Some(inner) = code[at..].strip_prefix(b"(") {
            let len = inner.iter().take_while(|b| is_name_byte(**b)).count();
            if inner.get(len) == Some(&b')') && names_secret(&inner[..len]) {
                text.extend([b"{", &inner[..len], b"}"].concat());
                at += len + 2;
            }
        }
    }
    Started {
        text,
        is_sure: false,
        has_shell: true,
    }
}

/// What the code starts, or None if there is too much of it to follow.
pub fn of(code: &[u8], language: Language) -> Option<Vec<Started>> {
    if language == Language::Make {
        return Some(vec![recipes(code)]);
    }
    let mut found = Vec::new();
    let mut left = code.len().saturating_mul(FURTHEST).max(1 << 16);
    let mut names: HashSet<Vec<u8>> = HashSet::new();
    let modules = OnceCell::new();
    let modules = || modules.get_or_init(|| Modules::of(code, language));
    // The variables that each call starts, with its place.
    let mut started: Vec<(usize, Vec<Vec<u8>>)> = Vec::new();
    for call in STARTS.captures_iter(code) {
        let end = call.get(0).map_or(0, |all| all.end());
        if let Some(name) = call.name("name") {
            if !modules().starts(name.as_bytes(), &code[..name.start()], language) {
                continue;
            }
        }
        if let Some(command) = call.name("from").or(call.name("to")) {
            found.push((unescaped(command.as_bytes()), true));
        } else if let Some(name) = call.name("variable") {
            names.insert(name.as_bytes().to_vec());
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
            found.push((rest[..len].to_vec(), true));
        } else {
            // A quote or a bracket is the first argument itself.
            let is_open = code[..end].ends_with(b"(");
            let is_pipe = call.name("pipe").is_some();
            let from = if is_open || is_pipe { end } else { end - 1 };
            let args = Args::of(&code[from..], is_open);
            left = left.checked_sub(args.len)?;
            let raw = &code[from..from + args.len];
            if !is_pipe {
                names.extend(args.names.iter().cloned());
                let mut known = args.names.clone();
                if holds(raw, b"\"-c\"") || holds(raw, b"'-c'") {
                    let words = raw.split(|b| !is_name_byte(*b));
                    known.extend(words.map(<[u8]>::to_vec));
                }
                if !known.is_empty() {
                    started.push((from, known));
                }
            }
            let name = call.name("name").map_or(&b""[..], |name| name.as_bytes());
            let is_direct = !args.list.is_empty()
                || name.starts_with(b"spawn")
                || name.starts_with(b"execFile")
                || is_one_of(
                    name,
                    "run execl execle execlp execlpe execv execve execvp execvpe",
                );
            let has_shell = !is_direct || holds(raw, b"shell");
            let commands = args.commands(is_pipe).into_iter();
            found.extend(commands.map(|text| (text, has_shell)));
        }
    }
    // `r("make")` behind `from subprocess import run as r`, and `sh("make")`
    // behind `def sh(c): return subprocess.run(c)`
    let is_read = |name: &&Vec<u8>| STARTS.is_match(&[name, &b"("[..]].concat());
    let mut functions = modules().functions.clone();
    functions.retain(|name| !is_read(&name));
    functions.extend(own_functions(code, &started));
    for name in &functions {
        // To look for a name takes far less time than to read a call.
        left = left.checked_sub(code.len() / 64)?;
        for at in memchr::memmem::find_iter(code, name) {
            let from = at + name.len();
            let is_part = match &code[..at] {
                before if before.ends_with(b"self.") || before.ends_with(b"this.") => false,
                [.., b] => is_name_byte(*b) || *b == b'.',
                [] => false,
            };
            if is_part || code.get(from) != Some(&b'(') {
                continue;
            }
            let args = Args::of(&code[from + 1..], true);
            left = left.checked_sub(args.len)?;
            names.extend(args.names.iter().cloned());
            if args.list.is_empty() && args.plain.len() > 1 {
                found.push((line(&args.plain), true));
            } else {
                found.extend(args.commands(false).into_iter().map(|text| (text, true)));
            }
        }
    }
    let sure = |(text, has_shell)| Started {
        text,
        is_sure: true,
        has_shell,
    };
    let mut found: Vec<Started> = found.into_iter().map(sure).collect();
    if !names.is_empty() {
        // The command is in a variable, so it may be any text of the code.
        found.extend(texts(code, &names));
    }
    Some(found)
}

// The functions of the code that start what they are given.
fn own_functions(code: &[u8], started: &[(usize, Vec<Vec<u8>>)]) -> HashSet<Vec<u8>> {
    static DEFINES: LazyLock<Regex> = LazyLock::new(|| {
        let named = r"\b(?:def|function|sub)\s+(?P<a>\w+)\s*\((?P<p>[^)]*)\)";
        let arrow = r"\b(?P<b>\w+)\s*=\s*(?:async\s*)?\(?(?P<q>[^()=;\n]*)\)?\s*=>";
        Regex::new(&format!("{named}|{arrow}")).expect("the pattern can be read")
    });
    let mut found = HashSet::new();
    if started.is_empty() {
        return found;
    }
    let mut calls = started.iter().peekable();
    let mut defines = DEFINES.captures_iter(code).peekable();
    while let Some(define) = defines.next() {
        let start = define.get(0).map_or(0, |all| all.start());
        let next = defines.peek().and_then(|next| next.get(0));
        let end = next.map_or(code.len(), |all| all.start());
        let get = |a, b| {
            define
                .name(a)
                .or(define.name(b))
                .map_or(&b""[..], |m| m.as_bytes())
        };
        let given: Vec<&[u8]> = get("p", "q")
            .split(|b| *b == b',')
            .filter_map(|one| {
                let from = one.iter().position(|b| is_name_byte(*b))?;
                let len = one[from..].iter().take_while(|b| is_name_byte(**b)).count();
                Some(&one[from..from + len])
            })
            .filter(|name| !is_one_of(name, "self this cls"))
            .collect();
        while calls.next_if(|(at, _)| *at < start).is_some() {}
        while let Some((_, names)) = calls.next_if(|(at, _)| *at < end) {
            if names.iter().any(|name| given.contains(&&name[..])) {
                found.insert(get("a", "b").to_vec());
            }
        }
    }
    found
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
                    found.push(Started {
                        text,
                        is_sure,
                        has_shell: true,
                    });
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
                    has_shell: false,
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
    use super::{Language, Started, of};

    #[test]
    fn code_starts_the_commands_in_its_calls() {
        let cases: [(&str, &[&str]); 24] = [
            (r#"os.system("a; b")"#, &["a; b"]),
            (r#"os.system('a "b"')"#, &["a \"b\""]),
            (r#"x = getoutput(f"a {b}")"#, &["a {b}"]),
            (r#"subprocess.run("""a "b" c""")"#, &["a \"b\" c"]),
            (r#"subprocess.run(["a", "b c"], text=True)"#, &["a 'b c'"]),
            (r#"subprocess.run(args=["a", "b"])"#, &["a b"]),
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
            let found = of(code.as_bytes(), Language::Python).unwrap();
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
            let code = format!("from subprocess import run\n{code}");
            let found = of(code.as_bytes(), Language::Python).unwrap();
            assert!(
                found.iter().all(|one| one.is_sure == is_sure),
                "{code}: {found:?}"
            );
            assert_eq!(said(&found), expected, "{code}");
        }
    }

    #[test]
    fn code_with_too_many_open_calls_is_not_followed() {
        let found = |code: String| of(code.as_bytes(), Language::Ruby);
        assert_eq!(found("system(".repeat(10_000)), None);
        assert!(found("system('a b');".repeat(100_000)).is_some());
    }

    fn said(found: &[Started]) -> Vec<&str> {
        let texts = found.iter().map(|one| std::str::from_utf8(&one.text));
        texts.collect::<Result<_, _>>().unwrap()
    }
}
