//! Finds the commands that code of another language starts:
//! `os.system("cd x; make")`, `spawn("make", ["x"])`, `%x(make)`.

#[path = "values.rs"]
mod values;

use std::cell::OnceCell;
use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;

use cmdfacts::text::{holds, is_name_byte, is_one_of};
use regex::bytes::Regex;

use super::spread::names_secret;
use crate::rules::code_text::Language;
use values::{Arg, Call, Code, To, Value, holes, is_bare_call, long_text};

pub use values::UNKNOWN;

/// How far the arguments of all calls are followed, for each byte of the code.
const FURTHEST: usize = 16;

static STARTS: LazyLock<Regex> = LazyLock::new(|| {
    let names = "system|exec(?:File)?(?:Sync)?|exec[lv]p?e?|[pP]open[23e]*|spawn(?:Sync|[lv]p?e?)?\
        |posix_spawnp?|run|call|check_call|check_output|getoutput|getstatusoutput|shell_exec|passthru\
        |capture2e?|capture3|pipeline(?:_[rw]+)?|proc_open|create_subprocess_(?:shell|exec)|Command";
    let call = format!(r#"\b(?:(?P<name>{names})|os\.execute|do shell script)[ \t]*[("'`\[]"#);
    // Perl starts what stands beside a `|` in the arguments of `open`.
    let others = r#"\bopen(?P<pipe>[ \t(])|(?:\bqx[ \t]*|%x)(?P<quoted>[({\[</|!])|(?P<tick>`)"#;
    // awk: `"make" | getline x` and `print x | "make"`.
    let awk = r#""(?P<from>(?:[^"\\]|\\.)*)"[ \t]*\|&?[ \t]*getline\b|\bprintf?\b[^\n;{}|]*\|[ \t]*"(?P<to>(?:[^"\\]|\\.)*)"|\b(?P<variable>\w+)[ \t]*\|&?[ \t]*getline\b"#;
    Regex::new(&format!("{call}|{others}|{awk}")).expect("the pattern can be read")
});

// The names that Ruby and Perl also call without a parenthesis. Those with a
// quote or a list behind them are among the others.
static BARE: LazyLock<Regex> = LazyLock::new(|| {
    let names = r"system|exec|spawn|popen[23e]?|capture2e?|capture3|pipeline(?:_[rw]+)?";
    Regex::new(&format!(r"\b(?P<name>{names})[ \t]+(?P<arg>[\w$@*%])"))
        .expect("the pattern can be read")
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
            // `cp.`, and `require("child_process").`
            const OWNER: &str =
                r"(?:(?:\w+|(?:require|__import__|import_module)\s*\([^)\n]*\))\s*\.\s*)";
            const END: &str = r"(?:[;,)\n]|$)";
            const CALL: &str =
                r"(?:exec\w*|spawn\w*|run|call|check_\w+|get\w*output|[pP]open|system)";
            let patterns = [
                r"\bsubprocess\s+as\s+(?P<a>\w+)".to_string(),
                format!(
                    r#"\b(?P<b>\w+)\s*=[^\n;=]*(?:import\w*|require)\s*\(\s*["'](?:{MODULE})["']\s*\)\s*(?:[;,)\n]|$)"#
                ),
                format!(r#"\bimport\s+(?:\*\s+as\s+)?(?P<c>\w+)\s+from\s+["'](?:{MODULE})["']"#),
                r"\bfrom\s+subprocess\s+import\s+(?P<list>\([^)]*\)|[^\n;]*)".to_string(),
                r"\b(?:exec|spawn)(?:File)?(?:Sync)?\s*(?::|\bas\b)\s*(?P<d>\w+)".to_string(),
                format!(
                    r"\b(?P<e>\w+)\s*=\s*{OWNER}*(?:promisify\s*\(|partial\s*\(\s*subprocess\b)"
                ),
                format!(r"\b(?P<f>\w+)\s*=\s*{OWNER}+{CALL}\s*(?:\.bind\([^)\n]*\)\s*)?{END}"),
                // `x = execSync`, and `x = run` behind an import of `run`
                format!(r"\b(?P<g>\w+)\s*=\s*(?P<old>[A-Za-z_]\w*)\s*{END}"),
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
            if let (Some(new), Some(old)) = (get("g"), get("old")) {
                let is_plain = STARTS.is_match(&[&old[..], b"("].concat())
                    && !is_one_of(&old, "run call exec Command system popen");
                if is_plain || modules.functions.contains(&old) {
                    modules.functions.insert(new);
                }
                continue;
            }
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
        use Language::{Awk, Js, Lua, Make, Other, Perl, Php, Python, Ruby, Scripts};
        // Only the end of a very long line is looked at.
        let before = &before[before.len().saturating_sub(1024)..];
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
                Python | Lua | Awk | Make | Scripts => false,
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

/// What the code starts. Where it is not followed to its end, the texts in it
/// are read for themselves.
pub fn of(code: &[u8], language: Language) -> Vec<Started> {
    if language == Language::Make {
        return vec![recipes(code)];
    }
    if language == Language::Scripts {
        return scripts(code);
    }
    let mut found = Vec::new();
    let left = code.len().saturating_mul(FURTHEST).max(1 << 18);
    let mut names: HashSet<Vec<u8>> = HashSet::new();
    let modules = OnceCell::new();
    let modules = || modules.get_or_init(|| Modules::of(code, language));
    let read = OnceCell::new();
    let values = || read.get_or_init(|| Code::new(code, language, left));
    // The calls that start what a variable or a function gives them.
    let mut calls: Vec<Call> = Vec::new();
    let mut behind_tick = 0;
    let mut behind_long = 0;
    for call in STARTS.captures_iter(code) {
        let end = call.get(0).map_or(0, |all| all.end());
        if let Some(name) = call.name("name") {
            let (name, before) = (name.as_bytes(), &code[..name.start()]);
            let is_member = [&b"."[..], b"->", b"::"]
                .iter()
                .any(|mark| before.ends_with(mark));
            // The code can have a function of the same name.
            let is_own = || !modules().functions.contains(name) && values().defines(name);
            if !modules().starts(name, before, language) || !is_member && is_own() {
                continue;
            }
        }
        if let Some(command) = call.name("from").or(call.name("to")) {
            found.push((unescaped(command.as_bytes()), true));
        } else if let Some(name) = call.name("variable") {
            names.insert(name.as_bytes().to_vec());
            let value = Value::Name(name.as_bytes().to_vec());
            calls.push(in_shell(end, value));
        } else if let Some(open) = call.name("quoted").or(call.name("tick")) {
            let is_tick = open.as_bytes() == b"`";
            let has_ticks = matches!(language, Language::Ruby | Language::Perl | Language::Php);
            if is_tick && (!has_ticks || end <= behind_tick) {
                continue;
            }
            let close = match open.as_bytes()[0] {
                b'(' => b')',
                b'{' => b'}',
                b'[' => b']',
                b'<' => b'>',
                same => same,
            };
            let rest = values().from(end);
            let len = rest.iter().position(|b| *b == close);
            let len = len.unwrap_or(rest.len());
            values().takes(len);
            if is_tick {
                behind_tick = end + len + 1;
            } else {
                found.push((rest[..len].to_vec(), true));
            }
            let mark: &[u8] = if language == Language::Ruby {
                b"#{"
            } else {
                b"$"
            };
            let value = holes(&rest[..len], mark, language, 0);
            if !value.names().is_empty() {
                calls.push(in_shell(end, value));
            }
        } else {
            // A quote or a bracket is the first argument itself.
            let is_open = code[..end].ends_with(b"(");
            let is_pipe = call.name("pipe").is_some();
            let from = if is_open || is_pipe { end } else { end - 1 };
            let name = call.name("name").map_or(&b""[..], |name| name.as_bytes());
            // `system(%(a b))`, `system(*%w<a b>)` and `os.execute [[a b]]` hold
            // no quote.
            let rest = values().from(from);
            let first = rest.trim_ascii_start();
            let long = long_text(first).filter(|_| language == Language::Lua);
            let is_ruby = language == Language::Ruby && matches!(first, [b'%' | b'*', ..]);
            if !is_pipe && (long.is_some() || is_ruby) {
                if from < behind_long {
                    continue;
                }
                behind_long = long.map_or(0, |(_, len)| from + rest.len() - first.len() + len);
                let read = values().args(from, is_open);
                names.extend(read.iter().flat_map(names_of));
                calls.push(started_by(name, from, read));
                continue;
            }
            let args = Args::of(rest, is_open);
            values().takes(args.len);
            let raw = &code[from..from + args.len];
            let is_direct = !args.list.is_empty()
                || name.starts_with(b"spawn")
                || name.starts_with(b"execFile")
                || is_one_of(
                    name,
                    "run execl execle execlp execlpe execv execve execvp execvpe",
                );
            let has_shell = !is_direct || holds(raw, b"shell");
            names.extend(args.names.iter().filter(|_| !is_pipe).cloned());
            let read = values().args(from, is_open);
            let has_name = |arg: &Arg| !arg.value.names().is_empty();
            let is_command = read.first().is_some_and(has_name);
            if !is_pipe && read.iter().any(has_name) {
                let to = To::Program {
                    name: name.to_vec(),
                    has_shell: holds(raw, b"shell"),
                };
                calls.push(Call {
                    at: from,
                    args: read,
                    to,
                });
                // The texts in it are no command without the names.
                if is_command {
                    continue;
                }
            }
            let commands = args.commands(is_pipe).into_iter();
            found.extend(commands.map(|text| (text, has_shell)));
        }
    }
    // `system cmd`
    let has_bare = matches!(language, Language::Ruby | Language::Perl);
    for call in BARE.captures_iter(if has_bare { code } else { b"" }) {
        let (Some(name), Some(arg)) = (call.name("name"), call.name("arg")) else {
            continue;
        };
        let before = &code[..name.start()];
        let is_member = before.ends_with(b".") || before.ends_with(b"::");
        let name = name.as_bytes();
        if is_bare_call(code, before.len(), arg.start(), language)
            && modules().starts(name, before, language)
            && (is_member || !values().defines(name))
        {
            let read = values().args(arg.start(), false);
            names.extend(read.iter().flat_map(names_of));
            calls.push(started_by(name, arg.start(), read));
        }
    }
    // `r("make")` behind `from subprocess import run as r`
    let is_read = |name: &[u8]| STARTS.is_match(&[name, b"("].concat());
    let is_new = |name: &[u8]| modules().functions.contains(name) && !is_read(name);
    if !modules().functions.is_empty() {
        for (_, at, is_open) in values::calls(code, language, false, is_new) {
            let texts = Args::of(values().from(at), is_open);
            values().takes(texts.len);
            names.extend(texts.names);
            let args = values().args(at, is_open);
            let to = To::Program {
                name: Vec::new(),
                has_shell: true,
            };
            calls.push(Call { at, args, to });
        }
    }
    if !calls.is_empty() {
        let places: Vec<usize> = calls.iter().map(|call| call.at).collect();
        calls.extend(values().own_calls(&places));
        calls.sort_by_key(|call| call.at);
        let has_name = |arg: &Arg| !arg.value.names().is_empty();
        let open: Vec<&Call> = calls
            .iter()
            .filter(|c| c.args.iter().any(has_name))
            .collect();
        values().share(calls.len());
        for call in &calls {
            if matches!(call.to, To::Own(_)) {
                let first = call.args.first().map(|arg| arg.value.names());
                names.extend(first.unwrap_or_default().into_iter().map(<[u8]>::to_vec));
            }
            found.extend(values().commands(call, &open));
        }
        if values().is_cut() {
            let own = calls.iter().filter(|call| matches!(call.to, To::Own(_)));
            found.extend(own.flat_map(|call| values().as_command(call)));
        }
        found.sort_unstable();
        found.dedup();
    }
    let sure = |(text, has_shell)| Started {
        text,
        is_sure: true,
        has_shell,
    };
    let mut found: Vec<Started> = found.into_iter().map(sure).collect();
    if !names.is_empty() || read.get().is_some_and(Code::is_cut) {
        // The command is in a variable, so it may be any text of the code.
        found.extend(texts(code));
    }
    found
}

fn names_of(arg: &Arg) -> Vec<Vec<u8>> {
    let names = arg.value.names().into_iter();
    names.map(<[u8]>::to_vec).collect()
}

fn started_by(name: &[u8], at: usize, args: Vec<Arg>) -> Call {
    let to = To::Program {
        name: name.to_vec(),
        has_shell: false,
    };
    Call { at, args, to }
}

fn in_shell(at: usize, value: Value) -> Call {
    let args = vec![Arg { key: None, value }];
    let to = To::Program {
        name: Vec::new(),
        has_shell: true,
    };
    Call { at, args, to }
}

// The scripts of package.json, which a shell gets.
fn scripts(code: &[u8]) -> Vec<Started> {
    let mut found = Vec::new();
    let name = b"\"scripts\"";
    let Some(at) = memchr::memmem::find(code, name) else {
        return found;
    };
    let mut at = at + name.len();
    let mut is_value = false;
    while let Some(byte) = code.get(at) {
        match byte {
            b'}' => break,
            b':' => is_value = true,
            b'{' | b',' => is_value = false,
            b'"' => {
                let (text, len) = quoted(&code[at..]);
                at += len;
                if is_value {
                    found.push(Started {
                        text,
                        is_sure: true,
                        has_shell: true,
                    });
                }
                continue;
            }
            _ => {}
        }
        at += 1;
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
    let (inner, len) = quoted_len(code);
    (unescaped(&code[inner]), len)
}

// Where the text between the quotes is, and how long it is with them.
fn quoted_len(code: &[u8]) -> (Range<usize>, usize) {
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
    (mark.len().min(end)..end, len)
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

// Every text of the code that may be a command: each of more than one word, and
// each list of texts.
fn texts(code: &[u8]) -> Vec<Started> {
    let mut found = Vec::new();
    let mut list: Option<Vec<Vec<u8>>> = None;
    let mut open_to = [0; 2];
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
                // One in a text that no other one ended is `\'`, and ends at the
                // same place.
                let open = &mut open_to[usize::from(c == b'"')];
                if c != b'`' && at < *open {
                    at += 1;
                    continue;
                }
                let (text, len) = quoted(&code[at..]);
                let is_long = len > 1 && code[at + 1..].starts_with(&[c, c]);
                let is_open = !is_long && c != b'`' && code[at..at + len].contains(&b'\n');
                if is_open {
                    *open = at + len - 1;
                    at += 1;
                    continue;
                }
                if let Some(list) = &mut list {
                    list.push(text.clone());
                }
                if text.iter().any(u8::is_ascii_whitespace) {
                    found.push(Started {
                        text,
                        is_sure: false,
                        has_shell: true,
                    });
                }
                at += len;
                continue;
            }
            b'[' => list = Some(Vec::new()),
            b']' => {
                let list = list.take().filter(|list| list.len() > 1);
                found.extend(list.map(|list| Started {
                    text: line(&list),
                    is_sure: false,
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
    use std::time::Duration;

    use super::{Language, Started, of};
    use crate::tests::{assert_in_proportion, time_of};

    #[test]
    fn code_starts_the_commands_in_its_calls() {
        let cases: [(&str, &[&str]); 24] = [
            (r#"os.system("a; b")"#, &["a; b"]),
            (r#"os.system('a "b"')"#, &["a \"b\""]),
            (r#"x = getoutput(f"a {b}")"#, &["a _"]),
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
            let language = match code {
                _ if code.contains("%w") => Language::Ruby,
                _ if code.contains("qw") => Language::Perl,
                _ => Language::Python,
            };
            let found = of(code.as_bytes(), language);
            assert!(found.iter().all(|one| one.is_sure), "{code}: {found:?}");
            assert_eq!(said(&found), expected, "{code}");
        }
    }

    #[test]
    fn a_command_in_a_variable_is_what_the_code_gives_it() {
        let cases: [(&str, &[&str]); 21] = [
            ("c = 'a'; run(c)", &["a"]),
            ("c = ['a', 'b']\nrun(c, x=1)", &["a b"]),
            ("c = 'a'\nc = 'b'\nrun(c)", &["a", "b"]),
            ("c = ['a']\nc += ['b']\nrun(c)", &["a", "a b"]),
            ("c = ['a']\nc.append('b')\nrun(c)", &["a", "a b"]),
            ("c = 'a'\nrun('b ' + c)", &["b a"]),
            ("c = 'a'\nrun(f'b {c} {d}')", &["b a _"]),
            ("c = 'a'\nrun('b %s' % c)", &["b a"]),
            ("c = 'a'\nrun('b {}'.format(c))", &["b a"]),
            ("c = 'a b'\nrun(['x', *c.split()])", &["x a b"]),
            ("c = ['a', 'b']\nrun(['x', ' '.join(c)])", &["x 'a b'"]),
            ("for c in ['a', 'b']: run(c)", &["a", "b"]),
            ("for n, c in [('x', 'a')]: run(['b', c])", &["b a"]),
            ("C = {'x': 'a'}\nrun(['b', C[k]])", &["b _", "b a"]),
            ("def f(c):\n  run(['b', c])\nf('a')", &["b _", "b a"]),
            (
                "def f(*c):\n  run(['b', *c])\nf('a', 'c')",
                &["b _", "b a c"],
            ),
            ("def f(c, d='x'):\n  run([d, c])\nf(c='a')", &["x a"]),
            (
                "def f(c):\n  run(c)\ndef g(c):\n  f(c)\ng('a')",
                &["_", "a"],
            ),
            ("def f(c):\n  run(['b', c])\nmap(f, ['a'])", &["b _", "b a"]),
            ("d = 'a'; run(c)", &["_"]),
            ("x('b c')", &[]),
        ];
        for (code, expected) in cases {
            let code = format!("from subprocess import run\n{code}");
            let found = of(code.as_bytes(), Language::Python);
            let sure: Vec<_> = found.into_iter().filter(|one| one.is_sure).collect();
            assert_eq!(said(&sure), expected, "{code}");
        }
    }

    // As one that the code does not name.
    #[test]
    fn a_command_in_a_variable_may_be_any_text() {
        let code = "from subprocess import run\nrun(c) # it's\nx('b c')";
        let found = of(code.as_bytes(), Language::Python);
        let guessed: Vec<_> = found.into_iter().filter(|one| !one.is_sure).collect();
        assert_eq!(said(&guessed), ["b c"]);
    }

    // A time that grows with the square of the length, or doubles with each
    // index, is minutes here.
    #[test]
    fn the_time_grows_with_the_length_of_the_code() {
        let names: Vec<_> = (0..20_000).map(|at| format!("'file{at}.py', ")).collect();
        let names = names.concat();
        let start = std::time::Instant::now();
        for (list, run) in [
            (format!("['ruff', {names}]"), "run(c)"),
            (format!("[{names}]"), "run(['ruff', *c])"),
            (format!("a{}", "[0]".repeat(40)), "run(c)"),
            (format!("a{}", "[0].b".repeat(20_000)), "run(c)"),
            (format!("a{}", ".split()".repeat(30_000)), "run(c)"),
            (format!("{}a", "'%s' % ".repeat(20_000)), "run(c)"),
            (r"\'".repeat(50_000), "run(d)"),
            ("{a, ".repeat(50) + &"}[0]".repeat(50), "run(c)"),
            ("{a: b, c = ".repeat(50) + &"][0]".repeat(50), "run(c[0])"),
        ] {
            let code = format!("from subprocess import run\nc = {list}\n{run}");
            assert!(!of(code.as_bytes(), Language::Python).is_empty());
        }
        assert!(start.elapsed().as_secs() < 30);
    }

    // Each name is followed once, however often it leads to itself or to another
    // one. What the last line adds is still found.
    #[test]
    fn names_that_lead_to_each_other_are_followed_once() {
        use Language::{Js, Python, Ruby};
        const EACH: &str = "for f in files:\n  run(['a', f])";
        let options = "if x: files = files + ['b', str(x)]\n";
        let (list, dict) = ("m = m + [m, ['b', m]]\n", "m = {'x': m, 'y': m}\n");
        let start = std::time::Instant::now();
        for times in [30, 300] {
            let ring = |at: usize| {
                let (next, other) = ((at + 1) % times, (at + 2) % times);
                format!("n{at} = n{next} + n{other} + ['b']\n")
            };
            let ring: String = (0..times).map(ring).collect::<Vec<_>>().concat();
            let many = |line: &str| line.repeat(times);
            for (language, code) in [
                (
                    Python,
                    many("files = files + ['b']\n") + "files += ['z']\n" + EACH,
                ),
                (Python, many(options) + "files = files + ['z']\n" + EACH),
                (Python, many(options) + "files = ['z']\nrun(['a', *files])"),
                (
                    Python,
                    many("files = files + b\nb = b + files\n") + "b = ['z']\n" + EACH,
                ),
                (Python, ring + "files = n0 + ['z']\n" + EACH),
                (
                    Python,
                    many("for files in files: pass\n") + "files = ['z']\n" + EACH,
                ),
                (
                    Python,
                    many(list) + "m = [['a', 'z']]\nfor c, d in m: run([c, d])",
                ),
                (Python, many(dict) + "m = {'x': 'z'}\nrun(['a', m[0]])"),
                (Python, many("c = c + ' ' + c\n") + "c = 'a z'\nrun(c)"),
                (
                    Js,
                    many("files = files.filter(f => f);\n")
                        + "files = ['z'];\nfor (const f of files) spawnSync('a', [f]);",
                ),
                (
                    Ruby,
                    many("files = files + %w[b]\n")
                        + "files = %w[z]\nfiles.each { |f| system 'a', f }",
                ),
            ] {
                let code = match language {
                    Python => format!("from subprocess import run\n{code}"),
                    _ => code,
                };
                let found = of(code.as_bytes(), language);
                assert!(said(&found).contains(&"a z"), "{times} times: {code:.300}");
            }
        }
        assert!(start.elapsed().as_secs() < 30);
    }

    #[test]
    fn a_format_with_any_braces_is_filled_in() {
        for (form, given, expected) in [
            ("a {} b", "'x'", "a x b"),
            ("a '{{{{.N}}}}' {}", "'x'", "a '{{.N}}' x"),
            ("{{\"n\": \"{}\"}}", "'x'", "{\"n\": \"x\"}"),
            ("a '{{print ${}}}'", "'2'", "a '{print $2}'"),
            ("a {:>{w}} b", "'x', w=9", "a x b"),
            ("a {0[k]} {1.k!r:>5}", "'x', 'y'", "a x y"),
            ("a {} b {", "'x', 'y'", "a x b y"),
            ("a { b", "'x'", "a x b"),
            ("a }} } b", "'x'", "a }} } b"),
            ("a {{ b", "'x'", "a { b"),
            ("a {} {}", "'x'", "a x _"),
        ] {
            let code = format!("c = \"\"\"{form}\"\"\".format({given})\nos.system(c)");
            let found = of(code.as_bytes(), Language::Python);
            assert!(said(&found).contains(&expected), "{form}: {found:?}");
        }
    }

    #[test]
    fn a_call_without_a_parenthesis_is_read_like_one_with_it() {
        use Language::{Lua, Perl, Ruby};
        for (language, code) in [
            (Ruby, "c = 'a z'\nsystem c"),
            (Ruby, "c = 'a z'\nexec c if x"),
            (Ruby, "c = 'a z'\nok = system c, chdir: x"),
            (Ruby, "c = %w[a z]\nsystem *c"),
            (Ruby, "system *%w[a z]"),
            (Ruby, "system %(a z)"),
            (Ruby, "system(%(a z))"),
            (Ruby, "system(*%w<a z>)"),
            (Ruby, "system(*%w[a], *%w[z])"),
            (Ruby, "c = %w[a]\nsystem *c, 'z'"),
            (Ruby, "exec %q{a z}"),
            (Ruby, "c = 'z'\nsystem %[a #{c}]"),
            (Ruby, "o, s = Open3.capture2e *%w[a z]"),
            (Ruby, "['a z'].each do |c| system c end"),
            (
                Ruby,
                "def f(c)\n  puts c\n  system c or abort\nend\nx = 'a z'\nf x",
            ),
            (Perl, "my $c = 'a z';\nsystem $c;"),
            (Perl, "my @c = ('a', 'z');\nexec @c or die;"),
            (Perl, "system qw(a z);"),
            (Lua, "os.execute [[a z]]"),
            (Lua, "os.execute([==[a z]==])"),
            (Lua, "local c = [[a z]]\nos.execute(c)"),
        ] {
            let found = of(code.as_bytes(), language);
            let mut sure = found.iter().filter(|one| one.is_sure);
            assert!(sure.any(|one| one.text == b"a z"), "{code}: {found:?}");
        }
        // The names in a text, a comment, and of other things.
        for (language, code) in [
            (Ruby, "# system c"),
            (Ruby, "x = 1 # then system c"),
            (Ruby, "puts 'the operating system c is'"),
            (Ruby, "puts \"use exec c, or not\""),
            (Ruby, "system = c\nputs system"),
            (Ruby, "file_system c\ndb.exec c"),
            (Ruby, "def system c\nend"),
            (Ruby, "x\n=begin\n  system c\n=end"),
            (Perl, "print 1;\n=pod\n\n  system $c\n\n=cut"),
            (Perl, "print \"the system $c is\";"),
        ] {
            let code = format!("c = 'a z'\n{code}");
            let found = of(code.as_bytes(), language);
            assert!(found.is_empty(), "{code}: {found:?}");
        }
    }

    #[test]
    fn a_loop_in_a_function_takes_what_the_call_gives() {
        for (language, code) in [
            (
                Language::Python,
                "def f(h, cs):\n  for c in cs:\n    subprocess.run(['a', h, c])\nf('h', ['x', 'z'])",
            ),
            (
                Language::Python,
                "def f(*cs):\n  for c in cs:\n    subprocess.run(['a', 'h', c])\nf('x', 'z')",
            ),
            (
                Language::Js,
                "const f = (cs) => cs.forEach(c => spawnSync('a', ['h', c]));\nf(['x', 'z'])",
            ),
            (
                Language::Ruby,
                "def f(cs)\n  cs.each { |c| system('a', 'h', c) }\nend\nf(%w[x z])",
            ),
        ] {
            let found = of(code.as_bytes(), language);
            assert!(said(&found).contains(&"a h z"), "{code}: {found:?}");
        }
    }

    // Those before it may be long, many, or read wrongly to the end of the code.
    #[test]
    fn a_command_in_a_variable_is_found_behind_any_other_call() {
        use Language::{Js, Perl, Python, Ruby};
        let names = |count| "'b', ".repeat(count);
        for (language, long, wrong, last) in [
            (
                Python,
                "for f in [NAMES]: run(f'b {f} {f}')\n",
                "cmd = ['b', 'c']\nrun(cmd, 'it\n",
                &[
                    "cmd = ['a', 'z']\nrun(cmd)",
                    "cmd = 'a z'\nrun(cmd)",
                    "x = 'z'\ny = x\nrun(['a', y])",
                    "x = ['a']\nrun(x + ['z'])",
                    "for x in ['b', 'z']: run(['a', x])",
                    "def g(x):\n  run(x)\ny = ['a', 'z']\ng(y)",
                ][..],
            ),
            (
                Js,
                "for (const f of [NAMES]) execSync(`b ${f} ${f}`);\n",
                "cmd = ['b', 'c'];\nexecSync(cmd, 'it\n",
                &[
                    "cmd = ['z'];\nspawnSync('a', cmd);",
                    "cmd = 'a z';\nexecSync(cmd);",
                ],
            ),
            (
                Ruby,
                "[NAMES].each { |f| system(\"b #{f} #{f}\") }\n",
                "# the old `system' call\nputs \"#{b}: #{c}\"\n",
                &[
                    "cmd = %w[a z]\nsystem(*cmd)",
                    "cmd = ['a', 'z']\nsystem *cmd",
                    "cmd = 'a z'\nsystem(cmd)",
                ],
            ),
            (
                Perl,
                "foreach my $f (NAMES) { system(\"b $f $f\"); }\n",
                "my %b = (\"system\" => 'b');\nprint \"$b: $c\\n\";\n",
                &[
                    "my @cmd = ('a', 'z');\nsystem(@cmd);",
                    "my $cmd = 'a z';\nsystem($cmd);",
                ],
            ),
        ] {
            let first = match language {
                Python => "from subprocess import run\n",
                _ => "",
            };
            let find = |before: &str| {
                for last in last {
                    let code = [first, before, "\n", last].concat();
                    let found = of(code.as_bytes(), language);
                    let mut sure = found.iter().filter(|one| one.is_sure);
                    let len = before.len();
                    assert!(sure.any(|one| one.text == b"a z"), "{len} {last}");
                }
            };
            find(wrong);
            find(&wrong.repeat(30));
            let long = |count| long.replace("NAMES", &names(count));
            println!("{language:?}");
            assert_in_proportion(375, |count| find(&long(count)));
            assert_in_proportion(375, |count| find(&(long(count) + &wrong.repeat(30))));
            assert_in_proportion(375, |count| find(&wrong.repeat(count)));
        }
        // A long loop behind many calls.
        let many = format!("files = [{}]\nfor f in files:\n", names(100))
            + &"  run(f'b {f} {f}')\n".repeat(120);
        let last = format!("for x in [{}'z']: run(['a', x])", names(200));
        let code = format!("from subprocess import run\n{many}{last}");
        assert!(said(&of(code.as_bytes(), Language::Python)).contains(&"a z"));
    }

    // Once too much was read, a call is still read by itself.
    #[test]
    fn code_with_too_many_open_calls_is_read_to_its_end() {
        let code = "system(".repeat(10_000) + "\nsystem('a')\nx('b c')";
        let found = of(code.as_bytes(), Language::Ruby);
        let said = said(&found);
        assert!(said.contains(&"a") && said.contains(&"b c"), "{said:?}");
    }

    // A piece of code in each language.
    fn samples() -> [(Language, &'static str); 13] {
        use Language::{Awk, Js, Lua, Make, Other, Perl, Php, Python, Ruby, Scripts};
        let python = "import subprocess as s\nC = {'a': ['b', 'c d']}\ndef f(*a, x=('y',), **k):\n  s.run(f\"{a!r} {x:>5} \\\n\" % (a, x), shell=True)\nfor n, (c, d) in [('a', ('b', 'c'))]:\n  f(C[n][0], *c.split(), x='%s {}'.format(d))\np.starmap(f, [('a', 'b')])\nc += '''e\\'''' if a else r'g'; s.run(c)";
        let js = "const {execSync: x} = require('child_process'); const f = async ({ c, d = 'a' }, ...e) => x(`a ${c.b?.[0]} ${`b ${d}`}`);\nclass A { g(c) { x(c, () => {}) } }\n[['a'], ['b']].forEach(([c, i]) => f({ c, d: 'x' }));\n['a'].map(f); // it's\nspawn('a', [...e, `b`])";
        let ruby = "def f(c, *d)\n  system(c, *(%w[a b]), (n%60).to_s)\n  puts %x(a #{c})\nend\nx = (\"%02d\" %n)\ny = (i%2) + %q(a b)\n%w(a b).each { |z| f z, \"#{x}\" }\nf.call(`a #{y}`)\nf \"%s-%s\" %[x, y]";
        let perl = "sub f { my ($c, @d) = @_; system($c, (qw(a b)), \"a ${c} $d->{x}\"); }\nmy $x = ($i%2);\nf(\"a $x\", 'b');\nopen(F, \"a|\"); print qx{a $x}; f('%s' % x);";
        let php = "<?php\nfunction f(string $c, ...$d) { exec(\"a {$c->b} $d\"); }\nforeach ($a as $b) { f('x' . $b); }\nf($x['a']['b'] ?? 'c');";
        [
            (Python, python),
            (
                Python,
                "import subprocess\na = ['x', 'y z']\nb = a + ['c']\na = a + b\nfor i, (n, c) in enumerate(zip(a, b)):\n  subprocess.run(\"a '{{{{.N}}}}' {0[k]} {:>{w}}\".format(c, n, w=3), shell=True)\ndef g(cs):\n  for c in cs:\n    g(cs + [c]); subprocess.run(['x', '-c', c])\ng(a); os.system(' '.join(b))",
            ),
            (Js, js),
            (Ruby, ruby),
            (
                Ruby,
                "require 'open3'\nc = %w[a b]\nc += [\"d #{c}\"]\nsystem *c\n# system c\nputs Open3.capture2e %(a #{c[0]}) if system c, x: 1\nc.each do |d, e| exec d end\ndef h c = system(c)\nh c",
            ),
            (Perl, perl),
            (Php, php),
            (
                Lua,
                "local function f(c) os.execute('a ' .. c) end\nf('b'); io.popen(x:format('%s'))",
            ),
            (
                Lua,
                "local c = [==[a ]] b]==]\nos.execute [[a b]]\nfor _, d in ipairs({c, [[e]]}) do os.execute(d) end",
            ),
            (
                Awk,
                "BEGIN { c = \"a \\\"b\"; c | getline x; print x | \"d\"; system(\"a \" c) }",
            ),
            (Make, "a:\n\t@b $(C) $$d $(shell e)\n"),
            (
                Scripts,
                "{\"scripts\": {\"a\": \"b \\\"c\\\"\", \"d\": \"e\"}}",
            ),
            (Other, "do shell script \"a b\" & x\nexec(\"c\", [d])"),
        ]
    }

    #[test]
    fn code_that_ends_anywhere_is_read() {
        for (language, code) in samples() {
            for end in 0..=code.len() {
                of(&code.as_bytes()[..end], language);
                // The same code with a part of it missing.
                of(&code.as_bytes()[end..], language);
                let from = end + (code.len() - end) / 2;
                of(
                    &[&code.as_bytes()[..end], &code.as_bytes()[from..]].concat(),
                    language,
                );
            }
        }
    }

    // Code with parts cut out, said again and again, or put into other code. A
    // longer run with another seed:
    // DAMAGED_SEED=7 DAMAGED_SAMPLES=1000000 cargo test --release damaged -- --nocapture
    #[test]
    fn damaged_code_is_read() {
        const BITS: &str = "% %w %w[ %( %q %Q{ ( ) [ ] { } {{ }} {:>{ \" ' ` ${ #{ $ @ * \\ , ,) ; : = \
            += . .split( .append( .push( .format( .each .forEach( [0] [[ ]] [==[ \"\"\" f\"{ qw( => | \
            -> def do end f( # -- // \u{ac00} \0 \"%s\" system exec =pod";
        let set = |name, usual| std::env::var(name).map_or(usual, |text| text.parse().unwrap());
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ (set("DAMAGED_SEED", 1) * 7919);
        let mut below = |most: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % most as u64) as usize
        };
        let samples = samples();
        let bits: Vec<&[u8]> = BITS.split(' ').map(str::as_bytes).collect();
        let count = set("DAMAGED_SAMPLES", 10_000);
        let mut slowest = (Duration::ZERO, String::new());
        let mut all = Vec::new();
        for _ in 0..count {
            let (language, code) = samples[below(samples.len())];
            let mut code = code.as_bytes().to_vec();
            for _ in 0..=below(5) {
                let at = below(code.len() + 1);
                let to = code.len().min(at + below(80));
                let put = match below(8) {
                    0 => {
                        code.truncate(at);
                        continue;
                    }
                    1 | 2 => {
                        code.drain(if below(4) == 0 { 0..at } else { at..to });
                        continue;
                    }
                    3 => code[at..to].repeat(1 + below(40)),
                    4 => {
                        let lines: Vec<_> = code.split_inclusive(|b| *b == b'\n').collect();
                        let line = lines.get(below(lines.len().max(1)));
                        line.map_or(Vec::new(), |line| line.repeat(1 + below(40)))
                    }
                    5 => {
                        let other = samples[below(samples.len())].1.as_bytes();
                        other[below(other.len())..].to_vec()
                    }
                    _ => {
                        let bit = [bits[below(bits.len())], &b" "[..below(2)]].concat();
                        bit.repeat(if below(6) == 0 { 1 + below(80) } else { 1 })
                    }
                };
                code.splice(at..at, put);
                code.truncate(20_000);
            }
            let text = || format!("{language:?}: {:?}", String::from_utf8_lossy(&code));
            let took = time_of(|| {
                let read = std::panic::catch_unwind(|| of(&code, language));
                assert!(read.is_ok(), "{}", text());
            });
            all.push(took);
            if took > slowest.0 {
                slowest = (took, text());
            }
        }
        let (time, text) = slowest;
        all.sort();
        let usual = all[all.len() / 2];
        println!("{count} samples of {usual:?}, the slowest {time:?} {text}");
        // Most are read at once, and the slowest takes 10,000 times as long. Where
        // the calls of a code may use much more, that is 100,000.
        assert!(time < usual * 40_000, "{time:?} and {usual:?}: {text}");
    }

    fn said(found: &[Started]) -> Vec<&str> {
        let texts = found.iter().map(|one| std::str::from_utf8(&one.text));
        texts.collect::<Result<_, _>>().unwrap()
    }
}
