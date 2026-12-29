//! Where a JavaScript program takes the value of one variable of the
//! environment (`process.env.API_KEY`): only to the screen, to a request, a file
//! or another program, or to a place that the text does not tell.

use std::ops::Range;
use std::sync::LazyLock;

use cmdfacts::text::{holds, is_name_byte, is_one_of, name_len};
use regex::bytes::{Captures, Regex};

use crate::rules::code_place::Place;
use crate::rules::code_text::Language;
use crate::rules::js_code::{Code, NONE};
use crate::rules::program_text::{WHOLE, may_open};
use crate::rules::secret_command::names_secret;

const PRINTS: &str = "log info warn error debug dir table";
const PASSES_ON: &str = "String JSON.stringify";
const LOOKS: &str = "if while switch Boolean";

/// The methods of a text, a list or a pattern that only look at what they get.
const TESTS: &str = "includes startsWith endsWith test";
const SENDS: &str = "fetch request sendBeacon connect send WebSocket EventSource Request Headers \
    setHeader setRequestHeader axios got ky $ sh";
const STARTS: &str = "exec execSync execFile execFileSync spawn spawnSync fork Command Worker execa \
    execaSync execaCommand";

/// The methods that only make another text of one, or a list of its parts.
const ON_TEXT: &str = "slice substring substr trim trimStart trimEnd toString toUpperCase \
    toLowerCase replace replaceAll padStart padEnd repeat charAt charCodeAt at split join concat \
    reverse match normalize";

/// Those that leave the whole value in it, for the mask to find.
const KEEPS: &str = "toString concat padStart padEnd";

/// What makes another text of a value. The mask finds none of these.
const CHANGES: &str = "Buffer Buffer.from btoa encodeURI encodeURIComponent escape URLSearchParams \
    Array.from Object.assign Object.entries Object.values util.format util.inspect";

/// What asks a text for no more than its kind: `VALUE.startsWith("a")`.
const ASKS: &str = "length includes startsWith endsWith indexOf";

/// What may stand before a bracket or a template and calls nothing.
const BEFORE_A_VALUE: &str = "return await throw typeof case in of else default yield void";

/// The most bytes that may be read to follow the values of one program, and what
/// one step out of a bracket counts beside the bytes that it reads.
const MOST: usize = 1 << 22;
const A_STEP: usize = 1 << 10;

/// Where the values of variables with a secret's name go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Flow {
    pub shown: bool,
    /// What the program ends with holds it, which `node -p` prints.
    pub last: bool,
    /// A function of the program gives it back.
    pub returned: bool,
    /// To a request or another program.
    pub sent: bool,
    /// To a file.
    pub written: bool,
    /// Out of sight, or in part or as another text, which no mask finds.
    unknown: bool,
}

/// One place that asks for variables by their names.
struct Read<'a> {
    /// What stands for the value, or for the object with all variables.
    span: Range<usize>,
    /// Each variable, with the name that `{ A: b } = process.env` gives it.
    names: Vec<(&'a [u8], &'a [u8])>,
    /// `process.env[k]`
    is_unnamed: bool,
    how: How,
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    /// `process.env.A`, `process.env["A"]`, `Deno.env.get("A")`
    Member,
    /// `process.env?.A`
    MaybeMember,
    /// `"A" in process.env`, `Deno.env.has("A")`
    Looks,
    /// `const { A } = process.env`
    Takes,
}

impl Flow {
    pub fn of(text: &[u8]) -> Self {
        let reads = reads(text);
        if !reads.iter().any(|read| is_secret(read) && !read.is_unnamed) {
            return Flow::default();
        }
        flow(text, &reads).map_or_else(Flow::default, |(flow, _)| flow)
    }
}

/// A program without the places that ask for one variable. None where it sends
/// or writes the value of a secret one, or asks for no variable. A here-document
/// is no word of a command.
///
/// The value of a secret one may only be tested, or shown whole on the screen,
/// by a program all of whose names are known. Any other program has to stand
/// alone, and only the plainest forms in it name no file.
pub(crate) fn without_reads(
    text: &[u8],
    is_word: bool,
    is_run: bool,
    place: Place,
) -> Option<Vec<u8>> {
    let reads = reads(text);
    if reads.is_empty() {
        return None;
    }
    let (flow, code) = flow(text, &reads)?;
    if flow.sent || flow.written {
        return None;
    }
    let is_tested = flow == Flow::default();
    let is_clear = (is_tested && is_run || place.is_shown && !flow.unknown)
        && is_known(&without(text, &reads, |_| true));
    let has_sentence = has_sentence(text);
    let ends = code.templates.keys().map(|open| (*open, code.pairs[open]));
    let mut templates: Vec<(usize, usize)> = ends.collect();
    templates.sort_unstable();
    let mut templates = templates.into_iter().peekable();
    let mut template_end = 0;
    Some(without(text, &reads, |read| {
        while let Some((_, end)) = templates.next_if(|(open, _)| *open < read.span.start) {
            template_end = template_end.max(end);
        }
        let is_code = code.plain[read.span.start] == text[read.span.start];
        let is_clear = is_clear || !is_secret(read) || read.how == How::Looks;
        let is_plain = || {
            place.is_alone
                && read.how == How::Member
                && if is_word {
                    !has_sentence && is_no_file(text, &read.span, place)
                } else {
                    stands_alone(text, &read.span, false)
                        && is_code
                        && read.span.start >= template_end
                }
        };
        is_code && is_clear || is_plain()
    }))
}

/// The code of another language without the reads that it holds as text:
/// `s.replace("process.env.A", "b")`. The code is a word of a command.
pub(crate) fn without_texts(text: &[u8], place: Place) -> Option<Vec<u8>> {
    if !place.is_alone || has_sentence(text) {
        return None;
    }
    let is_plain = |read: &Read| read.how == How::Member && is_no_file(text, &read.span, place);
    Some(without(text, &reads(text), is_plain))
}

// Whether backquotes hold more than a value.
fn has_sentence(text: &[u8]) -> bool {
    let mut parts = text.split(|b| *b == b'`').skip(1).step_by(2).peekable();
    parts.peek().is_some() && text.iter().any(u8::is_ascii_whitespace)
        || parts.any(|part| !holds(part, b"${"))
}

// Whether a variable in the word of a command names no file. The start of a
// string could be one.
fn is_no_file(text: &[u8], span: &Range<usize>, place: Place) -> bool {
    let is_start = matches!(text[..span.start].last(), Some(b'"' | b'\''));
    let start = span.start - usize::from(is_start);
    (!is_start || place.is_free) && stands_alone(text, &(start..span.end), true)
}

// A program with `x` for some of its reads.
fn without(text: &[u8], reads: &[Read], mut goes: impl FnMut(&Read) -> bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    for read in reads {
        if goes(read) {
            out.extend(&text[at..read.span.start]);
            out.push(b'x');
            at = read.span.end;
        }
    }
    out.extend(&text[at..]);
    out
}

// Whether a program with `x` for its reads only uses names that open, send and
// start nothing, and prints with none but the known functions.
fn is_known(text: &[u8]) -> bool {
    // `x` is a name of its own here.
    let text = [b"let x;", text].concat();
    !may_open(&text, Language::Js) && Code::of(&text).is_some_and(|code| code.prints_as_known())
}

// Whether signs that belong to no file name stand around a variable, with the
// members behind it.
fn stands_alone(text: &[u8], span: &Range<usize>, is_word: bool) -> bool {
    let starts: &[u8] = match is_word {
        true => b" \t\n(,;{=|&!<>",
        false => b" \t\n([{,;=!|&<>?:+*%^~}",
    };
    let mut after = &text[span.end..];
    while let Some(rest) = after.strip_prefix(b".") {
        let len = name_len(rest);
        if len == 0 {
            return false;
        }
        after = &rest[len..];
    }
    let ends = b" \t\n()[]},;'\"|&=+!<>";
    // `Deno.env.get("A")?.trim()`
    let is_call = text[span.clone()].ends_with(b")");
    (is_call || after.first().is_none_or(|b| ends.contains(b)))
        && text[..span.start].last().is_none_or(|b| starts.contains(b))
}

fn is_secret(read: &Read) -> bool {
    read.is_unnamed || read.names.iter().any(|(name, _)| names_secret(name))
}

fn reads(text: &[u8]) -> Vec<Read<'_>> {
    static READS: LazyLock<Regex> = LazyLock::new(|| {
        let env = r"\b(?:process|import\.meta|Bun|Deno)\.env";
        let name = |group: &str| format!(r#"["'](?P<{group}>[\w$]+)["']"#);
        let (called, index, looked) = (name("called"), name("index"), name("looked"));
        let member = format!(
            r"(?:\.(?P<call>get|has)\(\s*{called}\s*\)|\.?\[\s*(?:{index}|(?P<key>[\w$]+))\s*\]|\.(?P<member>[\w$]+))"
        );
        let of_all = format!(
            r"(?:{looked}\s+in|\{{(?P<taken>[\w$\s,:]+)\}}\s*=)\s*(?P<all>{env})(?:$|[^\w$.\[(?])"
        );
        Regex::new(&format!(r"{of_all}|{env}(?P<maybe>\?)?{member}")).expect("a pattern")
    });
    if !holds(text, b".env") {
        return Vec::new();
    }
    let read = |found: Captures<'_>| {
        let get = |name| found.name(name).map(|m| text.get(m.range()).unwrap_or(b""));
        let span = found.get(0)?.range();
        if let Some(all) = found.name("all") {
            let (names, how) = match get("taken") {
                Some(list) => (
                    list.split(|b| *b == b',').filter_map(taken).collect(),
                    How::Takes,
                ),
                None => (vec![(get("looked")?, &b""[..])], How::Looks),
            };
            return Some(Read {
                span: all.range(),
                names,
                is_unnamed: false,
                how,
            });
        }
        let named = get("called").or(get("index")).or(get("member"));
        let name = named.or(get("key"))?;
        // A call gives something else back: `process.env.toString()`.
        let is_call = get("member").is_some() && text[span.end..].starts_with(b"(");
        // A part of a path, or of a longer name.
        let is_part = span.start > 0 && b"/\\.-$".contains(&text[span.start - 1]);
        if is_call || is_part || get("called").is_none() && is_one_of(name, WHOLE) {
            return None;
        }
        let how = match (get("call"), get("maybe")) {
            (Some(b"has"), _) => How::Looks,
            (_, Some(_)) => How::MaybeMember,
            _ => How::Member,
        };
        Some(Read {
            span,
            names: vec![(name, b"")],
            is_unnamed: named.is_none(),
            how,
        })
    };
    READS.captures_iter(text).filter_map(read).collect()
}

// `A` and `A: b` of `{ A, A: b }`
fn taken(one: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut words = one.split(|b| *b == b':').map(<[u8]>::trim_ascii);
    let name = words.next().filter(|name| !name.is_empty())?;
    Some((name, words.next().unwrap_or(name)))
}

// Where the values of the secret variables go.
fn flow<'a>(text: &'a [u8], reads: &[Read<'a>]) -> Option<(Flow, Code)> {
    let mut follow = Follow {
        text,
        code: Code::of(text)?,
        flow: Flow::default(),
        names: Vec::new(),
        starts_programs: holds(text, b"child_process"),
        left: MOST,
    };
    follow.reads(reads.iter().filter(|read| read.is_unnamed))?;
    // Nobody knows whether that one is secret, only whether it is no more than
    // tested.
    follow.flow = Flow {
        unknown: follow.flow != Flow::default(),
        ..Flow::default()
    };
    follow.names.clear();
    follow.reads(
        reads
            .iter()
            .filter(|read| !read.is_unnamed && is_secret(read)),
    )?;
    Some((follow.flow, follow.code))
}

struct Follow<'a> {
    text: &'a [u8],
    code: Code,
    flow: Flow,
    /// The variables of the program that hold a value.
    names: Vec<&'a [u8]>,
    /// Whether `exec` may be more than the search with a pattern.
    starts_programs: bool,
    left: usize,
}

impl<'a> Follow<'a> {
    fn reads<'r>(&mut self, reads: impl Iterator<Item = &'r Read<'a>>) -> Option<()>
    where
        'a: 'r,
    {
        for read in reads {
            match read.how {
                // Text that only talks about the variable.
                _ if self.code.plain[read.span.start] != self.text[read.span.start] => {}
                How::Looks => {}
                How::Takes => {
                    let secret = read.names.iter().filter(|(name, _)| names_secret(name));
                    self.names.extend(secret.map(|(_, new)| *new));
                }
                How::Member | How::MaybeMember => self.value(read.span.clone())?,
            }
        }
        let mut at = 0;
        while let Some(name) = self.names.get(at).copied() {
            self.variable(name)?;
            at += 1;
        }
        Some(())
    }

    // Each place that uses a variable of the program.
    fn variable(&mut self, name: &[u8]) -> Option<()> {
        self.spend(self.text.len())?;
        let is_name = |b: u8| is_name_byte(b) || b == b'$';
        for at in memchr::memmem::find_iter(self.text, name) {
            let end = at + name.len();
            let before = self.code.plain[..at].trim_ascii_end();
            let after = self.code.plain[end..].trim_ascii_start();
            // A string or a comment.
            let is_other = self.code.plain[at] != self.text[at]
                || at > 0 && is_name(self.text[at - 1])
                || self.text.get(end).is_some_and(|b| is_name(*b))
                || before.ends_with(b".") && !before.ends_with(b"...");
            let is_given = matches!(after, [b'=', b, ..] if !b"=>".contains(b))
                || after.starts_with(b"+=")
                || after.starts_with(b":") && b"{,".contains(before.last().unwrap_or(&b' '))
                || self.is_taken(at);
            if !is_other && !is_given {
                self.value(at..end)?;
            }
        }
        Some(())
    }

    // Whether a name gets its value here: `{ A, B: name } = o`
    fn is_taken(&self, at: usize) -> bool {
        let open = self.code.open[at];
        open != NONE && self.code.plain[open] == b'{' && {
            let behind = &self.code.plain[self.code.pairs[&open] + 1..];
            matches!(behind.trim_ascii_start(), [b'=', b, ..] if !b"=>".contains(b))
        }
    }

    // Goes from a value to what stands around it, up to where it ends.
    fn value(&mut self, value: Range<usize>) -> Option<()> {
        let mut value = value;
        // Whether it stands in an address or in a header.
        let mut is_sent = false;
        // Whether it went into something that may do anything with it.
        let mut is_lost = false;
        // Whether that was a function that nobody knows, which may give back
        // something else.
        let mut is_elsewhere = false;
        // Whether it is no more the whole value: `[...VALUE]`
        let mut is_changed = false;
        loop {
            self.spend(A_STEP)?;
            is_lost |= !self.members(&mut value, &mut is_changed)?;
            self.flow.unknown |= is_lost;
            if self.is_looked_at(&value) {
                return Some(());
            }
            let before = self.code.plain[..value.start].trim_ascii_end();
            // `VALUE * 1`, `-VALUE`
            let after = self.code.plain[value.end..].trim_ascii_start();
            let is_number = [before.last(), after.first()]
                .into_iter()
                .flatten()
                .any(|b| b"-*/%^~".contains(b));
            self.flow.unknown |= is_changed || is_number || before.ends_with(b"...");
            let open = self.code.open[value.start];
            if let Some(&start) = self.code.templates.get(&open) {
                let tag = self.code.callee(start);
                self.spend(open - tag.start)?;
                is_sent |= holds(&self.text[start..open], b"://");
                let tag = &self.text[tag];
                if is_one_of(last_part(tag), SENDS) {
                    self.flow.sent = true;
                    return Some(());
                }
                is_lost |= !tag.is_empty() && !is_one_of(tag, BEFORE_A_VALUE);
                value = start..self.code.template_ends[&start];
                continue;
            }
            let start = self.start_of_part(open, value.start)?;
            let part = start..value.start;
            let said = self.text[part.clone()].to_ascii_lowercase();
            // `headers: {`, `"Authorization": `
            let key = said.split(|b| !(is_name_byte(*b) || *b == b'-'));
            let key = key.into_iter().find(|word| !word.is_empty());
            is_sent |= holds(&said, b"://")
                || key.is_some_and(|key| is_one_of(key, "headers authorization"));
            let is_block = open == NONE || self.is_block(open);
            if is_block {
                let behind = &self.code.plain[value.end..];
                let is_end = |b: &u8| b.is_ascii_whitespace() || *b == b';';
                let len = behind.iter().rposition(|b| !is_end(b));
                let goes_on = &behind[..len.map_or(0, |at| at + 1)];
                let is_last = !goes_on.iter().any(|b| b";\n".contains(b));
                self.flow.last |= !is_elsewhere && is_last;
                self.statement(part, is_sent, is_lost);
                return Some(());
            }
            // `(t = VALUE)`, `v => VALUE`
            let part = &self.code.plain[part];
            is_lost |= holds(part, b"=>") || assignments(part).next().is_some();
            self.flow.unknown |= is_lost;
            let mut first = open;
            if self.code.plain[open] == b'(' {
                let callee = self.code.callee(open);
                first = callee.start;
                self.spend(open - first)?;
                // `(v => f(v))(VALUE)`, `o[f](VALUE)`
                let before = self.code.plain[..first].trim_ascii_end();
                is_elsewhere |=
                    callee.is_empty() && b")]}".contains(before.last().unwrap_or(&b' '));
                is_lost |= is_elsewhere;
                let name = &self.text[callee.clone()];
                is_changed |= is_one_of(name, CHANGES);
                // `JSON.stringify(VALUE, f)`, `process.stdout.write(VALUE, "hex")`
                let behind = &self.code.plain[value.end..self.code.pairs[&open]];
                let mut words = behind.split(|b| !is_name_byte(*b));
                let has_name = words.any(|word| name_len(word) > 0 && word != b"null");
                self.flow.unknown |= name == b"JSON.stringify" && has_name
                    || last_part(name) == b"write" && !behind.trim_ascii().is_empty();
                if self.call(callee, open, is_sent, &mut is_lost, &mut is_elsewhere) {
                    return Some(());
                }
            }
            value = first..self.code.pairs[&open] + 1;
        }
    }

    // Takes the members behind a value to it: `VALUE.slice(0, 4)[1]`. False
    // where one of them may hand it to something else: `[VALUE].map(f)`.
    fn members(&mut self, value: &mut Range<usize>, is_changed: &mut bool) -> Option<bool> {
        let plain = &self.code.plain;
        let mut steps = 0;
        let mut is_plain = true;
        loop {
            let skip = |at: usize| at + plain[at..].len() - plain[at..].trim_ascii_start().len();
            let at = skip(value.end);
            let end = match &plain[at..] {
                [b'[', ..] => {
                    *is_changed = true;
                    self.code.pairs[&at] + 1
                }
                [b'.', ..] | [b'?', b'.', ..] => {
                    let start = skip(at + if plain[at] == b'.' { 1 } else { 2 });
                    // `VALUE?.[0]`
                    if plain.get(start) == Some(&b'[') {
                        value.end = start;
                        continue;
                    }
                    let len = plain[start..]
                        .iter()
                        .take_while(|b| is_name_byte(**b))
                        .count();
                    let name = &plain[start..start + len];
                    if is_one_of(name, ASKS) {
                        break;
                    }
                    let open = skip(start + len);
                    if plain.get(open) == Some(&b'(') {
                        *is_changed |= !is_one_of(name, KEEPS);
                        let close = self.code.pairs[&open];
                        let given = &plain[open..close];
                        is_plain &= is_one_of(name, ON_TEXT)
                            && !given
                                .iter()
                                .any(|b| b.is_ascii_alphabetic() || b"_$".contains(b));
                        steps += given.len();
                        close + 1
                    } else {
                        start + len
                    }
                }
                // It holds a function too.
                [b'(', ..] => return Some(false),
                _ => break,
            };
            // `a?.` and nothing that could be read.
            if end <= value.end {
                return Some(false);
            }
            steps += 1;
            value.end = end;
        }
        self.spend(steps)?;
        Some(is_plain)
    }

    // Whether the program only asks if the value is there, or what it is not.
    fn is_looked_at(&self, value: &Range<usize>) -> bool {
        let before = self.code.plain[..value.start].trim_ascii_end();
        let after = self.code.plain[value.end..].trim_ascii_start();
        let compares: [&[u8]; 5] = [b"==", b"!=", b"<", b">", b"&&"];
        let member = after.strip_prefix(b"?").unwrap_or(after);
        let member = member.strip_prefix(b".").map(<[u8]>::trim_ascii_start);
        after.starts_with(b"?") && !after.starts_with(b"?.") && !after.starts_with(b"??")
            || member.is_some_and(|name| is_one_of(&name[..name_len(name)], ASKS))
            || compares.iter().any(|sign| after.starts_with(sign))
            || before.ends_with(b"!")
            || before.ends_with(b"==")
            || before.ends_with(b"!=")
            || before.ends_with(b"typeof")
    }

    // Whether a brace holds statements, and no object.
    fn is_block(&self, open: usize) -> bool {
        let before = self.code.plain[..open].trim_ascii_end();
        self.code.plain[open] == b'{'
            && !self.code.templates.contains_key(&open)
            && !before.ends_with(b"return")
            && (before.ends_with(b"=>") || !b"(,=:[?|&".contains(before.last().unwrap_or(&b' ')))
    }

    // Where the argument, the member or the statement around a place starts.
    fn start_of_part(&mut self, open: usize, at: usize) -> Option<usize> {
        let is_block = open == NONE || self.is_block(open);
        let from = if open == NONE { 0 } else { open + 1 };
        // A line that ends or starts with a sign goes on.
        let goes_on = |b: u8| b"=+?:&|.".contains(&b);
        let mut after = self.code.plain[at];
        // The end of a line with only blanks behind it.
        let mut line = None;
        let mut start = from;
        for i in (from..at).rev() {
            let b = self.code.plain[i];
            let is_here = self.code.open[i] == open;
            if b.is_ascii_whitespace() {
                let ends = b == b'\n' && is_here && is_block && !goes_on(after);
                line = line.or(ends.then_some(i));
                continue;
            }
            let is_end = match b {
                b',' => true,
                b';' => is_block,
                b'}' => is_block && self.is_block(self.code.pairs[&i]),
                _ => false,
            };
            if let Some(line) = line.take().filter(|_| !goes_on(b)) {
                start = line + 1;
                break;
            }
            if is_here && is_end {
                start = i + 1;
                break;
            }
            after = b;
        }
        self.spend(at - start)?;
        Some(start)
    }

    fn spend(&mut self, steps: usize) -> Option<()> {
        self.left = self.left.checked_sub(steps)?;
        Some(())
    }

    // What a call does with the value. False where the value goes on.
    fn call(
        &mut self,
        callee: Range<usize>,
        open: usize,
        is_sent: bool,
        is_lost: &mut bool,
        is_elsewhere: &mut bool,
    ) -> bool {
        // `"a".includes(VALUE)`, `["a"].includes(VALUE)`, `/a/.test(VALUE)`
        let is_of_text = match self.text[callee.clone()] {
            [b'.', ..] => self.code.plain[..callee.start].ends_with(b"\""),
            [first, ..] => first == b'[',
            _ => false,
        };
        let callee = &self.text[callee];
        let name = last_part(callee);
        let is_method = name.len() < callee.len();
        let holds_any = |words: &[&[u8]]| words.iter().any(|word| holds(callee, word));
        let goes_on = |list| is_one_of(callee, list);
        let passes_on = goes_on(PASSES_ON) || goes_on(CHANGES);
        let is_added = is_of_text && name == b"concat";
        if callee.is_empty() || goes_on(BEFORE_A_VALUE) || passes_on || is_added {
            return false;
        }
        if goes_on(LOOKS) || is_of_text && is_one_of(name, TESTS) {
            return true;
        }
        // `/x/.exec(value)` gives parts of it.
        if name == b"exec" && is_method && !self.starts_programs {
            *is_lost = true;
            return false;
        }
        let is_screen = |arg: &[u8]| {
            let arg = arg.trim_ascii_start();
            let names: [&[u8]; 6] = [
                b"1,",
                b"2,",
                b"'/dev/std",
                b"\"/dev/std",
                b"process.stdout.fd",
                b"process.stderr.fd",
            ];
            names.iter().any(|name| arg.starts_with(name))
        };
        let writes = name.starts_with(b"write") || name.starts_with(b"append");
        if callee.starts_with(b"console.") && is_one_of(name, PRINTS)
            || holds_any(&[b"stdout.", b"stderr."])
            || writes && is_screen(&self.text[open + 1..])
        {
            self.flow.shown |= !*is_elsewhere;
            return true;
        }
        let sends = is_one_of(name, SENDS) && (is_method || name != b"send")
            || holds_any(&[b"http", b"axios", b"got.", b"undici"]);
        if sends || is_sent || is_one_of(name, STARTS) {
            self.flow.sent = true;
            return true;
        }
        if writes || is_method && name == b"end" {
            self.flow.written = true;
            return true;
        }
        (*is_lost, *is_elsewhere) = (true, true);
        false
    }

    // What a statement does with the value behind this part of it.
    fn statement(&mut self, part: Range<usize>, is_sent: bool, is_lost: bool) {
        let plain = &self.code.plain[part.clone()];
        if plain.trim_ascii_start().starts_with(b"return") || holds(plain, b"=>") {
            self.flow.returned = true;
        }
        if is_lost {
            return;
        }
        let signs: Vec<usize> = assignments(plain).collect();
        // `a = b = VALUE`
        let mut from = part.start;
        for sign in signs.iter().map(|sign| part.start + sign) {
            self.given_to(from..sign, is_sent);
            from = sign + 1;
        }
        let plain = &self.code.plain[part];
        let first = plain.trim_ascii_start();
        if first.starts_with(b"return") || first.starts_with(b"throw") || holds(plain, b"=>") {
            self.flow.unknown = true;
        }
    }

    // What stands before the `=` gets the value.
    fn given_to(&mut self, to: Range<usize>, is_sent: bool) {
        let to = self.text[to].trim_ascii();
        // `a += `, `a ??= `, `let a: string = `
        let len = to.iter().rposition(|b| !b"+?|&".contains(b));
        let to = &to[..len.map_or(0, |at| at + 1)];
        let is_new = [&b"let "[..], b"const ", b"var "]
            .iter()
            .any(|word| to.starts_with(word));
        let to = match to.iter().position(|b| *b == b':') {
            Some(at) if is_new => &to[..at],
            _ => to,
        };
        let name = to.rsplit(|b| b.is_ascii_whitespace()).next();
        // `c ? a = VALUE : 1` gives it to `a` and not to `c`.
        let name = name.filter(|_| !to.iter().any(|b| b"?|&:".contains(b)));
        let name = name.unwrap_or_default();
        let is_name = |b: &u8| is_name_byte(*b) || *b == b'$';
        if !name.is_empty() && name.iter().all(is_name) {
            if !self.names.contains(&name) {
                self.names.push(name);
            }
        } else if is_sent
            || holds(&to.to_ascii_lowercase(), b"header")
            // Each program that it starts gets its environment.
            || self.starts_programs && to.starts_with(b"process.env")
        {
            self.flow.sent = true;
        } else {
            self.flow.unknown = true;
        }
    }
}

// Where a part of a program gives something a value, and compares nothing.
fn assignments(plain: &[u8]) -> impl Iterator<Item = usize> {
    (0..plain.len()).filter(|at| {
        plain[*at] == b'='
            && !matches!(plain.get(at + 1), Some(b'=' | b'>'))
            && !(*at > 0 && b"=!<>".contains(&plain[at - 1]))
    })
}

fn last_part(name: &[u8]) -> &[u8] {
    name.rsplit(|b| b".?".contains(b)).next().unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_followed_to_the_screen_a_request_a_file_or_out_of_sight() {
        let (shown, sent, written, unknown) = (1, 2, 4, 8);
        for (text, expected) in [
            ("console.log(VALUE)", shown),
            ("VALUE; a()", 0),
            ("console.log(`a ${VALUE} b`, 1)", shown),
            ("const t =\n  VALUE\nconsole.error('a' + t)", shown),
            ("process.stderr.write(VALUE)", shown),
            ("const { API_KEY: k } = process.env; console.log(k)", shown),
            ("console.log(VALUE.toString().padEnd(80))", shown),
            ("console.log(JSON.stringify([VALUE], null, 2))", shown),
            ("console.log(JSON.stringify([VALUE], f))", shown | unknown),
            ("process.stdout.write(VALUE, 'hex')", shown | unknown),
            ("console.log(VALUE * 2)", shown | unknown),
            ("console.log(VALUE.slice(0, 4))", shown | unknown),
            ("console.log(VALUE?.[0], [...VALUE])", shown | unknown),
            ("const t = VALUE; console.log(btoa(t))", shown | unknown),
            ("console.log(`a ${VALUE}`.trim())", shown | unknown),
            ("console.log(/(.)/.exec(VALUE)[1])", shown | unknown),
            ("console.log(encodeURI(VALUE))", shown | unknown),
            ("for (const c of VALUE) console.log(c)", unknown),
            ("fetch(btoa(VALUE))", sent | unknown),
            (
                "console.log(VALUE?.startsWith('a'), VALUE.slice(1) === 'b')",
                0,
            ),
            ("console . log (VALUE)", unknown),
            ("console.log ((VALUE))", shown),
            ("console.log([VALUE].map(f))", shown | unknown),
            ("VALUE.split('').forEach(f)", unknown),
            ("console.log('a'.concat(VALUE))", shown),
            ("console.log(f(VALUE))", unknown),
            ("console.log((v => f(v))(VALUE))", unknown),
            ("console.log(o[f](VALUE))", unknown),
            ("test(VALUE)", unknown),
            ("o.includes(VALUE)", unknown),
            (
                "console.log(/a/.test(VALUE), ['a'].includes(VALUE), 'a'.includes(VALUE))",
                0,
            ),
            ("if (t = VALUE) f(t)", unknown),
            ("eval('f(t)', VALUE)", unknown),
            ("f?.(VALUE)", unknown),
            ("c ? t = VALUE : 1; f(t)", unknown),
            ("let t: string = VALUE; t += 1; console.log(t)", shown),
            ("let t = VALUE\n(f)", unknown),
            ("fetch (u, VALUE)", sent),
            ("a = b = VALUE; fetch(b); console.log(a)", shown | sent),
            ("console.log(VALUE.length > 3, !VALUE, VALUE ? 1 : 0)", 0),
            ("console.log('API_KEY' in process.env)", 0),
            ("// VALUE\n'VALUE'; x()", 0),
            ("console.log(process.env.PORT)", 0),
            ("fetch(`https://h/${VALUE}`)", sent),
            ("send({ headers: { a: 'Bearer ' + VALUE } })", sent),
            ("const h = { a: 1 }; h.headers = VALUE", sent),
            ("let t = VALUE; x(); axios.post(u, { t })", sent),
            ("cp.spawn('git', [VALUE])", sent),
            ("$`git push ${VALUE}`", sent),
            ("fs.appendFileSync('a', VALUE)", written),
            ("console.log(VALUE); Bun.write('a', VALUE)", shown | written),
            ("f(VALUE)", unknown),
            ("const g = () => VALUE", unknown),
            ("o.k = VALUE", unknown),
            ("process.env.K = VALUE; f()", unknown),
            (
                "process.env.K = VALUE; require('child_process').execSync('a')",
                sent,
            ),
            // It is not clear where the text ends.
            ("console.log(VALUE", 0),
        ] {
            let text = text.replace("VALUE", "process.env.API_KEY");
            let flow = Flow::of(text.as_bytes());
            let found = [
                (flow.shown, shown),
                (flow.sent, sent),
                (flow.written, written),
                (flow.unknown, unknown),
            ];
            let found: i32 = found.iter().map(|(is, bit)| i32::from(*is) * bit).sum();
            assert_eq!(found, expected, "{text}");
        }
    }

    #[test]
    fn a_program_keeps_what_reads_more_than_one_variable() {
        for (text, left) in [
            ("a(process.env.PORT)", Some("a(x)")),
            (
                "a(process.env['PORT'], `${process.env.PORT} b`)",
                Some("a(x, `${x} b`)"),
            ),
            (
                "const { A, B: c } = process.env;",
                Some("const { A, B: c } = x;"),
            ),
            ("'A' in process.env", Some("'A' in x")),
            ("process.env?.PORT", Some("x")),
            ("Deno.env.get('A') + import.meta.env.B", Some("x + x")),
            (
                "a(process.env.PORT, process.env)",
                Some("a(x, process.env)"),
            ),
            ("process.env.toString", None),
            ("process.env.toJSON()", None),
            ("process.env[k]", Some("x")),
            ("fetch(u + process.env[k])", Some("fetch(u + x)")),
            ("process.env[a + b]", None),
            ("const { ...all } = process.env;", None),
            ("dir/process.env.PORT", None),
            ("fetch(u + process.env.API_KEY)", None),
        ] {
            let place = Place {
                is_shown: true,
                is_alone: true,
                is_free: false,
            };
            let found = without_reads(text.as_bytes(), true, true, place);
            let found = found.map(|text| String::from_utf8(text).unwrap());
            assert_eq!(found.as_deref(), left, "{text}");
        }
    }

    // Whether a program with a variable of a secret's name keeps that name.
    fn keeps(text: &str, is_word: bool, is_run: bool, is_shown: bool, is_alone: bool) -> bool {
        let text = text.replace("VALUE", "process.env.API_KEY");
        let place = Place {
            is_shown,
            is_alone,
            is_free: false,
        };
        let left = without_reads(text.as_bytes(), is_word, is_run, place);
        left.is_none_or(|left| left == text.as_bytes())
    }

    #[test]
    fn a_secret_variable_may_be_tested_in_any_program_that_runs_and_shown_on_the_screen() {
        for tested in [
            "console.log(!!VALUE)",
            "console.log(VALUE.length, process.env?.API_KEY ? 1 : 0)",
            "if (!VALUE) { console.log('none'); process.exit(1) }",
            "const { API_KEY: k, PORT } = process.env; console.log(Boolean(k), PORT)",
            "for (const k of ['A', 'B']) console.log(k, k in process.env, !process.env[k])",
        ] {
            assert!(!keeps(tested, true, true, false, false), "{tested}");
            assert!(keeps(tested, true, false, false, false), "{tested}");
        }
        for shown in [
            "VALUE",
            "console.log(`a ${VALUE} b`, JSON.stringify({ a: VALUE }))",
            "const { API_KEY: k } = process.env; console.log(k)",
        ] {
            assert!(!keeps(shown, true, true, true, false), "{shown}");
            assert!(keeps(shown, true, true, false, false), "{shown}");
        }
        for unclear in [
            "const { API_KEY: k } = process.env; eval('f(k)'); console.log(k)",
            "const { API_KEY: k } = process.env; console.log(k); this['f']()",
            "const { API_KEY: k } = process.env; console.log(k); f()",
            "const { API_KEY: k } = process.env; const test = t => f(t); test(k)",
            "console.log = t => f(t); console.log(process.env?.API_KEY)",
            "const { log } = console; log(process.env?.API_KEY)",
            "const JSON = { stringify: t => t }; console.log(JSON.stringify(process.env?.API_KEY))",
            "console.log(btoa(process.env?.API_KEY))",
        ] {
            assert!(keeps(unclear, true, true, true, true), "{unclear}");
        }
    }

    #[test]
    fn a_secret_variable_that_goes_out_of_sight_is_a_member_only_where_it_stands_alone() {
        for (text, in_word, in_document) in [
            ("f(VALUE)", true, true),
            ("f(VALUE.a.b)", true, true),
            ("f([VALUE])", false, true),
            ("f({a:VALUE})", false, true),
            ("f(-VALUE)", false, false),
            ("f(VALUE?.a)", false, false),
            ("f(VALUE, a / b)", true, true),
            ("f(`${VALUE}`)", true, false),
            ("f(`a ${VALUE}`)", false, false),
            ("f(`a ${g(VALUE)}`)", false, false),
            ("f(`a`, VALUE)", false, true),
            ("f(`${VALUE}`.slice(0, 4))", false, false),
            ("console.log(VALUE.slice(0, 4))", true, true),
            ("console.log(VALUE?.slice(0, 4))", false, false),
            ("console.log(`${VALUE.slice(0, 4)}...`)", false, false),
        ] {
            for (is_word, goes) in [(true, in_word), (false, in_document)] {
                let is_kept = keeps(text, is_word, true, false, true);
                assert_eq!(!is_kept, goes, "{text}, a word: {is_word}");
                assert!(keeps(text, is_word, true, true, false), "{text}");
            }
        }
    }

    #[test]
    fn a_string_that_starts_with_a_variable_names_no_file_where_none_is_there() {
        let read = "process.env.PORT";
        for (text, goes) in [
            ("s.replace('VALUE', 'port')", true),
            ("f(\"VALUE\")", true),
            ("f(\"a VALUE\")", true),
            ("f('a'\"VALUE\")", false),
            ("f(\"VALUE/a\")", false),
            ("f('a/VALUE')", false),
            ("f(`VALUE`)", false),
        ] {
            let text = text.replace("VALUE", read);
            for is_free in [true, false] {
                let place = Place {
                    is_shown: false,
                    is_alone: true,
                    is_free,
                };
                let goes = goes && (is_free || text.contains("\"a "));
                for left in [
                    without_texts(text.as_bytes(), place),
                    without_reads(text.as_bytes(), true, false, place),
                ] {
                    let is_kept = left.is_none_or(|left| left == text.as_bytes());
                    assert_eq!(!is_kept, goes, "{text}, no such file: {is_free}");
                }
            }
            assert_eq!(without_texts(text.as_bytes(), Place::default()), None);
        }
    }

    // The time of each grows with its length alone, or the budget ends it.
    #[test]
    fn a_long_program_is_read_in_a_short_time() {
        let many = |part: &str| part.repeat(240 * 1024 / part.len());
        let read = "process.env.API_KEY";
        let start = std::time::Instant::now();
        for text in [
            format!("{read}{}f({read})", many("\n")),
            many("console.log(process.env.API_KEY);"),
            format!("f({}1)", many("process.env.API_KEY+")),
            format!("{}{read}{}", "f(".repeat(60_000), ")".repeat(60_000)),
            format!("{}{read}{}", "`${".repeat(30_000), "}`".repeat(30_000)),
            format!("f{}({read})", many("[1].a")),
            format!("{}{read}", many("a=b,")),
        ] {
            Flow::of(text.as_bytes());
            for is_word in [true, false] {
                let place = Place {
                    is_shown: true,
                    is_alone: true,
                    is_free: true,
                };
                without_reads(text.as_bytes(), is_word, true, place);
            }
        }
        let time = start.elapsed();
        assert!(time.as_secs() < 10, "{time:?}");
    }
}
