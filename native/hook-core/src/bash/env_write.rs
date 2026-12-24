//! Step 4 of the Bash check (#497): a command that writes the value of a
//! secret-named variable to a file is blocked. The readers take bytes, as the
//! shell's `LC_ALL=C awk` does, and follow its rules one for one; the comments
//! of the shell functions say what those rules are for.
use std::collections::HashMap;

use super::git_gate::words::{is_git_gate_wrapper, wrapper_operands, wrapper_option};
use super::patterns::Refusal;
use super::words::{is_assignment, shell_command_words};
use crate::holds;

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn base_name(word: &[u8]) -> &[u8] {
    word.rsplit(|b| *b == b'/').next().unwrap_or_default()
}

// The name of a command word without quotes, backslashes and directory.
fn plain_base(word: &[u8]) -> Vec<u8> {
    let bare: Vec<u8> = word
        .iter()
        .copied()
        .filter(|b| !b"\"'\\".contains(b))
        .collect();
    base_name(&bare).to_vec()
}

struct Plain {
    word: Vec<u8>,
    // The word may stand for another text altogether: an escape in a `$'` part,
    // `${` or `$(`, a backquote, or a brace expansion.
    dynamic: bool,
    // An expansion or a glob is left, or the word is dynamic.
    unknown: bool,
    // Outside quotes an expansion or a brace may split the word in several.
    split: bool,
}

// Whether `{` ... `}` with no brace inside holds a `,` or `..`.
fn has_brace_expansion(s: &[u8]) -> bool {
    s.iter().enumerate().any(|(open, b)| {
        *b == b'{'
            && s[open + 1..]
                .iter()
                .position(|c| matches!(c, b'{' | b'}'))
                .is_some_and(|len| {
                    let inner = &s[open + 1..open + 1 + len];
                    s[open + 1 + len] == b'}' && (inner.contains(&b',') || holds(inner, b".."))
                })
    })
}

// The word with the quoted parts cut out ('...', $'...', "...", $"...").
fn without_quoted(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let start = i + usize::from(s[i] == b'$' && matches!(s.get(i + 1), Some(b'\'' | b'"')));
        let end = match s.get(start) {
            Some(b'\'') => s[start + 1..]
                .iter()
                .position(|b| *b == b'\'')
                .map(|q| start + q + 2),
            Some(b'"') => {
                let mut j = start + 1;
                while j < s.len() && s[j] != b'"' {
                    j += if s[j] == b'\\' { 2 } else { 1 };
                }
                (j < s.len()).then_some(j + 1)
            }
            _ => None,
        };
        match end {
            Some(end) => i = end,
            None => {
                out.push(s[i]);
                i += 1;
            }
        }
    }
    out
}

// A word without its quoting: no line continuation, backslash or quote, no `$`
// before a quote.
fn plain_word(word: &[u8]) -> Plain {
    let mut text = Vec::with_capacity(word.len());
    let mut i = 0;
    while i < word.len() {
        if word[i] == b'\\' && word.get(i + 1) == Some(&b'\n') {
            i += 2;
        } else {
            text.push(word[i]);
            i += 1;
        }
    }
    let outside = without_quoted(&text);
    let split = outside.iter().any(|b| matches!(b, b'$' | b'`')) || has_brace_expansion(&outside);
    let mut dynamic = false;
    let mut bare = Vec::with_capacity(text.len());
    for (i, b) in text.iter().enumerate() {
        if *b == b'$' && text.get(i + 1) == Some(&b'\'') {
            dynamic |= text[i + 2..]
                .iter()
                .take_while(|c| **c != b'\'')
                .any(|c| *c == b'\\');
        }
        let dollar_quote = *b == b'$' && matches!(text.get(i + 1), Some(b'\'' | b'"'));
        if !b"'\"\\".contains(b) && !dollar_quote {
            bare.push(*b);
        }
    }
    dynamic |= holds(&bare, b"${")
        || holds(&bare, b"$(")
        || bare.contains(&b'`')
        || has_brace_expansion(&bare);
    let unknown = dynamic || bare.iter().any(|b| b"$*?[".contains(b));
    Plain {
        word: bare,
        dynamic,
        unknown,
        split,
    }
}

// An assignment word: NAME=, NAME+=, NAME[subscript]=.
fn is_name_assignment(word: &[u8]) -> bool {
    let name = word
        .iter()
        .enumerate()
        .take_while(|(i, b)| name_start(**b) || (*i > 0 && is_name_byte(**b)))
        .count();
    let rest = &word[name..];
    let rest = if name > 0 && rest.first() == Some(&b'[') {
        rest.iter()
            .position(|b| *b == b']')
            .map_or(rest, |close| &rest[close + 1..])
    } else {
        rest
    };
    name > 0 && matches!(rest, [b'=', ..] | [b'+', b'=', ..])
}

// env_names_include_secretish for one argument: whether secretish_env_values
// masks the value of a `NAME=...` line, that is, whether the lowercased name
// ends in a secret term with only qualifiers after it (`core`, `qualifier` and
// `key` of its awk program; a variable name holds no `-` or `.`).
pub(crate) fn env_name_is_secretish(name: &[u8]) -> bool {
    const TERMS: [&str; 22] = [
        "password",
        "passwd",
        "passphrase",
        "dbpass",
        "db_pass",
        "secret",
        "secretkey",
        "secret_key",
        "token",
        "sessionkey",
        "session_key",
        "apikey",
        "api_key",
        "accesskey",
        "access_key",
        "privatekey",
        "private_key",
        "signingkey",
        "signing_key",
        "encryptionkey",
        "encryption_key",
        "credential",
    ];
    const MORE: [&str; 4] = ["bearer", "webhook", "_pat", "_pwd"];
    const QUALIFIERS: &str = " id ids value val hash b64 base64 hex enc encrypted encoded raw str \
        string pem cert json prod production dev development staging stage test local old new \
        current primary secondary backup main default ";
    if !name.first().is_some_and(|b| name_start(*b)) || !name.iter().all(|b| is_name_byte(*b)) {
        return false;
    }
    let lower = String::from_utf8_lossy(name).to_ascii_lowercase();
    let mut head = lower.as_str();
    loop {
        if TERMS.iter().chain(&MORE).any(|term| head.ends_with(term)) {
            return true;
        }
        match head.rsplit_once('_') {
            Some((rest, last))
                if !last.is_empty()
                    && (last.bytes().all(|b| b.is_ascii_digit())
                        || QUALIFIERS.contains(&format!(" {last} "))) =>
            {
                head = rest
            }
            _ => return false,
        }
    }
}

// bash_shell_program_texts. None is its status 1, for a text that already holds
// the newline marker.
pub(crate) fn bash_shell_program_texts(text: &[u8]) -> Option<Vec<u8>> {
    let words = shell_command_words(text)?;
    let end = words.iter().rposition(|b| *b != b'\n').map_or(0, |i| i + 1);
    let (mut out, mut segment) = (Vec::new(), Vec::new());
    for word in words[..end].split(|b| *b == b'\n') {
        if matches!(word, b";" | b"&&" | b"||" | b"|" | b"&" | b"\x1c") {
            program_words(&mut out, &mut segment);
        } else {
            segment.push(word);
        }
    }
    program_words(&mut out, &mut segment);
    Some(out)
}

// The wholly quoted words of a segment whose command is eval, ssh, trap, watch
// or su, without their quotes.
fn program_words(out: &mut Vec<u8>, segment: &mut Vec<&[u8]>) {
    let base = plain_base;
    let command = segment.iter().find(|word| {
        !is_assignment(word)
            && !matches!(
                &base(word)[..],
                b"sudo" | b"command" | b"exec" | b"time" | b"nohup" | b"nice" | b"env" | b"builtin"
            )
    });
    if command.is_some_and(|word| {
        matches!(
            &base(word)[..],
            b"eval" | b"ssh" | b"trap" | b"watch" | b"su"
        )
    }) {
        for word in segment.iter() {
            let Some(value) = unquoted(word) else {
                continue;
            };
            out.extend(value.iter().map(|&b| if b == 0x1c { b'\n' } else { b }));
            out.push(b'\n');
        }
    }
    segment.clear();
}

fn unquoted(word: &[u8]) -> Option<Vec<u8>> {
    let inner = word.get(1..word.len().saturating_sub(1))?;
    match (word.first(), word.last()) {
        (Some(b'\''), Some(b'\'')) if !inner.contains(&b'\'') => Some(inner.to_vec()),
        (Some(b'"'), Some(b'"')) => {
            let mut value = Vec::new();
            let mut bytes = inner.iter().copied();
            while let Some(c) = bytes.next() {
                match c {
                    b'"' => return None,
                    b'\\' => {
                        let next = bytes.next()?;
                        if !b"\"$`\\".contains(&next) {
                            value.push(c);
                        }
                        value.push(next);
                    }
                    _ => value.push(c),
                }
            }
            Some(value)
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Fd {
    // Where the descriptor pointed when the command started.
    #[default]
    Start,
    File,
    Null,
    Device,
    // Standard output sent to the standard error the command started with.
    Inherit2,
}

#[derive(Default)]
struct Group {
    names: Vec<Vec<u8>>,
    held: Vec<Vec<u8>>,
    err_names: Vec<Vec<u8>>,
    held_err: Vec<Vec<u8>>,
    shell_word: bool,
    want_prog: bool,
    eval_word: bool,
    no_out: bool,
    // Whether a command name may stand at the next word, the wrapper that
    // came before it, whether the next word is that wrapper's option value,
    // and how many of its operands still come first.
    slot: bool,
    wrap: Vec<u8>,
    wrap_value: bool,
    wrap_operands: usize,
    tee: bool,
    tee_file: bool,
    // The names that reached the command before its name, which tee writes.
    tee_names: Vec<Vec<u8>>,
    // An input redirect may hand tee any name of the command.
    tee_in: bool,
    // After `--`, a word that starts with `-` is an operand.
    tee_ddash: bool,
    in_quotes: bool,
    case: bool,
}

// What a redirect target or a tee operand is.
fn target_kind(word: &[u8]) -> Fd {
    let target: Vec<u8> = word
        .iter()
        .copied()
        .filter(|b| !b"'\"".contains(b))
        .collect();
    match target.strip_prefix(b"/dev/") {
        Some(b"null") => Fd::Null,
        Some(b"stdout" | b"stderr" | b"tty") => Fd::Device,
        Some(rest)
            if rest
                .strip_prefix(b"fd/")
                .is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit)) =>
        {
            Fd::Device
        }
        _ => Fd::File,
    }
}

// The descriptor that a run of digits names: 01 is 1.
fn descriptor_number(digits: &[u8]) -> &[u8] {
    let zeros = digits.iter().take_while(|b| **b == b'0').count();
    &digits[zeros.min(digits.len().saturating_sub(1))..]
}

struct Heredoc {
    delimiter: Vec<u8>,
    strip: bool,
    expand: bool,
    null: bool,
}

#[derive(Default)]
struct Writes {
    // The open groups; the first is the command line itself.
    groups: Vec<Group>,
    // awk's fdk[depth, descriptor]: a descriptor above 9 is never cleared.
    fds: HashMap<(usize, Vec<u8>), Fd>,
    out: AwkKeys,
    heredocs: Vec<Heredoc>,
    // The here-documents that already know where their command's output goes.
    heredoc_mark: usize,
    command_position: bool,
}

impl Writes {
    fn group(&mut self) -> &mut Group {
        self.groups.last_mut().expect("the outermost group stays")
    }

    fn fd(&self, descriptor: &[u8]) -> Fd {
        let key = (self.groups.len() - 1, descriptor.to_vec());
        self.fds.get(&key).copied().unwrap_or_default()
    }

    fn set_fd(&mut self, descriptor: &[u8], to: Fd) {
        let key = (self.groups.len() - 1, descriptor.to_vec());
        self.fds.insert(key, to);
    }

    fn clear_fds(&mut self) {
        let depth = self.groups.len() - 1;
        for digit in b'0'..=b'9' {
            self.fds.remove(&(depth, vec![digit]));
        }
    }

    // The word that starts at `p`: read as a command name while one may stand
    // there, as a tee operand once the command is tee. `input` is where the word
    // after the last `<` or `<<<` starts.
    fn read_word(&mut self, s: &[u8], p: usize, input: usize) {
        let end = word_end(s, p);
        let word = &s[p..end];
        // A descriptor number or the source of an input redirect is no word.
        if p == input
            || word.iter().all(u8::is_ascii_digit) && matches!(s.get(end), Some(b'<' | b'>'))
        {
            return;
        }
        let group = self.group();
        if group.slot {
            self.name_word(word);
        } else if group.tee {
            self.tee_word(word);
        }
    }

    // Judge a word of a tee command.
    fn tee_word(&mut self, word: &[u8]) {
        let plain = plain_word(word);
        let group = self.group();
        // A word that is not known after quoting could be a file.
        if plain.unknown {
            group.tee_file = true;
        } else if !group.tee_ddash && plain.word == b"--" {
            group.tee_ddash = true;
        } else if (group.tee_ddash || !(plain.word.len() > 1 && plain.word[0] == b'-'))
            && target_kind(&plain.word) == Fd::File
        {
            group.tee_file = true;
        }
    }

    // A word where the command name may stand. tee, or a name whose last part
    // is not known, makes the command a tee; a wrapper keeps the place open
    // past its options, their values and its operands.
    fn name_word(&mut self, word: &[u8]) {
        // An assignment before the name goes to its environment.
        if is_name_assignment(word) {
            return;
        }
        let bare = word.first() == Some(&b'`')
            || word.first() == Some(&b'$') && !matches!(word.get(1), Some(b'\'' | b'"'));
        let plain = plain_word(word);
        let group = self.group();
        if group.wrap_value {
            group.wrap_value = false;
            return;
        }
        if !group.wrap.is_empty() && plain.word.first() == Some(&b'-') {
            group.wrap_value = wrapper_option(&group.wrap, &plain.word).0;
            return;
        }
        if group.wrap_operands > 0 {
            group.wrap_operands -= 1;
            return;
        }
        let base = base_name(&plain.word);
        group.slot = false;
        group.wrap.clear();
        // A name that starts with an unquoted expansion is not read here.
        if bare {
            return;
        }
        if base == b"tee"
            || plain.dynamic
            || base.iter().any(|b| b"$*?[".contains(b)) && !matches!(&plain.word[..], b"[" | b"[[")
        {
            group.tee = true;
            // tee writes what reached its standard input before its name.
            group.tee_names = group.names.clone();
            // Its file operands may be inside a word that splits.
            if plain.split {
                group.tee_file = true;
            }
        } else if is_git_gate_wrapper(base) || matches!(base, b"builtin" | b"eval") {
            group.slot = true;
            group.wrap = base.to_vec();
            group.wrap_operands = wrapper_operands(base);
        }
    }

    // Read the expansion whose `$` is at `p`; record its name; return the
    // position after it.
    fn dollar(&mut self, s: &[u8], p: usize, into_out: bool) -> usize {
        let mut q = p + 1;
        let braced = s.get(q) == Some(&b'{');
        if braced {
            q += 1;
            if matches!(s.get(q), Some(b'#' | b'!')) {
                return q;
            }
        } else if !s.get(q).is_some_and(|b| name_start(*b)) {
            return q;
        }
        let start = q;
        while s.get(q).is_some_and(|b| is_name_byte(*b)) {
            q += 1;
        }
        let name = &s[start..q];
        let rest = &s[q..];
        if braced && (rest.starts_with(b":+") || rest.starts_with(b"+")) {
            return q;
        }
        if !name.is_empty() {
            if into_out {
                self.out.insert(name.to_vec());
            } else if !self.group().no_out {
                self.group().names.push(name.to_vec());
            }
        }
        q
    }

    // End one command: the names that flowed into it reach a file when its
    // standard output ends in one, stop at /dev/null or a device, and else
    // flow on to the next command of the pipeline.
    fn end_command(&mut self) {
        let (stdout, stderr) = (self.fd(b"1"), self.fd(b"2"));
        let group = self.groups.last_mut().expect("the outermost group stays");
        let tee_file = group.tee_file;
        // An input redirect may hand tee any name of the command.
        if stdout == Fd::File || tee_file && group.tee_in {
            group
                .names
                .iter()
                .for_each(|name| self.out.insert(name.clone()));
        } else if tee_file {
            group
                .tee_names
                .iter()
                .for_each(|name| self.out.insert(name.clone()));
        }
        if stdout == Fd::Inherit2 {
            group.err_names.append(&mut group.names);
        }
        if stdout != Fd::Start {
            group.names.clear();
        }
        if stderr == Fd::File {
            group
                .err_names
                .drain(..)
                .for_each(|name| self.out.insert(name));
        }
        if stderr != Fd::Start {
            group.err_names.clear();
        }
        group.shell_word = false;
        group.want_prog = false;
        group.eval_word = false;
        group.no_out = false;
        group.slot = true;
        group.wrap.clear();
        group.wrap_value = false;
        group.wrap_operands = 0;
        group.tee = false;
        group.tee_file = false;
        group.tee_names.clear();
        group.tee_in = false;
        group.tee_ddash = false;
        for heredoc in self.heredocs.iter_mut().skip(self.heredoc_mark) {
            heredoc.null = stdout == Fd::Null && !tee_file;
        }
        self.heredoc_mark = self.heredocs.len();
        self.clear_fds();
    }

    // End a pipeline. Inside a group its names wait for the group to close.
    fn flush(&mut self) {
        self.end_command();
        let inside = self.groups.len() > 1;
        let group = self.group();
        if inside {
            group.held.append(&mut group.names);
            group.held_err.append(&mut group.err_names);
        }
        group.names.clear();
        group.err_names.clear();
        self.command_position = true;
    }

    fn open_group(&mut self, in_quotes: bool, case: bool) {
        self.groups.push(Group {
            in_quotes,
            case,
            slot: true,
            ..Group::default()
        });
        self.clear_fds();
        self.command_position = true;
    }

    // Whether the group that closed was opened inside double quotes.
    fn close_group(&mut self) -> bool {
        if self.groups.len() == 1 {
            return false;
        }
        self.flush();
        let mut closed = self.groups.pop().expect("an open group");
        let group = self.group();
        group.names.append(&mut closed.held);
        group.err_names.append(&mut closed.held_err);
        self.command_position = false;
        closed.in_quotes
    }

    // Consume the bodies of the queued here-documents from `p`; return the
    // position after the last delimiter line.
    fn bodies(&mut self, s: &[u8], mut p: usize) -> usize {
        for heredoc in std::mem::take(&mut self.heredocs) {
            while p < s.len() {
                let newline = s[p..].iter().position(|b| *b == b'\n');
                let line = &s[p..newline.map_or(s.len(), |n| p + n)];
                p = newline.map_or(s.len(), |n| p + n + 1);
                let tabs = if heredoc.strip {
                    line.iter().take_while(|b| **b == b'\t').count()
                } else {
                    0
                };
                if line[tabs..] == heredoc.delimiter[..] {
                    break;
                }
                if !heredoc.expand || heredoc.null {
                    continue;
                }
                let mut j = 0;
                while j < line.len() {
                    match line[j] {
                        b'\\' => j += 2,
                        b'$' => j = self.dollar(line, j, true),
                        _ => j += 1,
                    }
                }
            }
        }
        self.heredoc_mark = 0;
        p
    }
}

// A word ends at an unquoted blank or operator; quotes and escapes keep their
// text in the word.
fn word_end(s: &[u8], mut p: usize) -> usize {
    while p < s.len() {
        match s[p] {
            b'\\' => p += 2,
            b'\'' => {
                let close = s[p + 1..].iter().position(|b| *b == b'\'');
                p = close.map_or(s.len(), |q| p + q + 2);
            }
            b'"' => {
                p += 1;
                while p < s.len() && s[p] != b'"' {
                    p += if s[p] == b'\\' { 2 } else { 1 };
                }
                p += 1;
            }
            b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')' => break,
            _ => p += 1,
        }
    }
    p.min(s.len())
}

// The program word at `i`, read as `( program\n)` in its place.
fn splice_program(s: &mut Vec<u8>, i: usize) {
    let mut program = vec![b'('];
    let mut end = i + 1;
    if s[i] == b'\'' {
        end = s[end..]
            .iter()
            .position(|b| *b == b'\'')
            .map_or(s.len(), |q| end + q);
        program.extend_from_slice(&s[i + 1..end]);
    } else {
        while end < s.len() && s[end] != b'"' {
            // awk's index() finds the empty string, so a backslash that ends
            // the text is dropped too.
            if s[end] == b'\\' && s.get(end + 1).is_none_or(|b| b"\"$`\\".contains(b)) {
                end += 1;
            }
            program.extend(s.get(end));
            end += 1;
        }
    }
    program.extend_from_slice(b"\n)");
    s.splice(i..(end + 1).min(s.len()), program);
}

// bash_file_write_env_names: the variable names whose value the command writes
// to a file, in the order the CLI's awk lists them.
pub(crate) fn bash_file_write_env_names(text: &[u8]) -> Vec<Vec<u8>> {
    let mut s = text.to_vec();
    let mut w = Writes {
        groups: vec![Group {
            slot: true,
            ..Group::default()
        }],
        command_position: true,
        ..Writes::default()
    };
    let (mut single, mut double, mut pipe_open) = (false, false, false);
    let mut i = 0;
    // Where the word after the last `<` or `<<<` starts.
    let mut input_word = usize::MAX;
    // Where the last line continuation ends, and where a word that began
    // before it goes on.
    let (mut continued, mut word_start) = (usize::MAX, usize::MAX);
    while i < s.len() {
        let c = s[i];
        let next = s.get(i + 1).copied().unwrap_or(0);
        if single {
            single = c != b'\'';
            i += 1;
            continue;
        }
        // A word starts after a blank or an operator; a line continuation
        // (backslash-newline) is neither, and a word may start after one.
        let starts =
            i == word_start || i != continued && (i == 0 || b" \t\n;|&()".contains(&s[i - 1]));
        if !double && starts && !b" \t\n;|&<>()#".contains(&c) && !s[i..].starts_with(b"\\\n") {
            w.read_word(&s, i, input_word);
        }
        if c == b'\\' {
            if next == b'\n' {
                continued = i + 2;
                if starts {
                    word_start = i + 2;
                }
            }
            i += 2;
            w.command_position = false;
            continue;
        }
        if double {
            if c == b'"' {
                double = false;
            } else if c == b'$' && next == b'(' {
                double = false;
                w.open_group(true, false);
                i += 2;
                continue;
            } else if c == b'$' {
                i = w.dollar(&s, i, false);
                continue;
            }
            i += 1;
            continue;
        }
        // A newline right after a pipe continues the pipeline.
        if !matches!(c, b' ' | b'\t' | b'\n') {
            pipe_open = false;
        }
        if (c == b'\'' || c == b'"') && (w.group().want_prog || w.group().eval_word) {
            w.group().want_prog = false;
            splice_program(&mut s, i);
            continue;
        }
        if c == b'\'' || c == b'"' {
            single = c == b'\'';
            double = c == b'"';
            w.command_position = false;
            i += 1;
            continue;
        }
        if c == b'$' {
            if next == b'(' {
                w.open_group(false, false);
                i += 2;
            } else {
                i = w.dollar(&s, i, false);
                w.command_position = false;
            }
            continue;
        }
        let previous = i.checked_sub(1).map(|p| s[p]);
        if c == b'#' && previous.is_none_or(|b| b" \t\n;|&(".contains(&b)) {
            while i < s.len() && s[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'\n' {
            if !pipe_open {
                w.flush();
            }
            i = if w.heredocs.is_empty() {
                i + 1
            } else {
                w.bodies(&s, i + 1)
            };
            continue;
        }
        if c == b';' || c == b'&' && next != b'>' || c == b'|' && next == b'|' {
            w.flush();
            i += if c != b';' && next == c { 2 } else { 1 };
            continue;
        }
        if c == b'|' {
            w.end_command();
            pipe_open = true;
            w.command_position = true;
            i += 1;
            continue;
        }
        if c == b'(' {
            w.open_group(false, false);
            i += 1;
            continue;
        }
        if c == b')' {
            // In a case group a ) ends a pattern, not the group.
            if w.groups.len() > 1 && w.group().case {
                w.flush();
            } else if w.close_group() {
                double = true;
            }
            i += 1;
            continue;
        }
        if previous.is_none_or(|b| b" \t\n;|&()".contains(&b))
            && (c.is_ascii_alphabetic() || b"_./{}![-".contains(&c))
        {
            let end = word_end(&s, i);
            let word = &s[i..end];
            if w.command_position {
                if matches!(
                    word,
                    b"{" | b"if" | b"while" | b"until" | b"for" | b"case" | b"select"
                ) {
                    w.open_group(false, word == b"case");
                    i = end;
                    continue;
                }
                // An assignment goes to the command's environment, not its
                // output; one that runs code is read.
                if is_assignment(word) && !holds(word, b"$(") && !word.contains(&b'`') {
                    i = end;
                    continue;
                }
                if matches!(word, b"}" | b"fi" | b"done" | b"esac") {
                    w.flush();
                    w.close_group();
                    i = end;
                    continue;
                }
                if matches!(word, b"then" | b"do" | b"else" | b"elif" | b"!") {
                    w.flush();
                    i = end;
                    continue;
                }
            }
            let base = base_name(word);
            let command = w.command_position;
            let group = w.group();
            // A condition check prints nothing of its operands.
            if command && matches!(base, b"test" | b"[" | b"[[") {
                group.no_out = true;
            }
            if matches!(base, b"sh" | b"bash" | b"zsh" | b"dash" | b"ksh") {
                group.shell_word = true;
            } else if base == b"eval" && command {
                group.eval_word = true;
            } else if group.shell_word
                && word.len() >= 2
                && word[0] == b'-'
                && word[word.len() - 1] == b'c'
                && word[1..].iter().all(u8::is_ascii_alphabetic)
            {
                group.want_prog = true;
            }
            w.command_position = false;
            i += 1;
            continue;
        }
        // The word after < or <<< is read from, not an operand of tee.
        if c == b'<' && (next != b'<' || s.get(i + 2) == Some(&b'<')) {
            if next == b'<' {
                i += 3;
            } else {
                i += 1;
                w.command_position = false;
            }
            input_word = i;
            while matches!(s.get(input_word), Some(b' ' | b'\t')) {
                input_word += 1;
            }
            w.group().tee_in = true;
            continue;
        }
        if c == b'<' {
            let mut j = i + 2;
            let strip = s.get(j) == Some(&b'-');
            if strip {
                j += 1;
            }
            while matches!(s.get(j), Some(b' ' | b'\t')) {
                j += 1;
            }
            let end = word_end(&s, j);
            let word = &s[j..end];
            let quoting = |b: &u8| b"'\"\\".contains(b);
            w.heredocs.push(Heredoc {
                delimiter: word.iter().copied().filter(|b| !quoting(b)).collect(),
                strip,
                expand: !word.iter().any(quoting),
                null: false,
            });
            i = end;
            continue;
        }
        if c == b'&' || c == b'>' {
            let both = c == b'&';
            let mut j = i + 1;
            if both || matches!(next, b'>' | b'|') {
                j += 1;
            }
            if s.get(j) == Some(&b'(') {
                i = j;
                continue;
            }
            let mut descriptor = b"1".to_vec();
            if !both {
                let digits = s[..i]
                    .iter()
                    .rev()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                let start = i - digits;
                if digits > 0 && (start == 0 || b" \t\n;|&(".contains(&s[start - 1])) {
                    descriptor = descriptor_number(&s[start..i]).to_vec();
                }
            }
            if !both && s.get(j) == Some(&b'&') {
                // Duplication: >&2 points this descriptor where 2 points now.
                j += 1;
                let start = j;
                while s.get(j).is_some_and(u8::is_ascii_digit) {
                    j += 1;
                }
                let from = descriptor_number(&s[start..j]);
                if from == b"2" && descriptor == b"1" && w.fd(b"2") == Fd::Start {
                    w.set_fd(b"1", Fd::Inherit2);
                    i = j;
                    continue;
                }
                if !from.is_empty() {
                    w.set_fd(&descriptor, w.fd(from));
                    i = j;
                    continue;
                }
                if s.get(j) == Some(&b'-') {
                    w.set_fd(&descriptor, Fd::Null);
                    i = j + 1;
                    continue;
                }
            }
            while matches!(s.get(j), Some(b' ' | b'\t')) {
                j += 1;
            }
            let end = word_end(&s, j);
            let to = target_kind(&s[j..end]);
            w.set_fd(&descriptor, to);
            if both {
                w.set_fd(b"2", to);
            }
            i = end;
            continue;
        }
        if c != b' ' && c != b'\t' {
            w.command_position = false;
        }
        i += 1;
    }
    w.flush();
    while w.groups.len() > 1 {
        w.close_group();
    }
    w.flush();
    w.out.into_names()
}

// The keys of an awk array in the order `for (k in array)` gives them in the
// system awk (one true awk): the block message lists the names in it.
#[derive(Default)]
struct AwkKeys {
    buckets: Vec<Vec<Vec<u8>>>,
    count: usize,
}

impl AwkKeys {
    fn bucket(name: &[u8], size: usize) -> usize {
        let hash = name
            .iter()
            .fold(0u32, |h, &b| u32::from(b).wrapping_add(h.wrapping_mul(31)));
        hash as usize % size
    }

    // A new key goes to the head of its chain, here the end of the Vec, after
    // the array has grown for it.
    fn insert(&mut self, name: Vec<u8>) {
        if self.buckets.is_empty() {
            self.buckets = vec![Vec::new(); 50];
        }
        let size = self.buckets.len();
        if self.buckets[Self::bucket(&name, size)].contains(&name) {
            return;
        }
        self.count += 1;
        if self.count > size * 2 {
            let old = std::mem::replace(&mut self.buckets, vec![Vec::new(); size * 4]);
            for moved in old.into_iter().flat_map(|chain| chain.into_iter().rev()) {
                let at = Self::bucket(&moved, size * 4);
                self.buckets[at].push(moved);
            }
        }
        let at = Self::bucket(&name, self.buckets.len());
        self.buckets[at].push(name);
    }

    fn into_names(self) -> Vec<Vec<u8>> {
        self.buckets
            .into_iter()
            .flat_map(|chain| chain.into_iter().rev())
            .collect()
    }
}

// The step of check_bash_command: its block, or None when the command goes on
// to the next step. `command` is the CLI's raw_cmd.
pub(crate) fn secret_write_block(command: &[u8], host: &str) -> Option<Refusal> {
    let mut texts = command.to_vec();
    let runs_words = [&b"sh"[..], b"eval", b"trap", b"watch", b"su"]
        .iter()
        .any(|word| {
            command
                .windows(word.len() + 1)
                .any(|w| w.starts_with(word) && matches!(w[word.len()], b' ' | b'\t'..=b'\r'))
        });
    if runs_words && command.iter().any(|b| matches!(b, b'\'' | b'"')) {
        let Some(mut programs) = bash_shell_program_texts(command) else {
            return Some(Refusal {
                stderr:
                    "agent-guard: secret variable write check failed; refusing to allow command\n"
                        .to_string(),
                reason: None,
            });
        };
        while programs.last() == Some(&b'\n') {
            programs.pop();
        }
        if !programs.is_empty() {
            texts.push(b'\n');
            texts.append(&mut programs);
        }
    }
    let mut hit = String::new();
    for name in bash_file_write_env_names(&texts) {
        if env_name_is_secretish(&name) {
            hit.push(' ');
            hit.push_str(&String::from_utf8_lossy(&name));
        }
    }
    if hit.is_empty() {
        return None;
    }
    let instead = if host == "codex" {
        "write text that only names the variable with apply_patch"
    } else {
        "write text that only names the variable with the Write tool"
    };
    let reason = "bash_secret_env_value_file_write";
    let stderr = format!(
        "agent-guard: blocked shell command that writes a secret-named variable's value to a file\n\
         agent-guard: reason={reason}; the value of{hit} reaches a > or >> file redirect, a tee file operand or an unquoted here-document body; command was not executed\n\
         agent-guard: do not retry it in another form. Let the program that needs the secret read it from its own environment; {instead}; if the value itself must be in a file, ask the user.\n"
    );
    Some(Refusal {
        stderr,
        reason: Some(reason),
    })
}

#[cfg(test)]
mod tests {
    use super::super::words::tests::{gave, same};
    use super::*;
    use crate::golden::Outcome;

    #[test]
    fn env_names_include_secretish_gives_what_the_shell_gives() {
        same("env_names_include_secretish", |text, _| {
            let any = text
                .split(|b| matches!(b, b' ' | b'\t' | b'\n'))
                .any(env_name_is_secretish);
            gave(i32::from(!any), Vec::new())
        });
    }

    #[test]
    fn bash_shell_program_texts_gives_what_the_shell_gives() {
        same(
            "bash_shell_program_texts",
            |text, _| match bash_shell_program_texts(text) {
                Some(out) => gave(0, out),
                None => gave(1, Vec::new()),
            },
        );
    }

    #[test]
    fn bash_file_write_env_names_gives_what_the_shell_gives() {
        same("bash_file_write_env_names", |text, _| {
            let mut out = Vec::new();
            for name in bash_file_write_env_names(text) {
                out.extend(name);
                out.push(b'\n');
            }
            gave(0, out)
        });
    }

    #[test]
    fn the_secret_write_step_gives_what_check_bash_command_gives() {
        same("secret_write_step", |text, host| {
            match secret_write_block(text, host) {
                Some(refusal) => Outcome {
                    stderr: refusal.stderr.into_bytes(),
                    ..gave(2, Vec::new())
                },
                None => gave(0, Vec::new()),
            }
        });
    }

    // The shell's `check failed` answer: its word reader refuses the marker.
    #[test]
    fn a_program_text_that_cannot_be_read_blocks() {
        assert_eq!(
            secret_write_block(b"eval 'x' \x1c", "claude")
                .unwrap()
                .stderr,
            "agent-guard: secret variable write check failed; refusing to allow command\n"
        );
    }
}
