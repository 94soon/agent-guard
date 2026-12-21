//! The word readers of the Bash check (bin/lib/shell-words.sh and the quoting
//! helpers of bin/lib/bash-paths.sh): each takes the command text and gives
//! what the shell function prints or leaves. They read bytes, as `LC_ALL=C
//! awk` does and as dash, which the CLI hands over to on macOS, reads a `case`
//! pattern.
// The steps that read words are ported after these.
#![allow(dead_code)]

use crate::holds;

// The byte that stands for a newline inside a record or a word list.
const NL: u8 = 0x1c;

// shell_words_marker: the byte shell_command_words writes for a newline. Text
// without one yields no such byte, so a newline stands in for it.
pub(crate) fn shell_words_marker(text: &[u8]) -> u8 {
    if text.contains(&b'\n') {
        NL
    } else {
        b'\n'
    }
}

// The length of the /^[A-Za-z_][A-Za-z0-9_]*/ that starts `text`.
pub(super) fn name_len(text: &[u8]) -> usize {
    match text.first() {
        Some(b) if b.is_ascii_alphabetic() || *b == b'_' => text
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
            .count(),
        _ => 0,
    }
}

pub(super) fn is_assignment(word: &[u8]) -> bool {
    let name = name_len(word);
    name > 0 && word.get(name) == Some(&b'=')
}

fn flush(out: &mut Vec<u8>, word: &mut Vec<u8>) {
    if !word.is_empty() {
        out.append(word);
        out.push(b'\n');
    }
}

// shell_command_words: one word a line. None is its status 1, for a text that
// already holds the newline marker.
pub(crate) fn shell_command_words(text: &[u8]) -> Option<Vec<u8>> {
    if text.contains(&NL) {
        return None;
    }
    let (mut out, mut word, mut open) = (Vec::new(), Vec::new(), Vec::new());
    let mut comment = false;
    let mut i = 0;
    while i < text.len() {
        let mut c = text[i];
        i += 1;
        let next = text.get(i).copied().unwrap_or(0);
        if comment {
            match c {
                b'\n' => {
                    comment = false;
                    flush(&mut out, &mut word);
                    out.extend([NL, b'\n']);
                }
                b' ' | b'\t' => flush(&mut out, &mut word),
                _ => word.push(c),
            }
            continue;
        }
        let top = open.last().copied();
        let escape = c == b'\\' && i < text.len();
        let escaped = [c, if next == b'\n' { NL } else { next }];
        if let Some(quote @ (b'S' | b'A' | b'Q' | b'D')) = top {
            if c == b'\n' {
                c = NL;
            }
            if quote != b'S' && escape {
                word.extend(escaped);
                i += 1;
                continue;
            }
            match (quote, c) {
                (b'S' | b'A', b'\'') | (b'Q', b'`') | (b'D', b'"') => {
                    open.pop();
                }
                (b'D', b'$') if next == b'$' => {
                    word.extend([c, next]);
                    i += 1;
                    continue;
                }
                (b'D', b'$') if next == b'(' || next == b'{' => {
                    open.push(if next == b'(' { b'P' } else { b'B' });
                    word.extend([c, next]);
                    i += 1;
                    continue;
                }
                (b'D', b'`') => open.push(b'Q'),
                _ => {}
            }
            word.push(c);
            continue;
        }
        if top.is_none() {
            let operator: &[u8] = match c {
                b' ' | b'\t' => {
                    flush(&mut out, &mut word);
                    continue;
                }
                b'\n' => &[NL],
                b';' => b";",
                b'|' if next == b'|' => b"||",
                b'|' => b"|",
                b'&' if next == b'&' => b"&&",
                b'&' if next != b'>' && !matches!(word.last(), Some(b'<' | b'>')) => b"&",
                b'#' if word.is_empty() => {
                    comment = true;
                    word.push(c);
                    continue;
                }
                _ => b"",
            };
            if !operator.is_empty() {
                flush(&mut out, &mut word);
                out.extend_from_slice(operator);
                out.push(b'\n');
                i += operator.len() - 1;
                continue;
            }
        } else if c == b'\n' {
            c = NL;
        } else if matches!((top, c), (Some(b'P'), b')') | (Some(b'B'), b'}')) {
            open.pop();
        } else if top == Some(b'P') && c == b'(' {
            open.push(b'P');
        }
        if escape {
            word.extend(escaped);
            i += 1;
            continue;
        }
        // `$$` is one parameter: `$$'...'` is a plain quote.
        if c == b'$' && next == b'$' {
            word.extend([c, next]);
            i += 1;
            continue;
        }
        let nested = match (c, next) {
            (b'$', b'\'') => Some(b'A'),
            (b'$' | b'<' | b'>', b'(') => Some(b'P'),
            (b'$', b'{') => Some(b'B'),
            _ => None,
        };
        if let Some(kind) = nested {
            open.push(kind);
            word.extend([c, next]);
            i += 1;
            continue;
        }
        match c {
            b'\'' => open.push(b'S'),
            b'"' => open.push(b'D'),
            b'`' => open.push(b'Q'),
            _ => {}
        }
        word.push(c);
    }
    flush(&mut out, &mut word);
    Some(out)
}

struct Heredoc {
    delimiter: Vec<u8>,
    // `<<-`: leading tabs of a line are not part of it.
    strip: bool,
    // 0: the body may be code. 1: text. 2: text the shell expands.
    inert: u8,
}

// What git_command_records holds between characters: the records written, the
// word being read and the command it belongs to, and the here-documents.
#[derive(Default)]
struct Records {
    gate: bool,
    out: Vec<u8>,
    word: Vec<u8>,
    started: bool,
    dynamic: bool,
    splits: bool,
    quoted: bool,
    slashed: bool,
    name_quoted: bool,
    equaled: bool,
    globbed: bool,
    at_word: bool,
    head: Vec<u8>,
    head_sub: Vec<u8>,
    cd_args: bool,
    in_test: bool,
    last_word: Vec<u8>,
    // The substitutions of the word, and those of the open here-document.
    code: Vec<u8>,
    body_code: Vec<u8>,
    heredocs: Vec<Heredoc>,
    // The here-document whose body comes next, and whether it is open.
    next_heredoc: usize,
    heredoc_open: bool,
    // The here-documents of the lines before this one.
    line_heredocs: usize,
    // A `<<` whose delimiter is still to come, at `mark` of the word.
    expect: bool,
    expect_quoted: bool,
    mark: usize,
    dash: bool,
}

impl Records {
    fn record(&mut self, kind: u8, value: &[u8]) {
        self.out.push(kind);
        self.out.extend_from_slice(value);
        self.out.push(b'\n');
    }

    // A pipe, a subshell or a background job on the line may hand a
    // here-document to a shell after all.
    fn stdin_shared(&mut self) {
        for heredoc in self.heredocs.iter_mut().skip(self.line_heredocs) {
            heredoc.inert = 0;
        }
    }

    fn new_command(&mut self) {
        self.cd_args = false;
        self.at_word = false;
        self.head.clear();
        self.head_sub.clear();
    }

    fn emit(&mut self) {
        if !self.started {
            return;
        }
        if self.expect {
            let delimiter = self.word.get(self.mark..).unwrap_or_default().to_vec();
            self.mark = 0;
            if !delimiter.is_empty() || self.expect_quoted {
                let name = self.head.rsplit(|b| *b == b'/').next().unwrap_or_default();
                let reads_text = matches!(name, b"cat" | b"tee" | b"python" | b"python3" | b"gh")
                    && self.head_sub != b"alias"
                    || self.head_sub == b"commit";
                let inert = match (self.gate && reads_text, self.expect_quoted) {
                    (false, _) => 0,
                    (true, true) => 1,
                    (true, false) => 2,
                };
                self.expect_quoted = false;
                self.expect = false;
                self.heredocs.push(Heredoc {
                    delimiter,
                    strip: self.dash,
                    inert,
                });
            }
        }
        let word = std::mem::take(&mut self.word);
        let assignment = is_assignment(&word) && !self.name_quoted;
        let kind = if self.gate && !self.at_word && self.name_quoted && is_assignment(&word) {
            if self.splits || self.globbed {
                b'6'
            } else {
                b'5'
            }
        } else if self.splits {
            b'1'
        } else if self.dynamic
            || matches!(&word[..], b";" | b"&&" | b"||" | b"|")
            || self.gate && self.cd_args && self.quoted && word.starts_with(b"~")
        {
            b'4'
        } else {
            b'0'
        };
        self.record(kind, &word);
        if !self.code.is_empty() {
            let mut code = std::mem::take(&mut self.code);
            if self.heredoc_open && self.heredocs[self.next_heredoc].inert == 2 {
                self.body_code.push(b'7');
                self.body_code.append(&mut code);
                self.body_code.push(b'\n');
            } else {
                self.record(b'7', &code);
            }
        }
        if !self.at_word {
            if !assignment {
                self.head = if self.dynamic || self.splits || self.quoted {
                    Vec::new()
                } else {
                    word.clone()
                };
            }
            if word == b"cd" || word == b"pushd" {
                self.cd_args = true;
            }
        } else {
            let program = self.head.rsplit(|b| *b == b'/').next().unwrap_or_default();
            if program == b"git" && word == b"commit" || program == b"gh" && word == b"alias" {
                self.head_sub.clone_from(&word);
            }
        }
        if !assignment {
            self.at_word = true;
        }
        if word == b"[[" {
            self.in_test = true;
        }
        if word == b"]]" {
            self.in_test = false;
        }
        self.last_word = word;
        self.started = false;
        self.dynamic = false;
        self.splits = false;
        self.quoted = false;
        self.slashed = false;
        self.name_quoted = false;
        self.equaled = false;
        self.globbed = false;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Quote {
    None,
    Single,
    Double,
    // An unquoted command substitution, in gate mode.
    Substitution,
}

fn strip_tabs(line: &[u8]) -> &[u8] {
    let tabs = line.iter().take_while(|b| **b == b'\t').count();
    &line[tabs..]
}

// The body of $(( expr )) is arithmetic, not a command: it is read as the
// arguments of `:`. $((cmd) ) is a subshell in a substitution and stays one.
fn arithmetic_body(body: &[u8], dollar: bool) -> Vec<u8> {
    if !dollar || body.first() != Some(&b'(') || body.iter().any(|b| matches!(b, b'\\' | b'`')) {
        return body.to_vec();
    }
    let (mut depth, mut quote) = (0i64, 0);
    for (k, &c) in body.iter().enumerate() {
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
        } else if c == b'\'' || c == b'"' {
            quote = c;
        } else if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth -= 1;
            if depth == 0 && k + 1 < body.len() {
                return body.to_vec();
            }
        }
    }
    if depth == 0 && quote == 0 {
        [b"( :", &body[1..]].concat()
    } else {
        body.to_vec()
    }
}

// Whether the expansion that starts `text` with its `$`, inside double quotes,
// stays one word: "$@", "${a[@]}", "${!a@}", zsh "$a[@]" and "${(f)a}" do not.
fn one_word_expansion(text: &[u8]) -> bool {
    let after = &text[1..];
    let name = name_len(after);
    if name > 0 {
        return after.get(name) != Some(&b'[');
    }
    match after.first() {
        Some(b'0'..=b'9' | b'*' | b'#' | b'?' | b'$' | b'!' | b'-' | b'(') => true,
        Some(b'{') => {
            let inner = &after[1..];
            let inner = inner.strip_prefix(b"#").unwrap_or(inner);
            inner
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                && inner.iter().find(|b| matches!(b, b'}' | b'@' | b'[')) == Some(&b'}')
        }
        _ => false,
    }
}

// git_command_records, `gate` for its mode "gate": one record a line, as the
// comment above the shell function describes them.
pub(crate) fn git_command_records(text: &[u8], gate: bool) -> Vec<u8> {
    let mut r = Records {
        gate,
        ..Records::default()
    };
    let mut quote = Quote::None;
    // What is open inside a substitution, and where its code starts in the word.
    let mut nest = Vec::new();
    let (mut body_start, mut body_dollar) = (0, false);
    // The open `(`, each a word's or a subshell's, and the last one closed.
    let (mut parens, mut closed) = (Vec::new(), 0);
    // The line and the column after the last `<` or `>`.
    let mut redirect_end = None;
    let mut joined = false;
    // The line of the last `<<`, and the here-document inside a substitution.
    let mut heredoc_line = 0;
    let (mut nest_heredoc, mut nest_strip, mut nest_line) = (Vec::new(), false, 0);
    for (number, line) in text.split(|b| *b == b'\n').enumerate() {
        // A backslash-newline outside quotes and here-documents joins two lines.
        if number > 0 && !joined {
            if quote == Quote::None {
                r.emit();
                r.record(b'0', b";");
                r.new_command();
            } else {
                r.stdin_shared();
                let in_code = gate && quote != Quote::Single;
                r.word.push(if in_code { NL } else { b' ' });
                r.dynamic = true;
            }
            r.expect = false;
            r.expect_quoted = false;
            r.line_heredocs = r.heredocs.len();
        }
        joined = false;
        if !nest_heredoc.is_empty() && number > nest_line {
            let end = if nest_strip { strip_tabs(line) } else { line };
            if end == nest_heredoc {
                nest_heredoc.clear();
            }
            r.word.extend_from_slice(line);
            continue;
        }
        let mut in_heredoc = false;
        if r.next_heredoc < r.heredocs.len() && number > heredoc_line {
            let heredoc = &r.heredocs[r.next_heredoc];
            let inert = heredoc.inert != 0;
            let end = if heredoc.strip {
                strip_tabs(line)
            } else {
                line
            };
            if end == heredoc.delimiter {
                if quote != Quote::None {
                    quote = Quote::None;
                    nest.clear();
                    r.dynamic = true;
                    r.splits = true;
                }
                r.emit();
                if r.heredoc_open {
                    r.record(b'3', if inert { b"]" } else { b")" });
                    r.heredoc_open = false;
                }
                r.out.append(&mut r.body_code);
                r.next_heredoc += 1;
                continue;
            }
            if !r.heredoc_open {
                r.record(b'3', if inert { b"[" } else { b"(" });
                r.heredoc_open = true;
            }
            in_heredoc = true;
        }
        let mut i = 0;
        while i < line.len() {
            let at = i;
            i += 1;
            let c = line[at];
            let next = line.get(i).copied().unwrap_or(0);
            let previous = if at > 0 { line[at - 1] } else { 0 };
            if quote == Quote::Single {
                if c == b'\'' {
                    quote = Quote::None;
                } else {
                    r.word.push(c);
                }
                r.started = true;
                continue;
            }
            // Inside a substitution, quoting, nesting, a case pattern and a
            // here-document follow shell rules, so that it ends where the
            // shell ends it.
            if let Some(&top) = nest.last() {
                r.word.push(c);
                match (top, c) {
                    (b's', b'\'') => {
                        nest.pop();
                    }
                    (b's', _) => {}
                    (_, b'\\') => {
                        r.word.extend(line.get(i));
                        i += 1;
                    }
                    (b'b', b'`') | (b'd', b'"') => {
                        nest.pop();
                    }
                    (b'b', _) => {}
                    (_, b'$') if next == b'(' => {
                        r.word.push(next);
                        i += 1;
                        nest.push(b'p');
                    }
                    (_, b'`') => nest.push(b'b'),
                    (b'd', _) => {}
                    (_, b'\'') => nest.push(b's'),
                    (_, b'"') => nest.push(b'd'),
                    (_, b'(') => nest.push(b'p'),
                    (b'p', b')') => {
                        nest.pop();
                    }
                    _ if matches!(line.get(at..at + 4), Some(b"case" | b"esac"))
                        && (at == 0 || b" \t;&|(".contains(&previous))
                        && line.get(at + 4).is_none_or(|b| b" \t;)".contains(b)) =>
                    {
                        r.word.extend_from_slice(&line[at + 1..at + 4]);
                        if c == b'c' {
                            nest.push(b'c');
                        } else if top == b'c' {
                            nest.pop();
                        }
                        i += 3;
                    }
                    (_, b'<') if next == b'<' && line.get(at + 2) != Some(&b'<') => {
                        let mut rest = &line[at + 2..];
                        nest_strip = rest.first() == Some(&b'-');
                        if nest_strip {
                            rest = &rest[1..];
                        }
                        nest_heredoc = rest
                            .iter()
                            .skip_while(|b| matches!(b, b' ' | b'\t'))
                            .take_while(|b| !b" \t;&|()<>".contains(b))
                            .filter(|b| !b"\"'\\".contains(b))
                            .copied()
                            .collect();
                        nest_line = number;
                    }
                    _ => {}
                }
                if nest.is_empty() {
                    let body = &r.word[body_start..r.word.len() - 1];
                    r.code.extend_from_slice(b"( ");
                    r.code
                        .extend_from_slice(&arithmetic_body(body, body_dollar));
                    r.code.extend([NL, b')', NL]);
                    if quote == Quote::Substitution {
                        quote = Quote::None;
                    }
                }
                continue;
            }
            // A substitution in gate mode, in double quotes or unquoted: its
            // code is hoisted out of the word.
            let substitutes = gate && (c == b'`' || c == b'$' && next == b'(');
            if quote == Quote::Double {
                if c == b'"' {
                    quote = Quote::None;
                    r.started = true;
                    continue;
                }
                if c == b'\\' && matches!(next, b'"' | b'\\' | b'$' | b'`') {
                    r.word.push(next);
                    r.started = true;
                    i += 1;
                    continue;
                }
                if !substitutes {
                    // A `$` before the closing quote or a blank expands nothing.
                    if !(c == b'$' && matches!(next, b'"' | b' ' | b'\t')) {
                        if c == b'$' || c == b'`' {
                            r.dynamic = true;
                        }
                        if c == b'$' && !one_word_expansion(&line[at..]) {
                            r.splits = true;
                        }
                    }
                    r.word.push(c);
                    r.started = true;
                    continue;
                }
            } else if c == b' ' || c == b'\t' {
                r.emit();
                continue;
            }
            if substitutes {
                r.word.push(c);
                if c == b'$' {
                    r.word.push(next);
                    i += 1;
                }
                nest.push(if c == b'`' { b'b' } else { b'p' });
                body_start = r.word.len();
                body_dollar = c == b'$';
                r.dynamic = true;
                r.started = true;
                if quote == Quote::None {
                    quote = Quote::Substitution;
                    r.splits = true;
                }
                continue;
            }
            // `#` opens a comment only where a word starts; `${#x}` and `a#b`
            // do not, nor does `$(x)#y`, but `(x)#y` does.
            if c == b'#'
                && !r.started
                && !in_heredoc
                && (at == 0 || b" \t;&|(".contains(&previous) || previous == b')' && closed == b's')
            {
                break;
            }
            if (c == b'\'' || c == b'"') && !in_heredoc {
                // An empty quoted word after << is a valid delimiter.
                if r.expect {
                    r.expect_quoted = true;
                }
                quote = if c == b'\'' {
                    Quote::Single
                } else {
                    Quote::Double
                };
                r.started = true;
                r.quoted |= !r.slashed;
                r.name_quoted |= !r.equaled;
                continue;
            }
            if c == b'\\' {
                if i == line.len() {
                    if !in_heredoc && !r.expect && r.heredocs.len() == r.line_heredocs {
                        joined = true;
                        continue;
                    }
                    // The command goes on past the line the body seems to
                    // start on.
                    r.stdin_shared();
                    r.dynamic = true;
                    r.splits = true;
                    r.started = true;
                    continue;
                }
                if r.expect {
                    r.expect_quoted = true;
                }
                r.word.push(next);
                r.started = true;
                r.quoted |= !r.slashed;
                r.name_quoted |= !r.equaled;
                i += 1;
                continue;
            }
            if c == b'<' && next == b'<' && !in_heredoc {
                r.started = true;
                if line.get(at + 2) == Some(&b'<') {
                    r.word.extend_from_slice(b"<<<");
                    i += 2;
                    continue;
                }
                r.word.extend_from_slice(b"<<");
                i += 1;
                r.dash = line.get(i) == Some(&b'-');
                if r.dash {
                    r.word.push(b'-');
                    i += 1;
                }
                r.expect = true;
                r.mark = r.word.len();
                heredoc_line = number;
                continue;
            }
            // In gate mode the `|` of `>|` stays with its redirection.
            if gate
                && c == b'|'
                && next != b'|'
                && redirect_end == Some((number, at))
                && previous == b'>'
            {
                r.stdin_shared();
                r.word.push(c);
                r.started = true;
                continue;
            }
            // `{fd}>log` (bash, zsh) names the descriptor it opens.
            if gate && c == b'{' && !r.started {
                let name = name_len(&line[i..]);
                if name > 0 && matches!(line.get(i + name..i + name + 2), Some([b'}', b'<' | b'>']))
                {
                    r.word.extend_from_slice(&line[at..i + name + 1]);
                    r.started = true;
                    i += name + 1;
                    continue;
                }
            }
            if c == b';' || c == b'|' || c == b'&' && next == b'&' {
                r.emit();
                if c == b'|' && next != b'|' {
                    r.stdin_shared();
                }
                if c != b';' && next == c {
                    r.record(b'0', &[c, c]);
                    i += 1;
                } else {
                    r.record(b'0', &[c]);
                }
                r.new_command();
                continue;
            }
            // Bare &, ( ) { } grouping: a command boundary, so that a git
            // commit or push after one is still seen as a command head.
            if matches!(c, b'&' | b'(' | b')' | b'{' | b'}') {
                // A `(` that starts a word opens a subshell; `$(`, `<(`, `@(`
                // and a group in a `[[ =~ ]]` pattern do not.
                if c == b'(' {
                    parens.push(if r.started || r.in_test { b'w' } else { b's' });
                }
                if c == b')' {
                    closed = parens.pop().unwrap_or(0);
                }
                r.emit();
                let redirect = c == b'&' && redirect_end == Some((number, at));
                if c == b'(' || c == b')' || c == b'&' && !redirect {
                    r.stdin_shared();
                }
                // After a quoted or escaped `>` the `&` backgrounds, so it
                // gets a second one.
                if c == b'&' && !redirect && matches!(r.last_word.last(), Some(b'<' | b'>')) {
                    r.record(b'3', b"&");
                }
                r.record(b'3', &[c]);
                r.new_command();
                continue;
            }
            // A `$` before a blank, an operator or the end of the line expands
            // nothing.
            if c == b'`' || c == b'$' && i < line.len() && !b" \t;|&)".contains(&next) {
                r.dynamic = true;
                r.splits = true;
            }
            r.slashed |= c == b'/';
            r.equaled |= c == b'=';
            r.globbed |= matches!(c, b'*' | b'?' | b'[');
            if c == b'>' || c == b'<' {
                redirect_end = Some((number, i));
            }
            r.word.push(c);
            r.started = true;
        }
    }
    if quote == Quote::None {
        r.emit();
    } else {
        r.record(b'2', b"");
    }
    if !r.body_code.is_empty() {
        if r.heredoc_open {
            r.record(b'3', b"]");
        }
        r.out.append(&mut r.body_code);
    }
    r.out
}

// shell_quoting_unmodelled: true (its status 0) when the text may hold quoting
// that the word readers here do not follow.
pub(crate) fn shell_quoting_unmodelled(text: &[u8]) -> bool {
    if !holds(text, b"$'") && !holds(text, b"${") {
        return false;
    }
    // The first look, at the text after each `$`.
    let mut open = false;
    let suspect = text.split(|b| *b == b'$').skip(1).any(|mut word| {
        if open {
            if word.starts_with(b"{") {
                return true;
            }
        } else if let Some(string) = word.strip_prefix(b"'") {
            let end = string.iter().position(|b| *b == b'\'');
            return end.is_none_or(|end| string[..end].ends_with(b"\\"));
        } else if let Some(rest) = word.strip_prefix(b"{") {
            word = rest;
        } else {
            return false;
        }
        let close = word.iter().position(|b| *b == b'}');
        open = close.is_none();
        word[..close.unwrap_or(word.len())]
            .iter()
            .any(|b| b"\"'\\`".contains(b))
    });
    suspect && quoting_unfollowed(text)
}

// The full read of shell_quoting_unmodelled.
fn quoting_unfollowed(text: &[u8]) -> bool {
    let (mut quote, mut braces) = (0, 0usize);
    let mut i = 0;
    while i < text.len() {
        let at = i;
        i += 1;
        let c = text[at];
        let next = text.get(i).copied().unwrap_or(0);
        if quote == b'\'' {
            if c == b'\'' {
                quote = 0;
            }
            continue;
        }
        // Inside double quotes, a quote, a backslash or a backquote in a
        // parameter expansion.
        if braces > 0 {
            if b"\"'\\`".contains(&c) {
                return true;
            }
            if c == b'}' {
                braces -= 1;
            } else if c == b'$' && next == b'{' {
                braces += 1;
                i += 1;
            }
            continue;
        }
        if c == b'\\' {
            i += 1;
            continue;
        }
        if c == b'`' || c == b'$' && next == b'(' {
            return true;
        }
        if quote == b'"' {
            if c == b'"' {
                quote = 0;
            } else if c == b'$' && next == b'{' {
                braces = 1;
                i += 1;
            }
            continue;
        }
        if (c == b'<' || c == b'>') && (next == b'(' || c == b'<' && next == b'<') {
            return true;
        }
        if c == b'#' && (at == 0 || b" \t\n;&|()".contains(&text[at - 1])) {
            while i < text.len() && text[i] != b'\n' {
                i += 1;
            }
        } else if c == b'$' && next == b'$' {
            i += 1;
        } else if c == b'$' && next == b'\'' {
            let string = &text[at + 2..];
            match string.iter().position(|b| *b == b'\'') {
                Some(end) if text[at + 1 + end] != b'\\' => i = at + 3 + end,
                _ => return true,
            }
        } else if c == b'\'' || c == b'"' {
            quote = c;
        }
    }
    false
}

// bash_quoting_may_hide_name: false only when bash_join_quoted_words would
// return the text unchanged.
pub(crate) fn bash_quoting_may_hide_name(text: &[u8]) -> bool {
    let quote = |b: &u8| matches!(b, b'\'' | b'"');
    let space = |b: u8| matches!(b, b' ' | b'\t'..=b'\r');
    if !text.iter().any(|b| quote(b) || *b == b'\\') {
        return false;
    }
    const WORDS: [&[u8]; 11] = [
        b"sudo", b"command", b"builtin", b"exec", b"nohup", b"nice", b"time", b"then", b"do",
        b"else", b"elif",
    ];
    if text.iter().any(|b| b"\\`;|&()<>{}!=\n".contains(b))
        || quote(&text[0])
        || space(text[0])
        || WORDS.iter().any(|word| holds(text, word))
        || text
            .windows(3)
            .any(|w| !space(w[0]) && quote(&w[1]) && !space(w[2]))
        || text.contains(&b'\'') && text.contains(&b'"')
    {
        return true;
    }
    text.iter().filter(|b| quote(b)).count() % 2 == 1
}

// bash_join_quoted_words: the text with shell quote removal applied to the
// words whose quoting only hides a name from the deny patterns.
pub(crate) fn bash_join_quoted_words(text: &[u8]) -> Vec<u8> {
    let delimiter = |b: &u8| b" \t\n;|&()<>`".contains(b);
    let mut out = Vec::new();
    let mut command_position = true;
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        if delimiter(&c) {
            out.push(c);
            command_position |= b"\n;|&(`".contains(&c);
            i += 1;
            continue;
        }
        // The word as written, and as the shell reads it.
        let (mut raw, mut value) = (Vec::new(), Vec::new());
        let (mut parts, mut quoted, mut bad, mut plain) = (0, false, false, false);
        while i < text.len() && !delimiter(&text[i]) {
            let c = text[i];
            if c == b'\\' {
                let Some(&escaped) = text.get(i + 1) else {
                    raw.push(c);
                    value.push(c);
                    i += 1;
                    plain = false;
                    continue;
                };
                raw.extend([c, escaped]);
                quoted = true;
                parts += 1;
                plain = false;
                i += 2;
                if escaped != b'\n' {
                    bad |= delimiter(&escaped) || escaped == b'"' || escaped == b'\'';
                    value.push(escaped);
                }
                continue;
            }
            let start = i;
            let mut quote = c;
            if c == b'$' && matches!(text.get(i + 1), Some(b'\'' | b'"')) {
                i += 1;
                quote = text[i];
            }
            let part = if quote == b'\'' {
                let rest = &text[i + 1..];
                let end = rest.iter().position(|b| *b == b'\'');
                i += end.map_or(rest.len() + 1, |end| end + 2);
                rest[..end.unwrap_or(rest.len())].to_vec()
            } else if quote == b'"' {
                let mut part = Vec::new();
                let mut j = i + 1;
                while j < text.len() && text[j] != b'"' {
                    let escaped = text.get(j + 1);
                    // awk's index() finds the empty string, so a backslash that
                    // ends the text is dropped too.
                    if text[j] == b'\\' && escaped.is_none_or(|b| b"$`\"\\\n".contains(b)) {
                        part.extend(escaped.filter(|b| **b != b'\n'));
                        j += 2;
                    } else {
                        part.push(text[j]);
                        j += 1;
                    }
                }
                i = j + 1;
                part
            } else {
                raw.push(c);
                value.push(c);
                i += 1;
                if !plain {
                    parts += 1;
                    plain = true;
                }
                continue;
            };
            raw.extend_from_slice(&text[start..i.min(text.len())]);
            bad |= part.iter().any(delimiter);
            value.extend(part);
            quoted = true;
            parts += 1;
            plain = false;
        }
        let join = quoted && !bad && (parts > 1 || command_position);
        out.extend_from_slice(if join { &value } else { &raw });
        // An assignment, a reserved word or a wrapper keeps the next word in
        // command position.
        command_position &= is_assignment(&raw)
            || matches!(
                &value[..],
                b"!" | b"{"
                    | b"then"
                    | b"do"
                    | b"else"
                    | b"elif"
                    | b"time"
                    | b"command"
                    | b"builtin"
                    | b"exec"
                    | b"nohup"
                    | b"nice"
                    | b"sudo"
            );
    }
    out
}

// bash_pattern_copies, giving the pc_text it sets: the text and the copies of
// it the deny patterns read too, one per line.
pub(crate) fn bash_pattern_copies(text: &[u8]) -> Vec<u8> {
    let mut copies = text.to_vec();
    if bash_quoting_may_hide_name(text) {
        let mut joined = bash_join_quoted_words(text);
        // The CLI's $(...) drops the trailing newlines of the copy only.
        while joined.last() == Some(&b'\n') {
            joined.pop();
        }
        if joined != text {
            copies.push(b'\n');
            copies.append(&mut joined);
        }
    }
    // A jq filter may span lines, and a backslash at a line end joins two.
    if (holds(text, b"jq") || holds(text, b"gh")) && text.contains(&b'\n') {
        copies.push(b'\n');
        let mut i = 0;
        while i < text.len() {
            if text[i..].starts_with(b"\\\n") {
                i += 2;
                continue;
            }
            copies.push(if text[i] == b'\n' { b' ' } else { text[i] });
            i += 1;
        }
    }
    copies
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::golden::{cases, Outcome};

    pub(in super::super) fn gave(status: i32, stdout: Vec<u8>) -> Outcome {
        Outcome {
            status,
            stdout,
            stderr: Vec::new(),
            globals: Vec::new(),
        }
    }

    fn shown(outcome: &Outcome) -> String {
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let globals: Vec<_> = outcome
            .globals
            .iter()
            .map(|(name, value)| (name, text(value)))
            .collect();
        format!(
            "status {} stdout {:?} stderr {:?} globals {globals:?}",
            outcome.status,
            text(&outcome.stdout),
            text(&outcome.stderr)
        )
    }

    pub(in super::super) fn same(function: &str, port: impl Fn(&[u8], &str) -> Outcome) {
        for case in cases(function) {
            let got = port(case.input.as_bytes(), &case.mode);
            for (locale, expected) in &case.outcomes {
                assert!(
                    got == *expected,
                    "{function}: input {:?} mode {:?} locale {locale}\nshell: {}\nrust:  {}",
                    case.input,
                    case.mode,
                    shown(expected),
                    shown(&got)
                );
            }
        }
    }

    #[test]
    fn shell_command_words_gives_what_the_shell_gives() {
        same("shell_command_words", |text, _| {
            match shell_command_words(text) {
                Some(words) => gave(0, words),
                None => gave(1, Vec::new()),
            }
        });
    }

    #[test]
    fn git_command_records_gives_what_the_shell_gives() {
        same("git_command_records", |text, mode| {
            gave(0, git_command_records(text, mode == "gate"))
        });
    }

    #[test]
    fn shell_quoting_unmodelled_gives_what_the_shell_gives() {
        same("shell_quoting_unmodelled", |text, _| {
            gave(i32::from(!shell_quoting_unmodelled(text)), Vec::new())
        });
    }

    #[test]
    fn bash_quoting_may_hide_name_gives_what_the_shell_gives() {
        same("bash_quoting_may_hide_name", |text, _| {
            gave(i32::from(!bash_quoting_may_hide_name(text)), Vec::new())
        });
    }

    #[test]
    fn bash_join_quoted_words_gives_what_the_shell_gives() {
        same("bash_join_quoted_words", |text, _| {
            gave(0, bash_join_quoted_words(text))
        });
    }

    #[test]
    fn bash_pattern_copies_gives_what_the_shell_gives() {
        same("bash_pattern_copies", |text, _| Outcome {
            globals: vec![("pc_text".to_string(), bash_pattern_copies(text))],
            ..gave(0, Vec::new())
        });
    }
}
