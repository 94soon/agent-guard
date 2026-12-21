//! File operands that become known only after the raw-text check.

use std::collections::VecDeque;

use super::{quote, words};
use crate::{holds, Step};

fn body_code(body: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < body.len() {
        let start = i;
        i += 1;
        match body[start] {
            b'\\' => {
                i += 1;
                continue;
            }
            b'\x60' => {
                i += body[i..]
                    .iter()
                    .position(|&c| c == b'\x60')
                    .map_or(body.len() - i, |p| p + 1);
            }
            b'$' if body.get(i) == Some(&b'(') => {
                let mut depth = 0;
                let mut q = 0;
                while i < body.len() {
                    let c = body[i];
                    i += 1;
                    if q != 0 {
                        if c == q {
                            q = 0;
                        }
                    } else if matches!(c, b'"' | b'\'') {
                        q = c;
                    } else if c == b'(' {
                        depth += 1;
                    } else if c == b')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                }
            }
            _ => continue,
        }
        out.extend(b": ");
        out.extend(&body[start..i]);
        out.push(b'\n');
    }
}

// A quoted delimiter removes the entire body. For an unquoted delimiter
// only substitutions are code, including ones that span several lines.
fn heredoc_view(text: &[u8]) -> (bool, Vec<u8>) {
    let mut pending = VecDeque::<(bool, bool, Vec<u8>)>::new();
    let mut body = Vec::new();
    let mut out = Vec::new();
    let mut q = 0;
    for line in text.split(|&c| c == b'\n') {
        if let Some(&(strip, quoted, ref name)) = pending.front() {
            let tabs = if strip {
                line.iter().take_while(|&&b| b == b'\t').count()
            } else {
                0
            };
            if &line[tabs..] == name {
                if !quoted {
                    body_code(&body, &mut out);
                }
                pending.pop_front();
                body.clear();
            } else if !quoted {
                if !body.is_empty() {
                    body.push(b'\n');
                }
                body.extend(line);
            }
            continue;
        }
        out.extend(line);
        out.push(b'\n');
        let mut i = 0;
        while i < line.len() {
            let c = line[i];
            i += 1;
            match (q, c) {
                (b'\'', b'\'') | (b'"', b'"') => q = 0,
                (b'\'', _) => (),
                (_, b'\\') => i += 1,
                (b'"', _) => (),
                (_, b'\'' | b'"') => q = c,
                (_, b'#') if i == 1 || b" \t;&|()".contains(&line[i - 2]) => break,
                (_, b'<') if line[i..].starts_with(b"<<") => i += 2,
                (_, b'<') if line[i..].starts_with(b"<") => {
                    i += 1;
                    let strip = line.get(i) == Some(&b'-');
                    i += usize::from(strip);
                    while matches!(line.get(i), Some(b' ' | b'\t')) {
                        i += 1;
                    }
                    let mut name = Vec::new();
                    let mut quoted = false;
                    while i < line.len() && !b" \t;&|<>()".contains(&line[i]) {
                        if b"\"'\\".contains(&line[i]) {
                            quoted = true;
                        } else {
                            name.push(line[i]);
                        }
                        i += 1;
                    }
                    pending.push_back((strip, quoted, name));
                }
                _ => (),
            }
        }
        if !pending.is_empty() && q != 0 {
            return (false, out);
        }
    }
    (pending.is_empty(), out)
}

#[derive(Debug, PartialEq)]
pub(super) enum Read {
    Clear,
    Unknown,
    Protected(String),
}

fn captured(mut bytes: Vec<u8>) -> Vec<u8> {
    while bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    bytes
}

pub(super) fn quoted(path: &[u8]) -> Vec<u8> {
    let mut out = vec![b'\''];
    for &b in path {
        if b == b'\'' {
            out.extend(b"'\\'");
        }
        out.push(b);
    }
    out.push(b'\'');
    out
}

mod records;
use records::{Bindings, Reader};

type Check<'a> = dyn FnMut(&[u8]) -> Step<Option<String>> + 'a;

pub(super) fn scan(text: &[u8], check: &mut Check<'_>) -> Step<Read> {
    let mut budget = crate::SCAN_INPUT_LIMIT;
    scan_nested(text, Bindings::default(), 0, check, &mut budget)
}

fn scan_nested(
    text: &[u8],
    bindings: Bindings,
    depth: u8,
    check: &mut Check<'_>,
    remaining: &mut usize,
) -> Step<Read> {
    if !text.iter().any(|b| matches!(b, b'$' | b'\x60')) {
        return Ok(Read::Clear);
    }
    if depth >= 8 {
        return Ok(Read::Unknown);
    }
    let view;
    let mut text = text;
    if holds(text, b"<<") {
        let (ok, bytes) = heredoc_view(text);
        if ok {
            view = captured(bytes);
            text = &view;
        }
    }
    let joined;
    if holds(text, b"\\\n") {
        joined = captured(quote::join_lines(text));
        text = &joined;
    }
    let Some(words) = words::shell_command_words(text) else {
        return Ok(Read::Unknown);
    };
    let mut answer = Read::Clear;
    let mut reader = Reader::new(bindings, *remaining);
    for w in captured(words).split(|b| *b == b'\n').chain([&b""[..]]) {
        reader.word(w)?;
        for record in reader.records.drain(..) {
            use records::Record::*;
            let result = match record {
                Unknown => Read::Unknown,
                Value(path) => check(&[b"cat ".as_slice(), &quoted(&path)].concat())?
                    .map_or(Read::Clear, Read::Protected),
                Code(body) => check(&body)?.map_or(Read::Clear, Read::Protected),
                Nested(body, state) => {
                    scan_nested(&body, state, depth + 1, check, &mut reader.remaining)?
                }
            };
            match result {
                Read::Protected(_) => return Ok(result),
                Read::Unknown => answer = Read::Unknown,
                Read::Clear => (),
            }
        }
    }
    *remaining = reader.remaining;
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{cases, Outcome};

    #[test]
    fn an_expansion_that_cannot_be_checked_is_not_a_clean_read() {
        let text = format!(
            "f={}; f=$f$f; cat $f",
            "x".repeat(crate::INPUT_LIMIT / 2 + 1)
        );
        assert_eq!(
            scan(text.as_bytes(), &mut |_| Ok(None)),
            Err("bash-operand-size")
        );
    }

    #[test]
    fn all_resolved_reads_and_their_order_match_the_shell() {
        for case in cases("bash_unresolved_read_operand") {
            let mut stdout = vec![];
            let result = scan(case.input.as_bytes(), &mut |cmd| {
                stdout.extend(cmd);
                stdout.push(b'\n');
                if holds(cmd, b"ERROR") {
                    return Err("failed");
                }
                Ok(holds(cmd, b"HIT").then(String::new))
            });
            let status = match result {
                Ok(Read::Protected(_)) => 0,
                Ok(Read::Clear) => 1,
                Ok(Read::Unknown) => 3,
                Err("failed") => 2,
                Err(e) => panic!("{e}: {:?}", case.input),
            };
            let got = Outcome {
                status,
                stdout,
                stderr: vec![],
                globals: vec![],
            };
            for (locale, expected) in case.outcomes {
                assert_eq!(got, expected, "{locale} {:?}", case.input);
            }
        }
    }

    #[test]
    fn heredoc_substitutions_match_the_shell() {
        for case in cases("bash_read_operand_heredoc_view") {
            let (ok, stdout) = heredoc_view(case.input.as_bytes());
            let got = Outcome {
                status: i32::from(!ok),
                stdout,
                stderr: vec![],
                globals: vec![],
            };
            for (locale, expected) in case.outcomes {
                assert_eq!(got, expected, "{locale} {:?}", case.input);
            }
        }
    }
}
