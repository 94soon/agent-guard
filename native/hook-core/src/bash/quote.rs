//! The readings of a command used by the deny-path passes in bash-paths.sh.
//! The caller strips trailing newlines as command substitution does.

pub(super) fn join_lines(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut dollar = false;
    let mut state = 0;
    let mut bytes = text.iter().copied().peekable();
    while let Some(c) = bytes.next() {
        match (state, c) {
            (b'\'' | b'A', b'\'') | (b'"', b'"') => state = 0,
            (b'\'', _) => (),
            (b'A', b'\\') => {
                out.push(c);
                out.extend(bytes.next());
                continue;
            }
            (b'A', _) => (),
            (_, b'\\') if bytes.peek().is_some() => {
                let next = bytes.next().unwrap();
                if next != b'\n' {
                    out.extend([c, next]);
                    dollar = false;
                }
                continue;
            }
            (0, _) => {
                if c == b'\'' || c == b'"' {
                    state = if dollar && c == b'\'' { b'A' } else { c };
                }
                dollar = c == b'$' && !dollar;
            }
            _ => (),
        }
        out.push(c);
    }
    out
}

pub(super) fn decode_ansi(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut state = 0;
    let mut nul = false;
    let mut bytes = text.iter().copied().peekable();
    while let Some(c) = bytes.next() {
        match (state, c) {
            (b'\'' | b'A', b'\'') | (b'"', b'"') => state = 0,
            (b'A', b'\\') if bytes.peek().is_some() => {
                let e = bytes.next().unwrap();
                let value = match e {
                    b'x' | b'u' | b'U' | b'0'..=b'7' => {
                        let (base, limit) = match e {
                            b'x' => (16, 2),
                            b'u' => (16, 4),
                            b'U' => (16, 8),
                            _ => (8, 3),
                        };
                        let mut v = (e as char).to_digit(base);
                        for _ in usize::from(v.is_some())..limit {
                            let Some(d) = bytes.peek().and_then(|b| (*b as char).to_digit(base))
                            else {
                                break;
                            };
                            bytes.next();
                            v = Some(v.unwrap_or(0) * base + d);
                        }
                        v
                    }
                    b'c' => {
                        bytes.next();
                        Some(1)
                    }
                    b'\\' | b'\'' | b'"' | b'?' => Some(e.into()),
                    _ if b"abefnrtvE".contains(&e) => Some(1),
                    _ => None,
                };
                if !nul {
                    match value {
                        None => out.extend([b'\\', e]),
                        Some(0) => nul = true,
                        Some(v @ 32..=126) => out.push(v as u8),
                        Some(_) => out.push(1),
                    }
                }
            }
            (b'A', _) if nul => (),
            (0, b'\\') => out.extend(bytes.next().filter(|b| *b != b'\n')),
            (b'"', b'\\') if bytes.peek().is_some_and(|b| b"$`\"\\\n".contains(b)) => {
                out.extend(bytes.next().filter(|b| *b != b'\n'));
            }
            (0, b'\'' | b'"') => state = c,
            (0, b'$') if bytes.next_if_eq(&b'\'').is_some() => {
                state = b'A';
                nul = false;
            }
            (0, b'$') if bytes.next_if_eq(&b'"').is_some() => state = b'"',
            _ => out.push(c),
        }
    }
    for b in &mut out {
        if *b == b'\\' {
            *b = 1;
        }
    }
    out
}

pub(super) fn dequote(text: &[u8], words: bool) -> Vec<u8> {
    let mut stack = Vec::new();
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.iter().copied().peekable();
    while let Some(c) = bytes.next() {
        let top = stack.last().copied().unwrap_or(0);
        let next = bytes.peek().copied().unwrap_or(0);
        match (top, c) {
            (_, b'\\') => {
                out.extend(bytes.next());
                if top == b'\'' && next == b'\'' {
                    stack.pop();
                }
            }
            (b'\'' | b'A', b'\'') | (b'"', b'"') => {
                stack.pop();
            }
            (b'\'' | b'A', b'"') | (b'"', b'\'') => (),
            (b'\'' | b'A', _) => out.push(c),
            (b'`', b'`') => {
                stack.pop();
                out.push(c);
            }
            (_, b'`') => {
                stack.push(c);
                out.push(c);
            }
            (_, b'$') if matches!(next, b'(' | b'{') => {
                stack.push(next);
                out.extend([c, next]);
                bytes.next();
            }
            (b'"', _) => out.push(c),
            (0, b' ' | b'\t') if words => out.push(b'\n'),
            (b'(', b')') | (b'{', b'}') => {
                stack.pop();
                out.push(c);
            }
            (b'(', b'(') => {
                stack.push(c);
                out.push(c);
            }
            (_, b'$') if next == b'$' || next == b'\'' => {
                out.push(c);
                if next == b'\'' {
                    stack.push(b'A');
                } else {
                    out.push(next);
                }
                bytes.next();
            }
            (_, b'<' | b'>') if next == b'(' => {
                stack.push(next);
                out.extend([c, next]);
                bytes.next();
            }
            (_, b'\'' | b'"') => stack.push(c),
            _ => out.push(c),
        }
    }
    out
}

// A later ] in the same command keeps every preceding escaped [ active.
// awk prints the first line before rejecting a second. Discard any Err
// output and use the coarse reading for the scan.
pub(super) fn escaped_globs(text: &[u8], words: bool) -> Result<Vec<u8>, Vec<u8>> {
    let mut lines = text.split(|b| *b == b'\n');
    let text = lines.next().unwrap();
    let mut out = Vec::with_capacity(text.len());
    let mut pending = Vec::new();
    let mut state = 0;
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        i += 1;
        let next = text.get(i).copied().unwrap_or(0);
        if c == b'`' {
            return Err(vec![]);
        }
        if c == b'\\' {
            if next == b']' {
                pending.clear();
            }
            if next == b'[' {
                pending.push(out.len());
            }
            if state == b'\'' && next == b'\'' {
                state = 0;
            }
            out.extend(text.get(i));
            i += 1;
            continue;
        }
        if c == b']' {
            pending.clear();
        }
        match (state, c) {
            (0, b'#') if i == 1 || b" \t;&|()<>".contains(&text[i - 2]) => return Err(vec![]),
            (0, b'<') if next == b'<' => return Err(vec![]),
            (0, b'<' | b'>') if next == b'(' => return Err(vec![]),
            (0 | b'"', b'$') if matches!(next, b'(' | b'{') => return Err(vec![]),
            (0, b'$') if matches!(next, b'\'' | b'"') => {
                state = if next == b'\'' { b'A' } else { next };
                i += 1;
            }
            (0, b'"' | b'\'') => state = c,
            (b'"', b'"') | (b'\'' | b'A', b'\'') => state = 0,
            (0, b'|' | b';' | b'&' | b'(' | b')') => {
                for at in pending.drain(..) {
                    out[at] = 1;
                }
            }
            (0, b' ' | b'\t') if words => {
                out.push(b'\n');
                continue;
            }
            _ => (),
        }
        if !matches!(c, b'\'' | b'"') {
            out.push(c);
        }
    }
    for at in pending {
        out[at] = 1;
    }
    if state != 0 {
        return Err(vec![]);
    }
    if lines.next().is_some() {
        out.push(b'\n');
        return Err(out);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{cases, Outcome};

    #[test]
    fn path_readings_match_the_shell() {
        for name in [
            "shell_join_line_continuations",
            "shell_decode_ansi_c_for_policy",
            "shell_dequote_for_policy",
            "shell_dequote_escaped_globs_for_policy",
        ] {
            for case in cases(name) {
                let text = case.input.as_bytes();
                let words = case.mode == "words";
                let result = match name {
                    "shell_join_line_continuations" => Ok(join_lines(text)),
                    "shell_decode_ansi_c_for_policy" => Ok(decode_ansi(text)),
                    "shell_dequote_for_policy" => Ok(dequote(text, words)),
                    _ => escaped_globs(text, words),
                };
                let got = Outcome {
                    status: i32::from(result.is_err()),
                    stdout: result
                        .map(|mut s| {
                            s.push(b'\n');
                            s
                        })
                        .unwrap_or_else(|s| s),
                    stderr: vec![],
                    globals: vec![],
                };
                for (locale, expected) in case.outcomes {
                    assert_eq!(
                        got, expected,
                        "{name} {locale} {:?} words={words}",
                        case.input
                    );
                }
            }
        }
    }
}
