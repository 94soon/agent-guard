//! A whole text without its quoting, for a caller that looks for a word some
//! shell could read in it.

/// Without the backslashes that join lines.
pub fn join_lines(text: &[u8]) -> Vec<u8> {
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

/// What `$'...'` holds, given the text between its quotes. None for an escape
/// that this does not read.
pub fn ansi(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        if raw[at] != b'\\' {
            out.push(raw[at]);
            at += 1;
            continue;
        }
        let escape = *raw.get(at + 1)?;
        at += 2;
        let digits = |radix: u32, most: usize, from: usize| {
            let digits = raw[from..].iter().take(most);
            let len = digits
                .take_while(|b| char::from(**b).is_digit(radix))
                .count();
            let text = std::str::from_utf8(&raw[from..from + len]).ok()?;
            Some((u32::from_str_radix(text, radix).ok()?, len))
        };
        match escape {
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'r' => out.push(b'\r'),
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'e' | b'E' => out.push(27),
            b'f' => out.push(12),
            b'v' => out.push(11),
            b'\\' | b'\'' | b'"' | b'?' => out.push(escape),
            b'x' => {
                let (code, len) = digits(16, 2, at)?;
                out.push(code as u8);
                at += len;
            }
            b'0'..=b'7' => {
                let (code, len) = digits(8, 3, at - 1)?;
                out.push(code as u8);
                at += len - 1;
            }
            b'u' | b'U' => {
                let (code, len) = digits(16, if escape == b'u' { 4 } else { 8 }, at)?;
                let mut bytes = [0; 4];
                out.extend(char::from_u32(code)?.encode_utf8(&mut bytes).bytes());
                at += len;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Without quotes, and with what the escapes in `$'...'` stand for. A character
/// that cannot be part of a plain name becomes the byte 1.
pub fn decode_ansi(text: &[u8]) -> Vec<u8> {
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

/// Without quotes and backslashes, also inside the substitutions a quote holds.
pub fn dequote(text: &[u8]) -> Vec<u8> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_joined_line_goes_outside_single_quotes_only() {
        for (text, expected) in [
            ("cat a\\\nb", "cat ab"),
            ("cat \"a\\\nb\"", "cat \"ab\""),
            ("cat 'a\\\nb'", "cat 'a\\\nb'"),
            ("cat $\\\n'x'", "cat $'x'"),
            ("cat a\\ b", "cat a\\ b"),
        ] {
            assert_eq!(shown(join_lines(text.as_bytes())), expected);
        }
    }

    #[test]
    fn escapes_of_ansi_quotes_stand_for_their_characters() {
        for (text, expected) in [
            ("cat $'a\\156b'", "cat anb"),
            ("cat $'a\\x6e'b", "cat anb"),
            ("cat $'\\u006eb'", "cat nb"),
            ("cat $'a\\0b'c", "cat ac"),
            ("cat 'a\\x6e'", "cat a\u{1}x6e"),
            ("cat a\\ b", "cat a b"),
        ] {
            assert_eq!(shown(decode_ansi(text.as_bytes())), expected);
        }
    }

    #[test]
    fn quotes_go_at_every_depth() {
        for (text, expected) in [
            ("cat a'b'\"c\"\\d", "cat abcd"),
            ("bash -c \"cat 'a'\"", "bash -c cat a"),
            ("echo \"$(cat 'a'\"b\")\"", "echo $(cat ab)"),
            ("echo \"${x:-'a'}\"", "echo ${x:-a}"),
        ] {
            assert_eq!(shown(dequote(text.as_bytes())), expected);
        }
    }
}
