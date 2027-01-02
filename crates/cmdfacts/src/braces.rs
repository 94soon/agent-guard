//! Brace expansion: `{a,b}` and `{1..3}`.

// Each byte carries whether it may be brace syntax. In particular, a comma
// inside a quoted substitution never separates alternatives of its parent.
type Byte = (u8, bool);
type Alternatives = (usize, usize, Vec<Vec<Byte>>);

/// The glob that stands for a long range of numbers: `{1..100}`.
pub(crate) const ANY_NUMBER: &[u8] = b"[-0-9]*";

/// Why a text has no expansion here.
#[derive(Debug, PartialEq)]
pub enum Failure {
    /// It makes more words than any command has.
    TooLarge,
    /// It is nested too deeply, or a number in it does not fit.
    Scan,
}

type Scan<T> = Result<T, Failure>;

#[derive(Default)]
struct Expansion {
    words: usize,
    bytes: usize,
    delimiter: Option<bool>,
    heredocs: Vec<(bool, Vec<u8>)>,
}

fn sequence(inner: &[Byte]) -> Scan<Option<Vec<Vec<Byte>>>> {
    if inner.iter().any(|(_, active)| !active) {
        return Ok(None);
    }
    let bytes = inner.iter().map(|p| p.0).collect::<Vec<_>>();
    let Ok(s) = std::str::from_utf8(&bytes) else {
        return Ok(None);
    };
    let mut fields = s.split("..");
    let (Some(a), Some(b)) = (fields.next(), fields.next()) else {
        return Ok(None);
    };
    let step = fields.next().unwrap_or("1");
    let integer = |v: &str| {
        let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
        !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit())
    };
    let letter = |v: &str| v.len() == 1 && v.as_bytes()[0].is_ascii_alphabetic();
    if fields.next().is_some() || !integer(step) {
        return Ok(None);
    }
    let alpha = letter(a) && letter(b);
    let padded = |v: &str| {
        let v = v.strip_prefix('-').unwrap_or(v);
        v.len() > 1 && v.starts_with('0')
    };
    let width = if padded(a) || padded(b) {
        a.len().max(b.len())
    } else {
        0
    };
    let number = |v: &str| v.parse::<i64>().map_err(|_| Failure::Scan);
    let (lo, hi) = if alpha {
        (i64::from(a.as_bytes()[0]), i64::from(b.as_bytes()[0]))
    } else if integer(a) && integer(b) {
        (number(a)?, number(b)?)
    } else {
        return Ok(None);
    };
    let step = number(step)?.unsigned_abs().max(1);
    let count = lo.abs_diff(hi) / step;
    if count >= 64 {
        let any = ANY_NUMBER.iter().map(|b| (*b, true)).collect();
        return Ok(Some(vec![any]));
    }
    let mut terms = Vec::new();
    for i in 0..=count {
        let delta = i * step;
        let n = if lo < hi {
            lo.wrapping_add_unsigned(delta)
        } else {
            lo.wrapping_sub_unsigned(delta)
        };
        if alpha {
            let b = n as u8;
            let mut term = vec![];
            if matches!(b, b'\\' | b'`') {
                term.push((b'\\', false));
            }
            term.push((b, false));
            terms.push(term);
        } else {
            terms.push(format!("{n:0width$}").bytes().map(|b| (b, false)).collect());
        }
    }
    Ok(Some(terms))
}

// Find a word's leftmost expandable pair, including a pair inside an
// unexpandable or unmatched one.
fn alternatives(word: &[Byte]) -> Scan<Option<Alternatives>> {
    let mut stack = Vec::new();
    let mut pairs = Vec::new();
    for (i, &item) in word.iter().enumerate() {
        match item {
            (b'{', true) => {
                stack.push(pairs.len());
                pairs.push((i, None, Vec::new()));
            }
            (b',', true) => {
                if let Some(&p) = stack.last() {
                    pairs[p].2.push(i);
                }
            }
            (b'}', true) => {
                if let Some(p) = stack.pop() {
                    pairs[p].1 = Some(i);
                }
            }
            _ => (),
        }
    }
    for (open, end, commas) in pairs {
        let Some(close) = end else { continue };
        let mut start = open + 1;
        let terms = if commas.is_empty() {
            let inner = &word[start..close];
            if inner.iter().any(|p| p.0 == b'{') {
                continue;
            }
            let Some(terms) = sequence(inner)? else {
                continue;
            };
            terms
        } else {
            commas
                .into_iter()
                .chain([close])
                .map(|i| {
                    let part = word[start..i].to_vec();
                    start = i + 1;
                    part
                })
                .collect()
        };
        return Ok(Some((open, close + 1, terms)));
    }
    Ok(None)
}

impl Expansion {
    fn expand_word(&mut self, word: &[Byte], depth: usize, out: &mut Vec<u8>) -> Scan<()> {
        if depth > 128 {
            return Err(Failure::Scan);
        }
        if let Some((open, after, terms)) = alternatives(word)? {
            let start = out.len();
            for term in terms {
                let child = [&word[..open], &term, &word[after..]].concat();
                if out.len() != start {
                    out.push(b' ');
                }
                self.expand_word(&child, depth + 1, out)?;
            }
        } else {
            self.words += 1;
            self.bytes += word.len() + 1;
            if self.words > 4096 || self.bytes > 262144 {
                return Err(Failure::TooLarge);
            }
            out.extend(word.iter().map(|&(b, _)| if b == 28 { b' ' } else { b }));
        }
        Ok(())
    }

    fn code(&mut self, s: &[u8], i: &mut usize, closer: u8, depth: usize) -> Scan<Vec<u8>> {
        if depth > 128 {
            return Err(Failure::Scan);
        }
        let mut out = Vec::new();
        let mut word: Vec<Byte> = Vec::new();
        let mut parens = 0i32;
        let mut double = false;
        while *i < s.len() || !word.is_empty() {
            let c = s.get(*i).copied().unwrap_or(0);
            let next = s.get(*i + 1).copied().unwrap_or(0);
            let done = *i == s.len() || (!double && c == closer && (c != b')' || parens == 0));
            if done || !double && b" \t\n;&|><()".contains(&c) {
                if !word.is_empty() {
                    if let Some(strip) = self.delimiter.take() {
                        let name = word
                            .iter()
                            .map(|p| p.0)
                            .filter(|b| !b"\"'\\".contains(b))
                            .collect();
                        self.heredocs.push((strip, name));
                    } else if word.iter().any(|p| p.1) && word.iter().any(|p| p.0 == b'{') {
                        self.expand_word(&word, 0, &mut out)?;
                        word.clear();
                    }
                    out.extend(word.drain(..).map(|p| p.0));
                }
                if done {
                    if *i < s.len() {
                        *i += 1;
                    }
                    break;
                }
                *i += 1;
                out.push(c);
                match c {
                    b'(' => parens += 1,
                    b')' => parens -= 1,
                    b'<' if next == b'(' => {
                        *i += 1;
                        out.push(next);
                        out.extend(self.code(s, i, b')', depth + 1)?);
                        out.push(b')');
                    }
                    b'<' if next == b'<' => {
                        let third = s.get(*i + 1).copied();
                        out.push(next);
                        *i += 1;
                        if matches!(third, Some(b'<' | b'-')) {
                            out.extend(third);
                            *i += 1;
                        }
                        if third != Some(b'<') {
                            self.delimiter = Some(third == Some(b'-'));
                        }
                    }
                    b'\n' => {
                        for (strip, name) in std::mem::take(&mut self.heredocs) {
                            while *i < s.len() {
                                let tail = &s[*i..];
                                let len =
                                    tail.iter().position(|b| *b == b'\n').unwrap_or(tail.len());
                                let line = &tail[..len];
                                let delimiter = self.delimiter;
                                out.extend(self.code(line, &mut 0, 0, depth + 1)?);
                                self.heredocs.clear();
                                self.delimiter = delimiter;
                                *i += len;
                                if *i < s.len() {
                                    out.push(b'\n');
                                    *i += 1;
                                }
                                let tabs = if strip {
                                    line.iter().take_while(|b| **b == b'\t').count()
                                } else {
                                    0
                                };
                                if line[tabs..] == name {
                                    break;
                                }
                            }
                        }
                    }
                    _ => (),
                }
                continue;
            }
            let start = *i;
            *i += 1;
            match c {
                b'#' if !double && word.is_empty() => {
                    while *i < s.len() && s[*i] != b'\n' {
                        *i += 1;
                    }
                    out.extend(&s[start..*i]);
                    continue;
                }
                b'\\' => *i += usize::from(*i < s.len()),
                b'"' => double = !double,
                b'`' | b'$' if c == b'`' || next == b'(' => {
                    let end = if c == b'$' {
                        *i += 1;
                        b')'
                    } else {
                        c
                    };
                    word.extend(s[start..*i].iter().map(|&b| (b, false)));
                    word.extend(
                        self.code(s, i, end, depth + 1)?
                            .into_iter()
                            .map(|b| (b, false)),
                    );
                    word.push((end, false));
                    continue;
                }
                b'$' if next == b'{' => {
                    *i += 1;
                    let mut level = 1;
                    while *i < s.len() && level > 0 {
                        *i += 1;
                        match s[*i - 1] {
                            b'\\' => *i += usize::from(*i < s.len()),
                            b'{' => level += 1,
                            b'}' => level -= 1,
                            _ => (),
                        }
                    }
                }
                _ if !double && (c == b'\'' || c == b'$' && next == b'\'') => {
                    *i += usize::from(c == b'$');
                    while *i < s.len() {
                        *i += 1;
                        if s[*i - 1] == b'\'' {
                            break;
                        }
                        if c == b'$' && s[*i - 1] == b'\\' && *i < s.len() {
                            *i += 1;
                        }
                    }
                }
                _ => {
                    word.push((c, !double));
                    continue;
                }
            }
            word.extend(s[start..*i].iter().map(|&b| (b, false)));
        }
        Ok(out)
    }
}

/// `text` with the words its braces stand for, separated by blanks.
pub fn expand(text: &[u8]) -> Scan<Vec<u8>> {
    Expansion::default().code(text, &mut 0, 0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn braces_expand_as_in_bash() {
        for (text, expected) in [
            ("cat {a,b}.txt", "cat a.txt b.txt"),
            ("cat a{b,c{d,e}}f", "cat abf acdf acef"),
            ("cat {1..3}", "cat 1 2 3"),
            ("cat {01..3}", "cat 01 02 03"),
            ("cat {c..a}", "cat c b a"),
            ("cat {1..9..4}", "cat 1 5 9"),
            ("cat {a,}b", "cat ab b"),
            ("cat x{}", "cat x{}"),
            ("cat {a}", "cat {a}"),
            ("cat '{a,b}'", "cat '{a,b}'"),
            ("cat \"{a,b}\"", "cat \"{a,b}\""),
            ("cat \\{a,b}", "cat \\{a,b}"),
            ("cat {a,\"b c\"}", "cat a \"b c\""),
            ("cat ${x:-{a,b}}", "cat ${x:-{a,b}}"),
            ("cat $(ls {a,b})", "cat $(ls a b)"),
            ("cat <<E\n{a,b}\nE", "cat <<E\na b\nE"),
        ] {
            let expanded = expand(text.as_bytes()).unwrap();
            assert_eq!(String::from_utf8(expanded).unwrap(), expected, "{text}");
        }
    }

    #[test]
    fn too_many_words_are_a_failure() {
        assert_eq!(expand(b"cat {1..99999}"), Ok(b"cat [-0-9]*".to_vec()));
        let many = "{a,b}".repeat(13);
        assert_eq!(expand(many.as_bytes()), Err(Failure::TooLarge));
        assert_eq!(expand("$(".repeat(200).as_bytes()), Err(Failure::Scan));
    }
}
