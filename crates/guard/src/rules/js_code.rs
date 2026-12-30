//! A JavaScript program with its strings and its brackets told apart.

use std::collections::HashMap;
use std::ops::Range;

use cmdfacts::text::is_name_byte;

use crate::rules::program_text::end_of_literal;

/// Stands for each byte of a string, a pattern or the text of a template.
const TEXT: u8 = b'"';

pub(crate) const NONE: usize = usize::MAX;

/// A program with its brackets.
pub(crate) struct Code {
    /// The program with [`TEXT`] for its literals and blanks for its comments.
    pub plain: Vec<u8>,
    /// The bracket that is open at each byte.
    pub open: Vec<usize>,
    /// The other one of each pair of brackets.
    pub pairs: HashMap<usize, usize>,
    /// Where the template of each `${` starts.
    pub templates: HashMap<usize, usize>,
    /// Where each template ends.
    pub template_ends: HashMap<usize, usize>,
}

impl Code {
    // None where a quote or a bracket has no end.
    pub fn of(text: &[u8]) -> Option<Self> {
        let mut code = Code {
            plain: text.to_vec(),
            open: vec![NONE; text.len()],
            pairs: HashMap::new(),
            templates: HashMap::new(),
            template_ends: HashMap::new(),
        };
        let mut stack: Vec<usize> = Vec::new();
        // The template whose text goes on here.
        let mut template = None;
        let mut before = b'(';
        let mut at = 0;
        while let Some(&c) = text.get(at) {
            let around = stack.last().copied().unwrap_or(NONE);
            let rest = &text[at..];
            let len = match c {
                _ if template.is_some() => match rest {
                    [b'\\', _, ..] => 2,
                    [b'$', b'{', ..] => {
                        code.open[at..at + 2].fill(around);
                        code.plain[at] = TEXT;
                        code.templates.insert(at + 1, template.take()?);
                        stack.push(at + 1);
                        before = b'(';
                        at += 2;
                        continue;
                    }
                    _ => {
                        if c == b'`' {
                            code.template_ends.insert(template.take()?, at + 1);
                        }
                        1
                    }
                },
                b'`' => {
                    template = Some(at);
                    1
                }
                b'\'' | b'"' => end_of_literal(text, at)? - at,
                // The comments of a page: `<!-- a`
                b'<' if rest.starts_with(b"<!--") => return None,
                b'-' if rest.starts_with(b"-->") && starts_line(&code.plain[..at]) => return None,
                b'/' if matches!(rest.get(1), Some(b'/' | b'*')) => {
                    let len = if rest[1] == b'/' {
                        end_of_line(rest)
                    } else {
                        memchr::memmem::find(&rest[2..], b"*/").map(|len| len + 4)
                    };
                    let len = len.unwrap_or(rest.len());
                    code.plain[at..at + len].fill(b' ');
                    code.open[at..at + len].fill(around);
                    at += len;
                    continue;
                }
                b'/' if b"(,=:[!&|?;{}>".contains(&before) => end_of_literal(text, at)? - at,
                _ => {
                    if b")]}".contains(&c) {
                        let start = stack.pop()?;
                        code.pairs.extend([(start, at), (at, start)]);
                        template = code.templates.get(&start).copied();
                    }
                    code.open[at] = stack.last().copied().unwrap_or(NONE);
                    if b"([{".contains(&c) {
                        stack.push(at);
                    }
                    if !c.is_ascii_whitespace() {
                        before = c;
                    }
                    at += 1;
                    continue;
                }
            };
            code.plain[at..at + len].fill(TEXT);
            code.open[at..at + len].fill(around);
            before = TEXT;
            at += len;
        }
        (stack.is_empty() && template.is_none()).then_some(code)
    }

    /// The name of what is called at this bracket: `a.b(c).d`.
    pub fn callee(&self, open: usize) -> Range<usize> {
        let end = self.plain[..open].trim_ascii_end().len();
        let mut at = end;
        while let Some(before) = at.checked_sub(1) {
            match self.plain[before] {
                b if is_name_byte(b) || b"$.?".contains(&b) => at = before,
                b')' | b']' if self.plain[at..end].starts_with(b".") => at = self.pairs[&before],
                _ => break,
            }
        }
        at..end
    }
}

// The length of a line of a program: also a carriage return ends it, and the
// two signs of Unicode for a line and a paragraph.
fn end_of_line(text: &[u8]) -> Option<usize> {
    let is_end = |at: &usize| {
        let rest = &text[*at..];
        b"\n\r".contains(&rest[0])
            || rest.starts_with("\u{2028}".as_bytes())
            || rest.starts_with("\u{2029}".as_bytes())
    };
    (0..text.len()).find(is_end)
}

fn starts_line(before: &[u8]) -> bool {
    let len = before.trim_ascii_end().len();
    len == 0 || before[len..].iter().any(|b| b"\n\r".contains(b))
}
