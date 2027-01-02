//! Looks for many patterns in a text at once, and can stop in a text and go on
//! from there. The patterns are the part of extended regular expressions that
//! `names` builds.

use std::collections::HashMap;

const MAX_STATES: usize = 4096;
const UNKNOWN: u32 = u32::MAX;
const HIT: u32 = u32::MAX - 1;
/// Any byte of a character outside ASCII.
const HIGH: usize = 128;

/// Jumps count from the instruction itself, so code can be put together.
#[derive(Clone, Copy)]
enum Op {
    /// The ASCII characters it takes, and whether it takes any other one.
    Set(u128, bool),
    Split(isize, isize),
    Start,
    End,
}

/// Makes the code before each of these places go on at the end of `ops`.
fn join(ops: &mut [Op], ends: Vec<usize>) {
    for at in ends {
        let past = (ops.len() - at) as isize;
        ops[at] = Op::Split(past, past);
    }
}

/// Puts the code for a pattern behind `ops`.
struct Parser<'a> {
    pattern: std::iter::Peekable<std::iter::Copied<std::slice::Iter<'a, u8>>>,
    ops: &'a mut Vec<Op>,
}

impl Parser<'_> {
    fn alternatives(&mut self) -> Option<()> {
        let mut ends = Vec::new();
        loop {
            let start = self.ops.len();
            self.sequence()?;
            if self.pattern.next_if_eq(&b'|').is_none() {
                break;
            }
            let n = (self.ops.len() - start) as isize;
            self.ops.insert(start, Op::Split(1, n + 2));
            ends.push(self.ops.len());
            self.ops.push(Op::End);
        }
        join(self.ops, ends);
        Some(())
    }

    fn sequence(&mut self) -> Option<()> {
        while let Some(c) = self.pattern.next_if(|c| !matches!(c, b'|' | b')')) {
            let start = self.ops.len();
            let op = match c {
                b'(' => {
                    self.alternatives()?;
                    self.pattern.next_if_eq(&b')')?;
                    None
                }
                b'[' => Some(self.bracket()?),
                b'.' => Some(Op::Set(u128::MAX, true)),
                b'^' => Some(Op::Start),
                b'$' => Some(Op::End),
                b'\\' => {
                    let c = self.pattern.next().filter(u8::is_ascii)?;
                    Some(Op::Set(1 << c, false))
                }
                b'*' | b'+' | b'?' => return None,
                0x80.. => Some(Op::Set(0, true)),
                _ => Some(Op::Set(1 << c, false)),
            };
            self.ops.extend(op);
            while let Some(c) = self.pattern.next_if(|c| b"*+?".contains(c)) {
                let n = (self.ops.len() - start) as isize;
                match c {
                    b'?' => self.ops.insert(start, Op::Split(1, n + 1)),
                    b'+' => self.ops.push(Op::Split(-n, 1)),
                    _ => {
                        self.ops.insert(start, Op::Split(1, n + 2));
                        self.ops.push(Op::Split(-n, 1));
                    }
                }
            }
        }
        Some(())
    }

    fn bracket(&mut self) -> Option<Op> {
        let pattern = &mut self.pattern;
        let negated = pattern.next_if_eq(&b'^').is_some();
        let (mut set, mut first) = (0u128, true);
        loop {
            let c = pattern.next().filter(u8::is_ascii)?;
            if c == b']' && !std::mem::take(&mut first) {
                break;
            }
            first = false;
            if c == b'[' && pattern.next_if_eq(&b':').is_some() {
                let name: Vec<u8> =
                    std::iter::from_fn(|| pattern.next_if(|c| *c != b':')).collect();
                pattern.next()?;
                pattern.next_if_eq(&b']')?;
                let takes: fn(&u8) -> bool = match name.as_slice() {
                    b"alnum" => u8::is_ascii_alphanumeric,
                    b"space" => |c| matches!(c, b' ' | 9..=13),
                    _ => return None,
                };
                set |= (0..128).filter(takes).fold(0, |set, c| set | (1 << c));
                continue;
            }
            let mut last = c;
            if pattern.next_if_eq(&b'-').is_some() {
                if pattern.peek() == Some(&b']') {
                    set |= 1 << b'-';
                } else {
                    last = pattern.next().filter(u8::is_ascii)?;
                }
            }
            set |= (c..=last).fold(0, |set, c| set | (1 << c));
        }
        // Whether a character outside ASCII is a letter is not looked up.
        Some(Op::Set(if negated { !set } else { set }, true))
    }
}

struct State {
    at: Vec<usize>,
    next: [u32; HIGH + 1],
    /// Whether a match can end where the line does.
    ends: bool,
}

/// How far a text leads into the patterns, or None where it matches whatever
/// comes after it.
pub type Place = Option<Vec<usize>>;

/// A finite automaton over all the patterns, built as the texts need it.
pub struct Matcher {
    ops: Vec<Op>,
    /// Where a match can begin after the first character of a line.
    later: Vec<usize>,
    states: Vec<State>,
    known: HashMap<Vec<usize>, u32>,
}

impl Matcher {
    /// None for a pattern this does not read.
    pub fn new<P: AsRef<[u8]>>(patterns: impl IntoIterator<Item = P>) -> Option<Self> {
        let mut ops = Vec::new();
        let mut ends = Vec::new();
        for pattern in patterns {
            let start = ops.len();
            ops.push(Op::End);
            let mut parser = Parser {
                pattern: pattern.as_ref().iter().copied().peekable(),
                ops: &mut ops,
            };
            parser.alternatives()?;
            if parser.pattern.next().is_some() {
                return None;
            }
            ends.push(ops.len());
            ops.push(Op::End);
            ops[start] = Op::Split(1, (ops.len() - start) as isize);
        }
        // The last one takes nothing, and a match is where the code ends.
        ops.push(Op::Set(0, false));
        join(&mut ops, ends);
        let mut matcher = Matcher {
            ops,
            later: Vec::new(),
            states: Vec::new(),
            known: HashMap::new(),
        };
        matcher.later = matcher.reach(vec![0], false, false)?;
        let first = matcher.reach(vec![0], true, false)?;
        matcher.state(first);
        Some(matcher)
    }

    /// Takes an ASCII letter of either case for each one in the patterns.
    pub fn in_any_case(mut self) -> Self {
        const UPPER: u128 = ((1 << 26) - 1) << b'A';
        for op in &mut self.ops {
            if let Op::Set(set, _) = op {
                *set |= ((*set & UPPER) << 32) | ((*set >> 32) & UPPER);
            }
        }
        self
    }

    // The Set and End instructions `from` leads to without taking a
    // character, or None when the pattern is matched.
    fn reach(&self, mut from: Vec<usize>, start: bool, end: bool) -> Option<Vec<usize>> {
        let mut seen = vec![false; self.ops.len()];
        let mut out = Vec::new();
        while let Some(at) = from.pop() {
            if at == self.ops.len() {
                return None;
            }
            if std::mem::replace(&mut seen[at], true) {
                continue;
            }
            match self.ops[at] {
                Op::Split(a, b) => from.extend([a, b].map(|by| at.wrapping_add_signed(by))),
                Op::Start if start => from.push(at + 1),
                Op::Start => {}
                Op::End if end => from.push(at + 1),
                Op::Set(..) | Op::End => out.push(at),
            }
        }
        out.sort_unstable();
        Some(out)
    }

    fn state(&mut self, at: Vec<usize>) -> u32 {
        if let Some(id) = self.known.get(&at) {
            return *id;
        }
        if self.states.len() == MAX_STATES {
            // Keep the first state; the others are built again when needed.
            self.states.truncate(1);
            self.known.clear();
            self.states[0].next = [UNKNOWN; HIGH + 1];
        }
        let id = self.states.len() as u32;
        let ends = self.reach(at.clone(), true, true).is_none();
        self.known.insert(at.clone(), id);
        self.states.push(State {
            at,
            next: [UNKNOWN; HIGH + 1],
            ends,
        });
        id
    }

    fn step(&mut self, from: u32, c: usize) -> u32 {
        let mut to = self.later.clone();
        for &at in &self.states[from as usize].at {
            match self.ops[at] {
                Op::Set(_, true) if c == HIGH => to.extend([at, at + 1]),
                Op::Set(set, _) if c < HIGH && set & (1 << c) != 0 => to.push(at + 1),
                _ => {}
            }
        }
        match self.reach(to, false, false) {
            Some(at) => self.state(at),
            None => HIT,
        }
    }

    /// Whether a pattern is in one of the lines of `text`.
    pub fn is_in(&mut self, text: &[u8]) -> bool {
        text.split(|b| *b == b'\n').any(|line| {
            let state = self.read(0, line);
            self.is_match(state)
        })
    }

    /// Whether a pattern is in `text`, whose line breaks are characters.
    pub fn is_in_one(&mut self, text: &[u8]) -> bool {
        let state = self.read(0, text);
        self.is_match(state)
    }

    /// Where a line starts.
    pub fn start(&self) -> Place {
        Some(self.states[0].at.clone())
    }

    /// Where `text` leads to from `place`.
    pub fn after(&mut self, place: &Place, text: &[u8]) -> Place {
        let from = self.state(place.clone()?);
        let state = self.read(from, text);
        (state != HIT).then(|| self.states[state as usize].at.clone())
    }

    /// Whether a text that leads to `place` matches with `rest` after it.
    pub fn matches_after(&mut self, place: &Place, rest: &[u8]) -> bool {
        let Some(at) = place else { return true };
        let from = self.state(at.clone());
        let state = self.read(from, rest);
        self.is_match(state)
    }

    fn is_match(&self, state: u32) -> bool {
        state == HIT || self.states[state as usize].ends
    }

    fn read(&mut self, mut state: u32, text: &[u8]) -> u32 {
        for &c in text {
            let c = usize::from(c).min(HIGH);
            let mut next = self.states[state as usize].next[c];
            if next == UNKNOWN {
                let built = self.states.len();
                next = self.step(state, c);
                if self.states.len() >= built {
                    self.states[state as usize].next[c] = next;
                }
            }
            if next == HIT {
                return HIT;
            }
            state = next;
        }
        state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_in(patterns: &[&str], text: &str) -> bool {
        Matcher::new(patterns).unwrap().is_in(text.as_bytes())
    }

    #[test]
    fn patterns_match_where_an_extended_regular_expression_does() {
        for (pattern, text, expected) in [
            ("a(b|c)+d", "xabcbd", true),
            ("a(b|c)+d", "ad", false),
            ("a(b|c)*d", "ad", true),
            ("ab?c", "ac", true),
            ("ab?c", "abbc", false),
            ("^a$", "b\na\nb", true),
            ("^a$", "ba", false),
            ("(^|[^[:alnum:]_])a([^b-d]|$)", "x a", true),
            ("(^|[^[:alnum:]_])a([^b-d]|$)", "x ac", false),
            ("\\.a\\[", ".a[", true),
            ("[]x]", "]", true),
            ("[^[:space:]-]", " -", false),
        ] {
            assert_eq!(is_in(&[pattern], text), expected, "{pattern} in {text}");
        }
        assert!(is_in(&["a", "b", "c"], "xxb"));
        assert!(!is_in(&[], "a"));
        for pattern in ["*a", "(a", "a)", "[a", "[[:digit:]]"] {
            assert!(Matcher::new([pattern]).is_none(), "{pattern}");
        }
    }

    #[test]
    fn a_letter_can_stand_for_both_cases_and_a_line_break_for_itself() {
        let mut any_case = Matcher::new(["aB"]).unwrap().in_any_case();
        for text in ["ab", "AB", "Ab"] {
            assert!(any_case.is_in(text.as_bytes()), "{text}");
        }
        let mut whole = Matcher::new(["^a.b$"]).unwrap();
        assert!(whole.is_in_one(b"a\nb"));
        assert!(!whole.is_in(b"a\nb"));
        assert!(!whole.is_in_one(b"x\na.b"));
    }

    #[test]
    fn a_character_outside_ascii_can_be_any_other_such_character() {
        assert!(is_in(&["é.a"], "é.a"));
        assert!(!is_in(&["é.a"], "e.a"));
        assert!(is_in(&["[^x]a"], "éa"));
    }

    #[test]
    fn a_text_can_be_read_in_parts() {
        let mut matcher = Matcher::new(["/b/c(/|$)"]).unwrap();
        let text = b"/a/b/c";
        for at in 0..=text.len() {
            let place = matcher.after(&matcher.start(), &text[..at]);
            assert!(matcher.matches_after(&place, &text[at..]), "{at}");
            assert!(!matcher.matches_after(&place, b"x"), "{at}");
        }
        let past = matcher.after(&matcher.start(), b"/b/c/");
        assert!(matcher.matches_after(&past, b"anything"));
    }

    #[test]
    fn more_states_than_it_keeps_change_no_answer() {
        let mut matcher =
            Matcher::new(["a[ab][ab][ab][ab][ab][ab][ab][ab][ab][ab][ab][ab]c"]).unwrap();
        let mut seed = 7u32;
        let mut text = Vec::new();
        for _ in 0..60_000 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            text.push(if (seed >> 16) & 1 == 0 { b'a' } else { b'b' });
        }
        assert!(!matcher.is_in(&text));
        text.extend(b"abbbbbbbbbbbbc");
        assert!(matcher.is_in(&text));
    }
}
