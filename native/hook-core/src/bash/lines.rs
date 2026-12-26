//! macOS grep takes up to 10 us a byte for the deny lists, so there a long text
//! loses the lines no pattern can match before grep reads it. grep matches line by
//! line and still decides on the lines that stay. A pattern is read as the
//! part of ERE the lists use. Any other syntax, and a locale that could read
//! ASCII otherwise, keeps the whole text.
use std::borrow::Cow;
use std::collections::HashMap;

// A short text costs grep less than reading the patterns costs here.
const LONG: usize = 4096;
const MAX_STATES: usize = 4096;
const UNKNOWN: u32 = u32::MAX;
const HIT: u32 = u32::MAX - 1;
// Any byte of a character outside ASCII.
const HIGH: usize = 128;

// Jumps count from the instruction itself, so code can be put together.
#[derive(Clone, Copy)]
enum Op {
    /// The ASCII characters it takes, and whether it could take another one.
    Set(u128, bool),
    Split(isize, isize),
    Start,
    End,
}

fn either(a: Vec<Op>, b: Vec<Op>) -> Vec<Op> {
    let (to_b, past_b) = (a.len() as isize + 2, b.len() as isize + 1);
    [
        vec![Op::Split(1, to_b)],
        a,
        vec![Op::Split(past_b, past_b)],
        b,
    ]
    .concat()
}

struct Parser<'a>(std::iter::Peekable<std::iter::Copied<std::slice::Iter<'a, u8>>>);

impl Parser<'_> {
    fn alternatives(&mut self) -> Option<Vec<Op>> {
        let mut out = self.sequence()?;
        while self.0.next_if_eq(&b'|').is_some() {
            out = either(out, self.sequence()?);
        }
        Some(out)
    }

    fn sequence(&mut self) -> Option<Vec<Op>> {
        let mut out = Vec::new();
        while let Some(c) = self.0.next_if(|c| !matches!(c, b'|' | b')')) {
            let mut atom = match c {
                b'(' => {
                    let inner = self.alternatives()?;
                    self.0.next_if_eq(&b')')?;
                    inner
                }
                b'[' => vec![self.bracket()?],
                b'.' => vec![Op::Set(u128::MAX, true)],
                b'^' => vec![Op::Start],
                b'$' => vec![Op::End],
                // GNU grep gives \< \> \` \' and escaped letters a meaning.
                b'\\' => {
                    let c = self.0.next().filter(u8::is_ascii_punctuation)?;
                    if b"<>`'".contains(&c) {
                        return None;
                    }
                    vec![Op::Set(1 << c, false)]
                }
                b'*' | b'+' | b'?' | b'{' | 0x80.. => return None,
                _ => vec![Op::Set(1 << c, false)],
            };
            while let Some(c) = self.0.next_if(|c| b"*+?{".contains(c)) {
                let n = atom.len() as isize;
                atom = match c {
                    b'?' => [vec![Op::Split(1, n + 1)], atom].concat(),
                    b'+' => [atom, vec![Op::Split(-n, 1)]].concat(),
                    b'*' => [vec![Op::Split(1, n + 2)], atom, vec![Op::Split(-n - 1, 1)]].concat(),
                    _ => return None,
                };
            }
            out.append(&mut atom);
        }
        Some(out)
    }

    fn bracket(&mut self) -> Option<Op> {
        let negated = self.0.next_if_eq(&b'^').is_some();
        let (mut set, mut first) = (0u128, true);
        loop {
            let c = self.0.next().filter(u8::is_ascii)?;
            if c == b']' && !std::mem::take(&mut first) {
                break;
            }
            first = false;
            if c == b'[' && self.0.next_if(|c| b".=".contains(c)).is_some() {
                return None;
            }
            if c == b'[' && self.0.next_if_eq(&b':').is_some() {
                let name: Vec<u8> = std::iter::from_fn(|| self.0.next_if(|c| *c != b':')).collect();
                self.0.next()?;
                self.0.next_if_eq(&b']')?;
                let takes: fn(&u8) -> bool = match name.as_slice() {
                    b"alnum" => u8::is_ascii_alphanumeric,
                    b"alpha" => u8::is_ascii_alphabetic,
                    b"digit" => u8::is_ascii_digit,
                    b"space" => |c| matches!(c, b' ' | 9..=13),
                    _ => return None,
                };
                set |= (0..128).filter(takes).fold(0, |set, c| set | (1 << c));
                continue;
            }
            let mut last = c;
            if self.0.next_if_eq(&b'-').is_some() {
                if self.0.peek() == Some(&b']') {
                    set |= 1 << b'-';
                } else {
                    last = self.0.next().filter(|c| c.is_ascii() && *c != b'[')?;
                }
            }
            set |= (c..=last).fold(0, |set, c| set | (1 << c));
        }
        Some(Op::Set(if negated { !set } else { set }, true))
    }
}

struct State {
    at: Vec<usize>,
    next: [u32; HIGH + 1],
    // Whether a match can end where the line does.
    ends: bool,
}

/// How far a text leads into the patterns, or None where it matches whatever
/// comes after it.
pub(super) type Place = Option<Vec<usize>>;

/// A DFA over all the patterns, built as the lines need it.
pub(super) struct Matcher {
    ops: Vec<Op>,
    // Where a match can begin after the first character of a line.
    later: Vec<usize>,
    states: Vec<State>,
    known: HashMap<Vec<usize>, u32>,
}

impl Matcher {
    pub(super) fn new(patterns: &[&[u8]]) -> Option<Self> {
        let mut ops: Option<Vec<Op>> = None;
        for pattern in patterns {
            let mut parser = Parser(pattern.iter().copied().peekable());
            let one = parser.alternatives()?;
            if parser.0.next().is_some() {
                return None;
            }
            ops = Some(match ops {
                Some(all) => either(all, one),
                None => one,
            });
        }
        let mut matcher = Matcher {
            ops: ops?,
            later: Vec::new(),
            states: Vec::new(),
            known: HashMap::new(),
        };
        matcher.later = matcher.reach(vec![0], false, false)?;
        let first = matcher.reach(vec![0], true, false)?;
        matcher.state(first);
        Some(matcher)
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

    pub(super) fn may_match(&mut self, line: &[u8]) -> bool {
        let state = self.read(0, line);
        self.is_match(state)
    }

    /// Where a line starts.
    pub(super) fn start(&self) -> Place {
        Some(self.states[0].at.clone())
    }

    /// Where `text` leads to from `place`.
    pub(super) fn after(&mut self, place: &Place, text: &[u8]) -> Place {
        let from = self.state(place.clone()?);
        let state = self.read(from, text);
        (state != HIT).then(|| self.states[state as usize].at.clone())
    }

    /// Whether a text that leads to `place` matches with `rest` after it.
    pub(super) fn matches_after(&mut self, place: &Place, rest: &[u8]) -> bool {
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

// Whether grep reads ASCII in this locale as it does in C. In others a
// character may hold ASCII bytes, or [A-Za-z] take other letters.
fn reads_ascii_as_c(locale: &str) -> bool {
    let locale = locale.to_ascii_lowercase();
    matches!(locale.as_str(), "" | "c" | "posix")
        || locale.ends_with("utf-8")
        || locale.ends_with("utf8")
}

/// Whether command_text_as_bytes looks at `texts`: the CLI answers for those.
pub(super) fn locale_may_not_read(texts: &[&[u8]]) -> bool {
    !texts.iter().all(|t| t.is_ascii())
        && !reads_ascii_as_c(&crate::locale("LC_CTYPE").to_string_lossy())
}

/// `text`, or on macOS the lines of it that `grep -E` could match with one of
/// `patterns`. GNU grep is quick enough with all of it.
pub(super) fn worth_grepping<'a>(patterns: &[&[u8]], text: &'a [u8]) -> Cow<'a, [u8]> {
    if cfg!(target_os = "macos")
        && ["LC_CTYPE", "LC_COLLATE"]
            .iter()
            .all(|name| reads_ascii_as_c(&crate::locale(name).to_string_lossy()))
    {
        return possible_lines(patterns, text);
    }
    Cow::Borrowed(text)
}

fn possible_lines<'a>(patterns: &[&[u8]], text: &'a [u8]) -> Cow<'a, [u8]> {
    if text.len() < LONG || std::str::from_utf8(text).is_err() {
        return Cow::Borrowed(text);
    }
    let Some(mut matcher) = Matcher::new(patterns) else {
        return Cow::Borrowed(text);
    };
    let kept: Vec<&[u8]> = text
        .split(|b| *b == b'\n')
        .filter(|line| matcher.may_match(line))
        .collect();
    // grep reads no lines as one empty line.
    if kept.is_empty() && matcher.may_match(b"") {
        return Cow::Borrowed(text);
    }
    Cow::Owned(kept.join(&b'\n'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bash::deny_path::{command_regex, entries, Mode};
    use crate::golden::cases;
    use std::collections::HashSet;
    use std::ffi::OsStr;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;

    const BASH_PATTERNS: &str =
        include_str!("../../../../plugins/agent-guard/config/deny-bash-patterns.txt");

    // Lines out of pieces the deny lists read apart, from a fixed seed.
    fn generated(count: usize) -> Vec<String> {
        let mut pieces: Vec<&str> = "* ? [ ] [a] [!v] [^0-9] \\x65 \\x2E \\ / // . .. - _ ~ ~/ $ ( ) $( { } ' \" ; | & < > \
             a e n v env key p8 id_ rsa json yaml ssh aws config local x 0 é 한 printenv curl TOKEN jq gh cat \u{a0}"
            .split(' ')
            .collect();
        pieces.extend([" ", "\t", "\u{3000}", ""]);
        let list = std::str::from_utf8(crate::DENY_READ_PATHS).unwrap();
        pieces.extend(list.lines().filter(|l| !l.starts_with('#')));
        let mut seed = 3635u64;
        let mut pick = |n: usize| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        (0..count)
            .map(|_| (0..=pick(9)).map(|_| pieces[pick(pieces.len())]).collect())
            .collect()
    }

    #[test]
    fn the_lines_grep_matches_stay_and_the_other_ascii_lines_go() {
        let mut lines: Vec<String> = [
            "bash_path_scan",
            "shell_command_words",
            "git_command_records",
        ]
        .iter()
        .flat_map(|name| cases(name))
        .flat_map(|case| {
            case.input
                .split('\n')
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .chain(generated(2000))
        .filter(|line| !line.contains('\0'))
        .collect();
        lines.sort();
        lines.dedup();
        let text = lines.join("\n");
        let paths = |mode| -> Vec<Vec<u8>> {
            entries(crate::DENY_READ_PATHS)
                .map(|entry| command_regex(entry, mode).unwrap())
                .collect()
        };
        let commands = BASH_PATTERNS
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        for patterns in [
            paths(Mode::Literal),
            paths(Mode::ShellExpanded),
            paths(Mode::Starless),
            commands.map(|l| l.as_bytes().to_vec()).collect(),
        ] {
            let patterns: Vec<&[u8]> = patterns.iter().map(Vec::as_slice).collect();
            let kept = possible_lines(&patterns, text.as_bytes());
            let kept: HashSet<&[u8]> = kept.split(|b| *b == b'\n').collect();
            for locale in ["C", "ko_KR.UTF-8"] {
                let mut child = std::process::Command::new("grep")
                    .args(["-a", "-E"])
                    // One argument each: together they pass Linux's 128 KB for one.
                    .args(
                        patterns
                            .iter()
                            .flat_map(|p| [OsStr::new("-e"), OsStr::from_bytes(p)]),
                    )
                    .env("LC_ALL", locale)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                let (mut stdin, input) = (child.stdin.take().unwrap(), text.clone());
                let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
                let out = child.wait_with_output().unwrap().stdout;
                writer.join().unwrap().unwrap();
                let out = out.strip_suffix(b"\n").unwrap();
                let matched: HashSet<&[u8]> = out.split(|b| *b == b'\n').collect();
                assert!(matched.len() > 100);
                let differ: Vec<_> = matched
                    .difference(&kept)
                    .chain(kept.difference(&matched).filter(|line| line.is_ascii()))
                    .map(|line| String::from_utf8_lossy(line))
                    .collect();
                assert!(differ.is_empty(), "{locale}: {differ:?}");
            }
        }
    }

    #[test]
    fn only_locales_that_read_ascii_as_c_lose_lines() {
        for locale in ["", "C", "POSIX", "C.UTF-8", "ko_KR.UTF-8", "en_US.utf8"] {
            assert!(reads_ascii_as_c(locale), "{locale}");
        }
        // [A-Za-z] lacks t to y in the first and takes digits in the second.
        for locale in ["et_EE.ISO8859-1", "kk_KZ.PT154", "ja_JP.SJIS", "et_EE"] {
            assert!(!reads_ascii_as_c(locale), "{locale}");
        }
    }

    #[test]
    fn syntax_it_does_not_read_keeps_the_text() {
        let text = "x\n".repeat(LONG);
        let kept = |pattern: &str| possible_lines(&[b"zz", pattern.as_bytes()], text.as_bytes());
        assert_eq!(&*kept("y"), b"");
        for pattern in [
            "y{2}",
            "\\<y",
            "\\by",
            "[[.y.]]",
            "[[:upper:]]",
            "(y",
            "y)",
            "[y",
            "*y",
            "é",
            "^",
        ] {
            assert_eq!(&*kept(pattern), text.as_bytes(), "{pattern}");
        }
        let short = &text[..LONG - 1];
        assert_eq!(
            &*possible_lines(&[b"y"], short.as_bytes()),
            short.as_bytes()
        );
    }

    #[test]
    fn a_match_is_found_after_the_states_are_dropped() {
        // Each of the last 14 characters is an a or not: over MAX_STATES sets.
        let pattern = format!("a{}z", "[ab]".repeat(14));
        let mut matcher = Matcher::new(&[pattern.as_bytes()]).unwrap();
        let mut seed = 1u32;
        let noise: Vec<u8> = (0..60_000)
            .map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                b'a' + (seed >> 31) as u8
            })
            .collect();
        assert!(!matcher.may_match(&noise));
        assert!(matcher.states.len() <= MAX_STATES);
        let line = [noise.as_slice(), b"a", &[b'b'; 14], b"z"].concat();
        assert!(matcher.may_match(&line));
    }
}
