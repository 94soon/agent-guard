//! git_gate_fallback_scan and what it reads: a git commit or push behind a
//! command name the gate does not know.

use super::words::*;
use super::Gate;
use crate::bash::words::git_command_records;
use std::collections::VecDeque;

/// git_fb_found and git_fb_flag.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub(crate) struct Found {
    pub(crate) found: bool,
    pub(crate) flag: bool,
}

// The state of one simple command of the scan.
#[derive(Default)]
struct Command {
    head: bool,
    skip: bool,
    git: u8,
    sure: u8,
    brace: bool,
    hit: bool,
    off: bool,
    prev: Vec<u8>,
    value: bool,
    opt: Vec<u8>,
}

impl Command {
    // git_gate_fallback_hit; `sub` outlives the command, as gfb_sub does.
    fn fallback_hit(&mut self, gate: &mut Gate, sub: &mut Vec<u8>, name: &[u8], found: &mut Found) {
        found.found = true;
        if !(self.hit && sub == b"commit") {
            *sub = name.to_vec();
        }
        self.hit = true;
        self.git = 0;
        gate.skip_state = 0;
        found.flag |= self.off;
    }
}

fn literal_name(word: &[u8]) -> (&[u8], bool) {
    if word.contains(&b'/') {
        return (basename(word), false);
    }
    if word.first() == Some(&b'-') {
        if let Some(equals) = word.iter().position(|b| *b == b'=') {
            return (&word[equals + 1..], true);
        }
    }
    (word.strip_prefix(b"=").unwrap_or(word), false)
}

fn name_may_be_git(name: &[u8]) -> bool {
    ["git", "Git", "gIt", "giT", "GIt", "GiT", "gIT", "GIT"]
        .iter()
        .any(|git| glob(name, git.as_bytes()))
}

fn literal_may_be_git(word: &[u8]) -> bool {
    name_may_be_git(literal_name(word).0)
}

struct Braces {
    count: usize,
    words: Vec<Record>,
    git: bool,
}

// git_gate_fallback_braces: the records behind a `3{` as a brace expansion.
fn braces<'a>(left: &[u8], records: impl Iterator<Item = &'a Record>) -> Option<Braces> {
    let (mut count, mut depth, mut list, mut seen) = (0, 1, false, false);
    let mut words: Vec<Record> = Vec::new();
    let mut right: &[u8] = b"";
    for record in records {
        if depth == 0 {
            if !is_separator_record(record) && kind(record) == b'0' {
                right = word(record);
            }
            break;
        }
        count += 1;
        match record.as_slice() {
            b"3{" | b"3}" => {
                depth += if record[1] == b'{' { 1 } else { -1 };
                seen = false;
                continue;
            }
            _ => {}
        }
        if is_separator_record(record) || !matches!(kind(record), b'0' | b'1' | b'4') {
            return None;
        }
        if seen {
            return None;
        }
        seen = true;
        let word_kind = kind(record);
        let mut rest = word(record);
        if glob(b"[A-Za-z]..[A-Za-z]", rest) || glob(b"[A-Za-z]..[A-Za-z]..*", rest) {
            list = true;
            rest = b"?";
        } else if rest.contains(&b',') || crate::holds(rest, b"..") {
            list = true;
        }
        for part in rest.split(|b| *b == b',').filter(|part| !part.is_empty()) {
            let part_kind = if has_any(part, b"$`") {
                word_kind
            } else {
                b'0'
            };
            words.push([&[part_kind], part].concat());
        }
    }
    if depth != 0 || !list {
        return None;
    }
    let mut git = false;
    for record in &words {
        if kind(record) != b'0' {
            continue;
        }
        let part = word(record);
        if literal_may_be_git(part) || literal_may_be_git(&[left, part].concat()) {
            git = true;
        } else if !right.is_empty()
            && (literal_may_be_git(&[part, right].concat())
                || literal_may_be_git(&[left, part, right].concat()))
        {
            git = true;
            count += 1;
        } else {
            continue;
        }
        break;
    }
    Some(Braces { count, words, git })
}

// Whether the records behind a `3{` are a brace expansion.
pub(crate) fn is_brace_expansion(records: &[Record]) -> bool {
    braces(b"", records.iter()).is_some()
}

// A word the scan reads the code of: a blank, operator or nothing may end a
// `${...}` there.
fn glues(after: Option<&u8>) -> bool {
    after.is_some_and(|b| !b" \t;&|)<>".contains(b))
}

/// Where the command's braces open, and whether any that closes is glued to
/// what follows. A long command holds many, so it is read for them once.
pub(super) struct BraceEnds {
    opens: Vec<usize>,
    any_glued: bool,
}

impl BraceEnds {
    pub(super) fn new(cmd: &[u8]) -> Self {
        BraceEnds {
            opens: (0..cmd.len()).filter(|&at| cmd[at] == b'{').collect(),
            any_glued: cmd.windows(2).any(|w| w[0] == b'}' && glues(w.get(1))),
        }
    }

    // Whether `braces` is glued where `cmd` holds it, or any is if it does not.
    fn glued(&self, cmd: &[u8], braces: &[u8]) -> bool {
        let mut ends = self
            .opens
            .iter()
            .filter_map(|&at| cmd[at..].strip_prefix(braces))
            .peekable();
        if ends.peek().is_none() {
            return self.any_glued;
        }
        ends.any(|rest| glues(rest.first()))
    }
}

// The records still to read: the ones put back, then the others. The gate
// scans one command of many, so only what is read is copied.
struct Queue<'a> {
    back: VecDeque<Record>,
    rest: &'a [Record],
}

impl Queue<'_> {
    fn pop_front(&mut self) -> Option<Record> {
        self.back.pop_front().or_else(|| {
            let (first, rest) = self.rest.split_first()?;
            self.rest = rest;
            Some(first.clone())
        })
    }

    fn iter(&self) -> impl Iterator<Item = &Record> {
        self.back.iter().chain(self.rest)
    }

    fn front(&self) -> Option<&Record> {
        self.iter().next()
    }
}

impl Gate<'_> {
    // git_gate_fallback_subst
    fn fallback_subst(&mut self, text: &[u8], found: &mut Found) {
        if text.contains(&b'`') || crate::holds(text, b"$(") {
            let code: Vec<u8> = text
                .iter()
                .map(|b| if b"`$()\"".contains(b) { b' ' } else { *b })
                .collect();
            self.fallback_code(&code, false, found);
        }
    }

    // git_gate_fallback_code: `code` is text, or records one a line.
    pub(crate) fn fallback_code(&mut self, code: &[u8], records: bool, found: &mut Found) {
        let may = code.windows(3).any(|w| w.eq_ignore_ascii_case(b"git"))
            || has_any(code, b"$`*?[{\\'\"");
        if !may {
            return;
        }
        if self.fallback_depth >= 4 {
            found.found = true;
            return;
        }
        // The shell scans in a subshell: its state does not come back.
        let skip_state = self.skip_state;
        self.fallback_depth += 1;
        let records = if records {
            lines(code)
        } else {
            lines(&git_command_records(code, false))
        };
        let inner = self.fallback_scan(false, &records);
        self.fallback_depth -= 1;
        self.skip_state = skip_state;
        match u8::from(inner.found) + u8::from(inner.flag) {
            1 => found.found = true,
            2 => {
                found.found = true;
                found.flag = true;
            }
            _ => {}
        }
    }

    // git_gate_fallback_scan; `one` stops at the end of the first command.
    pub(crate) fn fallback_scan(&mut self, one: bool, records: &[Record]) -> Found {
        let mut found = Found::default();
        let mut records = Queue {
            back: VecDeque::new(),
            rest: records,
        };
        let mut at = Command {
            head: true,
            ..Command::default()
        };
        let mut sub = Vec::new();
        let mut text: Vec<u8> = Vec::new();
        // The literal word right before the next record.
        let mut literal: Vec<u8> = Vec::new();
        while let Some(record) = records.pop_front() {
            let record_kind = kind(&record);
            let record_word = word(&record).to_vec();
            let left = std::mem::take(&mut literal);
            if record_kind == b'0' {
                literal.clone_from(&record_word);
            }
            if is_separator_record(&record) || matches!(record.as_slice(), b"3(" | b"3)" | b"3&") {
                let next = records.front().map_or(&b""[..], Vec::as_slice);
                if !git_record_ends_command(&at.prev, &record, next) {
                    continue;
                }
                self.fallback_subst(&text, &mut found);
                if one {
                    return found;
                }
                text.clear();
                at = Command {
                    head: true,
                    ..Command::default()
                };
                continue;
            }
            // A brace expansion is the words it yields, read in order.
            if record == b"3{" {
                if at.skip {
                    continue;
                }
                let Some(mut expansion) = braces(&left, records.iter()) else {
                    continue;
                };
                for _ in 0..expansion.count {
                    records.pop_front();
                }
                if expansion.git {
                    expansion.words.push(b"3!".to_vec());
                }
                for record in expansion.words.into_iter().rev() {
                    records.back.push_front(record);
                }
                continue;
            }
            if record == b"3!" {
                if at.git == 0 {
                    at.git = 1;
                    at.sure = 0;
                    at.value = false;
                }
                continue;
            }
            if record_kind == b'3' {
                continue;
            }
            if at.skip {
                text.push(b' ');
                text.extend_from_slice(&record_word);
                continue;
            }
            let glued_brace = at.brace;
            at.brace = false;
            let joined = [
                &record[..],
                b":",
                records.front().map_or(&b""[..], Vec::as_slice),
            ]
            .concat();
            if record_kind == b'1' && joined.ends_with(b"$:3{") {
                records.pop_front();
                at.brace = true;
                let mut inner: Vec<Record> = Vec::new();
                let mut depth = 1;
                while let Some(next) = records.pop_front() {
                    match next.as_slice() {
                        b"3{" => depth += 1,
                        b"3}" => depth -= 1,
                        _ => {}
                    }
                    if depth == 0 {
                        break;
                    }
                    inner.push(next);
                }
                let spelled = inner
                    .iter()
                    .map(|r| word(r))
                    .collect::<Vec<_>>()
                    .join(&b' ');
                let whole = inner.join(&b'\n');
                self.fallback_code(&whole, true, &mut found);
                let first = inner.first().map_or(&b""[..], Vec::as_slice);
                if record_word == b"$" && glob(b"??*[-=+]*", first) {
                    // Shortest prefix that matches `??*[-=+]`.
                    let operator = whole
                        .iter()
                        .enumerate()
                        .skip(2)
                        .find(|(_, b)| b"-=+".contains(b))
                        .map_or(whole.len(), |(i, _)| i + 1);
                    let code = [&whole[..1], &whole[operator..]].concat();
                    self.fallback_code(&code, true, &mut found);
                }
                let close = [b"{", spelled.as_slice(), b"}"].concat();
                at.brace = self.brace_ends.glued(self.cmd, &close);
            }
            if record_kind == b'0'
                && is_assignment_token(&record_word)
                && git_env_skips_hooks(&record_word)
            {
                at.off = true;
            }
            if at.head {
                if is_assignment_token(&record_word) {
                    continue;
                }
                at.head = false;
                if record_kind == b'0' && git_gate_text_head(&record_word) {
                    at.skip = true;
                    continue;
                }
                let runner = basename(&record_word);
                if git_gate_code_runner(runner) {
                    let mut words = Vec::new();
                    while records.front().is_some_and(|r| !ends_words(r)) {
                        words.extend(records.pop_front());
                    }
                    let code = git_gate_sh_runner_code(runner, &words).unwrap_or_else(|| {
                        words
                            .iter()
                            .flat_map(|r| [b" ", word(r)].concat())
                            .collect()
                    });
                    self.fallback_code(&code, false, &mut found);
                    continue;
                }
            }
            if at.hit && self.skip_flag(&sub, &record) {
                found.flag = true;
            }
            let after = [at.prev.as_slice(), b":", &record_word].concat();
            if ["-c:", "--command:", "-Command:", "-command:"]
                .iter()
                .any(|option| after.starts_with(option.as_bytes()))
            {
                self.fallback_code(&record_word, false, &mut found);
            } else if crate::holds(&after, b":--command=") {
                let code = record_word
                    .strip_prefix(b"--command=")
                    .unwrap_or(&record_word);
                self.fallback_code(code, false, &mut found);
            }
            at.prev.clone_from(&record_word);
            if at.git != 0 {
                if let Some(bare) = git_redirect_word(&record) {
                    if bare {
                        if records.front().is_some_and(|r| r == b"3&") {
                            records.pop_front();
                        }
                        records.pop_front();
                    }
                    continue;
                }
            }
            if at.git == 2 {
                if matches!(at.opt.as_slice(), b"-c" | b"--config-env")
                    && git_config_skips_hooks(&record_word)
                {
                    at.off = true;
                }
                at.git = 1;
                continue;
            }
            if at.git == 1 {
                let w = record_word.as_slice();
                let option = w.first() == Some(&b'-');
                let literal_kind = record_kind == b'0';
                if literal_kind && (w == b"commit" || w == b"push") {
                    at.fallback_hit(self, &mut sub, w, &mut found);
                    continue;
                }
                if at.sure == 1 && record_kind == b'4' && option {
                    at.fallback_hit(self, &mut sub, w, &mut found);
                    at.git = 1;
                    continue;
                }
                if at.sure == 1 && !literal_kind {
                    at.fallback_hit(self, &mut sub, b"commit", &mut found);
                    continue;
                }
                if literal_kind && w.starts_with(b"--config-env=") {
                    at.off |= git_config_skips_hooks(&w[b"--config-env=".len()..]);
                    continue;
                }
                let sure = matches!(at.sure, 1 | 2);
                if sure && literal_kind && option {
                    if git_option_takes_value(w) {
                        at.git = 2;
                        at.opt = w.to_vec();
                    } else if !git_runs_past_option(w) && !git_stops_at_option(w) {
                        at.value = true;
                    }
                    continue;
                }
                if at.sure == 0 && literal_kind && option {
                    if git_option_takes_value(w) {
                        at.git = 2;
                        at.opt = w.to_vec();
                        continue;
                    }
                    if git_runs_past_option(w) {
                        continue;
                    }
                    at.git = 0;
                } else if matches!(at.sure, 0 | 2) && matches!(record_kind, b'1' | b'4') && option {
                    if git_runs_past_option(w) {
                        continue;
                    }
                    at.git = 0;
                } else if sure && literal_kind {
                    if at.value {
                        at.value = false;
                        at.sure = 2;
                        continue;
                    }
                    if !glued_brace {
                        at.git = 0;
                    }
                } else if literal_kind {
                    if !glued_brace {
                        at.git = 0;
                    }
                } else {
                    at.git = 0;
                }
            }
            // What the word runs where the command takes it as a program.
            let (mut name, mut guess, mut unknown) = (Vec::new(), false, false);
            let option = record_word.first() == Some(&b'-');
            match record_kind {
                b'0' => {
                    let (literal, guessed) = literal_name(&record_word);
                    name = literal.to_vec();
                    guess = guessed;
                }
                b'1' | b'4' if option => {}
                b'1' => unknown = !is_assignment_token(&record_word),
                b'4' if has_any(&record_word, b"$`") => {
                    if is_assignment_token(&record_word) {
                    } else if self.default_word_is_git(&record_word) {
                        name = b"git".to_vec();
                    } else if git_word_file_name(&record_word) {
                        name = basename(&record_word).to_vec();
                    } else {
                        unknown = true;
                    }
                }
                _ => {}
            }
            if has_any(&name, b"*?[") {
                if name_may_be_git(&name) {
                    unknown = true;
                } else if !name.contains(&b'*') {
                    if let Some(file) = ["git-commit", "git-push"]
                        .iter()
                        .find(|file| glob(&name, file.as_bytes()))
                    {
                        name = file.as_bytes().to_vec();
                    }
                }
            }
            if unknown {
                at.git = 1;
                at.sure = 0;
                at.value = false;
            } else if name.eq_ignore_ascii_case(b"git") {
                at.git = 1;
                at.sure = u8::from(!guess);
                at.value = false;
            } else if !guess && (name == b"git-commit" || name == b"git-push") {
                at.fallback_hit(self, &mut sub, &name[4..], &mut found);
            }
        }
        self.fallback_subst(&text, &mut found);
        found
    }
}
