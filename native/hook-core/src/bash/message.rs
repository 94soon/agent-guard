//! bash_strip_message_values and what it calls: the message values of a gh or
//! git commit command are replaced by `_`, so the deny patterns do not read
//! the text a command only sends.

use super::text::*;
use super::words::shell_quoting_unmodelled;

// MESSAGE_HEREDOC_PLACEHOLDER
const PLACEHOLDER: &[u8] = b"agent_guard_heredoc_message";
// HEREDOC_WRITER_MARK
pub(crate) const WRITER_MARK: &[u8] = b"%:%";

// bash_reads_as_written
pub(crate) fn reads_as_written(text: &[u8]) -> bool {
    let ends_name = |at: usize| text.get(at).is_none_or(|b| !is_name_byte(*b));
    let uses_last_word = (0..text.len()).any(|i| {
        let rest = &text[i..];
        rest.starts_with(b"$_") && ends_name(i + 2)
            || rest.starts_with(b"${_") && text.get(i + 3).is_some_and(|b| !is_name_byte(*b))
    });
    uses_last_word || shell_quoting_unmodelled(text)
}

// bash_command_sources_script
pub(crate) fn command_sources_script(text: &[u8]) -> bool {
    let mut start = true;
    for record in records_of(text, false).split(|b| *b == b'\n') {
        if record.is_empty() {
            continue;
        }
        if record[0] == b'3' {
            start = true;
            continue;
        }
        let word = &record[1..];
        match word {
            b";" | b"&&" | b"||" | b"|" => start = true,
            b"." | b"source" => {
                if start {
                    return true;
                }
            }
            b"builtin" | b"command" | b"eval" | b"time" | b"!" => {}
            _ if word
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                && word.contains(&b'=') => {}
            _ => start = false,
        }
    }
    false
}

// message_command_has_glob, with its any argument for the gate.
pub(crate) fn command_has_glob(s: &[u8]) -> bool {
    has_glob(s, false)
}

pub(super) fn has_glob(s: &[u8], any: bool) -> bool {
    let (mut quote, mut first, mut in_first, mut started, mut glob) =
        (0u8, Vec::new(), true, false, false);
    let is_cli = |word: &[u8]| any || word == b"git" || word == b"gh";
    let mut i = 0;
    while i < s.len() {
        let mut c = s[i];
        if quote != 0 {
            if c == quote {
                quote = 0;
            } else {
                if quote == b'"' && c == b'\\' {
                    i += 1;
                    c = s.get(i).copied().unwrap_or(0);
                }
                if in_first && c != 0 {
                    first.push(c);
                }
            }
        } else if c == b'\\' {
            i += 1;
            if let Some(&next) = s.get(i) {
                if next != b'\n' && in_first {
                    first.push(next);
                }
            }
        } else if c == b'\'' || c == b'"' {
            quote = c;
            started = true;
        } else if b";&|\n".contains(&c) {
            if glob && is_cli(&first) {
                return true;
            }
            first.clear();
            (in_first, started, glob) = (true, false, false);
        } else if c == b' ' || c == b'\t' {
            if started {
                in_first = false;
            }
        } else {
            if b"*?[^#".contains(&c) {
                glob = true;
            }
            if in_first {
                first.push(c);
                started = true;
            }
        }
        i += 1;
    }
    glob && is_cli(&first)
}

// The segment message_value_records is reading.
#[derive(Default)]
struct Segment<'a> {
    // (kind, value, record number)
    words: Vec<(&'a [u8], &'a [u8], usize)>,
}

impl Segment<'_> {
    fn count(&self) -> usize {
        self.words.len()
    }
    // awk's word[j], counted from 1: empty outside the segment.
    fn word(&self, j: usize) -> &[u8] {
        j.checked_sub(1)
            .and_then(|i| self.words.get(i))
            .map_or(b"", |w| w.1)
    }
}

struct Values<'s> {
    shell: Shell<'s>,
    files: bool,
    ok: bool,
    ok_commit: bool,
    pipe_target: bool,
    out: Vec<usize>,
}

fn git_flag(w: &[u8]) -> bool {
    w.len() > 1 && w[0] == b'-' && w[1..].iter().all(|b| b"aqsvne".contains(b))
        || w.strip_prefix(b"--").is_some_and(|rest| {
            let name = rest
                .iter()
                .take_while(|b| b.is_ascii_lowercase() || **b == b'-')
                .count();
            name > 0 && rest.get(name) == Some(&b'=')
        })
        || w.strip_prefix(b"--").is_some_and(|rest| {
            is_one_of(rest, "all quiet verbose signoff no-signoff edit no-edit amend allow-empty allow-empty-message only include dry-run reset-author status no-status no-gpg-sign short porcelain long")
        })
}

// /^-[aqsvn]+m$/
fn flags_then_message(w: &[u8]) -> bool {
    w.len() > 2
        && w[0] == b'-'
        && w.ends_with(b"m")
        && w[1..w.len() - 1].iter().all(|b| b"aqsvn".contains(b))
}

// git_sub_at, counted from 1; 0 when there is none.
fn git_sub_at(segment: &Segment) -> usize {
    if segment.word(1) != b"git" {
        return 0;
    }
    let mut j = 2;
    while j < segment.count() && matches!(segment.word(j), b"-C" | b"-c") {
        let value = segment.word(j + 1);
        if value.first() == Some(&b'-')
            || segment.word(j) == b"-c" && value.to_ascii_lowercase().starts_with(b"alias.")
        {
            return 0;
        }
        j += 2;
    }
    j
}

fn git_edits(segment: &Segment, gc: usize) -> bool {
    let mut j = gc + 1;
    while j <= segment.count() {
        let w = segment.word(j);
        if w == b"--" {
            return false;
        }
        if w == b"-m" || w == b"--message" || flags_then_message(w) {
            j += 2;
            continue;
        }
        if matches!(w, b"--e" | b"--ed" | b"--edi" | b"--edit") || short_flag_holds(w, b"e") {
            return true;
        }
        j += 1;
    }
    false
}

impl Values<'_> {
    // False is bail(): the program then prints nothing.
    fn finish(&mut self, segment: &mut Segment, bound: &[u8]) -> bool {
        let n = segment.count();
        if n == 0 {
            return true;
        }
        if self.files && !self.ok && segment.word(2) == WRITER_MARK {
            return false;
        }
        let all = segment.words.iter().all(|w| plain_word(w.0, w.1));
        let lit = segment.words.iter().all(|w| w.0 == b"0");
        let first_literal = segment.words[0].0 == b"0";
        let no_redirect = !segment.words.iter().any(|w| has_any(w.1, b"<>"));
        let inert = first_literal && self.shell.inert_command(segment.word(1)) && no_redirect;
        if self.pipe_target && !(all && inert) {
            return false;
        }
        let before = self.out.len();
        let gc = git_sub_at(segment);
        let gh = segment.word(1) == b"gh"
            && (matches!(segment.word(2), b"pr" | b"issue")
                && matches!(segment.word(3), b"create" | b"comment" | b"edit")
                || segment.word(2) == b"pr" && segment.word(3) == b"review");
        let (mut topts, mut fopts): (&[u8], &[u8]) = (b"", b"");
        if all && first_literal {
            if gh {
                (topts, fopts) = (b"|-t|--title|-b|--body|", b"|-F|--body-file|");
            } else if gc > 0 && segment.word(gc) == b"commit" {
                topts = b"|-m|--message|";
            }
        }
        let commit = has(topts, "-m|");
        if self.ok || commit && self.ok_commit {
            let mut j = if commit { gc + 1 } else { 2 };
            while !(topts.is_empty() && fopts.is_empty()) && j <= n {
                let w = segment.word(j);
                if w == b"--" {
                    break;
                }
                let option = [b"|".as_slice(), w, b"|"].concat();
                if find(topts, &option).is_some() || commit && flags_then_message(w) {
                    let value = segment.word(j + 1);
                    if !self.files
                        && j < n
                        && (value.first() != Some(&b'-')
                            || matches!(value.get(1), Some(b' ' | b'\t')))
                    {
                        self.out.push(segment.words[j].2);
                    }
                    j += 2;
                    continue;
                }
                if self.files && find(fopts, &option).is_some() {
                    if j < n && segment.word(j + 1).first() != Some(&b'-') {
                        self.out.push(segment.words[j].2);
                    }
                    j += 2;
                    continue;
                }
                if commit && !git_flag(w) {
                    break;
                }
                j += 1;
            }
            if commit && git_edits(segment, gc) {
                self.out.truncate(before);
            }
        }
        // What this segment leaves for the ones after it.
        if !(all && inert) {
            if lit
                && segment.word(1) == b"git"
                && matches!(segment.word(2), b"add" | b"status")
                && no_redirect
            {
                self.ok = false;
            } else {
                (self.ok, self.ok_commit) = (false, false);
            }
        }
        self.pipe_target = bound == b"0|" && (self.pipe_target || self.out.len() > before);
        segment.words.clear();
        true
    }
}

// message_value_records without its `gate` mode (the commit/push gate's): the
// record numbers of the message values, or with `files` of the body files.
pub(crate) fn value_records(shell: Shell, records: &[u8], files: bool) -> Vec<usize> {
    let mut state = Values {
        shell,
        files,
        ok: true,
        ok_commit: true,
        pipe_target: false,
        out: Vec::new(),
    };
    let mut segment = Segment::default();
    let mut previous: &[u8] = b"";
    for (at, r) in lines(records).into_iter().enumerate() {
        let prev = std::mem::replace(&mut previous, r);
        let kind = &r[..r.len().min(1)];
        let v = &r[kind.len()..];
        if r.len() == 2 && r[0] == b'3' && b"[](){}".contains(&r[1]) || kind == b"2" {
            return Vec::new();
        }
        if kind == b"0" && is_one_of(v, "eval alias function trap source .") {
            return Vec::new();
        }
        if matches!(r, b"0;" | b"0&&" | b"0||" | b"0|") {
            if !state.finish(&mut segment, r) {
                return Vec::new();
            }
            continue;
        }
        // The & of 2>&1.
        if r == b"3&" && matches!(prev.last(), Some(b'<' | b'>')) {
            continue;
        }
        // A backgrounded command runs alongside whatever follows.
        if r == b"3&" {
            if !state.finish(&mut segment, r) || !state.out.is_empty() {
                return Vec::new();
            }
            (state.ok, state.ok_commit) = (false, false);
            continue;
        }
        if kind == b"3" {
            (state.ok, state.ok_commit) = (false, false);
            continue;
        }
        segment.words.push((kind, v, at + 1));
    }
    if !state.finish(&mut segment, b"") {
        return Vec::new();
    }
    state.out
}

// The text of a double-quoted body as the shell reads it, or a byte no value
// holds when an unescaped $ or backquote may expand.
fn double_quoted_text(t: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut k = 0;
    while k < t.len() {
        let mut c = t[k];
        if c == b'$' || c == b'`' {
            return vec![1];
        }
        if c == b'\\' && k + 1 < t.len() {
            k += 1;
            c = t[k];
            if c == b'\n' {
                k += 1;
                continue;
            }
            if !b"$`\"\\".contains(&c) {
                out.push(b'\\');
            }
        }
        out.push(c);
        k += 1;
    }
    out
}

// `s` with the `want`th quoted word that reads as `value` replaced by `_`.
fn without_value(s: &[u8], value: &[u8], want: usize) -> Option<Vec<u8>> {
    let mut seen = 0;
    let mut i = 0;
    while i < s.len() {
        let q = s[i];
        if q != b'\'' && q != b'"' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < s.len() && s[j] != q {
            if q == b'"' && s[j] == b'\\' {
                j += 1;
            }
            j += 1;
        }
        if j >= s.len() {
            return None;
        }
        let body = &s[i + 1..j];
        let mut flat = if q == b'"' {
            double_quoted_text(body)
        } else {
            body.to_vec()
        };
        flat.iter_mut()
            .filter(|b| **b == b'\n')
            .for_each(|b| *b = b' ');
        if flat == value {
            seen += 1;
            if seen == want {
                return Some([&s[..i], b"_", &s[j + 1..]].concat());
            }
        }
        i = j + 1;
    }
    None
}

// bash_strip_literal_message_values, as its caller's `$(...)` holds it.
pub(crate) fn strip_literal_values(shell: Shell, text: &[u8]) -> Vec<u8> {
    let mut cmd = text.to_vec();
    if command_sources_script(&cmd) {
        return captured(cmd);
    }
    let mut records = records_of(&cmd, false);
    let targets = value_records(shell, &records, false);
    if !targets.is_empty() && command_has_glob(&cmd) {
        return captured(cmd);
    }
    for at in targets {
        let all = lines(&records);
        let Some(value) = all
            .get(at - 1)
            .map(|r| r.get(1..).unwrap_or_default().to_vec())
        else {
            continue;
        };
        let mut expected = all.clone();
        expected[at - 1] = b"0_";
        let expected = captured(expected.join(&b'\n'));
        for want in 1..=20 {
            let Some(candidate) = without_value(&cmd, &value, want).map(captured) else {
                break;
            };
            if records_of(&candidate, false) == expected {
                cmd = candidate;
                records = expected;
                break;
            }
        }
    }
    captured(cmd)
}

// A line of a here-document body that no scanner reading quotes and
// parentheses alone can take for the end of the word.
fn inert_line(line: &[u8], delimiter: &[u8]) -> bool {
    if trim_blanks(line).starts_with(delimiter)
        || has_any(line, b"\\$\"")
        || line.contains(&b'#') && has_any(line, b"'`()")
    {
        return false;
    }
    let mut depth = 0i32;
    let mut k = 0;
    while k < line.len() {
        match line[k] {
            ch @ (b'\'' | b'`') => {
                let Some(j) = line[k + 1..].iter().position(|b| *b == ch) else {
                    return false;
                };
                if has_any(&line[k + 1..k + 1 + j], b"'`()") {
                    return false;
                }
                k += j + 1;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
        k += 1;
    }
    depth == 0
}

// The index just past the closing quote of a safe `"$(cat <<'D' ... D)"` word
// whose opening quote is at `i`.
fn safe_word(s: &[u8], i: usize) -> Option<usize> {
    let blanks = |t: &[u8]| t.len() - trim_blanks(t).len();
    let t = s[i + 1..].strip_prefix(b"$(")?;
    let t = trim_blanks(t).strip_prefix(b"cat")?;
    if blanks(t) == 0 {
        return None;
    }
    let t = trim_blanks(t).strip_prefix(b"<<")?;
    let t = trim_blanks(t).strip_prefix(b"'")?;
    let name = name_len(t);
    if name == 0 {
        return None;
    }
    let delimiter = &t[..name];
    let t = t[name..].strip_prefix(b"'")?;
    let mut t = trim_blanks(t).strip_prefix(b"\n")?;
    loop {
        let k = t.iter().position(|b| *b == b'\n')?;
        let line = &t[..k];
        t = &t[k + 1..];
        if line == delimiter {
            break;
        }
        if !inert_line(line, delimiter) {
            return None;
        }
    }
    let after = trim_blanks(t).strip_prefix(b")\"")?;
    if after.first().is_some_and(|b| !b" \t\n;&|".contains(b)) {
        return None;
    }
    Some(s.len() - after.len())
}

// message_heredoc_placeholders
pub(crate) fn heredoc_placeholders(s: &[u8]) -> Option<Vec<u8>> {
    if find(s, PLACEHOLDER).is_some() {
        return None;
    }
    let (mut out, mut replaced, mut i) = (Vec::new(), 0, 0);
    let n = s.len();
    while i < n {
        let c = s[i];
        let next = s.get(i + 1).copied().unwrap_or(0);
        if c == b'\'' {
            let j = s[i + 1..].iter().position(|b| *b == b'\'')?;
            out.extend_from_slice(&s[i..i + j + 2]);
            i += j + 2;
            continue;
        }
        if c == b'\\' {
            out.extend_from_slice(&s[i..n.min(i + 2)]);
            i += 2;
            continue;
        }
        if c == b'"' {
            if i == 0 || matches!(s[i - 1], b' ' | b'\t') {
                if let Some(end) = safe_word(s, i) {
                    out.push(b'\'');
                    out.extend_from_slice(PLACEHOLDER);
                    out.push(b'\'');
                    replaced += 1;
                    i = end;
                    continue;
                }
            }
            let mut j = i + 1;
            while j < n {
                let d = s[j];
                if d == b'\\' {
                    j += 2;
                    continue;
                }
                if d == b'`' || d == b'$' && s.get(j + 1) == Some(&b'(') {
                    return None;
                }
                if d == b'"' {
                    break;
                }
                j += 1;
            }
            if j >= n {
                return None;
            }
            out.extend_from_slice(&s[i..=j]);
            i = j + 1;
            continue;
        }
        if c == b'`' || c == b'#' || c == b'$' && next == b'(' || c == b'<' && next == b'<' {
            return None;
        }
        out.push(c);
        i += 1;
    }
    if replaced == 0 {
        return None;
    }
    let out = captured(out);
    let (old, new) = (records_of(s, false), records_of(&out, false));
    let (old, new) = (split_lines(&old), split_lines(&new));
    if old.len() != new.len() {
        return None;
    }
    let mark = [b"0".as_slice(), PLACEHOLDER].concat();
    let mut changed = 0;
    for (o, m) in old.iter().zip(&new) {
        if o == m {
            continue;
        }
        if *m != mark.as_slice() || !o.starts_with(b"4$(") {
            return None;
        }
        changed += 1;
    }
    (changed > 0).then_some(out)
}

// bash_strip_message_values, as `$(...)` holds it.
pub(crate) fn strip_message_values(shell: Shell, cmd: &[u8]) -> Vec<u8> {
    // case: *gh*-*|*git*commit*-*
    let dash_after = |words: &[&[u8]]| {
        let mut rest = cmd;
        for word in words {
            match find(rest, word) {
                Some(at) => rest = &rest[at + word.len()..],
                None => return false,
            }
        }
        true
    };
    if !(dash_after(&[b"gh", b"-"]) || dash_after(&[b"git", b"commit", b"-"]))
        || reads_as_written(cmd)
    {
        return captured(cmd.to_vec());
    }
    if dash_after(&[b"\"$(", b"cat", b"<<"]) {
        if let Some(masked) = heredoc_placeholders(cmd) {
            let masked = strip_literal_values(shell, &masked);
            if find(&masked, PLACEHOLDER).is_none() {
                return masked;
            }
        }
    }
    strip_literal_values(shell, cmd)
}
