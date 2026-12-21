//! Here-documents no shell runs: bash_strip_heredoc_bodies, what it calls
//! (git_gate_records of git-gate.sh among them), literal_consumers_inert and
//! bash_neutralize_literal_substitutions.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;

use serde_json::Value;

use super::message::WRITER_MARK;
use super::message::{command_has_glob, command_sources_script, reads_as_written, value_records};
use super::text::*;

pub(crate) struct Heredocs<'a> {
    pub shell: Shell<'a>,
    // The hook input, whose directories place a relative path.
    pub input: &'a [u8],
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Rewrite {
    // The command without its bodies.
    Bodies,
    // The command with the substitutions of its bodies neutralized.
    Neutral,
    // Bodies, without the check that no written file is named again.
    Skip,
    // The words of the files the line writes.
    Targets,
    // The written names, then the command with each writer standing aside.
    View,
}

// /(;|&&)/: where the first separator starts and ends.
fn separator(s: &[u8]) -> Option<(usize, usize)> {
    (0..s.len()).find_map(|i| match s[i] {
        b';' => Some((i, i + 1)),
        b'&' if s.get(i + 1) == Some(&b'&') => Some((i, i + 2)),
        _ => None,
    })
}

// The words of `s`, quoted text replaced by Q.
fn words_of(s: &[u8]) -> Vec<Vec<u8>> {
    let mut masked = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if matches!(s[i], b'\'' | b'"') {
            if let Some(j) = s[i + 1..].iter().position(|b| *b == s[i]) {
                masked.push(b'Q');
                i += j + 2;
                continue;
            }
        }
        masked.push(s[i]);
        i += 1;
    }
    let masked = trim_blanks(&masked);
    if masked.is_empty() {
        return Vec::new();
    }
    split_blanks(masked)
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect()
}

// awk's split(s, w, /[ \t]+/): a blank at either end leaves an empty field.
fn split_blanks(s: &[u8]) -> Vec<&[u8]> {
    if s.is_empty() {
        return Vec::new();
    }
    let blank = |b: u8| b == b' ' || b == b'\t';
    let (mut fields, mut start, mut i) = (Vec::new(), 0, 0);
    while i < s.len() {
        if blank(s[i]) {
            fields.push(&s[start..i]);
            while i < s.len() && blank(s[i]) {
                i += 1;
            }
            start = i;
        } else {
            i += 1;
        }
    }
    fields.push(&s[start..]);
    fields
}

// A `gh` or `git commit` that reads its body from stdin and starts nothing
// else that would.
fn message_stdin(s: &[u8]) -> bool {
    let s = separator(s).map_or(s, |(at, _)| &s[..at]);
    let w = words_of(s);
    let word = |k: usize| w.get(k).map_or(b"".as_slice(), Vec::as_slice);
    let gh = word(0) == b"gh"
        && (matches!(word(1), b"pr" | b"issue")
            && matches!(word(2), b"create" | b"comment" | b"edit")
            || word(1) == b"pr" && word(2) == b"review");
    let gc = word(0) == b"git" && word(1) == b"commit";
    if !gh && !gc {
        return false;
    }
    let mut dash = false;
    for k in 2..w.len() {
        let v = word(k);
        if v == b"--" {
            break;
        }
        let long = |names: &str| {
            v.strip_prefix(b"--")
                .is_some_and(|rest| names.split(' ').any(|n| rest.starts_with(n.as_bytes())))
        };
        if gh && (short_flag_holds(v, b"ew") || long("editor web")) {
            return false;
        }
        if gc
            && (short_flag_holds(v, b"cCeip")
                || long(
                    "edit patch interactive reedit-message reuse-message squash fixup template",
                ))
        {
            return false;
        }
        if (v == b"-F" || gh && v == b"--body-file" || gc && v == b"--file") && word(k + 1) == b"-"
        {
            dash = true;
        }
        if gh && v == b"--body-file=-" || gc && v == b"--file=-" {
            dash = true;
        }
    }
    dash
}

// Every segment of `s` is `git VERB...` with no redirection or expansion.
fn git_segments(mut s: &[u8], verbs: &[&[u8]]) -> bool {
    while !s.is_empty() {
        let segment;
        match separator(s) {
            Some((at, end)) => (segment, s) = (&s[..at], &s[end..]),
            None => (segment, s) = (s, b""),
        }
        if has_any(segment, b"<>$") {
            return false;
        }
        let Some(rest) = trim_blanks(segment).strip_prefix(b"git") else {
            return false;
        };
        let verb = trim_blanks(rest);
        if verb.len() == rest.len()
            || !verbs.iter().any(|v| {
                verb.strip_prefix(*v)
                    .is_some_and(|after| matches!(after.first(), None | Some(b' ' | b'\t')))
            })
        {
            return false;
        }
    }
    true
}

fn lead_inert(s: &[u8]) -> bool {
    git_segments(s, &[b"add", b"status"])
}

// After the message command, only `git push` may follow on its line.
fn tail_inert(s: &[u8]) -> bool {
    separator(s).is_none_or(|(_, end)| git_segments(&s[end..], &[b"push"]))
}

// The word a shell makes of `s` by removing its quotes, or `?`.
fn dequoted_target(s: &[u8]) -> Vec<u8> {
    let s = find(s, b"<<").map_or(s, |at| &s[..at]);
    let (mut quote, mut quoted, mut out) = (0, false, Vec::new());
    for &c in s {
        if quote == 0 && (c == b'\'' || c == b'"') {
            (quote, quoted) = (c, true);
        } else if c == quote {
            quote = 0;
        } else {
            out.push(c);
        }
    }
    if quote != 0 || quoted && out.first() == Some(&b'~') {
        b"?".to_vec()
    } else {
        out
    }
}

// `^[ \t]*cat[ \t]*<<-?[ \t]*'NAME'[ \t]*|`: the length of the match.
fn piped_cat(line: &[u8]) -> Option<usize> {
    let t = trim_blanks(line).strip_prefix(b"cat")?;
    let t = trim_blanks(t).strip_prefix(b"<<")?;
    let t = t.strip_prefix(b"-").unwrap_or(t);
    let t = trim_blanks(t).strip_prefix(b"'")?;
    let name = name_len(t);
    if name == 0 {
        return None;
    }
    let t = t[name..].strip_prefix(b"'")?;
    let t = trim_blanks(t).strip_prefix(b"|")?;
    Some(line.len() - t.len())
}

// The word at the start of `s` is one of `names`, a blank or nothing after it.
fn command_is(s: &[u8], names: &str, may_end: bool) -> bool {
    let s = trim_blanks(s);
    names.split(' ').any(|n| {
        s.strip_prefix(n.as_bytes())
            .is_some_and(|after| match after.first() {
                None => may_end,
                Some(b) => matches!(b, b' ' | b'\t'),
            })
    })
}

fn names_interpreter(text: &[u8]) -> bool {
    let ends = |at: usize| {
        text.get(at)
            .is_none_or(|b| !(is_name_byte(*b) || *b == b'-'))
    };
    (0..text.len()).any(|i| {
        if i > 0 && (is_name_byte(text[i - 1]) || b".-".contains(&text[i - 1])) {
            return false;
        }
        let rest = &text[i..];
        if rest.starts_with(b"python") {
            let mut at = i + 6;
            loop {
                if ends(at) {
                    return true;
                }
                if !text.get(at).is_some_and(|b| b.is_ascii_digit() || *b == b'.') {
                    break;
                }
                at += 1;
            }
        }
        "node nodejs ruby perl php lua deno bun awk gawk mawk osascript tclsh Rscript swift java jshell"
            .split(' ')
            .any(|n| rest.starts_with(n.as_bytes()) && ends(i + n.len()))
    })
}

#[derive(Default)]
struct Body {
    delimiter: Vec<u8>,
    strip: bool,
    quoted: bool,
}

// heredoc_body_rewrite over `printf '%s\n' "$cmd"`: what it prints and whether
// the body was piped from cat (status 3). None is status 1.
pub(crate) fn rewrite(cmd: &[u8], mode: Rewrite) -> Option<(Vec<u8>, bool)> {
    let mut body = Body::default();
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut ended = Vec::new();
    let mut view: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut ntext = Vec::new();
    let (mut msg, mut mend, mut heredocs, mut unnamed) = (false, 0, 0, false);
    let (mut targets, mut written): (Vec<Vec<u8>>, Vec<Vec<u8>>) = (Vec::new(), Vec::new());
    let mut piped: &[u8] = b"";
    for (number, record) in lines(cmd).into_iter().enumerate() {
        if !body.delimiter.is_empty() {
            let mut line = record;
            if body.strip {
                while let [b'\t', rest @ ..] = line {
                    line = rest;
                }
            }
            if line == body.delimiter {
                body.delimiter.clear();
                kept.push(record);
                ended.push(kept.len());
                ntext.extend_from_slice(record);
                ntext.push(b'\n');
                if msg {
                    mend = kept.len();
                }
                continue;
            }
            if !body.quoted
                && (has_any(record, b"`\\")
                    || has_subscript(record)
                    || without_parameters(record).contains(&b'$'))
            {
                return None;
            }
            let mut i = 0;
            while i < record.len() {
                match record[i] {
                    b'`' => ntext.push(b'_'),
                    b'$' if record.get(i + 1) == Some(&b'(') => ntext.push(b'_'),
                    b => ntext.push(b),
                }
                i += 1;
            }
            ntext.push(b'\n');
            continue;
        }
        kept.push(record);
        ntext.extend_from_slice(record);
        ntext.push(b'\n');
        if find(record, b"<<").is_none() {
            continue;
        }
        let mut rest = record;
        if find(rest, b"<<<").is_some() || rest.contains(&b'\\') {
            return None;
        }
        piped = b"";
        let odd_quotes = |t: &[u8]| count(t, b"'") % 2 == 1 || count(t, b"\"") % 2 == 1;
        let without_and = |t: &[u8]| {
            let mut out = t.to_vec();
            while let Some(at) = find(&out, b"&&") {
                out.drain(at..at + 2);
            }
            out
        };
        if let Some(len) = piped_cat(rest) {
            if !has_any(&rest[len..], b"|()`<>") {
                piped = &rest[len..];
                rest = &rest[..len - 1];
                if without_and(piped).contains(&b'&') || odd_quotes(piped) {
                    return None;
                }
            }
        }
        let at = find(rest, b"<<").unwrap_or(0);
        let mut pre = &rest[..at];
        let mut post = rest.get(at + 2..).unwrap_or_default();
        if find(post, b"<<").is_some() || has_any(&without_and(rest), b"&()`|") || odd_quotes(rest)
        {
            return None;
        }
        let mut lead = Vec::new();
        while let Some((_, end)) = separator(pre) {
            lead.extend_from_slice(&pre[..end]);
            pre = &pre[end..];
        }
        let writer = command_is(pre, "cat tee", true);
        if !writer && !command_is(pre, "gh git", false) {
            return None;
        }
        heredocs += 1;
        body.strip = post.first() == Some(&b'-');
        if body.strip {
            post = &post[1..];
        }
        post = trim_blanks(post);
        match post.first() {
            Some(&q @ (b'\'' | b'"')) => {
                body.quoted = true;
                let e = post[1..].iter().position(|b| *b == q)?;
                body.delimiter = post[1..1 + e].to_vec();
                post = &post[e + 2..];
            }
            _ => {
                body.quoted = false;
                let name = name_len(post);
                if name == 0 {
                    return None;
                }
                body.delimiter = post[..name].to_vec();
                post = &post[name..];
            }
        }
        if body.delimiter.is_empty()
            || has_any(&body.delimiter, b" \t$`\\'\"")
            || post.first().is_some_and(|b| !b" \t;&<>".contains(b))
        {
            return None;
        }
        if mode == Rewrite::View {
            let numbered = (1..rest.len())
                .any(|i| matches!(rest[i], b'<' | b'>') && rest[i - 1].is_ascii_digit());
            if !writer || !piped.is_empty() || numbered || has(rest, "<&") || has(rest, ">&") {
                return None;
            }
            view.insert(
                kept.len(),
                [lead.as_slice(), b" true ", WRITER_MARK, post].concat(),
            );
        }
        if !writer {
            // A message body read from stdin: the line must be the first and
            // nothing may run after it.
            if !body.quoted
                || number != 0
                || !message_stdin(&[pre, post].concat())
                || !lead_inert(&lead)
                || !tail_inert(post)
            {
                return None;
            }
            msg = true;
        }
        if !piped.is_empty() {
            if number != 0 || !message_stdin(piped) || !tail_inert(piped) {
                return None;
            }
            msg = true;
        }
        // Name what the line writes.
        let w = split_blanks(rest);
        let (mut tee, mut operands) = (false, false);
        for k in 0..w.len() {
            let word = w[k];
            let digits = word.iter().take_while(|b| b.is_ascii_digit()).count();
            // What follows `N>` or `N>>`.
            let redirect = word[digits..]
                .strip_prefix(b">")
                .map(|after| after.strip_prefix(b">").unwrap_or(after));
            let mut name: &[u8] = b"";
            match redirect {
                Some(b"") => name = w.get(k + 1).copied().unwrap_or_default(),
                Some(target) if target[0] != b'>' => name = target,
                _ if word == b"tee" => {
                    tee = true;
                    continue;
                }
                _ if tee
                    && !word.first().is_some_and(|b| b"<>&;".contains(b))
                    && (operands || word.first() != Some(&b'-')) =>
                {
                    name = word;
                }
                _ if word.contains(&b'>') => return None,
                _ => {}
            }
            if tee && !operands {
                if word == b"--" {
                    operands = true;
                } else if word.first() == Some(&b'-')
                    && word != b"--append"
                    && word != b"--ignore-interrupts"
                    && !(word.len() > 1 && word[1..].iter().all(|b| b"ai".contains(b)))
                {
                    unnamed = true;
                }
            }
            if word == b"&&" || word.ends_with(b";") {
                (tee, operands) = (false, false);
            }
            let raw = dequoted_target(name);
            let mut name: Vec<u8> = name
                .iter()
                .copied()
                .filter(|b| !matches!(b, b'"' | b'\''))
                .collect();
            if let Some(at) = find(&name, b"<<") {
                name.truncate(at);
            }
            if has_any(&name, b"<>") {
                return None;
            }
            if name == b"/dev/null" {
                continue;
            }
            let name = basename(&name);
            if !name.is_empty() {
                targets.push(name.to_vec());
                written.push(raw);
            }
        }
    }
    if !body.delimiter.is_empty() {
        return None;
    }
    if msg
        && (heredocs != 1
            || mend == 0
            || kept[mend..]
                .iter()
                .any(|line| !trim_blanks(line).is_empty()))
    {
        return None;
    }
    let mut out = Vec::new();
    if mode == Rewrite::Targets {
        if unnamed {
            out.extend_from_slice(b"?\n");
        }
        for word in &written {
            out.extend_from_slice(word);
            out.push(b'\n');
        }
        return Some((out, false));
    }
    let mut text = Vec::new();
    for line in &kept {
        text.extend_from_slice(line);
        text.push(b'\n');
    }
    if matches!(mode, Rewrite::Bodies | Rewrite::Neutral) {
        for target in &targets {
            let again = targets.iter().filter(|t| *t == target).count() - 1;
            if count(&text, target) > 1 + again {
                return None;
            }
        }
    }
    if names_interpreter(&text) {
        return None;
    }
    if mode == Rewrite::View {
        out = targets.join(&b'/');
        out.push(b'\n');
        for (i, line) in kept.iter().enumerate() {
            if !ended.contains(&(i + 1)) {
                out.extend_from_slice(view.get(&(i + 1)).map_or(*line, Vec::as_slice));
                out.push(b'\n');
            }
        }
        return Some((out, false));
    }
    let out = if mode == Rewrite::Neutral {
        ntext
    } else {
        text
    };
    Some((out, !piped.is_empty()))
}

// literal_consumers_inert over a git_command_records stream.
pub(crate) fn consumers_inert(shell: Shell, records: &[u8], heredoc: bool) -> bool {
    let mut words: Vec<&[u8]> = Vec::new();
    let mut first_kind: &[u8] = b"";
    let (mut wrote, mut ran_git) = (false, false);
    let mut finish = |words: &mut Vec<&[u8]>, first_kind: &[u8]| {
        if words.is_empty() {
            return true;
        }
        if first_kind != b"0" {
            return false;
        }
        let command = words[0];
        if words.iter().any(|w| w.starts_with(b"<<")) {
            if !heredoc || !is_one_of(command, "cat tee gh git") {
                return false;
            }
            wrote |= is_one_of(command, "cat tee");
        } else {
            if words.iter().any(|w| has_any(w, b"<>")) {
                return false;
            }
            if !(shell.inert_command(command) || heredoc && is_one_of(command, "mkdir git")) {
                return false;
            }
            ran_git |= command == b"git";
        }
        words.clear();
        !(wrote && ran_git)
    };
    for r in lines(records) {
        if matches!(r, b"0;" | b"0&&" | b"0||" | b"0|") {
            if !finish(&mut words, first_kind) {
                return false;
            }
            continue;
        }
        let kind = &r[..r.len().min(1)];
        let v = &r[kind.len()..];
        if !plain_word(kind, v) {
            return false;
        }
        if words.is_empty() {
            first_kind = kind;
        }
        words.push(v);
    }
    finish(&mut words, first_kind)
}

// git_gate_code_records, as `$(...)` holds it.
fn gate_code_records(text: &[u8]) -> Vec<u8> {
    let records = records_of(text, true);
    if !records
        .split(|b| *b == b'\n')
        .any(|r| r.first() == Some(&b'7'))
    {
        return records;
    }
    let all: Vec<&[u8]> = records
        .split(|b| *b == b'\n')
        .filter(|r| !r.is_empty())
        .collect();
    let (mut out, mut segment, mut code) = (Vec::new(), Vec::new(), Vec::new());
    let flush = |out: &mut Vec<u8>, segment: &mut Vec<u8>, code: &mut Vec<u8>| {
        if !code.is_empty() {
            let sub = gate_code_records(code);
            let mut depth = 0i32;
            let balanced = lines(&sub).into_iter().all(|r| {
                match r {
                    b"2" => return false,
                    b"3(" => depth += 1,
                    b"3)" => depth -= 1,
                    _ => {}
                }
                depth >= 0
            }) && depth == 0;
            if balanced {
                out.extend_from_slice(&sub);
                out.push(b'\n');
            } else {
                out.extend_from_slice(b"3(\n1$\n3)\n");
            }
        }
        out.append(segment);
        code.clear();
    };
    let mut previous: &[u8] = b"";
    for (at, record) in all.iter().enumerate() {
        if record[0] == b'7' {
            let inner = record[1..]
                .iter()
                .map(|b| if *b == 0x1c { b'\n' } else { *b })
                .collect();
            code.extend(captured(inner));
            code.push(b'\n');
            continue;
        }
        let end = match *record {
            b"0;" | b"0&&" | b"0||" | b"0|" | b"3(" | b"3)" | b"3[" | b"3]" => true,
            // Not the `&` of `2>&1` or `&>log`.
            b"3&" => {
                let around =
                    [previous, b":", all.get(at + 1).copied().unwrap_or_default()].concat();
                ![">:", "<:", ":0>", ":0<"].iter().any(|p| has(&around, p))
            }
            _ => false,
        };
        if end {
            flush(&mut out, &mut segment, &mut code);
            out.extend_from_slice(record);
            out.push(b'\n');
        } else {
            segment.extend_from_slice(record);
            segment.push(b'\n');
        }
        previous = record;
    }
    flush(&mut out, &mut segment, &mut code);
    captured(out)
}

const SHELLS: &str = "sh bash dash zsh ksh mksh ash yash posh csh tcsh fish";

// git_gate_records as bash_strip_heredoc_bodies calls it (no code of a shell
// or alias), as `$(...)` holds it.
pub(crate) fn gate_records(text: &[u8]) -> Vec<u8> {
    let records = gate_code_records(text);
    if find(&records, b"\n3[").is_none() {
        return records;
    }
    let rec = lines(&records);
    let separates = |r: &[u8]| matches!(r, b"0;" | b"0&&" | b"0||" | b"0|");
    let reserved = |r: &[u8]| {
        r.strip_prefix(b"0")
            .is_some_and(|w| is_one_of(w, "do then else elif if while until !"))
    };
    // File names the line gives as words other than a command name.
    let (mut named, mut written): (HashMap<Vec<u8>, usize>, HashMap<Vec<u8>, usize>) =
        (HashMap::new(), HashMap::new());
    let (mut head, mut inbody) = (true, 0i32);
    for r in &rec {
        let mut t = r.get(1..).unwrap_or_default();
        match *r {
            b"3[" => inbody += 1,
            b"3]" => inbody -= 1,
            _ => {}
        }
        if separates(r) || r.first() == Some(&b'3') {
            head = true;
            continue;
        }
        if head && reserved(r) {
            continue;
        }
        if head && !is_assignment(t) {
            head = false;
            continue;
        }
        let digits = t.iter().take_while(|b| b.is_ascii_digit()).count();
        let operator = t[digits..]
            .iter()
            .take_while(|b| b"<>&|".contains(b))
            .count();
        if operator > 0 {
            t = &t[digits + operator..];
        }
        let t = basename(t).to_ascii_lowercase();
        if inbody == 0 {
            *written.entry(t.clone()).or_default() += 1;
        }
        *named.entry(t).or_default() += 1;
    }
    let mut runner = false;
    let (mut head, mut body) = (true, 0i32);
    for (k, r) in rec.iter().enumerate() {
        if runner {
            break;
        }
        let kind = &r[..r.len().min(1)];
        let t = &r[kind.len()..];
        match *r {
            b"3[" => {
                body += 1;
                continue;
            }
            b"3]" => {
                body -= 1;
                continue;
            }
            _ => {}
        }
        if body != 0 {
            continue;
        }
        if separates(r) || kind == b"3" {
            head = true;
            continue;
        }
        if !head || is_one_of(kind, "0 1 4") && is_assignment(t) || reserved(r) {
            continue;
        }
        head = false;
        let b = basename(t);
        let next = rec.get(k + 1).copied().unwrap_or_default();
        let nb = basename(next.get(1..).unwrap_or_default());
        let count_of = |map: &HashMap<Vec<u8>, usize>, w: &[u8]| {
            map.get(&w.to_ascii_lowercase()).copied().unwrap_or(0)
        };
        if is_one_of(b, SHELLS)
            && next.first() == Some(&b'0')
            && next.get(1).is_some_and(|c| !b"-;&|<>".contains(c))
            && !has_any(nb, b"*?[{")
            && count_of(&named, nb) == 1
        {
            continue;
        }
        let pathed = t.contains(&b'/');
        runner = kind != b"0"
            || pathed && (count_of(&named, b) > 0 || has_any(b, b"*?[{"))
            || !pathed && count_of(&written, b) > 0
            || is_one_of(b, SHELLS)
            || is_one_of(b, "eval source . exec coproc trap alias env command builtin sudo doas su nice nohup time timeout xargs watch script parallel");
    }
    let mut out = Vec::new();
    let mut body = 0i32;
    for r in &rec {
        let mut r = *r;
        match r {
            b"3[" if runner => r = b"3(",
            b"3]" if runner => r = b"3)",
            b"3[" => {
                body += 1;
                continue;
            }
            b"3]" => {
                body -= 1;
                continue;
            }
            _ => {}
        }
        if body == 0 {
            out.extend_from_slice(r);
            out.push(b'\n');
        }
    }
    captured(out)
}

impl Heredocs<'_> {
    // exception_workdir of the hook input.
    fn workdir(&self) -> Option<String> {
        let event: Value = serde_json::from_slice(self.input).ok()?;
        let or_empty = |v: Option<&Value>| match v {
            None | Some(Value::Null) | Some(Value::Bool(false)) => Some(String::new()),
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => None,
        };
        let tool = event.get("tool_input");
        let outer = or_empty(event.get("cwd"))?;
        let inner = or_empty(super::super::jq_first([
            tool.and_then(|t| t.get("workdir")),
            tool.and_then(|t| t.get("cwd")),
        ]))?;
        let dir = if outer.is_empty() {
            inner
        } else if inner.is_empty() || inner == outer {
            outer
        } else {
            return None;
        };
        (!dir.contains('\n')).then(|| dir.trim_end_matches('\n').to_string())
    }

    // heredoc_file_is_document
    fn file_is_document(&self, word: &[u8]) -> bool {
        let mut path = word.to_vec();
        if let Some(rest) = word.strip_prefix(b"~/") {
            if !self.shell.home_is_plain_path() {
                return false;
            }
            path = [self.shell.home, b"/", rest].concat();
        }
        if path.is_empty()
            || path[0] == b'-'
            || !path
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"_./@%+,:=-".contains(b))
        {
            return false;
        }
        if matches!(
            path.as_slice(),
            b"/dev/stdout" | b"/dev/stderr" | b"/dev/tty"
        ) {
            return true;
        }
        if path[0] != b'/' {
            let Some(dir) = self.workdir().filter(|d| d.starts_with('/')) else {
                return false;
            };
            path = [dir.as_bytes(), b"/", &path].concat();
        }
        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(&path));
        match std::fs::symlink_metadata(path) {
            Ok(meta) => meta.is_file() && meta.mode() & 0o111 == 0 && meta.nlink() == 1,
            Err(_) => true,
        }
    }

    // heredoc_files_are_documents
    fn files_are_documents(&self, cmd: &[u8], without_bodies: &[u8]) -> bool {
        let Some((words, false)) = rewrite(cmd, Rewrite::Targets) else {
            return false;
        };
        let mut placed = false;
        for word in words
            .split(|b| b" \t\n".contains(b))
            .filter(|w| !w.is_empty())
        {
            if !word.starts_with(b"/") && !word.starts_with(b"~/") && !placed {
                let records = records_of(without_bodies, false);
                if records.is_empty() || changes_directory(&records) {
                    return false;
                }
                placed = true;
            }
            if !self.file_is_document(word) {
                return false;
            }
        }
        true
    }

    // heredoc_reused_as_body_file
    fn reused_as_body_file(&self, cmd: &[u8]) -> Option<Vec<u8>> {
        if !has(cmd, "-file") && !has(cmd, " -F ") || reads_as_written(cmd) {
            return None;
        }
        let view = captured(rewrite(cmd, Rewrite::View)?.0);
        let at = view.iter().position(|b| *b == b'\n')?;
        let (names, text) = (&view[..at], &view[at + 1..]);
        if names.is_empty() || command_sources_script(text) || command_has_glob(text) {
            return None;
        }
        let records = records_of(text, false);
        let files = value_records(self.shell, &records, true);
        if files.is_empty() {
            return None;
        }
        let records = split_lines(&records);
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut total = 0;
        for name in names.split(|b| *b == b'/') {
            if name.is_empty() || seen.contains(&name) {
                continue;
            }
            seen.push(name);
            let mentions = count(text, name);
            let mut values = 0;
            for &at in &files {
                let record = records.get(at - 1).copied().unwrap_or_default();
                let value = record.get(1..).unwrap_or_default();
                if basename(value) != name {
                    continue;
                }
                if record[0] != b'0' || count(value, name) != 1 {
                    return None;
                }
                values += 1;
            }
            if mentions != values {
                return None;
            }
            total += mentions;
        }
        if total == 0 {
            return None;
        }
        match rewrite(cmd, Rewrite::Skip)? {
            (out, false) => Some(captured(out)),
            _ => None,
        }
    }

    // bash_strip_heredoc_bodies, as `$(...)` holds it.
    pub(crate) fn strip_bodies(&self, cmd: &[u8]) -> Vec<u8> {
        let unchanged = || captured(cmd.to_vec());
        if find(cmd, b"<<").is_none() {
            return unchanged();
        }
        let (new, piped) = match rewrite(cmd, Rewrite::Bodies) {
            Some((out, piped)) => (captured(out), piped),
            None => match self.reused_as_body_file(cmd) {
                Some(out) => (out, false),
                None => return unchanged(),
            },
        };
        if new == cmd || !self.files_are_documents(cmd, &new) {
            return unchanged();
        }
        // The command gate reads a body on a line with a pipe as code.
        if piped || gate_records(cmd) == gate_records(&new) {
            new
        } else {
            unchanged()
        }
    }

    // bash_neutralize_literal_substitutions, as `$(...)` holds it.
    pub(crate) fn neutralize_literal_substitutions(&self, cmd: &[u8]) -> Vec<u8> {
        let unchanged = || captured(cmd.to_vec());
        if !cmd.contains(&b'`') && !has(cmd, "$(") {
            return unchanged();
        }
        if has(cmd, "<<") {
            let stripped = self.strip_bodies(cmd);
            if stripped != cmd && consumers_inert(self.shell, &records_of(&stripped, false), true) {
                if let Some((out, false)) = rewrite(cmd, Rewrite::Neutral) {
                    let out = captured(out);
                    if !out.is_empty() {
                        return out;
                    }
                }
            }
            return unchanged();
        }
        if !cmd.contains(&b'\'') {
            return unchanged();
        }
        let records = records_of(cmd, false);
        if !consumers_inert(self.shell, &records, false) {
            return unchanged();
        }
        let Some(new) = neutral_single_quoted(cmd).map(captured) else {
            return unchanged();
        };
        if new == cmd {
            return unchanged();
        }
        let new_records = records_of(&new, false);
        let (old, rewritten) = (split_lines(&records), split_lines(&new_records));
        // Only those characters may have changed.
        let only_neutralized = old.len() == rewritten.len()
            && old.iter().zip(&rewritten).all(|(o, n)| {
                o == n
                    || o.first() == n.first()
                        && o.len() == n.len()
                        && (0..o.len()).all(|j| {
                            o[j] == n[j]
                                || n[j] == b'_'
                                    && (o[j] == b'`' || o[j] == b'$' && o.get(j + 1) == Some(&b'('))
                        })
            });
        if only_neutralized {
            new
        } else {
            unchanged()
        }
    }
}

use std::os::unix::ffi::OsStrExt;

// A command name of the records is cd, pushd or popd.
fn changes_directory(records: &[u8]) -> bool {
    let mut start = true;
    for r in lines(records) {
        let kind = &r[..r.len().min(1)];
        let w = &r[kind.len()..];
        if kind == b"3" || matches!(r, b"0;" | b"0&&" | b"0||" | b"0|") {
            start = true;
            continue;
        }
        if start && kind == b"0" && is_one_of(w, "cd pushd popd") {
            return true;
        }
        if kind == b"0"
            && (is_assignment(w)
                || is_one_of(
                    w,
                    "builtin command eval time ! if then else elif do while until {",
                ))
        {
            continue;
        }
        start = false;
    }
    false
}

// Each backquote and `$(` of a single-quoted word replaced by `_`.
fn neutral_single_quoted(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let (mut quote, mut started, mut i) = (0u8, false, 0);
    while i < s.len() {
        let mut c = s[i];
        let next = s.get(i + 1).copied();
        match quote {
            b'\'' => {
                if c == b'\'' {
                    quote = 0;
                } else if c == b'`' || c == b'$' && next == Some(b'(') {
                    c = b'_';
                }
                out.push(c);
            }
            b'"' => {
                out.push(c);
                if c == b'\\' {
                    out.extend(next);
                    i += 1;
                } else if c == b'"' {
                    quote = 0;
                }
            }
            _ if c == b'\\' => {
                out.push(c);
                out.extend(next);
                i += 1;
                started = true;
            }
            // A comment runs to the end of its line and is copied as written.
            _ if c == b'#' && !started => match s[i..].iter().position(|b| *b == b'\n') {
                Some(k) => {
                    out.extend_from_slice(&s[i..i + k]);
                    i += k;
                    continue;
                }
                None => {
                    out.extend_from_slice(&s[i..]);
                    break;
                }
            },
            _ => {
                if c == b'\'' || c == b'"' {
                    quote = c;
                }
                started = !b" \t\n;&|()<>".contains(&c);
                out.push(c);
            }
        }
        i += 1;
    }
    (quote == 0).then_some(out)
}
