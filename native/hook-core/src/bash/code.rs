//! The second looks of the deny-pattern step: the words a search command only
//! reads (bash_neutralize_search_words), the quoted text a shell runs
//! (bash_shell_code_texts) and the safe environment lookups
//! (bash_strip_safe_env_lookups).

use super::text::*;
use super::words::shell_command_words;

fn is_separator(v: &[u8]) -> bool {
    matches!(v, b";" | b"&&" | b"||" | b"|" | b"&" | b"\x1c")
}

// One wholly quoted word.
fn literal(v: &[u8]) -> bool {
    if v.contains(&0x1c) || v.get(1) == Some(&b'-') || v.len() < 3 {
        return false;
    }
    let body = &v[1..v.len() - 1];
    if v[0] == b'\'' {
        return v[v.len() - 1] == b'\'' && !body.contains(&b'\'');
    }
    if v[0] != b'"' || v[v.len() - 1] != b'"' {
        return false;
    }
    let mut i = 0;
    while i < body.len() {
        match body[i] {
            b'"' | b'$' | b'`' => return false,
            b'\\' if i + 1 >= body.len() => return false,
            b'\\' => i += 1,
            _ => {}
        }
        i += 1;
    }
    true
}

fn plain(v: &[u8]) -> bool {
    !v.is_empty()
        && v.iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:@%+,=-".contains(b))
        || v == b"2>&1"
        || v == b"2>/dev/null"
}

// The word before a data word.
fn before_ok(p: &[u8]) -> bool {
    if p.first() != Some(&b'-') || p == b"--" || p == b"--regexp" {
        return true;
    }
    if let Some(long) = p.strip_prefix(b"--") {
        let name = long
            .iter()
            .take_while(|b| b.is_ascii_lowercase() || **b == b'-')
            .count();
        return name > 0 && long.get(name) == Some(&b'=')
            || is_one_of(long, "extended-regexp fixed-strings perl-regexp basic-regexp ignore-case line-number files-with-matches count only-matching word-regexp recursive invert-match no-config hidden");
    }
    let letters = &p[1..];
    let letters = letters.strip_suffix(b"e").unwrap_or(letters);
    letters
        .iter()
        .all(|b| b"EFGPHhilLnoqsvwxcrRaIzZbTySNuUp0".contains(b))
}

// bash_neutralize_search_words, as `$(...)` holds it; None is its status 1.
pub(crate) fn neutralize_search_words(shell: Shell, text: &[u8]) -> Option<Vec<u8>> {
    if !has_any(text, b"'\"") || !shell.path_entries_absolute() {
        return None;
    }
    let words = captured(shell_command_words(text)?);
    let mut w: Vec<&[u8]> = lines(&words);
    let n = w.len();
    // awk's words, counted from 1.
    w.insert(0, b"");
    let at = |w: &[&[u8]], k: usize| -> Vec<u8> { w.get(k).map_or(Vec::new(), |v| v.to_vec()) };
    let rebinds = |v: &&[u8]| {
        is_one_of(
            v,
            "eval alias function trap source export hash enable command builtin exec",
        ) || has(v, "()")
            || v.starts_with(b"PATH=")
    };
    if w.iter().any(rebinds) {
        return None;
    }
    // A segment that cannot change how the shell looks up names.
    let inert_segment = |w: &[&[u8]], a: usize, b: usize| {
        if (a + 1..=b).any(|k| !plain(w[k]) && w[k] != b"''" && !literal(w[k])) {
            return false;
        }
        if w[a] == b"git" {
            return a < b && w[a + 1] == b"ls-files" && b < n && w[b + 1] == b"|";
        }
        is_one_of(w[a], "grep egrep fgrep ls cat head tail wc cut tr echo true false pwd cd jq diff comm basename dirname date sleep")
    };
    let segment_end = |w: &[&[u8]], s: usize| {
        let mut e = s;
        while e <= n && !is_separator(w[e]) {
            e += 1;
        }
        e - 1
    };
    let mut lone = true;
    let mut s = 1;
    while s <= n {
        let e = segment_end(&w, s);
        if e >= s && !inert_segment(&w, s, e) {
            lone = false;
        }
        s = e + 2;
    }
    let mut changed = false;
    let mut s = 1;
    while s <= n {
        let e = segment_end(&w, s);
        if e < s {
            s = e + 2;
            continue;
        }
        if !(is_one_of(w[s], "grep egrep fgrep rg echo")
            || w[s] == b"git" && s < e && w[s + 1] == b"grep")
        {
            if !inert_segment(&w, s, e) {
                break;
            }
            s = e + 2;
            continue;
        }
        // The output may not reach a file or another process.
        let stderr_only = |v: &[u8]| v == b"2>&1" || v == b"2>/dev/null";
        let mut ok = w[s] != b"echo" || lone;
        if (s..=e).any(|k| has_any(w[k], b"<>") && !literal(w[k]) && !stderr_only(w[k])) {
            ok = false;
        }
        let mut j = e + 1;
        while ok && j <= n && w[j] == b"|" {
            let filter = at(&w, j + 1);
            if j + 1 > n
                || !is_one_of(
                    &filter,
                    "wc head tail sort uniq tr cut nl grep egrep fgrep column cat",
                )
            {
                ok = false;
                break;
            }
            let mut f = j + 1;
            while f <= n && !is_separator(w[f]) {
                if !plain(w[f])
                    || w[f].starts_with(b"--")
                    || w[j + 1] == b"sort" && short_flag_holds(w[f], b"o")
                {
                    ok = false;
                }
                f += 1;
            }
            j = f;
        }
        if ok {
            for k in (s + 1..=e).rev() {
                if literal(w[k]) && before_ok(w[k - 1]) {
                    w[k] = b"''";
                    changed = true;
                }
            }
        }
        if !inert_segment(&w, s, e) {
            break;
        }
        s = e + 2;
    }
    if !changed {
        return None;
    }
    let (mut out, mut fresh) = (Vec::new(), true);
    for word in &w[1..] {
        if *word == b"\x1c" {
            out.push(b'\n');
            fresh = true;
            continue;
        }
        if !fresh {
            out.push(b' ');
        }
        out.extend(word.iter().map(|b| if *b == 0x1c { b'\n' } else { *b }));
        fresh = false;
    }
    Some(captured(out))
}

fn base(v: &[u8]) -> Vec<u8> {
    let bare: Vec<u8> = v
        .iter()
        .copied()
        .filter(|b| !matches!(b, b'"' | b'\'' | b'\\'))
        .collect();
    basename(&bare).to_vec()
}

fn is_shell(v: &[u8]) -> bool {
    is_one_of(&base(v), "sh bash zsh dash ksh mksh ash fish")
}

// Quote removal as the shell does it.
fn dequote(v: &[u8]) -> Vec<u8> {
    let mut r = Vec::new();
    let n = v.len();
    let mut i = 0;
    while i < n {
        let mut c = v[i];
        if c == b'$' && matches!(v.get(i + 1), Some(b'\'' | b'"')) {
            i += 1;
            c = v[i];
        }
        if c == b'\'' {
            let rest = &v[i + 1..];
            match rest.iter().position(|b| *b == b'\'') {
                Some(j) => {
                    r.extend_from_slice(&rest[..j]);
                    i += j + 2;
                }
                None => {
                    r.extend_from_slice(rest);
                    i = n;
                }
            }
            continue;
        }
        if c == b'"' {
            i += 1;
            while i < n && v[i] != b'"' {
                if v[i] == b'\\' && v.get(i + 1).is_some_and(|b| b"\"$`\\".contains(b)) {
                    i += 1;
                }
                r.push(v[i]);
                i += 1;
            }
            i += 1;
            continue;
        }
        if c == b'\\' && i + 1 < n {
            i += 1;
            c = v[i];
        }
        r.push(c);
        i += 1;
    }
    r
}

// The command text inside the first $(, <( or >( or backquote of a word.
fn inner(v: &[u8]) -> &[u8] {
    if let Some(p) = find(v, b"$(")
        .or_else(|| find(v, b"<("))
        .or_else(|| find(v, b">("))
    {
        let v = &v[p + 2..];
        return v.iter().rposition(|b| *b == b')').map_or(v, |at| &v[..at]);
    }
    let Some(p) = find(v, b"`") else {
        return b"";
    };
    let v = &v[p + 1..];
    v.iter().rposition(|b| *b == b'`').map_or(v, |at| &v[..at])
}

fn replace(text: &[u8], from: &[u8], to: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() {
        if text[i..].starts_with(from) {
            out.push(to);
            i += from.len();
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    out
}

#[derive(Default)]
struct CodeTexts {
    out: Vec<u8>,
    // awk's seg[]: an element past the segment keeps what an earlier one left.
    seg: Vec<Vec<u8>>,
    m: usize,
    ptext: Vec<u8>,
    code: bool,
    asked: bool,
}

impl CodeTexts {
    fn line(&mut self, text: &[u8]) {
        self.out.extend_from_slice(text);
        self.out.push(b'\n');
    }

    // Ask for a text to be read again as a command line.
    fn ask(&mut self, flag: bool, t: &[u8]) {
        let may_hold = || {
            [
                "sh", "eval", "source", "xargs", "<<<", "python", "perl", "ruby", "node", "php",
                "$(", "`", ". ",
            ]
            .iter()
            .any(|p| has(t, p))
        };
        if t.is_empty() || !flag && !may_hold() {
            return;
        }
        self.out.push(0x1d);
        self.out.push(if flag { b'1' } else { b'0' });
        let t = replace(t, b"\n", 0x1c);
        self.line(&t);
        self.asked = true;
    }

    // A text a shell runs.
    fn emit(&mut self, t: &[u8]) {
        let t = replace(&replace(t, b"\\n", b'\n'), b"\\t", b'\t');
        let o = replace(&replace(&t, b"\x1c", b'\n'), b"\x1d", 0x1e);
        self.line(&o);
        self.ask(false, &t);
    }

    fn flush(&mut self, separator: &[u8]) {
        let m = self.m;
        let seg = std::mem::take(&mut self.seg);
        // awk's seg[k], counted from 1.
        let at = |k: usize| seg.get(k - 1).map_or(b"".as_slice(), Vec::as_slice);
        let mut i = 1;
        while i <= m
            && (is_assignment(at(i))
                || matches!(at(i), b"(" | b"{" | b"!")
                || is_one_of(&base(at(i)), "sudo command exec time nohup nice env builtin if then do else elif while until")
                || i > 1
                    && is_one_of(&base(at(i - 1)), "sudo env nice nohup")
                    && at(i).first() == Some(&b'-'))
        {
            i += 1;
        }
        let mut only = 0;
        let all = i <= m && is_one_of(&base(at(i)), "eval ssh trap watch su");
        let mut k = 1;
        while k <= m && only == 0 {
            if is_shell(at(k)) {
                let mut j = k + 1;
                while j <= m && at(j).first() == Some(&b'-') && only == 0 {
                    let v = at(j);
                    if v.len() > 1
                        && v.ends_with(b"c")
                        && v[1..v.len() - 1].iter().all(u8::is_ascii_alphabetic)
                    {
                        only = j + 1;
                    }
                    j += 1;
                }
            }
            k += 1;
        }
        if all || only > 0 {
            for k in i + 1..=m {
                if all || k == only {
                    self.emit(&dequote(at(k)));
                }
            }
        }
        // A command that reads its standard input, or a here-string, as code.
        let mut sink = i <= m && is_one_of(&base(at(i)), "eval source . xargs");
        let mut feeds = false;
        for k in 1..=m {
            let v = at(k);
            if is_shell(v) {
                sink = true;
            }
            if let Some(n) = find(v, b"<<<") {
                if n > 0 && is_shell(&v[..n]) {
                    sink = true;
                }
            }
            if v.starts_with(b">(") {
                let code = inner(v);
                let word = |p: usize| code.get(p).is_some_and(|b| is_name_byte(*b));
                if "sh bash zsh dash ksh eval source".split(' ').any(|name| {
                    (0..code.len()).any(|p| {
                        code[p..].starts_with(name.as_bytes())
                            && (p == 0 || !word(p - 1))
                            && !word(p + name.len())
                    })
                }) {
                    feeds = true;
                }
            }
        }
        if sink && !self.ptext.is_empty() {
            let text = self.ptext.clone();
            self.emit(&text);
        }
        for k in 1..=m {
            let v = at(k);
            let mut here: &[u8] = b"";
            if v == b"<<<" {
                here = at(k + 1);
            } else if let Some(n) = find(v, b"<<<") {
                here = &v[n + 3..];
            }
            if sink && !here.is_empty() {
                self.emit(&dequote(here));
            }
            if v.starts_with(b"<(") {
                self.ask(sink, inner(v));
            } else if (has(v, "$(") || v.contains(&b'`')) && !v.starts_with(b">(") {
                self.ask(k == i || self.code, inner(v));
            }
        }
        // An interpreter code word: each quote starts a line.
        let interpreter = i <= m && {
            let name = base(at(i));
            is_one_of(&name, "perl ruby node php")
                || name
                    .strip_prefix(b"python")
                    .is_some_and(|v| v.iter().all(|b| b.is_ascii_digit() || *b == b'.'))
        };
        if interpreter {
            for k in i + 1..=m {
                let mut v = dequote(at(k));
                for b in &mut v {
                    match *b {
                        0x1c | b'"' | b'\'' | b'`' => *b = b'\n',
                        0x1d => *b = 0x1e,
                        _ => {}
                    }
                }
                self.line(&v);
            }
        }
        // What the segment writes when it is echo, printf or the like.
        let (mut words, mut joined) = (Vec::new(), Vec::new());
        for k in i + 1..=m {
            let v = dequote(at(k));
            if !joined.is_empty() {
                joined.push(b' ');
            }
            joined.extend_from_slice(&v);
            words.push(b'\n');
            words.extend_from_slice(&v);
        }
        if !joined.is_empty() && (feeds || self.code) {
            let text = [joined.as_slice(), &words].concat();
            self.emit(&text);
        }
        if separator == b"|" {
            if !self.ptext.is_empty() {
                self.ptext.push(b'\n');
            }
            self.ptext.extend_from_slice(&joined);
            self.ptext.extend_from_slice(&words);
        } else {
            self.ptext.clear();
        }
        self.m = 0;
        self.seg = seg;
    }
}

// bash_shell_code_texts: the lines it prints. None is a status other than 0.
pub(crate) fn shell_code_texts(text: &[u8], code: bool, depth: usize) -> Option<Vec<u8>> {
    let words = captured(shell_command_words(text)?);
    let mut state = CodeTexts {
        code,
        ..CodeTexts::default()
    };
    for record in lines(&words) {
        if is_separator(record) {
            state.flush(record);
            continue;
        }
        if state.m < state.seg.len() {
            state.seg[state.m] = record.to_vec();
        } else {
            state.seg.push(record.to_vec());
        }
        state.m += 1;
    }
    state.flush(b"");
    let out = captured(std::mem::take(&mut state.out));
    let mut printed = Vec::new();
    if !state.asked {
        if !out.is_empty() {
            printed = out;
            printed.push(b'\n');
        }
        return Some(printed);
    }
    for line in lines(&out) {
        match line.strip_prefix(b"\x1d") {
            Some(request) => {
                if depth >= 3 {
                    continue;
                }
                let text = captured(replace(
                    request.get(1..).unwrap_or_default(),
                    b"\x1c",
                    b'\n',
                ));
                let flag = request.first() == Some(&b'1');
                if let Some(more) = shell_code_texts(&text, flag, depth + 1) {
                    printed.extend(more);
                }
            }
            None => {
                printed.extend_from_slice(line);
                printed.push(b'\n');
            }
        }
    }
    Some(printed)
}

const SAFE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_=,:./@%+-";

// One shell word of bash_strip_safe_env_lookups.
struct Word<'a> {
    value: &'a [u8],
    bare: bool,
    next: usize,
}

struct Lookups<'a> {
    t: &'a [u8],
}

impl<'a> Lookups<'a> {
    fn byte(&self, p: usize) -> u8 {
        self.t.get(p).copied().unwrap_or(0)
    }
    fn is_term(&self, p: usize) -> bool {
        p >= self.t.len() || b" \t\n;|&)".contains(&self.t[p])
    }
    fn skip_blanks(&self, mut p: usize) -> usize {
        while matches!(self.byte(p), b' ' | b'\t') {
            p += 1;
        }
        p
    }
    fn word(&self, p: usize) -> Option<Word<'a>> {
        if self.is_term(p) {
            return None;
        }
        let c = self.t[p];
        let (value, bare, next) = if c == b'\'' || c == b'"' {
            let body = &self.t[p + 1..];
            let j = body.iter().position(|b| *b == c)?;
            let value = &body[..j];
            let barred: &[u8] = if c == b'\'' { b"\n" } else { b"$`\\!\n" };
            if has_any(value, barred) {
                return None;
            }
            (value, false, p + j + 2)
        } else {
            let mut j = p;
            while !self.is_term(j) {
                if !SAFE.contains(&self.t[j]) {
                    return None;
                }
                j += 1;
            }
            (&self.t[p..j], true, j)
        };
        self.is_term(next).then_some(Word { value, bare, next })
    }
    fn end_ok(&self, p: usize) -> bool {
        let p = self.skip_blanks(p);
        p >= self.t.len()
            || matches!(self.t[p], b'\n' | b';' | b')')
            || matches!(self.t[p], c @ (b'&' | b'|') if self.byte(p + 1) == c)
    }
    // env | grep PAT... [| filter]...: where it ends.
    fn env_segment(&self, p: usize) -> Option<usize> {
        let mut p = self.skip_blanks(p);
        let mut greps = false;
        loop {
            if self.byte(p) != b'|' || matches!(self.byte(p + 1), b'|' | b'&') {
                return None;
            }
            p = self.skip_blanks(p + 1);
            let name = self.word(p).filter(|w| w.bare)?;
            p = name.next;
            let mut args = Vec::new();
            loop {
                let q = self.skip_blanks(p);
                if let Some(word) = self.word(q) {
                    p = word.next;
                    args.push(word);
                    continue;
                }
                if !self.is_term(q) {
                    return None;
                }
                p = q;
                break;
            }
            if !stage_ok(name.value, &args, !greps) {
                return None;
            }
            if matches!(name.value, b"grep" | b"egrep") {
                greps = true;
            }
            p = self.skip_blanks(p);
            if self.byte(p) == b'|' && self.byte(p + 1) != b'|' {
                continue;
            }
            break;
        }
        (greps && self.end_ok(p)).then_some(p)
    }
    fn printenv_segment(&self, mut p: usize) -> Option<usize> {
        let mut names = 0;
        loop {
            let q = self.skip_blanks(p);
            if self.t[q.min(self.t.len())..].starts_with(b"2>") {
                if !self.t[q..].starts_with(b"2>/dev/null") || !self.is_term(q + 11) {
                    return None;
                }
                p = q + 11;
                break;
            }
            let Some(word) = self.word(q) else {
                if !self.is_term(q) {
                    return None;
                }
                p = q;
                break;
            };
            if !word.bare || word.value != b"CLAUDE_JOB_DIR" {
                return None;
            }
            names += 1;
            p = word.next;
        }
        (names > 0 && self.end_ok(p)).then_some(p)
    }
}

// /^-LETTERS+$/
fn flags(v: &[u8], letters: &[u8]) -> bool {
    v.len() > 1 && v[0] == b'-' && v[1..].iter().all(|b| letters.contains(b))
}

fn digits(v: &[u8]) -> bool {
    !v.is_empty() && v.iter().all(u8::is_ascii_digit)
}

// One stage of the pipeline `env` feeds; `first` until a grep.
fn stage_ok(name: &[u8], args: &[Word], first: bool) -> bool {
    let unquoted = || args.iter().all(|a| a.bare);
    match name {
        b"grep" | b"egrep" => {
            let mut patterns = Vec::new();
            for a in args {
                if patterns.is_empty() && a.bare && a.value.first() == Some(&b'-') {
                    if !flags(a.value, b"iEonceqwsxF") {
                        return false;
                    }
                } else {
                    if !patterns.is_empty() || a.bare {
                        return false;
                    }
                    patterns.push(a.value);
                }
            }
            patterns == [b"^CLAUDE_JOB_DIR=".as_slice()]
        }
        _ if first => false,
        b"sed" => {
            let i = usize::from(args.first().is_some_and(|a| a.value == b"-E"));
            if args.len() != i + 1 {
                return false;
            }
            let parts: Vec<&[u8]> = args[i].value.split(|b| *b == b'/').collect();
            parts.len() == 4
                && parts[0] == b"s"
                && parts[1].ends_with(b"=.*")
                && !has_any(parts[2], b"&\\")
                && parts[3].iter().all(|b| b"gIi".contains(b))
        }
        _ if !unquoted() => false,
        b"cut" => {
            let (mut delimiters, mut fields) = (0, 0);
            for a in args {
                let v = a.value;
                let range = v.strip_prefix(b"-c").is_some_and(|r| {
                    let r = r.strip_prefix(b"1").unwrap_or(r);
                    r.strip_prefix(b"-").is_some_and(digits)
                });
                if v.len() == 3 && v.starts_with(b"-d") {
                    delimiters += 1;
                } else if v == b"-f1" || range {
                    fields += 1;
                } else if v != b"-s" {
                    return false;
                }
            }
            fields == 1 && delimiters <= 1
        }
        b"head" | b"tail" => {
            let units: &[u8] = if name == b"head" { b"nc" } else { b"n" };
            let mut i = 0;
            while i < args.len() {
                let s = args[i].value;
                let unit = s.len() > 1 && s[0] == b'-' && units.contains(&s[1]);
                if s.strip_prefix(b"-").is_some_and(digits) || unit && digits(&s[2..]) {
                    i += 1;
                    continue;
                }
                if unit && s.len() == 2 && args.get(i + 1).is_some_and(|a| digits(a.value)) {
                    i += 2;
                    continue;
                }
                return false;
            }
            true
        }
        b"sort" => args.iter().all(|a| flags(a.value, b"urfnV")),
        b"uniq" => args
            .iter()
            .all(|a| a.value.len() == 2 && flags(a.value, b"cdu")),
        b"wc" => args.iter().all(|a| flags(a.value, b"lwcm")),
        _ => false,
    }
}

// bash_strip_safe_env_lookups, as `$(...)` holds it.
pub(crate) fn strip_safe_env_lookups(t: &[u8]) -> Vec<u8> {
    if find(t, b"env").is_none() {
        return captured(t.to_vec());
    }
    let lookups = Lookups { t };
    let (mut out, mut previous, mut i) = (Vec::new(), None::<u8>, 0);
    while i < t.len() {
        let c = t[i];
        let mut end = None;
        if previous.is_none_or(|p| b";&|(`\n".contains(&p)) {
            if t[i..].starts_with(b"env") && lookups.is_term(i + 3) {
                end = lookups.env_segment(i + 3);
            } else if t[i..].starts_with(b"printenv") && lookups.is_term(i + 8) {
                end = lookups.printenv_segment(i + 8);
            }
        }
        if let Some(end) = end {
            out.push(b':');
            i = end;
            previous = Some(b':');
            continue;
        }
        out.push(c);
        if c != b' ' && c != b'\t' {
            previous = Some(c);
        }
        i += 1;
    }
    captured(out)
}
