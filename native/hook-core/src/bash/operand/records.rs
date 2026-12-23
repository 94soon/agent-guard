//! AWK_READ_OPERAND_RECORDS. An inherited table goes straight to its nested
//! command instead of being serialized in awk's hash-table order.

use super::super::words::name_len;
use crate::{Step, INPUT_LIMIT};
use std::collections::{HashMap, HashSet};

const UNKNOWN: u8 = 2;
const LOOP: u8 = 5;
type Bytes = Vec<u8>;

#[derive(Clone)]
struct Loop {
    values: Vec<Bytes>,
    glob: bool,
    depth: usize,
}

#[derive(Clone, Default)]
pub(super) struct Bindings {
    vars: HashMap<Bytes, Bytes>,
    loops: HashMap<Bytes, Loop>,
    moved: bool,
    nofollow: bool,
    ifs: bool,
}

pub(super) enum Record {
    Unknown,
    Value(Bytes),
    Code(Bytes),
    Nested(Bytes, Bindings),
}

#[derive(Default)]
struct Segment {
    command: bool,
    mode: &'static str,
    prog: Bytes,
    wrapper: Bytes,
    pending: HashMap<Bytes, Bytes>,
    overrides: HashSet<Bytes>,
    immediate: HashSet<Bytes>,
    clear: bool,
    skip_word: bool,
    redirect: bool,
    skip: usize,
    file: bool,
    end_options: bool,
    pattern: bool,
    jq_data: bool,
    sed_i: bool,
    target_dir: bool,
    cp_last: Bytes,
    got_one: bool,
    eval: Bytes,
    for_name: Bytes,
    list: Vec<Bytes>,
    bad_list: bool,
    glob: bool,
}

#[derive(Default)]
pub(super) struct Reader {
    pub(super) remaining: usize,
    bindings: Bindings,
    segment: Segment,
    depth: usize,
    conditional: bool,
    case: bool,
    comment: bool,
    pub(super) records: Vec<Record>,
}

#[derive(Default)]
struct Value {
    bytes: Bytes,
    replaced: bool,
    loop_name: Bytes,
}

fn name(w: &[u8]) -> Bytes {
    let w: Bytes = w
        .iter()
        .copied()
        .filter(|c| !matches!(c, b'\'' | b'"'))
        .collect();
    let w = w.strip_prefix(b"\\").unwrap_or(&w);
    let base = w.rsplit(|&c| c == b'/').next().unwrap();
    base.split(|&c| c == b'[').next().unwrap().to_vec()
}

fn is_name(w: &[u8]) -> bool {
    !w.is_empty() && name_len(w) == w.len()
}

fn assignment(w: &[u8], array: bool) -> bool {
    let n = name_len(w);
    if n == 0 {
        return false;
    }
    let mut rest = &w[n..];
    if array && rest.starts_with(b"[") {
        let Some(end) = rest.iter().position(|&b| b == b']') else {
            return false;
        };
        rest = &rest[end + 1..];
    }
    rest.starts_with(b"=") || rest.starts_with(b"+=")
}

fn glob(w: &[u8]) -> bool {
    w.iter().any(|b| b"*?[".contains(b))
}

fn closer(w: &[u8], start: usize) -> Option<usize> {
    let tick = w[start] == b'`';
    let mut stack = Vec::new();
    let mut q = 0;
    let mut i = start + 1;
    while i < w.len() {
        let c = w[i];
        if c == b'\\' && q != b'\'' {
            i += 2;
            continue;
        }
        if tick {
            if c == b'`' {
                return Some(i);
            }
        } else if q != 0 && c == q {
            q = 0;
        } else if q == b'"' && w[i..].starts_with(b"$(") {
            stack.push(q);
            q = 0;
            i += 1;
        } else if q == 0 {
            match c {
                b'\'' | b'"' => q = c,
                b'(' => stack.push(0),
                b')' => {
                    if let Some(prev) = stack.pop() {
                        q = prev;
                    } else {
                        return Some(i);
                    }
                }
                _ => (),
            }
        }
        i += 1;
    }
    None
}

fn unquoted(w: &[u8]) -> bool {
    if w.contains(&b'@') {
        return w.contains(&b'$') || w.contains(&b'`');
    }
    let mut q = 0;
    let mut i = 0;
    while i < w.len() {
        let c = w[i];
        if c == q {
            q = 0;
        } else if q != b'\'' {
            if c == b'\\' {
                i += 1;
            } else if q == 0 && matches!(c, b'"' | b'\'') {
                q = c;
            } else if q == 0 && matches!(c, b'$' | b'`')
                || w[i..].starts_with(b"${") && name_len(&w[i + 2..]) == 0
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn redirect(w: &[u8]) -> Option<usize> {
    let first = w
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(w.len());
    if matches!(w.get(first), Some(b'<' | b'>')) || w.starts_with(b"&<") || w.starts_with(b"&>") {
        return None;
    }
    let (mut i, mut q, mut depth) = (0, 0, 0);
    while i < w.len() {
        let c = w[i];
        if c == q {
            q = 0;
        } else if c == b'\\' && q != b'\'' {
            i += 1;
        } else if q == 0 {
            match c {
                b'"' | b'\'' | b'`' => q = c,
                b'$' if matches!(w.get(i + 1), Some(b'(' | b'{')) => {
                    depth += 1;
                    i += 1;
                }
                b')' | b'}' if depth > 0 => depth -= 1,
                b'<' | b'>' if depth == 0 && i > 0 => return Some(i),
                _ => (),
            }
        }
        i += 1;
    }
    None
}

fn code_text(w: &[u8]) -> Bytes {
    let mut s = w.to_vec();
    for b in &mut s {
        if *b == 28 {
            *b = b'\n';
        }
    }
    super::captured(s)
}

impl Reader {
    pub(super) fn new(bindings: Bindings, remaining: usize) -> Self {
        Self {
            bindings,
            remaining,
            ..Self::default()
        }
    }

    fn nested(&mut self, body: &[u8], child: bool) -> Step<()> {
        if !body.iter().any(|b| matches!(b, b'$' | b'\x60')) {
            return Ok(());
        }
        let vars = self
            .bindings
            .vars
            .iter()
            .map(|(k, v)| k.len() + v.len() + 64)
            .sum::<usize>();
        let loops = self
            .bindings
            .loops
            .iter()
            .map(|(k, l)| k.len() + 64 + l.values.iter().map(|v| v.len() + 24).sum::<usize>())
            .sum::<usize>();
        charge(&mut self.remaining, body.len() + vars + loops)?;
        let mut state = self.bindings.clone();
        let keep = |n: &[u8]| {
            (self.segment.command || !self.segment.pending.contains_key(n))
                && (!child || !self.segment.overrides.contains(n))
        };
        state.vars.retain(|n, _| keep(n));
        state.loops.retain(|n, l| {
            l.depth = 0;
            keep(n)
        });
        self.records.push(Record::Nested(code_text(body), state));
        Ok(())
    }

    fn substitutions(&mut self, w: &[u8]) -> Step<()> {
        let (mut i, mut q) = (0, 0);
        while i < w.len() {
            let c = w[i];
            if c == q {
                q = 0;
            } else if q != b'\'' {
                if c == b'\\' {
                    i += 2;
                    continue;
                }
                if q == 0 && matches!(c, b'\'' | b'"') {
                    q = c;
                } else if c == b'`'
                    || (c == b'$' || q == 0 && matches!(c, b'<' | b'>'))
                        && w.get(i + 1) == Some(&b'(')
                        && !w[i..].starts_with(b"$((")
                {
                    let open = i + usize::from(c != b'`');
                    let Some(end) = closer(w, open) else {
                        self.records.push(Record::Unknown);
                        return Ok(());
                    };
                    self.nested(&w[open + 1..end], false)?;
                    i = end;
                }
            }
            i += 1;
        }
        Ok(())
    }

    fn known(&self, n: &[u8]) -> Option<&Bytes> {
        if !self.segment.command {
            if let Some(v) = self.segment.pending.get(n) {
                return (v != &[UNKNOWN]).then_some(v);
            }
        }
        self.bindings.vars.get(n)
    }

    fn parameter(&self, n: &[u8], dq: bool, assigning: bool, v: &mut Value) {
        if n == b"PWD" && !self.bindings.moved && !self.bindings.vars.contains_key(n) {
            v.bytes.push(b'.');
        } else if let Some(l) = self.bindings.loops.get(n).filter(|_| {
            (self.segment.command || !self.segment.pending.contains_key(n))
                && (v.loop_name.is_empty() || v.loop_name == n)
        }) {
            v.loop_name = n.to_vec();
            v.bytes.push(if dq || !self.bindings.ifs && !l.glob {
                LOOP
            } else {
                UNKNOWN
            });
        } else if let Some(s) = self.known(n).filter(|_| is_name(n)) {
            if assigning
                || dq
                || !glob(s) && !s.iter().any(|b| b" \t\n".contains(b)) && !self.bindings.ifs
            {
                v.bytes.extend(s);
            } else {
                v.bytes.push(UNKNOWN);
            }
        } else {
            v.bytes.push(UNKNOWN);
            return;
        }
        v.replaced = true;
    }

    fn value(&self, w: &[u8], assigning: bool) -> Step<Value> {
        let mut v = Value::default();
        let (mut i, mut q) = (0, 0);
        while i < w.len() {
            if v.bytes.len() > INPUT_LIMIT {
                return Err("bash-operand-size");
            }
            let c = w[i];
            i += 1;
            match (q, c) {
                (b'\'', b'\'') | (b'"', b'"') => q = 0,
                (b'\'', _) => v.bytes.push(c),
                (_, b'\\') => {
                    v.bytes.extend(w.get(i));
                    i += 1;
                }
                (0, b'\'' | b'"') => q = c,
                (_, b'`') => {
                    v.bytes.push(UNKNOWN);
                    let Some(end) = closer(w, i - 1) else { break };
                    i = end + 1;
                }
                (_, b'$') => match w.get(i) {
                    Some(b'\'') if q == 0 => {
                        i += 1;
                        while i < w.len() && w[i] != b'\'' {
                            if w[i] == b'\\' {
                                v.bytes.push(UNKNOWN);
                                i += 1;
                            } else {
                                v.bytes.push(w[i]);
                            }
                            i += 1;
                        }
                        i += 1;
                    }
                    Some(b'"') => v.bytes.push(UNKNOWN),
                    Some(b'(') => {
                        let Some(end) = closer(w, i) else {
                            v.bytes.push(UNKNOWN);
                            break;
                        };
                        let body = &w[i + 1..end];
                        let start = body
                            .iter()
                            .take_while(|b| matches!(b, b' ' | b'\t'))
                            .count();
                        if !self.bindings.moved
                            && body[start..]
                                .strip_prefix(b"pwd")
                                .is_some_and(|s| s.iter().all(|b| matches!(b, b' ' | b'\t')))
                        {
                            v.bytes.push(b'.');
                            v.replaced = true;
                        } else {
                            v.bytes.push(UNKNOWN);
                        }
                        i = end + 1;
                    }
                    Some(b'{') => {
                        let Some(len) = w[i + 1..].iter().position(|&b| b == b'}') else {
                            v.bytes.push(UNKNOWN);
                            break;
                        };
                        self.parameter(&w[i + 1..i + 1 + len], q == b'"', assigning, &mut v);
                        i += len + 2;
                    }
                    Some(c) if b"0123456789@*#?$!-".contains(c) => {
                        v.bytes.push(UNKNOWN);
                        i += 1;
                    }
                    _ => {
                        let len = name_len(&w[i..]);
                        if len == 0 {
                            v.bytes.push(c);
                            continue;
                        }
                        self.parameter(&w[i..i + len], q == b'"', assigning, &mut v);
                        i += len;
                    }
                },
                _ => v.bytes.push(c),
            }
        }
        if w.contains(&LOOP) {
            for b in &mut v.bytes {
                if *b == LOOP {
                    *b = UNKNOWN;
                }
            }
        }
        Ok(v)
    }

    fn operand(&mut self, w: &[u8], force: bool) -> Step<()> {
        let v = self.value(w, false)?;
        if v.bytes.contains(&LOOP) {
            if let Some(l) = self.bindings.loops.get(&v.loop_name) {
                for word in &l.values {
                    let value = swap(&v.bytes, word)?;
                    charge(&mut self.remaining, value.len())?;
                    resolved(&mut self.records, value, true);
                }
            }
        } else {
            resolved(&mut self.records, v.bytes, force || v.replaced);
        }
        Ok(())
    }

    fn code(&mut self, w: &[u8]) -> Step<()> {
        let v = self.value(w, false)?;
        let mut text = Vec::new();
        for b in v.bytes {
            if matches!(b, UNKNOWN | LOOP) {
                text.extend(b"\"$__agent_guard_unknown\"");
            } else {
                text.push(b);
            }
        }
        if v.replaced {
            self.records.push(Record::Code(code_text(&text)));
        }
        self.nested(&text, true)
    }

    fn option(&mut self, w: &[u8], force: bool) -> Step<()> {
        let s = &mut self.segment;
        if w.starts_with(b"--") {
            let mut it = w.splitn(2, |&b| b == b'=');
            let n = it.next().unwrap();
            let value = it.next();
            s.pattern |= popt(&s.prog, n);
            if fopt(&s.prog, n) {
                if let Some(v) = value {
                    return self.operand(v, force);
                }
                s.file = true;
                return Ok(());
            }
            s.target_dir |= s.prog == b"cp" && n == b"--target-directory";
            if value.is_none() {
                match (s.prog.as_slice(), n) {
                    (b"jq", b"--args" | b"--jsonargs") => s.jq_data = true,
                    (b"jq", b"--arg" | b"--argjson") => s.skip = 2,
                    (b"jq", b"--slurpfile" | b"--rawfile") => {
                        s.skip = 1;
                        s.file = true;
                    }
                    _ if vopt(&s.prog, n) => s.skip = 1,
                    _ => (),
                }
            }
        } else {
            for (i, &c) in w.iter().enumerate().skip(1) {
                let opt = [b'-', c];
                s.pattern |= popt(&s.prog, &opt);
                if fopt(&s.prog, &opt) {
                    if i + 1 < w.len() {
                        return self.operand(&w[i + 1..], force);
                    }
                    s.file = true;
                    break;
                }
                s.target_dir |= s.prog == b"cp" && c == b't';
                if vopt(&s.prog, &opt) {
                    s.skip = usize::from(i + 1 == w.len());
                    break;
                }
            }
        }
        Ok(())
    }

    fn forget(&mut self, w: &[u8]) {
        if w.contains(&b'$') || w.contains(&b'`') {
            self.bindings.loops.clear();
            self.bindings.vars.clear();
        } else {
            let n = name(w);
            self.bindings.ifs |= n == b"IFS";
            self.bindings.loops.remove(&n);
            self.bindings.vars.remove(&n);
        }
    }

    fn assign(&mut self, w: &[u8], now: bool) -> Step<()> {
        let eq = w.iter().position(|&b| b == b'=').unwrap();
        let raw = &w[eq + 1..];
        let key = &w[..eq];
        let array = key.contains(&b'[');
        let key = key.split(|&b| b == b'[').next().unwrap();
        let n = key.strip_suffix(b"+").unwrap_or(key);
        self.bindings.ifs |= n == b"IFS";
        let mut v = self.value(raw, true)?.bytes;
        if v.iter().any(|b| (1..=7).contains(b)) || raw.starts_with(b"(") || array {
            v = vec![UNKNOWN];
        }
        if n != key && v != [UNKNOWN] {
            v = self
                .known(n)
                .map_or_else(|| vec![UNKNOWN], |old| [old.as_slice(), &v].concat());
        }
        charge(&mut self.remaining, v.len())?;
        if v.len() > INPUT_LIMIT {
            return Err("bash-operand-size");
        }
        if !now {
            self.segment.pending.insert(n.to_vec(), v);
        } else {
            self.bindings.loops.remove(n);
            if self.conditional || self.depth > 0 || self.bindings.nofollow || v == [UNKNOWN] {
                self.bindings.vars.remove(n);
            } else {
                self.bindings.vars.insert(n.to_vec(), v);
                self.segment.immediate.insert(n.to_vec());
            }
        }
        Ok(())
    }

    fn end(&mut self, bg: bool) -> Step<()> {
        if self.segment.mode == "eval" && !self.segment.eval.is_empty() {
            let eval = std::mem::take(&mut self.segment.eval);
            self.code(&eval)?;
        }
        let s = std::mem::take(&mut self.segment);
        let b = &mut self.bindings;
        if matches!(s.mode, "forin" | "forlist") {
            b.vars.remove(&s.for_name);
            b.loops.remove(&s.for_name);
            if !s.bad_list && !s.list.is_empty() && !b.nofollow && is_name(&s.for_name) {
                b.loops.insert(
                    s.for_name,
                    Loop {
                        values: s.list,
                        glob: s.glob,
                        depth: self.depth,
                    },
                );
            }
        }
        for (key, value) in s.pending {
            b.loops.remove(&key);
            if s.command
                || self.conditional
                || bg
                || self.depth != 0
                || b.nofollow
                || value == [UNKNOWN]
            {
                b.vars.remove(&key);
            } else {
                b.vars.insert(key, value);
            }
        }
        if bg {
            for key in s.immediate {
                b.vars.remove(&key);
            }
        }
        if s.target_dir && !s.cp_last.is_empty() {
            self.operand(&s.cp_last, false)?;
        }
        if s.clear {
            self.bindings.vars.clear();
            self.bindings.loops.clear();
        }
        Ok(())
    }

    fn command(&mut self, mut w: &[u8]) -> Step<()> {
        let s = &mut self.segment;
        match w {
            b"if" | b"then" | b"else" | b"elif" | b"do" | b"while" | b"until" | b"!" | b"time" => {
                self.conditional = true;
                self.depth += usize::from(matches!(w, b"if" | b"while" | b"until"));
                return Ok(());
            }
            b"fi" | b"done" | b"esac" | b"}" | b")" => {
                self.depth = self.depth.saturating_sub(1);
                if w == b"esac" {
                    self.case = false;
                }
                self.bindings.loops.retain(|_, l| l.depth <= self.depth);
                return Ok(());
            }
            b"{" | b"(" => {
                self.depth += 1;
                return Ok(());
            }
            b"[[" => {
                s.mode = "cmp";
                s.command = true;
                return Ok(());
            }
            _ if w.starts_with(b"((") => {
                if !w.ends_with(b"))") {
                    s.mode = "arith";
                }
                s.command = true;
                return Ok(());
            }
            b"for" | b"select" | b"case" => {
                self.depth += 1;
                s.command = true;
                s.mode = match w {
                    b"for" => "for",
                    b"case" => "case",
                    _ => "select",
                };
                return Ok(());
            }
            _ if self.case && w.ends_with(b")") => return Ok(()),
            _ => (),
        }
        if w.starts_with(b"(") && !w.starts_with(b"((") {
            self.depth += 1;
            w = &w[1..];
        }
        if s.wrapper.is_empty() && assignment(w, true) {
            return self.assign(w, false);
        }
        if w.starts_with(b"-") && wvopt(&s.wrapper, w) {
            s.skip_word = true;
            return Ok(());
        }
        if s.wrapper == b"env" {
            if matches!(w, b"-S" | b"--split-string") {
                s.command = true;
                s.mode = "evalnext";
                return Ok(());
            }
            if let Some(eq) = w.iter().position(|&c| c == b'=') {
                if is_name(&w[..eq]) {
                    s.overrides.insert(w[..eq].to_vec());
                }
                return Ok(());
            }
        }
        if !s.wrapper.is_empty() && w.starts_with(b"-") {
            return Ok(());
        }
        if s.wrapper == b"timeout" {
            s.wrapper = b"timeout1".to_vec();
            return Ok(());
        }
        let n = name(w);
        if matches!(
            n.as_slice(),
            b"command"
                | b"builtin"
                | b"exec"
                | b"nohup"
                | b"sudo"
                | b"doas"
                | b"nice"
                | b"env"
                | b"stdbuf"
                | b"timeout"
        ) {
            s.wrapper = n;
            return Ok(());
        }
        s.command = true;
        s.overrides.extend(s.pending.keys().cloned());
        if w.contains(&b'$') || w.contains(&b'`') {
            return Ok(());
        }
        s.clear = matches!(n.as_slice(), b"eval" | b"source" | b".");
        self.bindings.moved |=
            matches!(n.as_slice(), b"cd" | b"pushd" | b"popd" | b"source" | b".");
        s.mode = match n.as_slice() {
            b"export" | b"readonly" => "export",
            b"local" | b"declare" | b"typeset" => "decl",
            b"unset" | b"read" | b"mapfile" | b"readarray" | b"getopts" => "forget",
            b"eval" => "eval",
            b"sh" | b"bash" | b"zsh" | b"dash" | b"ksh" | b"ash" | b"mksh" | b"posh" => "shell",
            b"printf" => "printf",
            _ => "",
        };
        if "cat tac nl head tail less more bat batcat sed awk gawk mawk nawk grep egrep fgrep rg base64 base32 xxd od hexdump strings cut sort uniq paste fold column diff cmp comm jq cp source .".split_ascii_whitespace().any(|p|p.as_bytes()==n) {
            s.prog = n;
        }
        Ok(())
    }

    pub(super) fn word(&mut self, w: &[u8]) -> Step<()> {
        if let Some(i) = redirect(w) {
            self.part(&w[..i])?;
            self.part(&w[i..])
        } else {
            self.part(w)
        }
    }

    fn part(&mut self, w: &[u8]) -> Step<()> {
        if self.comment && !matches!(w, b"" | b"\x1c") {
            return Ok(());
        }
        self.comment = w.starts_with(b"#");
        if self.comment {
            return Ok(());
        }
        if matches!(w, b"" | b"\x1c" | b";" | b"|" | b"||" | b"&&" | b"&") {
            self.end(matches!(w, b"|" | b"&"))?;
            self.conditional = matches!(w, b"|" | b"||" | b"&&" | b"&");
            return Ok(());
        }
        self.substitutions(w)?;
        for (i, p) in w.windows(2).enumerate() {
            if p != b"${" {
                continue;
            }
            let rest = &w[i + 2..];
            let n = name_len(rest);
            if n > 0 && (rest[n..].starts_with(b"=") || rest[n..].starts_with(b":=")) {
                self.bindings.vars.remove(&rest[..n]);
                self.bindings.loops.remove(&rest[..n]);
            }
        }
        let s = &mut self.segment;
        if w[name_len(w)..].starts_with(b"()") || !s.command && matches!(w, b"function" | b"trap") {
            self.bindings.nofollow = true;
            self.bindings.vars.clear();
            self.bindings.loops.clear();
        }
        if matches!(s.mode, "cmp" | "arith") {
            if s.mode == "cmp" && w == b"]]" || s.mode == "arith" && w.ends_with(b"))") {
                s.mode = "skip";
            }
            return Ok(());
        }
        if std::mem::take(&mut s.skip_word) {
            return Ok(());
        }
        let process = w.starts_with(b"<(") || w.starts_with(b">(");
        if std::mem::take(&mut s.redirect) {
            if !process {
                return self.operand(w, false);
            }
            return Ok(());
        }
        let digits = w.iter().take_while(|c| c.is_ascii_digit()).count();
        let rest = &w[digits..];
        if matches!(rest, b"<<" | b"<<-" | b"<<<" | b">" | b">>" | b">|" | b">&")
            || matches!(w, b"&>" | b"&>>" | b"&>|" | b"&>&")
        {
            s.skip_word = true;
        } else if matches!(rest, b"<" | b"<>") {
            s.redirect = true;
        } else if rest.starts_with(b"<<")
            || rest.starts_with(b"<&")
            || rest.starts_with(b">")
            || w.starts_with(b"&>")
            || process
        {
        } else if rest.starts_with(b"<") && !rest.starts_with(b"<(") {
            return self.operand(rest.strip_prefix(b"<>").unwrap_or(&rest[1..]), false);
        } else if !s.command {
            return self.command(w);
        } else {
            return self.argument(w);
        }
        Ok(())
    }

    fn argument(&mut self, w: &[u8]) -> Step<()> {
        let s = &mut self.segment;
        match s.mode {
            "evalnext" => {
                s.mode = "skip";
                return self.code(w);
            }
            "eval" => {
                if !s.eval.is_empty() {
                    s.eval.push(b' ');
                }
                s.eval.extend(w);
            }
            "shell" => {
                let v = self.value(w, false)?;
                let opt = if v.replaced || v.bytes.contains(&UNKNOWN) || v.bytes.contains(&LOOP) {
                    w
                } else {
                    &v.bytes
                };
                let s = &mut self.segment;
                if opt.starts_with(b"-")
                    && opt.contains(&b'c')
                    && opt[1..].iter().all(u8::is_ascii_alphabetic)
                {
                    s.mode = "evalnext";
                } else if matches!(opt.first(), Some(b'-' | b'+')) && opt != b"--" {
                    s.skip_word = matches!(opt, b"-o" | b"+o");
                } else {
                    s.mode = "skip";
                }
            }
            "select" | "printfv" => {
                s.mode = "skip";
                self.forget(w);
            }
            "for" => {
                s.for_name = name(w);
                self.bindings.ifs |= s.for_name == b"IFS";
                s.mode = "forin";
            }
            "forin" => {
                if w == b"in" {
                    s.mode = "forlist";
                } else {
                    s.mode = "skip";
                    let n = std::mem::take(&mut s.for_name);
                    self.forget(&n);
                }
            }
            "forlist" => {
                let v = self.value(w, false)?.bytes;
                let s = &mut self.segment;
                if v.iter()
                    .any(|b| matches!(b, 1..=7 | 28 | b' ' | b'\t' | b'\n'))
                    || w.iter()
                        .enumerate()
                        .any(|(i, &c)| c == b'{' && (i == 0 || w[i - 1] != b'$'))
                    || w.strip_prefix(b"~/").unwrap_or(w).contains(&b'~')
                {
                    s.bad_list = true;
                } else {
                    s.glob |= glob(w) || glob(&v);
                    charge(&mut self.remaining, v.len())?;
                    s.list.push(v);
                }
            }
            "case" => {
                if w == b"in" {
                    self.case = true;
                    s.command = false;
                    s.mode = "";
                }
            }
            "decl" | "export" => {
                if assignment(w, false) {
                    return self.assign(w, true);
                }
                if !w.starts_with(b"-") && (s.mode != "export" || !is_name(w)) {
                    if unquoted(w) {
                        self.forget(w);
                    } else {
                        let mut n: Bytes = w
                            .iter()
                            .copied()
                            .filter(|c| !matches!(c, b'"' | b'\'' | b'\\'))
                            .collect();
                        if let Some(i) = n.iter().position(|&c| c == b'=') {
                            n.truncate(i);
                            if n.last() == Some(&b'+') {
                                n.pop();
                            }
                        }
                        self.forget(&n);
                    }
                }
            }
            "forget" if !w.starts_with(b"-") => self.forget(w),
            "printf" if w == b"-v" => s.mode = "printfv",
            "" if !s.prog.is_empty() => return self.file_argument(w),
            _ => (),
        }
        Ok(())
    }

    fn file_argument(&mut self, w: &[u8]) -> Step<()> {
        let s = &mut self.segment;
        if s.skip > 0 {
            s.skip -= 1;
            return Ok(());
        }
        if std::mem::take(&mut s.file) {
            return self.operand(w, false);
        }
        let v = self.value(w, false)?;
        let s = &mut self.segment;
        if !(s.end_options || s.got_one && matches!(s.prog.as_slice(), b"source" | b"."))
            && v.bytes.starts_with(&[LOOP])
        {
            if let Some(l) = self.bindings.loops.get(&v.loop_name) {
                for word in &l.values {
                    let opt = swap(&v.bytes, word)?;
                    if opt.starts_with(b"-") && opt.len() > 1 {
                        self.operand(w, false)?;
                        self.records.push(Record::Unknown);
                        return Ok(());
                    }
                }
            }
        }
        let literal = v.bytes.contains(&LOOP)
            || v.bytes.contains(&UNKNOWN)
                && !(v.bytes.starts_with(b"-") && v.bytes.get(1).is_some_and(|c| *c != UNKNOWN));
        let opt = if literal { w } else { &v.bytes };
        if !s.end_options {
            if opt == b"--" {
                s.end_options = true;
                return Ok(());
            }
            if s.prog == b"sed" && opt == b"-i" {
                s.sed_i = true;
                return Ok(());
            }
        }
        if std::mem::take(&mut s.sed_i)
            && (opt.is_empty()
                || opt.starts_with(b".")
                    && opt
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.~-".contains(c)))
        {
            return Ok(());
        }
        if !s.end_options && opt.len() > 1 && opt[0] == b'-' {
            return self.option(opt, !literal && v.replaced);
        }
        if !s.pattern
            && matches!(
                s.prog.as_slice(),
                b"grep"
                    | b"egrep"
                    | b"fgrep"
                    | b"rg"
                    | b"sed"
                    | b"awk"
                    | b"gawk"
                    | b"mawk"
                    | b"nawk"
                    | b"jq"
            )
        {
            s.pattern = true;
            return Ok(());
        }
        if s.jq_data || s.prog.ends_with(b"awk") && super::words::is_assignment(w) {
            return Ok(());
        }
        if s.prog == b"cp" && !s.target_dir {
            let prev = std::mem::replace(&mut s.cp_last, w.to_vec());
            if !prev.is_empty() {
                self.operand(&prev, false)?;
            }
            return Ok(());
        }
        if matches!(s.prog.as_slice(), b"uniq" | b"xxd" | b"source" | b".")
            && std::mem::replace(&mut s.got_one, true)
        {
            return Ok(());
        }
        self.operand(w, false)
    }
}

// Substitution can multiply the input at each nesting level. A resource
// failure must leave the scan undecided, never turn it into a clean read.
fn charge(remaining: &mut usize, bytes: usize) -> Step<()> {
    *remaining = remaining
        .checked_sub(bytes + 1)
        .ok_or("bash-operand-size")?;
    Ok(())
}

fn swap(v: &[u8], replacement: &[u8]) -> Step<Bytes> {
    let mut out = Vec::new();
    for &b in v {
        if b == LOOP {
            out.extend(replacement);
        } else {
            out.push(b);
        }
        if out.len() > INPUT_LIMIT {
            return Err("bash-operand-size");
        }
    }
    Ok(out)
}

fn resolved(records: &mut Vec<Record>, mut v: Bytes, force: bool) {
    if let Some(i) = v.iter().rposition(|&b| b == UNKNOWN) {
        if v.get(i + 1) == Some(&b'/') {
            records.push(Record::Value(v.split_off(i + 1)));
        } else {
            records.push(Record::Unknown);
        }
    } else if force {
        records.push(Record::Value(v));
    }
}

fn wvopt(prog: &[u8], option: &[u8]) -> bool {
    let options = match prog {
        b"nice" => "-n",
        b"timeout" => "-s -k --signal --kill-after",
        b"sudo" | b"doas" => "-u -g -C -D -h -p -r -t -U -T",
        b"env" => "-u -C --unset --chdir",
        b"stdbuf" => "-i -o -e",
        b"exec" => "-a",
        _ => return false,
    };
    options
        .split_ascii_whitespace()
        .any(|o| o.as_bytes() == option)
}

fn vopt(prog: &[u8], option: &[u8]) -> bool {
    let options = match prog {
        b"head" | b"tail" => "-n -c --lines --bytes",
        b"grep" | b"egrep" | b"fgrep" => "-e -m -A -B -C -D -d --regexp --max-count --context --after-context --before-context --label --include --exclude --exclude-dir --binary-files --directories --devices",
        b"rg" => "-e -m -A -B -C -g -t -T -M -j -E --regexp --max-count --glob --iglob --type --type-not --context --after-context --before-context --max-columns --threads --sort --sortr --encoding -r --replace --pre --pre-glob -d --max-depth --color --colors --context-separator --field-context-separator --field-match-separator --path-separator --dfa-size-limit --regex-size-limit --max-filesize --engine --type-add --type-clear --hostname-bin --hyperlink-format --generate",
        b"sed" => "-e --expression -l",
        b"awk" | b"gawk" | b"mawk" | b"nawk" => "-F -v --field-separator --assign",
        b"cut" => "-d -f -c -b --delimiter --fields --characters --bytes",
        b"sort" => "-k -t -o -S -T --key --field-separator --output --buffer-size --temporary-directory --parallel --batch-size --compress-program --random-source",
        b"uniq" => "-f -s -w",
        b"nl" => "-s -w -b -v -i -n",
        b"fold" => "-w",
        b"paste" => "-d",
        b"tac" => "-s",
        b"column" => "-s -c -o -N",
        b"xxd" => "-l -s -c -g -o",
        b"od" => "-A -t -N -j -w",
        b"hexdump" => "-n -s -e",
        b"strings" => "-n -t",
        b"base64" | b"base32" => "-w -b -o --wrap --break --output",
        b"cmp" => "-i -n --ignore-initial --bytes",
        b"diff" => "-U -C -L -x -I -F --label --exclude --ignore-matching-lines --show-function-line --horizon-lines",
        b"cp" => "-t -S --target-directory --suffix",
        b"bat" | b"batcat" => "-l -H -r --language --line-range --highlight-line --style --theme",
        b"jq" => "--indent",
        _ => return false,
    };
    options
        .split_ascii_whitespace()
        .any(|o| o.as_bytes() == option)
}

fn fopt(prog: &[u8], option: &[u8]) -> bool {
    let options = match prog {
        b"grep" | b"egrep" | b"fgrep" => "-f --file --exclude-from",
        b"rg" => "-f --file --ignore-file",
        b"sed" => "-f --file",
        b"sort" => "--files0-from",
        b"diff" => "-X --exclude-from --from-file --to-file",
        b"awk" | b"gawk" | b"mawk" | b"nawk" => "-f --file",
        b"jq" => "-f --from-file",
        b"hexdump" => "-f",
        b"base64" | b"base32" => "-i --input",
        _ => return false,
    };
    options
        .split_ascii_whitespace()
        .any(|o| o.as_bytes() == option)
}

fn popt(prog: &[u8], option: &[u8]) -> bool {
    let options = match prog {
        b"grep" | b"egrep" | b"fgrep" | b"rg" => "-e -f --regexp --file",
        b"sed" => "-e -f --expression --file",
        b"awk" | b"gawk" | b"mawk" | b"nawk" => "-f --file",
        b"jq" => "-f --from-file",
        _ => return false,
    };
    options
        .split_ascii_whitespace()
        .any(|o| o.as_bytes() == option)
}
