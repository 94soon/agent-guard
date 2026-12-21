//! git_gate_records, git_gate_command_vars and default_word_mark: what the
//! gate reads of a command before it walks its words.

use super::words::*;
use crate::bash::words::git_command_records;
use std::collections::{BTreeMap, BTreeSet};

// SHELL_SET_VARIABLES_ERE and SHELL_STARTUP_VARIABLES_ERE of
// bin/lib/data-shell-names.sh, without their `^(` and `)$`.
pub(super) const SHELL_SET_VARIABLES: &str = "_|REPLY|MAPFILE|OPTARG|OPTIND|OPTERR|COPROC.*|BASH.*|PWD|OLDPWD|MATCH|MBEGIN|MEND|LINENO|RANDOM|SRANDOM|SECONDS|EPOCH.*|PPID|UID|EUID|GID|EGID|GROUPS|HOSTNAME|HOSTTYPE|OSTYPE|MACHTYPE|SHLVL|HISTCMD|FUNCNAME|PIPESTATUS|COLUMNS|LINES|ARGV|ARGC|STATUS|ERRNO|PATH|CDPATH|FPATH|MANPATH|MODULE_PATH|PSVAR|HOME|IFS|ZSH.*|TRY_BLOCK_.*|TTYIDLE|SIGNALS|COMP_.*|READLINE_.*|HISTFILE|PS[0-4]";
pub(super) const SHELL_STARTUP_VARIABLES: &str = "DIRSTACK|SHELL|SHELLOPTS|TERM|POSIXLY_CORRECT|CPUTYPE|FIGNORE|FUNCNEST|HISTCHARS|HISTSIZE|HOST|KEYBOARD_HACK|KEYTIMEOUT|LISTMAX|LOGNAME|MAILCHECK|MAILPATH|NULLCMD|READNULLCMD|PROMPT[2-4]?|SAVEHIST|SPROMPT|TIMEFMT|TMPPREFIX|TTY|USERNAME|VENDOR|WATCH|WORDCHARS|ENV|FCEDIT|JOBMAX|TMOUT|KSH_VERSION|LC_ALL|DW_CMD";

// Whether a name is one of an ERE list's words: a literal, `X.*`, `X[a-b]` or
// `X[a-b]?`.
fn listed(list: &str, name: &[u8]) -> bool {
    list.split('|').any(|item| {
        if let Some(prefix) = item.strip_suffix(".*") {
            name.starts_with(prefix.as_bytes())
        } else if let Some(optional) = item.strip_suffix('?') {
            let (prefix, class) = optional.split_at(optional.find('[').unwrap_or(0));
            name == prefix.as_bytes() || glob(format!("{prefix}{class}").as_bytes(), name)
        } else {
            glob(item.as_bytes(), name)
        }
    })
}

fn is_shell(name: &[u8]) -> bool {
    matches!(
        name,
        b"sh"
            | b"bash"
            | b"dash"
            | b"zsh"
            | b"ksh"
            | b"mksh"
            | b"ash"
            | b"yash"
            | b"posh"
            | b"csh"
            | b"tcsh"
            | b"fish"
    )
}

fn is_reserved_before_name(word: &[u8]) -> bool {
    matches!(
        word,
        b"do" | b"then" | b"else" | b"elif" | b"if" | b"while" | b"until" | b"!"
    )
}

fn separates(record: &[u8]) -> bool {
    matches!(record, b"0;" | b"0&&" | b"0||" | b"0|")
}

// git_gate_records; `runner` is gate_child_code.
pub(crate) fn git_gate_records(text: &[u8], runner: bool) -> Vec<Record> {
    let records = gate_code_records(text);
    if !records.iter().skip(1).any(|r| r.starts_with(b"3[")) {
        return records;
    }
    let lower = |word: &[u8]| basename(word).to_ascii_lowercase();
    // File names the line gives as words other than a command name.
    let (mut named, mut written) = (BTreeMap::new(), BTreeSet::new());
    let (mut head, mut body) = (true, 0i64);
    for record in &records {
        match record.as_slice() {
            b"3[" => body += 1,
            b"3]" => body -= 1,
            _ => {}
        }
        if separates(record) || kind(record) == b'3' {
            head = true;
            continue;
        }
        if head && kind(record) == b'0' && is_reserved_before_name(word(record)) {
            continue;
        }
        let mut t = word(record);
        if head && !is_assignment_token(t) {
            head = false;
            continue;
        }
        let digits = t.iter().take_while(|b| b.is_ascii_digit()).count();
        let operators = t[digits..]
            .iter()
            .take_while(|b| b"<>&|".contains(b))
            .count();
        if operators > 0 {
            t = &t[digits + operators..];
        }
        *named.entry(lower(t)).or_insert(0) += 1;
        if body == 0 {
            written.insert(lower(t));
        }
    }
    let mut runs = runner;
    let (mut head, mut body) = (true, 0i64);
    for (k, record) in records.iter().enumerate() {
        if runs {
            break;
        }
        if record == b"3[" {
            body += 1;
            continue;
        }
        if record == b"3]" {
            body -= 1;
            continue;
        }
        if body != 0 {
            continue;
        }
        if separates(record) || kind(record) == b'3' {
            head = true;
            continue;
        }
        let t = word(record);
        if !head || matches!(kind(record), b'0' | b'1' | b'4') && is_assignment_token(t) {
            continue;
        }
        if kind(record) == b'0' && is_reserved_before_name(t) {
            continue;
        }
        head = false;
        let b = basename(t);
        let next = records.get(k + 1).map_or(&b""[..], Vec::as_slice);
        let script = basename(word(next));
        if is_shell(b)
            && next.first() == Some(&b'0')
            && next.get(1).is_some_and(|c| !b"-;&|<>".contains(c))
            && !has_any(script, b"*?[{")
            && named.get(&script.to_ascii_lowercase()) == Some(&1)
        {
            continue;
        }
        let lowered = b.to_ascii_lowercase();
        let by_path = t.contains(&b'/');
        runs = kind(record) != b'0'
            || by_path && (named.contains_key(&lowered) || has_any(b, b"*?[{"))
            || !by_path && written.contains(&lowered)
            || is_shell(b)
            || matches!(
                b,
                b"eval"
                    | b"source"
                    | b"."
                    | b"exec"
                    | b"coproc"
                    | b"trap"
                    | b"alias"
                    | b"env"
                    | b"command"
                    | b"builtin"
                    | b"sudo"
                    | b"doas"
                    | b"su"
                    | b"nice"
                    | b"nohup"
                    | b"time"
                    | b"timeout"
                    | b"xargs"
                    | b"watch"
                    | b"script"
                    | b"parallel"
            );
    }
    let mut body = 0i64;
    let mut out = Vec::new();
    for mut record in records {
        if runs && record == b"3[" {
            record = b"3(".to_vec();
        } else if runs && record == b"3]" {
            record = b"3)".to_vec();
        } else if record == b"3[" {
            body += 1;
            continue;
        } else if record == b"3]" {
            body -= 1;
            continue;
        }
        if body == 0 {
            out.push(record);
        }
    }
    out
}

fn balanced(records: &[Record]) -> bool {
    let mut depth = 0i64;
    for record in records {
        match record.as_slice() {
            b"3(" => depth += 1,
            b"3)" => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

// git_gate_code_records: the code of each substitution runs in a subshell
// before the command whose word holds it.
fn gate_code_records(text: &[u8]) -> Vec<Record> {
    let records = lines(&git_command_records(text, true));
    if !records.iter().any(|r| kind(r) == b'7') {
        return records;
    }
    let mut out = Vec::new();
    let (mut segment, mut code): (Vec<Record>, Vec<u8>) = (Vec::new(), Vec::new());
    fn flush(out: &mut Vec<Record>, segment: &mut Vec<Record>, code: &mut Vec<u8>) {
        if !code.is_empty() {
            let sub = gate_code_records(code);
            if !sub.iter().any(|r| r == b"2") && balanced(&sub) {
                out.extend(sub);
            } else {
                out.extend([b"3(".to_vec(), b"1$".to_vec(), b"3)".to_vec()]);
            }
            code.clear();
        }
        out.append(segment);
    }
    let mut previous: &[u8] = b"";
    for (i, record) in records.iter().enumerate() {
        if kind(record) == b'7' {
            let mut piece: Vec<u8> = word(record)
                .iter()
                .map(|b| if *b == 0x1c { b'\n' } else { *b })
                .collect();
            while piece.last() == Some(&b'\n') {
                piece.pop();
            }
            code.append(&mut piece);
            code.push(b'\n');
            continue;
        }
        let ends = match record.as_slice() {
            b"0;" | b"0&&" | b"0||" | b"0|" | b"3(" | b"3)" | b"3[" | b"3]" => true,
            // Not the `&` of `2>&1` or `&>log`.
            b"3&" => {
                let next = records.get(i + 1).map_or(&b""[..], Vec::as_slice);
                let joined = [previous, b":", next].concat();
                !(crate::holds(&joined, b">:")
                    || crate::holds(&joined, b"<:")
                    || crate::holds(&joined, b":0>")
                    || crate::holds(&joined, b":0<"))
            }
            _ => false,
        };
        if ends {
            flush(&mut out, &mut segment, &mut code);
            out.push(record.clone());
        } else {
            segment.push(record.clone());
        }
        previous = record;
    }
    flush(&mut out, &mut segment, &mut code);
    out
}

fn word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn delimits(c: Option<u8>) -> bool {
    c.is_none_or(|c| b" \t\n;&|()<>".contains(&c))
}

#[derive(Default)]
struct Mentions<'a> {
    used: BTreeSet<&'a [u8]>,
    glued: BTreeSet<&'a [u8]>,
    joined: BTreeSet<&'a [u8]>,
    tainted: BTreeSet<&'a [u8]>,
    optword: BTreeSet<&'a [u8]>,
    assigned: BTreeMap<&'a [u8], u32>,
}

// Each name `cmd` mentions, and how.
fn mentions(cmd: &[u8]) -> Mentions<'_> {
    let at = |i: usize| cmd.get(i).copied();
    // The bytes around cmd[s..e], past a double quote.
    let around = |s: usize, e: usize| {
        let mut before = s.checked_sub(1).and_then(at);
        if before == Some(b'"') {
            before = s.checked_sub(2).and_then(at);
        }
        let mut after = at(e);
        if after == Some(b'"') {
            after = at(e + 1);
        }
        (before, after)
    };
    let apart = |s, e| {
        let (before, after) = around(s, e);
        delimits(before) && delimits(after)
    };
    let braced = |s, e| {
        let (before, after) = around(s, e);
        [before, after]
            .iter()
            .any(|c| matches!(c, Some(b'{' | b'}' | b'(')))
    };
    let mut m = Mentions::default();
    let mut i = 0;
    while i < cmd.len() {
        if !word_byte(cmd[i]) {
            i += 1;
            continue;
        }
        let j = i + cmd[i..].iter().take_while(|b| word_byte(**b)).count();
        let name = &cmd[i..j];
        let before = i.checked_sub(1).and_then(at);
        if !name[0].is_ascii_digit() {
            if before == Some(b'$') {
                m.used.insert(name);
                if !apart(i - 1, j) {
                    m.glued.insert(name);
                }
                if braced(i - 1, j) {
                    m.joined.insert(name);
                }
            } else if before == Some(b'{') && i >= 2 && cmd[i - 2] == b'$' {
                m.used.insert(name);
                if at(j) != Some(b'}') {
                    m.tainted.insert(name);
                } else if !apart(i - 2, j + 1) {
                    m.glued.insert(name);
                }
            } else if at(j) == Some(b'=') && before.is_none_or(|c| b" \t\n;".contains(&c)) {
                *m.assigned.entry(name).or_insert(0) += 1;
            } else if matches!(before, Some(b'-' | b'+'))
                && (i == 1 || delimits(i.checked_sub(2).and_then(at)))
                && delimits(at(j))
            {
                m.optword.insert(name);
            } else {
                m.tainted.insert(name);
            }
        }
        i = j;
    }
    m
}

// ^[A-Za-z0-9_./:,@%+-][A-Za-z0-9_./:=,@%+-]*$
fn plain_word(word: &[u8]) -> bool {
    let byte = |b: &u8| b.is_ascii_alphanumeric() || b"_./:,@%+-".contains(b);
    word.first().is_some_and(byte) && word.iter().all(|b| byte(b) || *b == b'=')
}

fn declares(name: &[u8]) -> bool {
    matches!(
        name,
        b"declare" | b"typeset" | b"local" | b"export" | b"readonly"
    )
}

/// The S, R and A lines of git_gate_command_vars.
#[derive(Default)]
pub(crate) struct CommandVars {
    pub(crate) spread: BTreeSet<Vec<u8>>,
    pub(crate) resolved: BTreeMap<Vec<u8>, Vec<u8>>,
    pub(crate) plain: BTreeMap<Vec<u8>, Vec<u8>>,
}

pub(crate) fn git_gate_command_vars(cmd: &[u8], records: &[Record], home: &[u8]) -> CommandVars {
    let m = mentions(cmd);
    let mut abort =
        crate::holds(cmd, b"IFS") || crate::holds(cmd, b"${!") || crate::holds(cmd, b"\\\n");
    let (mut blocked, mut depth, mut head, mut wrapped) = (false, 0u32, true, false);
    let (mut gitrun, mut shellrun, mut varhead) = (false, false, false);
    let mut namer: &[u8] = b"";
    let (mut nargs, mut printf_ok) = (0, false);
    let mut assignments: BTreeMap<&[u8], u32> = BTreeMap::new();
    let mut candidates: BTreeMap<&[u8], Vec<u8>> = BTreeMap::new();
    let mut heads: BTreeSet<&[u8]> = BTreeSet::new();
    let record = |k: usize| records.get(k).map_or(&b""[..], Vec::as_slice);
    let mut k = 0;
    while k < records.len() {
        let r = records[k].as_slice();
        let (r_kind, t) = (kind(r), word(r));
        let previous = k.checked_sub(1).map_or(&b""[..], |k| record(k));
        let next_k = k + 1;
        if r == b"3&" && matches!(previous.last(), Some(b'<' | b'>')) {
            k = next_k;
            continue;
        }
        // A here-document body is tokenized like the line.
        if crate::holds(t, b"<<") {
            blocked = true;
        }
        if separates(r) || r_kind == b'3' {
            if t == b"(" {
                depth += 1;
            } else if t == b")" && depth > 0 {
                depth -= 1;
            } else if r_kind == b'3' {
                blocked = true;
            }
            head = true;
            wrapped = false;
            namer = b"";
            varhead = false;
            k = next_k;
            continue;
        }
        if matches!(r_kind, b'2' | b'5' | b'6') {
            abort = true;
        }
        let lowered = basename(t).to_ascii_lowercase();
        let unseen = lowered == b"git"
            || is_shell(&lowered)
            || lowered == b"=~"
            || !varhead
                && matches!(
                    lowered.as_slice(),
                    b"eval"
                        | b"source"
                        | b"."
                        | b"trap"
                        | b"enable"
                        | b"alias"
                        | b"setopt"
                        | b"unsetopt"
                        | b"emulate"
                        | b"zmodload"
                        | b"autoload"
                        | b"exec"
                        | b"read"
                        | b"mapfile"
                        | b"readarray"
                        | b"getopts"
                        | b"select"
                        | b"coproc"
                );
        if r_kind == b'0' && unseen {
            if lowered == b"git" {
                gitrun = true;
            } else if is_shell(&lowered) {
                shellrun = true;
            } else {
                abort = true;
            }
        }
        if !namer.is_empty() {
            if r_kind != b'0' {
                if !(declares(namer) && is_assignment_token(t)
                    || namer == b"printf" && nargs > 0 && printf_ok)
                {
                    abort = true;
                }
            } else {
                if declares(namer)
                    && t.first() == Some(&b'-')
                    && t[1..]
                        .iter()
                        .take_while(|b| b.is_ascii_alphabetic())
                        .any(|b| *b == b'n')
                {
                    abort = true;
                }
                if namer == b"printf" && nargs == 0 {
                    printf_ok = !t.starts_with(b"-");
                }
            }
            nargs += 1;
        } else if r_kind == b'0'
            && !varhead
            && (declares(basename(t))
                || matches!(
                    basename(t),
                    b"read"
                        | b"unset"
                        | b"mapfile"
                        | b"readarray"
                        | b"getopts"
                        | b"let"
                        | b"printf"
                        | b"wait"
                        | b"compgen"
                ))
        {
            namer = basename(t);
            nargs = 0;
            printf_ok = false;
        }
        if head && is_assignment_token(t) {
            let equals = t.iter().position(|b| *b == b'=').unwrap_or(0);
            let (name, value) = (&t[..equals], &t[equals + 1..]);
            *assignments.entry(name).or_insert(0) += 1;
            let before = records[..k].iter().rposition(|r| r != b"0;");
            let from_home = || {
                let rest = value
                    .strip_prefix(b"$HOME")
                    .or_else(|| value.strip_prefix(b"${HOME}"));
                rest.is_some_and(|rest| {
                    rest.is_empty()
                        || rest[0] == b'/'
                            && rest[1..]
                                .iter()
                                .all(|b| b.is_ascii_alphanumeric() || b"_./:,@%+-".contains(b))
                })
            };
            if (r_kind == b'0' || r_kind == b'1' && from_home())
                && !blocked
                && depth == 0
                && (k == 0 || previous == b"0;")
                && before.is_none_or(|m| !matches!(record(m), b"0&&" | b"0||" | b"0|"))
                && (k + 1 == records.len() || record(k + 1) == b"0;")
            {
                candidates.insert(name, value.to_vec());
            }
            k = next_k;
            continue;
        }
        if head
            && r_kind == b'0'
            && matches!(
                t,
                b"if"
                    | b"then"
                    | b"else"
                    | b"elif"
                    | b"fi"
                    | b"do"
                    | b"done"
                    | b"while"
                    | b"until"
                    | b"for"
                    | b"case"
                    | b"esac"
                    | b"select"
                    | b"function"
                    | b"coproc"
                    | b"!"
                    | b"in"
            )
        {
            blocked = true;
            k = next_k;
            continue;
        }
        if wrapped && r_kind == b'0' && t.starts_with(b"-") {
            k = next_k;
            continue;
        }
        let mut consumed = next_k;
        if head || wrapped {
            wrapped = head && r_kind == b'0' && matches!(basename(t), b"command" | b"builtin");
            varhead = true;
            let named = |w: &[u8]| {
                !w.is_empty() && !w[0].is_ascii_digit() && w.iter().all(|b| word_byte(*b))
            };
            if r_kind == b'1' && t == b"$" && record(k + 1) == b"3{" && record(k + 3) == b"3}" {
                heads.insert(word(records.get(k + 2).map_or(&b""[..], Vec::as_slice)));
                consumed = k + 4;
            } else if t.first() == Some(&b'$') && named(&t[1..]) {
                heads.insert(&t[1..]);
            } else if r_kind == b'4'
                && t.starts_with(b"${")
                && t.ends_with(b"}")
                && named(&t[2..t.len() - 1])
            {
                heads.insert(&t[2..t.len() - 1]);
            } else {
                varhead = false;
                if r_kind != b'0' {
                    abort = true;
                }
            }
            head = false;
        }
        k = consumed;
    }

    // NAME=~/x and NAME=$HOME/x start with HOME, unless the line may set it.
    let home_bytes = home.first() == Some(&b'/')
        && home[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_./@%+-".contains(b));
    if home_bytes
        && !m.assigned.contains_key(&b"HOME"[..])
        && !m.tainted.contains(&b"HOME"[..])
        && !abort
    {
        for value in candidates.values_mut() {
            let from_home = [&b"~"[..], b"$HOME", b"${HOME}"].iter().any(|prefix| {
                value
                    .strip_prefix(*prefix)
                    .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
            });
            if from_home {
                let slash = value.iter().position(|b| *b == b'/').unwrap_or(value.len());
                *value = [home, &value[slash..]].concat();
            }
        }
    }
    let mut vars = CommandVars::default();
    let mut resolved = BTreeSet::new();
    let mut plain = Vec::new();
    for (&name, value) in &candidates {
        if assignments.get(name) != Some(&1)
            || m.assigned.get(name) != Some(&1)
            || m.tainted.contains(name)
            || listed(SHELL_SET_VARIABLES, &name.to_ascii_uppercase())
        {
            continue;
        }
        // awk's split on /[ \t]+/: a leading blank gives an empty first word.
        let mut words: Vec<&[u8]> = Vec::new();
        if !value.is_empty() {
            let mut rest = value.as_slice();
            loop {
                let end = rest.iter().position(|b| matches!(b, b' ' | b'\t'));
                let Some(end) = end else {
                    words.push(rest);
                    break;
                };
                words.push(&rest[..end]);
                rest = &rest[end..];
                let blanks = rest
                    .iter()
                    .take_while(|b| matches!(b, b' ' | b'\t'))
                    .count();
                rest = &rest[blanks..];
            }
        }
        let one_plain = words.len() == 1
            && !m.joined.contains(name)
            && words[0].first() != Some(&b'=')
            && plain_word(words[0]);
        if one_plain {
            plain.push((name, value));
        }
        if m.glued.contains(name) || m.optword.contains(name) {
            continue;
        }
        let special = words.first().is_some_and(|first| {
            let first = basename(first).to_ascii_lowercase();
            is_shell(&first)
                || matches!(
                    first.as_slice(),
                    b"git"
                        | b"eval"
                        | b"source"
                        | b"."
                        | b"trap"
                        | b"enable"
                        | b"alias"
                        | b"unalias"
                        | b"exec"
                        | b"command"
                        | b"builtin"
                        | b"noglob"
                        | b"nocorrect"
                        | b"-"
                        | b"env"
                        | b"sudo"
                        | b"nice"
                        | b"nohup"
                        | b"time"
                        | b"xargs"
                        | b"cd"
                        | b"pushd"
                        | b"popd"
                        | b"set"
                        | b"shopt"
                        | b"declare"
                        | b"typeset"
                        | b"local"
                        | b"export"
                        | b"readonly"
                        | b"read"
                        | b"unset"
                        | b"mapfile"
                        | b"readarray"
                        | b"getopts"
                        | b"let"
                        | b"printf"
                        | b"wait"
                        | b"compgen"
                )
        });
        let ok = !words.is_empty()
            && !special
            && words
                .iter()
                .all(|w| plain_word(w) && !basename(w).eq_ignore_ascii_case(b"git"));
        if ok {
            resolved.insert(name);
        }
    }
    // A command name that resolves to nothing known may be declare or read.
    abort |= heads.iter().any(|name| !resolved.contains(name));
    for name in &m.used {
        if !m.glued.contains(name) {
            vars.spread.insert(name.to_vec());
        }
    }
    if !abort {
        if !gitrun && !shellrun {
            for name in resolved {
                vars.resolved
                    .insert(name.to_vec(), candidates[name].clone());
            }
        }
        for (name, value) in plain {
            vars.plain.insert(name.to_vec(), value.clone());
        }
    }
    vars
}

pub(crate) const DEFAULT_WORD_MARK: &[u8] = b"__agent_guard_default_word__";

// The `${NAME:-default}` that starts `text`: its length, name and default.
fn default_expansion(text: &[u8]) -> Option<(usize, &[u8], &[u8])> {
    let inner = text.strip_prefix(b"${")?;
    let name = inner
        .iter()
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || **b == b'_')
        .count();
    if name == 0 || inner[0].is_ascii_digit() || !inner[name..].starts_with(b":-") {
        return None;
    }
    let value = &inner[name + 2..];
    let close = value.iter().position(|b| *b == b'}')?;
    let default = &value[..close];
    // ((/\.?SEG)*/SEG|SEG) where SEG is [A-Za-z0-9_][A-Za-z0-9_.+-]*
    let segment = |s: &[u8]| {
        s.first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            && s.iter()
                .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(b))
    };
    let valid = match default.strip_prefix(b"/") {
        None => segment(default),
        Some(path) => {
            let parts: Vec<_> = path.split(|b| *b == b'/').collect();
            parts.split_last().is_some_and(|(last, directories)| {
                segment(last)
                    && directories
                        .iter()
                        .all(|d| segment(d.strip_prefix(b".").unwrap_or(d)))
            })
        }
    };
    valid.then_some((name + close + 5, &inner[..name], default))
}

// default_word_mark: `text` with each default-value word that runs its name
// marked, or None. `env` reads this hook's environment.
pub(crate) fn default_word_mark(text: &[u8], env: &dyn Fn(&[u8]) -> Vec<u8>) -> Option<Vec<u8>> {
    if crate::holds(text, DEFAULT_WORD_MARK) {
        return None;
    }
    let (mut out, mut rest): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
    let mut variables = BTreeSet::new();
    let (mut from, mut at) = (0, 0);
    while at < text.len() {
        let Some((mut length, name_var, default)) = default_expansion(&text[at..]) else {
            at += 1;
            continue;
        };
        let name = basename(default);
        let mut start = at;
        let quoted = at > from && text[at - 1] == b'"' && text.get(at + length) == Some(&b'"');
        if quoted {
            start -= 1;
            length += 2;
        }
        let before = if start > from {
            text[start - 1]
        } else {
            out.last().copied().unwrap_or(b' ')
        };
        let after = text.get(start + length).copied();
        let value = env(name_var);
        let path = value.first() == Some(&b'/')
            && value.ends_with(&[b"/", name].concat())
            && if quoted {
                !has_any(&value, b"'\n")
            } else {
                value
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"_./@%+,:=-".contains(b))
            };
        let bare = !path && (!value.is_empty() || default == name);
        let reserved = matches!(
            name,
            b"if"
                | b"then"
                | b"else"
                | b"elif"
                | b"fi"
                | b"case"
                | b"esac"
                | b"for"
                | b"select"
                | b"while"
                | b"until"
                | b"do"
                | b"done"
                | b"in"
                | b"function"
                | b"time"
                | b"coproc"
                | b"foreach"
                | b"end"
                | b"repeat"
                | b"nocorrect"
        );
        let marks = b" \t\n;&|".contains(&before)
            && after.is_none_or(|b| b" \t\n".contains(&b))
            && !listed(SHELL_SET_VARIABLES, name_var)
            && !listed(SHELL_STARTUP_VARIABLES, name_var)
            && !(bare && reserved)
            && (value.is_empty() || value == name || path);
        out.extend_from_slice(&text[from..start]);
        rest.extend_from_slice(&text[from..start]);
        if marks {
            out.extend_from_slice(DEFAULT_WORD_MARK);
            if path {
                out.push(b'\'');
                out.extend_from_slice(&value);
                out.push(b'\'');
            } else {
                out.extend_from_slice(if value.is_empty() { default } else { name });
            }
            rest.push(b' ');
            variables.insert(name_var);
        } else {
            out.extend_from_slice(&text[start..start + length]);
            rest.extend_from_slice(&text[start..start + length]);
        }
        from = start + length;
        at = from;
    }
    if variables.is_empty() {
        return None;
    }
    rest.extend_from_slice(&text[from..]);
    if variables.iter().any(|name| crate::holds(&rest, name)) {
        return None;
    }
    out.extend_from_slice(&text[from..]);
    Some(out)
}
