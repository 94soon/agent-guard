//! The word readers of the git gate (bin/lib/git-gate.sh): each takes a word
//! or the git_command_records of a command. A record is its kind byte and
//! then its text.

use super::Gate;

pub(crate) type Record = Vec<u8>;

pub(crate) fn kind(record: &[u8]) -> u8 {
    record.first().copied().unwrap_or(0)
}

pub(crate) fn word(record: &[u8]) -> &[u8] {
    record.get(1..).unwrap_or_default()
}

// The records of a text, as `set -- $records` splits them: no empty field.
pub(crate) fn lines(text: &[u8]) -> Vec<Record> {
    text.split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

pub(crate) fn basename(word: &[u8]) -> &[u8] {
    word.rsplit(|b| *b == b'/').next().unwrap_or_default()
}

fn trim_digits(word: &[u8]) -> &[u8] {
    &word[word.iter().take_while(|b| b.is_ascii_digit()).count()..]
}

// ${word%%[<>]*}
pub(crate) fn before_redirect(word: &[u8]) -> &[u8] {
    let end = word.iter().position(|b| matches!(b, b'<' | b'>'));
    &word[..end.unwrap_or(word.len())]
}

pub(crate) fn has_any(word: &[u8], set: &[u8]) -> bool {
    word.iter().any(|b| set.contains(b))
}

// A shell `case` pattern of *, ?, [...] and backslash escapes. Only the last
// `*` is taken up again, so a pattern from the command costs no more than
// pattern times text.
pub(crate) fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    // The pattern behind the last `*`, and where its match may start next.
    let mut star: Option<(usize, usize)> = None;
    loop {
        if pattern.get(p) == Some(&b'*') {
            p += 1;
            star = Some((p, t));
            continue;
        }
        let Some(&c) = text.get(t) else {
            return p == pattern.len();
        };
        // How much of the pattern takes `c`.
        let used = pattern.get(p).and_then(|&first| {
            let rest = &pattern[p + 1..];
            match first {
                b'?' => Some(1),
                b'[' => match bracket(rest, c) {
                    Some((used, matched)) => matched.then_some(1 + used),
                    None => (c == b'[').then_some(1),
                },
                b'\\' if !rest.is_empty() => (rest[0] == c).then_some(2),
                _ => (first == c).then_some(1),
            }
        });
        if let Some(used) = used {
            p += used;
            t += 1;
        } else if let Some((after, from)) = star {
            p = after;
            t = from + 1;
            star = Some((after, from + 1));
        } else {
            return false;
        }
    }
}

// The bracket expression after `[`: how much of the pattern it takes and
// whether it matches `c`. None when it has no `]`.
fn bracket(pattern: &[u8], c: u8) -> Option<(usize, bool)> {
    let negated = matches!(pattern.first(), Some(b'!'));
    let mut i = usize::from(negated);
    let (mut found, mut first) = (false, true);
    loop {
        let mut low = *pattern.get(i)?;
        if low == b']' && !first {
            break;
        }
        first = false;
        if low == b'\\' {
            i += 1;
            low = *pattern.get(i)?;
        }
        i += 1;
        let mut high = low;
        if pattern.get(i) == Some(&b'-') && pattern.get(i + 1).is_some_and(|b| *b != b']') {
            high = pattern[i + 1];
            i += 2;
        }
        found |= (low..=high).contains(&c);
    }
    Some((i + 1, found != negated))
}

pub(crate) fn is_shell_command_separator(word: &[u8]) -> bool {
    matches!(word, b";" | b"&&" | b"||" | b"|")
}

// A record of an unquoted separator: kind 0 only.
pub(crate) fn is_separator_record(record: &[u8]) -> bool {
    kind(record) == b'0' && is_shell_command_separator(word(record))
}

// `0';'|0'&&'|0'||'|0'|'|3*`
pub(crate) fn ends_words(record: &[u8]) -> bool {
    kind(record) == b'3' || is_separator_record(record)
}

pub(crate) fn git_option_takes_value(word: &[u8]) -> bool {
    matches!(
        word,
        b"-c"
            | b"-C"
            | b"--git-dir"
            | b"--work-tree"
            | b"--namespace"
            | b"--config-env"
            | b"--attr-source"
            | b"--shallow-file"
    )
}

pub(crate) fn git_stops_at_option(word: &[u8]) -> bool {
    matches!(
        word,
        b"-v"
            | b"--version"
            | b"-h"
            | b"--help"
            | b"--html-path"
            | b"--man-path"
            | b"--info-path"
            | b"--exec-path"
    ) || word.starts_with(b"--list-cmds=")
}

pub(crate) fn git_runs_past_option(word: &[u8]) -> bool {
    matches!(
        word,
        b"-p"
            | b"-P"
            | b"--paginate"
            | b"--no-pager"
            | b"--bare"
            | b"--no-replace-objects"
            | b"--no-lazy-fetch"
            | b"--no-optional-locks"
            | b"--no-advice"
            | b"--literal-pathspecs"
            | b"--no-literal-pathspecs"
            | b"--glob-pathspecs"
            | b"--noglob-pathspecs"
            | b"--icase-pathspecs"
    ) || [
        "--git-dir=",
        "--work-tree=",
        "--namespace=",
        "--exec-path=",
        "--super-prefix=",
        "--attr-source=",
        "--config-env=",
    ]
    .iter()
    .any(|option| word.starts_with(option.as_bytes()))
}

pub(crate) fn is_assignment_token(word: &[u8]) -> bool {
    let Some(equals) = word.iter().position(|b| *b == b'=') else {
        return false;
    };
    let name = &word[..equals];
    name.first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

pub(crate) fn is_git_config_env_name(name: &[u8]) -> bool {
    matches!(
        name,
        b"HOME"
            | b"XDG_CONFIG_HOME"
            | b"GIT_DIR"
            | b"GIT_COMMON_DIR"
            | b"GIT_CEILING_DIRECTORIES"
            | b"GIT_DISCOVERY_ACROSS_FILESYSTEM"
    ) || name.starts_with(b"GIT_CONFIG_")
}

fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn name_length(text: &[u8]) -> usize {
    match text.first() {
        Some(b) if b.is_ascii_alphabetic() || *b == b'_' => {
            text.iter().take_while(|b| name_byte(**b)).count()
        }
        _ => 0,
    }
}

// The two substitutions of mentions_env_name's sed: the expansions that only
// read a variable.
fn without_reads(text: &[u8]) -> Vec<u8> {
    let mut plain = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let name = name_length(&text[i + 1..]);
        if text[i] == b'$' && name > 0 {
            i += 1 + name;
        } else {
            plain.push(text[i]);
            i += 1;
        }
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < plain.len() {
        if plain[i..].starts_with(b"${") {
            let mut at = i + 2 + usize::from(plain.get(i + 2) == Some(&b'#'));
            let name = name_length(&plain[at..]);
            at += name;
            if name > 0 {
                match plain.get(at) {
                    Some(b'}' | b'#' | b'%' | b'/' | b'^' | b',' | b'?' | b'+' | b'-') => {
                        i = at + 1;
                        continue;
                    }
                    Some(b':') if plain.get(at + 1).is_some_and(|b| *b != b'=') => {
                        i = at + 1 + utf8_length(plain[at + 1]);
                        continue;
                    }
                    _ => {}
                }
            }
        }
        out.push(plain[i]);
        i += 1;
    }
    out
}

fn utf8_length(lead: u8) -> usize {
    match lead {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => 1,
    }
}

// Whether `text` holds a name `matches` accepts as a whole run of name bytes.
fn mentions_env_name(text: &[u8], matches: fn(&[u8]) -> bool) -> bool {
    without_reads(text).split(|b| !name_byte(*b)).any(matches)
}

pub(crate) fn mentions_git_config_env(text: &[u8]) -> bool {
    mentions_env_name(text, is_git_config_env_name)
}

pub(crate) fn mentions_git_target_env(text: &[u8]) -> bool {
    mentions_env_name(text, |name| matches!(name, b"GIT_DIR" | b"GIT_WORK_TREE"))
}

pub(crate) fn is_git_gate_wrapper(name: &[u8]) -> bool {
    matches!(
        name,
        b"env"
            | b"command"
            | b"sudo"
            | b"nice"
            | b"nohup"
            | b"time"
            | b"xargs"
            | b"timeout"
            | b"doas"
            | b"stdbuf"
            | b"ionice"
            | b"setsid"
            | b"chronic"
            | b"flock"
            | b"taskset"
            | b"chroot"
            | b"nsenter"
            | b"caffeinate"
            | b"unbuffer"
            | b"exec"
            | b"busybox"
    )
}

// The operands git_gate_wrapper_operands counts before the command.
pub(crate) fn wrapper_operands(name: &[u8]) -> usize {
    usize::from(matches!(
        name,
        b"timeout" | b"flock" | b"taskset" | b"chroot"
    ))
}

// wrapper_option_takes_value: whether the next word is the value, the option
// that takes one (wrapper_value_option) and the value glued to this word.
pub(crate) fn wrapper_option<'a>(wrapper: &[u8], option: &'a [u8]) -> (bool, Vec<u8>, &'a [u8]) {
    let (short, long): (&str, &str) = match wrapper {
        b"env" => ("uCSa", " --unset --chdir --split-string --argv0 "),
        b"sudo" => (
            "ugChDprtURTca",
            " --user --group --close-from --host --chdir --prompt --role --type --other-user --chroot --command-timeout --login-class --auth-type ",
        ),
        b"doas" => ("aCu", " "),
        b"nice" => ("n", " --adjustment "),
        b"time" => ("fo", " --format --output "),
        b"xargs" => (
            "nLPsIdEa",
            " --max-args --max-procs --max-chars --delimiter --arg-file --process-slot-var ",
        ),
        b"timeout" => ("sk", " --signal --kill-after "),
        b"stdbuf" => ("ioe", " --input --output --error "),
        b"ionice" => ("cnpPu", " --class --classdata --pid --pgid --uid "),
        b"flock" => ("wE", " --timeout --wait --conflict-exit-code "),
        b"chroot" => ("", " --userspec --groups "),
        b"nsenter" => ("tSGWN", " --target --setuid --setgid --wdns --net-socket "),
        b"caffeinate" => ("tw", " "),
        b"exec" => ("a", " "),
        _ => ("", " "),
    };
    let listed = |name: &[u8]| crate::holds(long.as_bytes(), &[b" ", name, b" "].concat());
    if let Some(rest) = option.strip_prefix(b"--") {
        if let Some(equals) = rest.iter().position(|b| *b == b'=') {
            let name = &option[..equals + 2];
            if listed(name) {
                return (false, name.to_vec(), &option[equals + 3..]);
            }
        } else if listed(option) {
            return (true, option.to_vec(), b"");
        }
        return (false, Vec::new(), b"");
    }
    let letters = option.strip_prefix(b"-").unwrap_or(option);
    for (at, letter) in letters.iter().enumerate() {
        if short.as_bytes().contains(letter) {
            let glued = &letters[at + 1..];
            return (glued.is_empty(), vec![*letter], glued);
        }
    }
    (false, Vec::new(), b"")
}

pub(crate) fn git_gate_inert_head(name: &[u8]) -> bool {
    matches!(
        name,
        b"echo"
            | b"printf"
            | b"pwd"
            | b"ls"
            | b"cat"
            | b"head"
            | b"tail"
            | b"wc"
            | b"true"
            | b"false"
            | b":"
            | b"test"
            | b"["
            | b"[["
            | b"which"
            | b"type"
            | b"date"
            | b"whoami"
            | b"id"
            | b"uname"
            | b"grep"
            | b"rg"
            | b"sleep"
            | b"wait"
            | b"jq"
            | b"sort"
            | b"uniq"
            | b"diff"
            | b"stat"
            | b"basename"
            | b"dirname"
            | b"realpath"
            | b"readlink"
            | b"set"
            | b"export"
            | b"read"
            | b"local"
            | b"declare"
            | b"typeset"
            | b"readonly"
            | b"shift"
            | b"printenv"
    )
}

pub(crate) fn git_gate_doc_head(name: &[u8]) -> bool {
    matches!(
        name,
        b"man" | b"info" | b"tldr" | b"apropos" | b"whatis" | b"help"
    )
}

pub(crate) fn git_gate_text_head(word: &[u8]) -> bool {
    if let Some(slash) = word.iter().rposition(|b| *b == b'/') {
        if !matches!(
            &word[..slash],
            b"/bin"
                | b"/usr/bin"
                | b"/usr/local/bin"
                | b"/opt/homebrew/bin"
                | b"/sbin"
                | b"/usr/sbin"
        ) {
            return false;
        }
    }
    let name = basename(word);
    git_gate_inert_head(name) || git_gate_doc_head(name)
}

pub(crate) fn git_gate_code_runner(name: &[u8]) -> bool {
    matches!(
        name,
        b"su" | b"script" | b"watch" | b"parallel" | b"fish" | b"nu" | b"pwsh" | b"powershell"
    )
}

// git_gate_sh_runner_code: the code su, script or watch hands to a shell, when
// that is certain.
pub(crate) fn git_gate_sh_runner_code(runner: &[u8], records: &[Record]) -> Option<Vec<u8>> {
    let (flags, values, long, vlong): (&str, &str, &str, &str) = match runner {
        b"su" => (
            "lmpfP",
            "gGw",
            " --login --preserve-environment --fast --pty ",
            " --group --supp-group --whitelist-environment ",
        ),
        b"script" => (
            "aefq",
            "EIOBTmo",
            " --append --return --flush --quiet --timing ",
            " --echo --log-in --log-out --log-io --log-timing --logging-format --output-limit ",
        ),
        b"watch" => (
            "bcCegprtw",
            "nq",
            " --beep --color --no-color --differences --errexit --chgexit --precise --no-rerun --no-title --no-wrap ",
            " --interval --equexit ",
        ),
        _ => return None,
    };
    let listed =
        |list: &str, name: &[u8]| crate::holds(list.as_bytes(), &[b" ", name, b" "].concat());
    let (mut code, mut found, mut next, mut options) = (Vec::new(), false, 0u8, true);
    for record in records {
        if ends_words(record) {
            break;
        }
        if kind(record) != b'0' {
            return None;
        }
        let w = word(record);
        let su_or_script = runner != b"watch";
        let mut text: &[u8] = b"";
        if next == b'c' {
            if found {
                return None;
            }
            code = w.to_vec();
            found = true;
        } else if next == b'v' {
            text = w;
        } else if options && w == b"--" {
            options = false;
        } else if options && runner == b"su" && w == b"-" {
        } else if options && su_or_script && w == b"--command" {
            next = b'c';
            continue;
        } else if options && su_or_script && w.starts_with(b"--command=") {
            if found {
                return None;
            }
            code = w[b"--command=".len()..].to_vec();
            found = true;
        } else if options && w.starts_with(b"--") && w.contains(&b'=') {
            let equals = w.iter().position(|b| *b == b'=').unwrap_or(0);
            if !listed(long, &w[..equals]) && !listed(vlong, &w[..equals]) {
                return None;
            }
            text = &w[equals + 1..];
        } else if options && w.starts_with(b"--") {
            if listed(vlong, w) {
                next = b'v';
                continue;
            }
            if !listed(long, w) {
                return None;
            }
        } else if options && w.len() > 1 && w[0] == b'-' {
            let mut rest = &w[1..];
            while let Some((&letter, tail)) = rest.split_first() {
                rest = tail;
                if flags.as_bytes().contains(&letter) {
                    continue;
                }
                if su_or_script && letter == b'c' {
                    if found {
                        return None;
                    }
                    if rest.is_empty() {
                        next = b'c';
                    } else {
                        code = rest.to_vec();
                        found = true;
                    }
                } else if runner == b"watch" && letter == b'd'
                    || runner == b"script" && letter == b't'
                {
                    text = rest;
                } else {
                    if !values.as_bytes().contains(&letter) {
                        return None;
                    }
                    text = rest;
                    if rest.is_empty() {
                        next = b'v';
                    }
                }
                break;
            }
            if next != 0 {
                continue;
            }
        } else if runner == b"watch" {
            options = false;
            if !code.is_empty() {
                code.push(b' ');
            }
            code.extend_from_slice(w);
            found = true;
        } else {
            text = w;
        }
        next = 0;
        if text.windows(3).any(|w| w.eq_ignore_ascii_case(b"git")) {
            return None;
        }
    }
    (found && next == 0 && !code.is_empty()).then_some(code)
}

pub(crate) fn git_record_ends_command(previous: &[u8], record: &[u8], next: &[u8]) -> bool {
    if record == b"3&" {
        // `"$1:$3"` against `*'>:'*|*'<:'*|*:?'>'*|*:?'<'*`.
        let joined = [previous, b":", next].concat();
        return !(crate::holds(&joined, b">:")
            || crate::holds(&joined, b"<:")
            || joined
                .windows(3)
                .any(|w| w[0] == b':' && matches!(w[2], b'>' | b'<')));
    }
    ends_words(record)
}

// git_redirect_word: whether the record is a redirection word, and then
// whether its target is the next word (git_redir_bare).
pub(crate) fn git_redirect_word(record: &[u8]) -> Option<bool> {
    let mut op = word(record);
    if op.first() == Some(&b'{') && (crate::holds(op, b"}<") || crate::holds(op, b"}>")) {
        let close = op.iter().position(|b| *b == b'}').unwrap_or(0);
        op = &op[close + 1..];
    } else {
        op = trim_digits(op);
    }
    if kind(record) == b'3' {
        return None;
    }
    let joined = [record, b":", op].concat();
    let bare = [">", ">>", "<", "<>", ">|", "<<", "<<-", "<<<"]
        .iter()
        .any(|end| joined.ends_with(&[b":", end.as_bytes()].concat()));
    if bare {
        return Some(true);
    }
    (crate::holds(&joined, b":>") || crate::holds(&joined, b":<")).then_some(false)
}

pub(crate) fn git_redirects_ahead(records: &[Record]) -> usize {
    let mut i = 0;
    while i < records.len() {
        if records[i] == b"3&"
            && records
                .get(i + 1)
                .is_some_and(|r| matches!(r.get(1), Some(b'>' | b'<')))
        {
            i += 1;
        }
        let Some(bare) = records.get(i).and_then(|r| git_redirect_word(r)) else {
            break;
        };
        i += 1;
        if !bare {
            continue;
        }
        if records.get(i).is_some_and(|r| r == b"3&") {
            i += 1;
        }
        if i < records.len() {
            i += 1;
        }
    }
    i
}

pub(crate) fn git_config_skips_hooks(setting: &[u8]) -> bool {
    let equals = setting.iter().position(|b| *b == b'=');
    let key = &setting[..equals.unwrap_or(setting.len())];
    if key.eq_ignore_ascii_case(b"core.hookspath") {
        return true;
    }
    let Some(equals) = equals else { return false };
    let value = &setting[equals + 1..];
    key.eq_ignore_ascii_case(b"commit.gpgsign")
        && !(value == b"1"
            || ["true", "yes", "on"]
                .iter()
                .any(|on| value.eq_ignore_ascii_case(on.as_bytes())))
}

pub(crate) fn git_env_skips_hooks(assignment: &[u8]) -> bool {
    if matches!(assignment, b"HUSKY=0" | b"LEFTHOOK=0" | b"LEFTHOOK=false")
        || assignment.starts_with(b"HUSKY_SKIP_HOOKS=")
        || assignment.starts_with(b"OVERCOMMIT_DISABLE=")
    {
        return true;
    }
    if assignment.starts_with(b"GIT_CONFIG_KEY_") {
        if let Some(equals) = assignment.iter().position(|b| *b == b'=') {
            return git_config_skips_hooks(&assignment[equals + 1..]);
        }
    }
    assignment
        .strip_prefix(b"GIT_CONFIG_PARAMETERS=")
        .is_some_and(|value| {
            value
                .windows(9)
                .any(|w| w.eq_ignore_ascii_case(b"hookspath"))
        })
}

pub(crate) fn git_config_sets_hooks(records: &[Record]) -> bool {
    let (mut key, mut unset, mut i) = (false, false, 0);
    while i < records.len() {
        i += git_redirects_ahead(&records[i..]);
        let Some(record) = records.get(i) else { break };
        if ends_words(record) {
            break;
        }
        i += 1;
        if key {
            return true;
        }
        let word = before_redirect(record).get(1..).unwrap_or_default();
        if word.eq_ignore_ascii_case(b"core.hookspath") {
            key = true;
        } else if matches!(word, b"--unset" | b"--unset-all" | b"unset") {
            unset = true;
        }
    }
    key && unset
}

fn long_option_abbreviates(option: &[u8], full: &str) -> bool {
    !option.is_empty() && full.as_bytes().starts_with(option)
}

// git_commit_stage_records: the W, I and P lines for the records after
// `commit`.
pub(crate) fn git_commit_stage_records(records: &[Record]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let (mut skip_next, mut options_done) = (0u8, false);
    fn line(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
        out.push(kind);
        out.extend_from_slice(value);
        out.push(b'\n');
    }
    for (i, record) in records.iter().enumerate() {
        let mut stage_kind = kind(record);
        let mut stage_word = word(record);
        if stage_kind == b'3' {
            match stage_word {
                b"&" => {
                    if skip_next != 0
                        || records
                            .get(i + 1)
                            .is_some_and(|r| matches!(r.get(1), Some(b'>' | b'<')))
                    {
                        continue;
                    }
                    break;
                }
                b"{" | b"}" => {
                    line(&mut out, b'I', b"");
                    continue;
                }
                b"(" => {
                    line(&mut out, b'W', b"");
                    break;
                }
                _ => break,
            }
        }
        if stage_kind == b'0' && is_shell_command_separator(stage_word) {
            break;
        }
        if stage_kind == b'4' && is_shell_command_separator(stage_word) {
            stage_kind = b'0';
        }
        if skip_next == 1 {
            skip_next = 0;
            if !matches!(stage_kind, b'0' | b'4') {
                line(&mut out, b'I', b"");
            }
            continue;
        }
        if skip_next == 2 {
            skip_next = 0;
            let outside = stage_word.starts_with(b"/")
                || matches!(stage_word, b".." | b"-")
                || stage_word.starts_with(b"../");
            if !outside && stage_word.iter().any(|b| !b.is_ascii_digit()) && stage_kind == b'0' {
                line(&mut out, b'P', stage_word);
            }
            continue;
        }
        if stage_kind != b'0' {
            line(&mut out, b'I', b"");
            continue;
        }
        let prefix = before_redirect(stage_word);
        if prefix.iter().any(|b| !b.is_ascii_digit()) && prefix != stage_word {
            line(&mut out, b'P', stage_word);
            if matches!(stage_word.last(), Some(b'>' | b'<')) {
                skip_next = 2;
            }
            stage_word = prefix;
        }
        let redirect = trim_digits(stage_word);
        if matches!(redirect.first(), Some(b'>' | b'<')) {
            line(&mut out, b'P', stage_word);
            if matches!(
                redirect,
                b">" | b">>" | b"<" | b"<<" | b"<<<" | b"<>" | b">|"
            ) {
                skip_next = 2;
            }
            continue;
        }
        if glob(b"-*[*?[]*", stage_word) || glob(b"[*?[]*", stage_word) {
            line(&mut out, b'I', b"");
            continue;
        }
        if !options_done {
            if stage_word == b"--" {
                options_done = true;
                continue;
            }
            if let Some(long) = stage_word.strip_prefix(b"--") {
                let long = long.split(|b| *b == b'=').next().unwrap_or_default();
                if ["all", "interactive", "patch", "pathspec-from-file"]
                    .iter()
                    .any(|option| long_option_abbreviates(long, option))
                {
                    line(&mut out, b'W', b"");
                }
                if long_option_abbreviates(long, "interactive") {
                    line(&mut out, b'I', b"");
                }
                if !stage_word.contains(&b'=') {
                    let takes = matches!(
                        stage_word,
                        b"--file"
                            | b"--author"
                            | b"--date"
                            | b"--message"
                            | b"--reedit-message"
                            | b"--reuse-message"
                            | b"--fixup"
                            | b"--squash"
                            | b"--trailer"
                            | b"--template"
                            | b"--cleanup"
                            | b"--unified"
                            | b"--inter-hunk-context"
                    );
                    if takes || long_option_abbreviates(long, "pathspec-from-file") {
                        skip_next = 1;
                    }
                }
                continue;
            }
            if stage_word.len() > 1 && stage_word[0] == b'-' {
                let mut rest = &stage_word[1..];
                while let Some((&flag, tail)) = rest.split_first() {
                    rest = tail;
                    match flag {
                        b'a' | b'p' => line(&mut out, b'W', b""),
                        b'F' | b'm' | b'c' | b'C' | b't' | b'U' => {
                            if rest.is_empty() {
                                skip_next = 1;
                            }
                            break;
                        }
                        b'S' | b'u' => break,
                        _ => {}
                    }
                }
                continue;
            }
        }
        line(&mut out, b'P', stage_word);
    }
    out
}

pub(crate) fn git_add_is_forced(records: &[Record]) -> bool {
    let mut after_redirect = false;
    for (i, record) in records.iter().enumerate() {
        let add_word = word(record);
        match kind(record) {
            b'3' => match add_word {
                b"&" => {
                    if after_redirect
                        || records
                            .get(i + 1)
                            .is_some_and(|r| matches!(r.get(1), Some(b'>' | b'<')))
                    {
                        continue;
                    }
                    return false;
                }
                b"{" | b"}" => return true,
                _ => return false,
            },
            b'0' if is_shell_command_separator(add_word) => return false,
            b'0' => {}
            _ => return true,
        }
        after_redirect = matches!(add_word.last(), Some(b'>' | b'<'));
        let prefix = before_redirect(add_word);
        let add_word = if prefix.iter().any(|b| !b.is_ascii_digit()) {
            prefix
        } else {
            add_word
        };
        if glob(b"-*[*?[]*", add_word) || glob(b"[*?[]*", add_word) {
            return true;
        }
        if add_word == b"--" {
            return false;
        }
        if let Some(long) = add_word.strip_prefix(b"--") {
            if long_option_abbreviates(long, "force") {
                return true;
            }
        } else if add_word.first() == Some(&b'-') && add_word[1..].contains(&b'f') {
            return true;
        }
    }
    false
}

// shell_cd_target: the one literal directory `cd` or `pushd` changes to.
pub(crate) fn shell_cd_target(
    records: &[Record],
    home: &[u8],
    home_known: bool,
    cdpath: bool,
) -> Option<Vec<u8>> {
    let mut target: &[u8] = b"";
    let (mut operands, mut dashdash, mut skip, mut dup) = (0, false, false, false);
    for record in records {
        if skip {
            if record == b"3&" {
                dup = true;
                continue;
            }
            skip = false;
            if dup && (record == b"01" || record == b"02")
                || !dup && record.as_slice() == b"0/dev/null"
            {
                continue;
            }
            return None;
        }
        let (cd_kind, cd_word) = (kind(record), word(record));
        if is_separator_record(record) || matches!(record.as_slice(), b"3&" | b"3)" | b"3}") {
            break;
        }
        if cd_kind == b'3' || cd_kind == b'2' {
            return None;
        }
        match trim_digits(cd_word) {
            b">" | b">>" | b"<" => {
                skip = true;
                dup = false;
                continue;
            }
            b">/dev/null" | b">>/dev/null" | b"</dev/null" => continue,
            redirect if has_any(redirect, b"<>") => return None,
            _ => {}
        }
        if cd_kind != b'0' {
            return None;
        }
        if cd_word == b"--" && !dashdash && operands == 0 {
            dashdash = true;
            continue;
        }
        operands += 1;
        target = cd_word;
    }
    if operands != 1 {
        return None;
    }
    let target = if target == b"~" || target.starts_with(b"~/") {
        if home.is_empty() || !home_known {
            return None;
        }
        [home, &target[1..]].concat()
    } else {
        target.to_vec()
    };
    if target.is_empty()
        || matches!(target[0], b'-' | b'+' | b'=' | b'~')
        || has_any(&target, b"*?[")
    {
        return None;
    }
    let anchored = target[0] == b'/'
        || target == b"."
        || target == b".."
        || target.starts_with(b"./")
        || target.starts_with(b"../");
    (anchored || !cdpath).then_some(target)
}

// git_word_file_name: whether the text after the last slash names the file a
// word with quoted expansions runs.
pub(crate) fn git_word_file_name(text: &[u8]) -> bool {
    for part in text.split(|b| *b == b'$').skip(1) {
        let name = part
            .iter()
            .take_while(|b| name_byte(**b) || matches!(b, b'*' | b'@'))
            .count();
        if part.get(name) == Some(&b':')
            && part
                .get(name + 1)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'&')
        {
            return false;
        }
    }
    let mut value = text.to_vec();
    while let Some(open) = value.windows(2).rposition(|w| w == b"${") {
        let rest = value[open + 2..].to_vec();
        let Some(close) = rest.iter().position(|b| *b == b'}') else {
            return false;
        };
        if rest[..close].contains(&b'\\') {
            return false;
        }
        value.truncate(open);
        value.push(b'$');
        value.extend_from_slice(&rest[close + 1..]);
    }
    let name = basename(&value);
    !(has_any(name, b"$`") || crate::holds(text, b"$(") && name.contains(&b')'))
}

pub(crate) fn git_unknown_head_args_safe(records: &[Record]) -> bool {
    let mut previous: &[u8] = b"";
    let mut i = 0;
    while let Some(record) = records.get(i) {
        if is_separator_record(record) || record == b"3)" || record == b"3}" {
            return true;
        }
        if record == b"3&" {
            let next = records.get(i + 1).map_or(&b""[..], Vec::as_slice);
            let joined = [previous, b":", next].concat();
            if crate::holds(&joined, b">:") {
                i += 2;
            } else if crate::holds(&joined, b":0>") {
                i += 1;
            } else {
                return true;
            }
            continue;
        }
        if record.len() < 2 || record[0] != b'0' {
            return false;
        }
        previous = word(record);
        if !previous
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:=,@%+>-".contains(b))
        {
            return false;
        }
        let file = |name: &[u8]| {
            previous == name
                || previous
                    .strip_suffix(name)
                    .is_some_and(|head| matches!(head.last(), Some(b'/' | b'=')))
        };
        if previous.eq_ignore_ascii_case(b"git")
            || previous.len() > 3 && previous[previous.len() - 4..].eq_ignore_ascii_case(b"/git")
            || file(b"git-commit")
            || file(b"git-push")
            || matches!(
                previous,
                b"commit" | b"push" | b"--no-verify" | b"--no-gpg-sign"
            )
            || [
                "-c",
                "-C",
                "--git-dir",
                "--work-tree",
                "--exec-path",
                "--config-env",
                "--namespace",
            ]
            .iter()
            .any(|option| previous.starts_with(option.as_bytes()))
        {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) fn git_reason_word(word: &[u8]) -> String {
    let plain = !word.is_empty()
        && word.len() <= 24
        && word
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_.${}-".contains(b));
    match std::str::from_utf8(word) {
        Ok(word) if plain => format!("`{word}`"),
        _ => "a word".to_string(),
    }
}

/// What shell_command_code gives: how many records the command takes and the
/// code it runs, its status 1 (only run time knows the code) or 2 (no code).
#[derive(Debug, PartialEq)]
pub(crate) enum ShellCode {
    Runs(usize, Vec<u8>),
    Unknown,
    None,
}

impl Gate<'_> {
    pub(crate) fn shell_command_code(&self, shell: &[u8], records: &[Record]) -> ShellCode {
        #[derive(PartialEq)]
        enum State {
            Options,
            Script,
            Redirect,
            Here,
            Value,
            Operands,
        }
        let eval = shell == b"eval";
        let (mut taken, mut text) = (0, Vec::new());
        let mut state = State::Options;
        let (mut c_flag, mut here): (bool, Option<Vec<u8>>) = (false, None);
        let mut previous: &[u8] = b"";
        for record in records {
            let (mut code_kind, mut code_word) = (kind(record), word(record).to_vec());
            if is_separator_record(record) || matches!(record.as_slice(), b"3(" | b"3)" | b"3}") {
                break;
            }
            if record == b"3&" {
                if !matches!(previous.last(), Some(b'>' | b'<')) {
                    break;
                }
            } else if code_kind == b'3' {
                return ShellCode::Unknown;
            }
            taken += 1;
            previous = word(record);
            if eval {
                if !matches!(code_kind, b'0' | b'3' | b'4')
                    || code_kind == b'4' && !is_shell_command_separator(&code_word)
                {
                    return ShellCode::Unknown;
                }
                if code_kind == b'0' && state != State::Script {
                    if state == State::Redirect {
                        state = State::Options;
                    } else {
                        let rest = trim_digits(&code_word);
                        if matches!(rest, b">" | b">>" | b"<" | b"<>" | b">|" | b"<<<") {
                            state = State::Redirect;
                        } else if matches!(rest.first(), Some(b'>' | b'<')) {
                        } else if rest == b"--" {
                            state = State::Script;
                            continue;
                        } else {
                            state = State::Script;
                        }
                    }
                }
                if !text.is_empty() {
                    text.push(b' ');
                }
                text.extend_from_slice(&code_word);
                continue;
            }
            if code_kind == b'3' {
                continue;
            }
            match state {
                State::Script => continue,
                State::Redirect => {
                    state = State::Options;
                    continue;
                }
                State::Here => {
                    state = State::Options;
                    here = Some(record.clone());
                    continue;
                }
                State::Value => {
                    state = State::Options;
                    if matches!(code_kind, b'0' | b'4') {
                        continue;
                    }
                    return ShellCode::Unknown;
                }
                _ => {}
            }
            if !self.child_code
                && matches!(code_kind, b'1' | b'4')
                && code_word.first() == Some(&b'$')
            {
                let mut name = &code_word[1..];
                if code_kind == b'4' && name.len() > 1 && glob(b"{*}", name) {
                    name = &name[1..name.len() - 1];
                }
                if name_length(name) == name.len() && self.args_set.contains(name) {
                    code_word = self.command_var(b'A', name);
                    code_kind = b'0';
                }
            }
            if code_kind != b'0' {
                return ShellCode::Unknown;
            }
            let rest = trim_digits(&code_word);
            if rest == b"<<<" {
                state = State::Here;
                continue;
            }
            if let Some(at) = rest
                .starts_with(b"<<<")
                .then(|| code_word.windows(3).position(|w| w == b"<<<"))
                .flatten()
            {
                here = Some([b"0", &code_word[at + 3..]].concat());
                continue;
            }
            if matches!(rest, b">" | b">>" | b"<" | b"<>" | b">|") {
                state = State::Redirect;
                continue;
            }
            if matches!(rest.first(), Some(b'>' | b'<')) {
                continue;
            }
            if state == State::Options {
                match code_word.as_slice() {
                    b"--" | b"-" => {
                        state = State::Operands;
                        continue;
                    }
                    b"--rcfile" | b"--init-file" => {
                        state = State::Value;
                        continue;
                    }
                    w if w.starts_with(b"--") => continue,
                    [b'-' | b'+', ..] => {
                        c_flag |= code_word[0] == b'-' && code_word[1..].contains(&b'c');
                        if has_any(&code_word[1..], b"oO") {
                            state = State::Value;
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            if !c_flag {
                return ShellCode::None;
            }
            text = code_word;
            state = State::Script;
        }
        if !eval && state != State::Script {
            if c_flag {
                return ShellCode::None;
            }
            match here {
                None => return ShellCode::None,
                Some(here) if here.first() == Some(&b'0') => text = here[1..].to_vec(),
                Some(_) => return ShellCode::Unknown,
            }
        }
        // `$(...)` drops the trailing newlines.
        while text.last() == Some(&b'\n') {
            text.pop();
        }
        ShellCode::Runs(taken, text)
    }
}
