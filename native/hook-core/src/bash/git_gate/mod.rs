//! Step 7 of check_bash_command (bin/lib/git-gate.sh): whether a command runs
//! git commit or push, where, and what it would record.
//! `is_git_commit_or_push` gives the records the shell function prints;
//! `check` is check_git_command over them.

mod fallback;
pub(super) mod git;
mod records;
mod staged;
pub(super) mod words;

use crate::bash::words::shell_quoting_unmodelled;
use git::Alias;
pub(super) use records::git_gate_records;
use records::{default_word_mark, git_gate_command_vars, CommandVars};
pub(crate) use staged::Scan;
use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::path::PathBuf;
use words::*;

/// What the gate reads of the hook's own process.
pub(crate) struct Host {
    pub(crate) cwd: PathBuf,
    pub(crate) path: OsString,
    pub(crate) env: fn(&[u8]) -> Vec<u8>,
}

pub(crate) struct Gate<'a> {
    host: &'a Host,
    cmd: &'a [u8],
    // gate_child_code of the walk: a shell or a git alias runs the words.
    child_code: bool,
    command_vars: CommandVars,
    args_set: BTreeSet<Vec<u8>>,
    // git_skip_state: 1 when an option's value comes next, 2 past `--`.
    skip_state: u8,
    fallback_depth: u32,
    builtins: Option<(Vec<u8>, Vec<u8>)>,
    // A git process a signal ended.
    signalled: bool,
    // Something the port does not follow as the shell does.
    unsure: bool,
}

/// check_git_command: the block of a commit or push that disables hooks or
/// records a secret, none for a command to let run, or a defer to the CLI.
pub(crate) fn check(
    host: &Host,
    text: &[u8],
    workdir: &[u8],
    notice: &mut Option<String>,
    scan: &mut Scan,
) -> Result<Option<String>, &'static str> {
    const DEFER: &str = "bash-git-gate";
    let mut names = Vec::new();
    if crate::holds(text, b":-") {
        if let Some(marked) = default_word_mark(text, &host.env) {
            use std::os::unix::ffi::OsStrExt;
            let search = super::search::Search {
                cwd: &host.cwd,
                dir: &crate::rundir()?,
                gh_cache: false,
                shell: super::text::Shell {
                    home: &(host.env)(b"HOME"),
                    path: host.path.as_bytes(),
                },
            };
            let mark = records::DEFAULT_WORD_MARK;
            if search.gate_names(&marked, mark)? {
                let mut rest = marked.as_slice();
                while let Some(at) = rest.windows(mark.len()).position(|w| w == mark) {
                    names.extend_from_slice(&rest[..at]);
                    rest = &rest[at + mark.len()..];
                }
                names.extend_from_slice(rest);
            }
        }
    }
    let cmd = crate::trim_newlines(if names.is_empty() { text } else { &names });
    if shell_quoting_unmodelled(text) {
        return staged::check(
            host,
            cmd,
            workdir,
            b"G\nU\nYquoting the scan does not follow\nG",
            notice,
            scan,
        );
    }
    let mut gate = Gate::new(host, cmd);
    let (matched, records) = gate.is_git_commit_or_push(workdir);
    if gate.signalled || gate.unsure {
        return Err(DEFER);
    }
    if !matched {
        return Ok(None);
    }
    staged::check(host, cmd, workdir, &records, notice, scan)
}

// The walk's cd state, shell_cd_*.
#[derive(Default)]
struct Cd {
    dirs: Vec<u8>,
    count: usize,
    unknown: bool,
    lost: bool,
    cond: u8,
    pending: bool,
    in_list: bool,
    last: bool,
    piped: bool,
    wrapped: bool,
    braces: u32,
    untrusted: bool,
    mutable: bool,
    mutable_by: Vec<u8>,
    mutable_git: bool,
    why: String,
    function: bool,
    stack: Vec<(usize, bool, u8, bool, bool, u32, bool)>,
    previous: Vec<u8>,
    home_known: bool,
}

impl Cd {
    fn reason(&mut self, why: impl Into<String>) {
        if self.why.is_empty() {
            self.why = why.into();
        }
    }

    // shell_cd_boundary: `token` is a separator or a kind-3 token, `next` the
    // record after it, `start` whether it stands where a command starts.
    fn boundary(&mut self, token: &[u8], next: &[u8], start: bool) {
        let last_was = self.last;
        self.last = false;
        self.wrapped = false;
        self.piped = false;
        match token {
            b"&&" => {
                if self.cond != 2 {
                    self.cond = 1;
                }
            }
            b"||" => {
                self.cond = 2;
                if self.pending {
                    self.unknown = true;
                    self.reason("a cd may not run, since an || follows its && list");
                }
            }
            b"|" => {
                self.piped = true;
                if last_was {
                    self.unknown = true;
                    self.reason("a cd runs in a pipeline");
                }
            }
            b";" | b"&" => {
                if self.pending {
                    self.unknown = true;
                    self.reason("a cd may not run, since its && list ends");
                }
                if token == b"&" && self.in_list {
                    self.unknown = true;
                    self.reason("a cd runs in a background job");
                }
                self.cond = 0;
                self.pending = false;
                self.in_list = false;
            }
            b"{" => self.braces += u32::from(start),
            b"}" => {
                if start && self.braces > 0 {
                    self.braces -= 1;
                }
            }
            b"(" => {
                if next == b"3)" {
                    // `name()` defines a function, which may be cd itself.
                    self.untrusted = true;
                    self.function = true;
                } else {
                    self.stack.push((
                        self.count,
                        self.unknown,
                        self.cond,
                        self.pending,
                        self.in_list,
                        self.braces,
                        self.home_known,
                    ));
                    self.cond = 0;
                    self.pending = false;
                    self.in_list = false;
                }
            }
            b")" => {
                if self.function {
                    self.function = false;
                } else if self.stack.is_empty() {
                } else if self.untrusted {
                    if self.count != 0 {
                        self.lost = true;
                        self.reason("a cd runs in a subshell the scan cannot follow");
                    }
                } else if let Some(saved) = self.stack.pop() {
                    (
                        self.count,
                        self.unknown,
                        self.cond,
                        self.pending,
                        self.in_list,
                        self.braces,
                        self.home_known,
                    ) = saved;
                    // `sed -n 1,Np` of the directory lines.
                    let kept: Vec<_> = self.dirs.split(|b| *b == b'\n').take(self.count).collect();
                    self.dirs = kept.join(&b'\n');
                }
            }
            _ => {}
        }
    }
}

fn push_line(lines: &mut Vec<u8>, value: &[u8]) {
    if !lines.is_empty() {
        lines.push(b'\n');
    }
    lines.extend_from_slice(value);
}

// What the walk knows of the options and environment of the git at hand.
#[derive(Default)]
struct Context {
    env_args: Vec<u8>,
    env_dynamic: bool,
    hooks_off: bool,
    target_args: Vec<u8>,
    target_dynamic: bool,
    config_args: Vec<u8>,
    config_dynamic: bool,
    c_dirs: Vec<u8>,
    c_dynamic: bool,
    wrapper_dynamic: bool,
    xargs: bool,
    root_moved: String,
}

impl Context {
    fn append_c_dir(&mut self, record: &[u8]) {
        // Tilde expansion is not modeled for a directory option.
        if record.starts_with(b"0~") || kind(record) != b'0' {
            self.c_dynamic = true;
        } else {
            push_line(&mut self.c_dirs, word(record));
        }
    }

    fn append_wrapper_c_dir(&mut self, record: &[u8]) {
        if record.starts_with(b"0~") || kind(record) != b'0' {
            self.wrapper_dynamic = true;
        } else {
            self.append_c_dir(record);
        }
    }

    // GIT_DIR or GIT_WORK_TREE, with the record of the path git takes for it.
    fn target_value(&mut self, name: &[u8], record: &[u8]) {
        if record == b"0"
            || record.starts_with(b"0") && record.contains(&b'~')
            || kind(record) != b'0'
        {
            self.target_dynamic = true;
        } else {
            self.target_args
                .extend([name, b"=", word(record), b"\n"].concat());
        }
    }

    // A NAME=value record before a command name. A tilde in it expands.
    fn env_assignment(&mut self, record: &[u8]) {
        let assignment = word(record);
        self.hooks_off |= git_env_skips_hooks(assignment);
        let equals = assignment
            .iter()
            .position(|b| *b == b'=')
            .unwrap_or(assignment.len());
        let name = &assignment[..equals];
        let value = assignment.get(equals + 1..).unwrap_or_default();
        if matches!(name, b"GIT_DIR" | b"GIT_WORK_TREE") {
            self.target_value(name, &[&record[..1], value].concat());
        }
        if !is_git_config_env_name(name) {
            return;
        }
        if kind(record) != b'0' || record.contains(&b'~') {
            self.env_dynamic = true;
        } else {
            self.env_args.extend([assignment, b"\n"].concat());
        }
    }

    fn config_option(&mut self, option: &[u8], record: &[u8]) {
        if kind(record) == b'0' {
            self.config_args
                .extend([option, b"\n", word(record), b"\n"].concat());
        } else {
            self.config_dynamic = true;
        }
    }
}

// The records the walk prints, and whether it met a commit or push.
struct Output {
    text: Vec<u8>,
    matched: bool,
}

impl Output {
    fn line(&mut self, value: &[u8]) {
        self.text.extend_from_slice(value);
        self.text.push(b'\n');
    }

    fn group(&mut self) {
        self.line(b"G");
    }

    fn unresolved(&mut self, why: &str) {
        self.line(b"U");
        self.line(format!("Y{why}").as_bytes());
    }

    fn prefixed(&mut self, prefix: u8, lines: &[u8]) {
        for line in lines.split(|b| *b == b'\n') {
            self.text.push(prefix);
            self.line(line);
        }
    }

    // git_gate_fallback_emit
    fn fallback(&mut self, command: &[u8], flag: bool) {
        self.group();
        if flag {
            self.line(b"N");
        }
        self.unresolved(&format!(
            "git commit or push runs through {}, whose arguments or code the scan does not follow",
            git_reason_word(command)
        ));
        self.group();
        self.matched = true;
    }
}

fn prepend(records: &mut VecDeque<Record>, front: Vec<Record>) {
    for record in front.into_iter().rev() {
        records.push_front(record);
    }
}

fn after_first(word: &[u8], byte: u8) -> &[u8] {
    word.iter()
        .position(|b| *b == byte)
        .map_or(word, |at| &word[at + 1..])
}

impl<'a> Gate<'a> {
    fn new(host: &'a Host, cmd: &'a [u8]) -> Self {
        Gate {
            host,
            cmd,
            child_code: false,
            command_vars: CommandVars::default(),
            args_set: BTreeSet::new(),
            skip_state: 0,
            fallback_depth: 0,
            builtins: None,
            signalled: false,
            unsure: false,
        }
    }

    fn command_var(&self, list: u8, name: &[u8]) -> Vec<u8> {
        let values = if list == b'R' {
            &self.command_vars.resolved
        } else {
            &self.command_vars.plain
        };
        values.get(name).cloned().unwrap_or_default()
    }

    fn default_word_is_git(&self, word: &[u8]) -> bool {
        if !glob(b"${[A-Z_]*:-*}", word) {
            return false;
        }
        let name = &word[2..];
        let end = name.windows(2).position(|w| w == b":-").unwrap_or(0);
        let name = &name[..end];
        // The command spells the name nowhere else.
        let first = self.cmd.windows(name.len().max(1)).position(|w| w == name);
        if first.is_some_and(|at| crate::holds(&self.cmd[at + name.len()..], name)) {
            return false;
        }
        let quoted = [b"\"", word, b"\""].concat();
        let Some(reading) = default_word_mark(&quoted, &self.host.env) else {
            return false;
        };
        let reading = reading
            .strip_prefix(records::DEFAULT_WORD_MARK)
            .unwrap_or(&reading);
        basename(reading.strip_suffix(b"'").unwrap_or(reading)) == b"git"
    }

    // git_skip_flag: whether record, a word after `sub`, disables hooks or
    // signing.
    fn skip_flag(&mut self, sub: &[u8], record: &[u8]) -> bool {
        match self.skip_state {
            1 => {
                self.skip_state = 0;
                return false;
            }
            2 => return false,
            _ => {}
        }
        // In `-a>/dev/null` the shell takes the redirection off the word.
        let record = if kind(record) == b'0' {
            before_redirect(record)
        } else {
            record
        };
        match record {
            b"0--" => {
                self.skip_state = 2;
                return false;
            }
            b"0--no-veri" | b"0--no-verif" | b"0--no-verify" | b"0--no-g" | b"0--no-gp"
            | b"0--no-gpg" | b"0--no-gpg-" | b"0--no-gpg-s" | b"0--no-gpg-si"
            | b"0--no-gpg-sig" | b"0--no-gpg-sign" => return true,
            _ => {}
        }
        if sub != b"commit" {
            return false;
        }
        if kind(record) != b'0' {
            return false;
        }
        let flag = word(record);
        if matches!(
            flag,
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
                | b"--pathspec-from-file"
        ) {
            self.skip_state = 1;
            return false;
        }
        if flag.len() < 2 || flag[0] != b'-' || flag[1] == b'-' {
            return false;
        }
        for (at, letter) in flag.iter().enumerate().skip(1) {
            match letter {
                b'n' => return true,
                b'm' | b'F' | b'c' | b'C' | b't' => {
                    if at + 1 == flag.len() {
                        self.skip_state = 1;
                    }
                    return false;
                }
                b'S' | b'u' => return false,
                _ => {}
            }
        }
        false
    }

    // git_words_skip_hooks: (git_hooks_off, git_split_hooks) for the words
    // after `sub`.
    fn words_skip_hooks(
        &mut self,
        sub: &[u8],
        records: &VecDeque<Record>,
        mut spec: bool,
        split_c: bool,
    ) -> (bool, bool) {
        let (mut off, mut split) = (false, false);
        let mut previous: &[u8] = b"";
        let mut target = false;
        let mut config: Vec<u8> = Vec::new();
        self.skip_state = 0;
        for (i, record) in records.iter().enumerate() {
            if record != b"3{" && record != b"3}" {
                let next = records.get(i + 1).map_or(&b""[..], Vec::as_slice);
                if git_record_ends_command(previous, record, next) {
                    break;
                }
                let arg = self.arg_record(record);
                if spec {
                    let redirect = git_redirect_word(&arg);
                    if record == b"3&" || redirect.is_some() {
                        if record != b"3&" && redirect == Some(true) {
                            target = true;
                        }
                    } else if target {
                        target = false;
                    } else if !config.is_empty() {
                        if matches!(config.as_slice(), b"-c" | b"--config-env") {
                            off |= git_config_skips_hooks(word(&arg));
                        }
                        config.clear();
                    } else if let Some(setting) = [&b"0--config-env="[..], b"4--config-env="]
                        .iter()
                        .find_map(|prefix| arg.strip_prefix(*prefix))
                    {
                        off |= git_config_skips_hooks(setting);
                    } else if matches!(kind(&arg), b'0' | b'4') && word(&arg).starts_with(b"-") {
                        if git_option_takes_value(word(&arg)) {
                            config = word(&arg).to_vec();
                        }
                    } else if kind(&arg) == b'0'
                        && word(&arg).first().is_some_and(u8::is_ascii_alphabetic)
                    {
                        spec = false;
                    }
                }
                if self.skip_flag(sub, &arg) {
                    if split_c && arg.starts_with(b"0-") && arg.get(2).is_some_and(|c| *c != b'-') {
                        split = true;
                    } else {
                        off = true;
                    }
                }
            }
            previous = record;
        }
        (off, split)
    }

    // git_arg_record: the literal an unquoted $NAME record stands for.
    fn arg_record(&self, record: &[u8]) -> Record {
        if !self.child_code {
            if let Some(name) = record.strip_prefix(b"1$") {
                if !name.is_empty()
                    && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    && self.args_set.contains(name)
                {
                    return [b"0".as_slice(), &self.command_var(b'A', name)].concat();
                }
            }
        }
        record.to_vec()
    }

    // is_git_commit_or_push: whether the command runs git commit or push (its
    // status 0), and the groups it prints.
    pub(crate) fn is_git_commit_or_push(&mut self, workdir: &[u8]) -> (bool, Vec<u8>) {
        let cmd = self.cmd;
        let mut records: VecDeque<Record> = git_gate_records(cmd, false).into();
        if cmd.contains(&b'$') {
            let home = (self.host.env)(b"HOME");
            self.command_vars = git_gate_command_vars(cmd, records.make_contiguous(), &home);
        }
        let mut vars_set: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut head_unknown = false;
        let mut head_sub = false;
        let reads_input = has_any(cmd, b"|<");
        let mut config_mutable = writes_a_file(cmd);
        let mut env_changed = false;
        let mut target_changed = false;
        let mut hooks_moved = false;
        let mut shell_head: Record = Vec::new();
        let external_known = !crate::holds(cmd, b"PATH") && !crate::holds(cmd, b"--exec-path");
        let mut command_start = true;
        let mut at = Context::default();
        let mut fallback_wanted: Option<bool> = None;
        let mut fallback_skip = false;
        let mut index_changed = false;
        let mut index_forced = false;
        let mut out = Output {
            text: Vec::new(),
            matched: false,
        };
        let home = (self.host.env)(b"HOME");
        let home: &[u8] = if home.starts_with(b"/") && !home.contains(&b'\n') {
            &home
        } else {
            b""
        };
        let cdpath = !(self.host.env)(b"CDPATH").is_empty()
            || cmd.windows(6).any(|w| w.eq_ignore_ascii_case(b"cdpath"));
        let mut cd = Cd {
            home_known: true,
            ..Cd::default()
        };

        while let Some(record) = records.front().cloned() {
            let record_kind = kind(&record);
            let token = word(&record).to_vec();
            let token = token.as_slice();
            if command_start {
                if !(record_kind == b'3'
                    || record_kind == b'0'
                        && (matches!(token, b"cd" | b"pushd") || is_shell_command_separator(token))
                    || record_kind == b'0'
                        && token.contains(&b'=')
                        && !token.starts_with(b"HOME=")
                        && is_assignment_token(token))
                {
                    cd.home_known = false;
                }
                // Leading assignments: the next word is the command name.
                if !matches!(record_kind, b'5' | b'6') && is_assignment_token(token) {
                    let name = &token[..token.iter().position(|b| *b == b'=').unwrap_or(0)];
                    if matches!(record_kind, b'0' | b'1') {
                        if self.command_vars.resolved.contains_key(name) {
                            vars_set.insert(name.to_vec());
                        }
                        if self.command_vars.plain.contains_key(name) {
                            self.args_set.insert(name.to_vec());
                        }
                    }
                    at.env_assignment(&record);
                    records.pop_front();
                    continue;
                }
                // `git>/dev/null` is a command name and a redirection.
                let name = before_redirect(token);
                if record_kind == b'0'
                    && !name.is_empty()
                    && name != token
                    && name.iter().any(|b| !b.is_ascii_digit())
                {
                    records.pop_front();
                    records.push_front([b"0", &token[name.len()..]].concat());
                    records.push_front([b"0", name].concat());
                    continue;
                }
                // A redirection may precede the command name.
                let redirect = &token[token.iter().take_while(|b| b.is_ascii_digit()).count()..];
                if matches!(redirect.first(), Some(b'>' | b'<')) {
                    cd.wrapped = true;
                    head_sub |= token.contains(&b'<');
                    records.pop_front();
                    if matches!(redirect, b">" | b">>" | b"<" | b"<>" | b">|") {
                        if records.front().is_some_and(|r| r == b"3&") {
                            records.pop_front();
                        }
                        records.pop_front();
                    }
                    continue;
                }
                // The next word may be the command name.
                if record_kind == b'6' {
                    cd.mutable = true;
                    records.pop_front();
                    continue;
                }
                // A command name only run time knows may be git.
                let next = |k: usize| records.get(k).map_or(&b""[..], Vec::as_slice);
                let mut var: &[u8] = b"";
                let spread;
                if record_kind == b'1' && token == b"$" && next(1) == b"3{" && next(3) == b"3}" {
                    spread = word(next(2)).to_vec();
                    var = &spread;
                } else if matches!(record_kind, b'1' | b'4') && token.first() == Some(&b'$') {
                    var = &token[1..];
                }
                if record_kind == b'4' && var.len() > 1 && glob(b"{*}", var) {
                    var = &var[1..var.len() - 1];
                }
                let valid = var.first().is_some_and(|b| !b.is_ascii_digit())
                    && var.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
                let var = if valid { var.to_vec() } else { Vec::new() };
                if !var.is_empty() {
                    let skip = if token == b"$" { 4 } else { 1 };
                    let value = if vars_set.contains(&var) {
                        self.command_var(b'R', &var)
                    } else {
                        Vec::new()
                    };
                    if !value.is_empty() {
                        records.drain(..skip.min(records.len()));
                        let words: Vec<Record> = if record_kind == b'1' {
                            value
                                .split(|b| matches!(b, b' ' | b'\t' | b'\n'))
                                .filter(|w| !w.is_empty())
                                .map(|w| [b"0", w].concat())
                                .collect()
                        } else {
                            vec![[b"0".as_slice(), &value].concat()]
                        };
                        prepend(&mut records, words);
                        continue;
                    }
                    if record_kind == b'4'
                        && skip == 1
                        && !at.xargs
                        && !head_sub
                        && !cd.untrusted
                        && cd.braces == 0
                        && cd.stack.is_empty()
                        && !reads_input
                        && self.command_vars.spread.contains(&var)
                    {
                        records.pop_front();
                        if git_unknown_head_args_safe(records.make_contiguous()) {
                            head_unknown = true;
                            records.push_front(b"0git".to_vec());
                            continue;
                        }
                        records.push_front(record.clone());
                    }
                }
                // A quoted word names its file after its last slash only
                // where that slash ends a directory.
                let mut name = basename(token);
                if record_kind == b'4' && has_any(token, b"$`") && !git_word_file_name(token) {
                    name = b"$";
                }
                if record_kind == b'1' || record_kind == b'4' && has_any(name, b"$`") {
                    out.group();
                    let next = |k: usize| records.get(k).map_or(&b""[..], Vec::as_slice);
                    let spelled = [
                        &record[..1],
                        b":",
                        token,
                        b":",
                        next(1),
                        b":",
                        next(2),
                        b":",
                        next(3),
                    ]
                    .concat();
                    if glob(b"4:${[A-Z_]*:-*}:*", &spelled)
                        || glob(b"1:$:3{:?[A-Z_]*:-*:3}", &spelled)
                    {
                        if crate::holds(cmd, b"$(") || cmd.contains(&b'`') {
                            out.unresolved("the command a ${NAME:-default} word runs is only known at run time; pass text that holds a substitution through the command's file option, such as --body-file or --text-file");
                        } else {
                            out.unresolved("the command a ${NAME:-default} word runs is only known at run time");
                        }
                    } else {
                        out.unresolved(&format!(
                            "the command name {} is only known at run time",
                            git_reason_word(token)
                        ));
                    }
                    out.matched = true;
                    cd.mutable = true;
                    records.pop_front();
                    command_start = false;
                    continue;
                }
                match token {
                    b"cd" | b"pushd" | b"popd" => {
                        records.pop_front();
                        let target = (token != b"popd"
                            && !cd.untrusted
                            && !cd.piped
                            && !cd.wrapped
                            && cd.cond != 2
                            && !cd.mutable
                            && cd.braces == 0)
                            .then(|| {
                                shell_cd_target(
                                    records.make_contiguous(),
                                    home,
                                    cd.home_known,
                                    cdpath,
                                )
                            })
                            .flatten();
                        if let Some(target) = target {
                            push_line(&mut cd.dirs, &target);
                            cd.count += 1;
                            cd.in_list = true;
                            cd.pending |= cd.cond != 0;
                        } else {
                            cd.unknown = true;
                            if cd.mutable {
                                if cd.mutable_by.is_empty() {
                                    cd.reason(
                                        "a cd runs after a command that may create or relink paths",
                                    );
                                } else {
                                    let why = format!(
                                        "a cd runs after {}{} that may create or relink paths",
                                        if cd.mutable_git { "git " } else { "" },
                                        git_reason_word(&cd.mutable_by)
                                    );
                                    cd.reason(why);
                                }
                            } else if cd.untrusted
                                || cd.piped
                                || cd.wrapped
                                || cd.braces != 0
                                || cd.cond == 2
                            {
                                cd.reason("a cd runs after control flow, ||, in a pipeline, in braces or behind a redirection");
                            } else {
                                cd.reason("a cd goes to a directory only known at run time");
                            }
                        }
                        cd.last = true;
                        command_start = false;
                        continue;
                    }
                    // Reserved words start a command of their own.
                    b"if" | b"then" | b"else" | b"elif" | b"fi" | b"do" | b"done" | b"while"
                    | b"until" | b"for" | b"case" | b"esac" | b"select" | b"function"
                    | b"coproc" | b"!" => {
                        cd.untrusted = true;
                        records.pop_front();
                        fallback_skip |= matches!(token, b"for" | b"select");
                        // `case WORD in` expands WORD before it matches.
                        if token == b"case" && records.get(1).is_some_and(|r| r == b"0in") {
                            let subject = records.front().map_or(&b""[..], Vec::as_slice);
                            let runs = [&b"$("[..], b"`", b"${"]
                                .iter()
                                .any(|code| crate::holds(word(subject), code))
                                || glob(b"*$*[*", word(subject));
                            if matches!(kind(subject), b'0' | b'1' | b'4')
                                && subject.len() > 1
                                && !runs
                            {
                                records.drain(..2);
                            }
                        }
                        continue;
                    }
                    b"builtin" => {
                        cd.wrapped = true;
                        records.pop_front();
                        continue;
                    }
                    // These can redefine or disable cd, or run code that does.
                    b"alias" | b"unalias" | b"enable" | b"disable" | b"unset" | b"unfunction"
                    | b"autoload" | b"source" | b"." | b"eval" | b"exec" | b"trap" | b"shopt"
                    | b"setopt" | b"unsetopt" | b"emulate" => cd.untrusted = true,
                    _ => cd.untrusted |= glob(b"*[[]*]=*", token),
                }
                // The code a shell or eval runs goes through the same checks,
                // in place.
                let base = basename(token);
                if matches!(
                    base,
                    b"eval"
                        | b"sh"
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
                ) {
                    records.pop_front();
                    let code = if at.xargs {
                        // xargs may append -c and a script.
                        ShellCode::Unknown
                    } else {
                        self.shell_command_code(base, records.make_contiguous())
                    };
                    match code {
                        ShellCode::Runs(_, code) if shell_quoting_unmodelled(&code) => {
                            out.group();
                            out.unresolved("quoting the scan does not follow");
                            out.group();
                            out.matched = true;
                        }
                        ShellCode::Runs(taken, code) => {
                            records.drain(..taken.min(records.len()));
                            let inner = git_gate_records(&code, true);
                            let mut depth = 0i64;
                            let mut under = false;
                            for record in &inner {
                                depth += i64::from(record == b"3(") - i64::from(record == b"3)");
                                under |= depth < 0;
                            }
                            cd.untrusted |= under || depth != 0;
                            // env -C and --chdir start the shell there.
                            let mut chdir: Vec<Record> = Vec::new();
                            if !at.c_dirs.is_empty() {
                                for dir in at.c_dirs.split(|b| *b == b'\n') {
                                    chdir.extend([
                                        b"0cd".to_vec(),
                                        b"0--".to_vec(),
                                        [b"0", dir].concat(),
                                        b"0;".to_vec(),
                                    ]);
                                }
                            }
                            if at.c_dynamic || at.wrapper_dynamic {
                                chdir.extend([b"0cd".to_vec(), b"1$".to_vec(), b"0;".to_vec()]);
                            }
                            // An assignment before eval may outlast it.
                            env_changed |= !at.env_args.is_empty() || at.env_dynamic;
                            target_changed |= !at.target_args.is_empty() || at.target_dynamic;
                            self.child_code = true;
                            if base == b"eval" {
                                prepend(&mut records, inner);
                            } else if !inner.is_empty() {
                                let mut all = vec![b"3(".to_vec()];
                                all.extend(chdir.iter().flat_map(|r| lines(r)));
                                all.extend(inner);
                                all.push(b"3)".to_vec());
                                prepend(&mut records, all);
                            }
                            continue;
                        }
                        ShellCode::Unknown => {
                            out.group();
                            out.unresolved(&format!(
                                "the shell code {} runs is only known at run time",
                                String::from_utf8_lossy(base)
                            ));
                            out.matched = true;
                        }
                        ShellCode::None => {}
                    }
                    cd.mutable = true;
                    command_start = false;
                    continue;
                }
                if is_git_gate_wrapper(base) {
                    self.wrapper(base, &mut records, &mut at, &mut cd, &mut out);
                    continue;
                }
                // zsh runs `=name` as the file name has on PATH.
                if record_kind == b'0' && !token.contains(&b'/') {
                    if let Some(rest) = token.strip_prefix(b"=") {
                        name = rest;
                    }
                }
                if matches!(name, b"git-commit" | b"git-push") {
                    records.pop_front();
                    records.push_front([b"0", &name[4..]].concat());
                    records.push_front(b"0git".to_vec());
                    continue;
                }
                if name == b"git" {
                    records.pop_front();
                    let mut alias_depth = 0;
                    let mut option_unlisted: Vec<u8> = Vec::new();
                    let (mut split_c, mut spec) = (false, false);
                    config_mutable |= cd.mutable;
                    loop {
                        // A redirection is not a git argument.
                        let ahead = git_redirects_ahead(records.make_contiguous());
                        records.drain(..ahead.min(records.len()));
                        let Some(first) = records.front() else { break };
                        let record = self.arg_record(first);
                        let mut token = word(&record).to_vec();
                        if ends_words(&record) {
                            break;
                        }
                        records.pop_front();
                        // A word only run time knows may be an option that
                        // moves the repository, or the subcommand itself.
                        if git_option_takes_value(&token) {
                            let ahead = git_redirects_ahead(records.make_contiguous());
                            records.drain(..ahead.min(records.len()));
                            let Some(first) = records.front() else {
                                continue;
                            };
                            if is_separator_record(first) || first == b"3&" || first == b"3)" {
                                continue;
                            }
                            let value = self.arg_record(first);
                            records.pop_front();
                            if token == b"-C" {
                                at.append_c_dir(&value);
                            }
                            match token.as_slice() {
                                b"-c" | b"--git-dir" => at.config_option(&token, &value),
                                b"--config-env" => at.config_dynamic = true,
                                _ => {}
                            }
                            if matches!(token.as_slice(), b"-c" | b"--config-env") {
                                at.hooks_off |= git_config_skips_hooks(word(&value));
                            }
                            match token.as_slice() {
                                b"--git-dir" => at.target_value(b"GIT_DIR", &value),
                                b"--work-tree" => at.target_value(b"GIT_WORK_TREE", &value),
                                _ => {}
                            }
                            if matches!(kind(&value), b'0' | b'4') {
                                continue;
                            }
                            // Only a split -C value makes the subcommand
                            // commit here.
                            if token == b"-C"
                                && kind(&value) == b'1'
                                && records.front().is_none_or(|r| r != b"0commit")
                            {
                                split_c = true;
                            }
                            token = b"commit".to_vec();
                            at.c_dynamic = true;
                            spec = true;
                        } else {
                            if record.starts_with(b"0--git-dir=") || record == b"0--bare" {
                                at.config_args.extend([token.as_slice(), b"\n"].concat());
                            } else if record.starts_with(b"0--config-env=")
                                || record.starts_with(b"4--git-dir=")
                                || record.starts_with(b"4--config-env=")
                            {
                                at.config_dynamic = true;
                            }
                            if let Some(setting) = token.strip_prefix(b"--config-env=") {
                                at.hooks_off |= git_config_skips_hooks(setting);
                            }
                            let valued = [&record[..1], after_first(&token, b'=')].concat();
                            if token.starts_with(b"--git-dir=") {
                                at.target_value(b"GIT_DIR", &valued);
                            } else if token.starts_with(b"--work-tree=") {
                                at.target_value(b"GIT_WORK_TREE", &valued);
                            }
                            if record.starts_with(b"0-") {
                                // Behind an option git does not list, which
                                // word is the subcommand is unknown.
                                if head_unknown || git_runs_past_option(&token) {
                                    continue;
                                }
                                if git_stops_at_option(&token) {
                                    break;
                                }
                                option_unlisted = std::mem::replace(&mut token, b"commit".to_vec());
                            } else if record.starts_with(b"4--") && record[3..].contains(&b'=') {
                                let option = token.split(|b| *b == b'=').next().unwrap_or_default();
                                if option.iter().all(|b| b.is_ascii_alphabetic() || *b == b'-')
                                    && git_runs_past_option(&token)
                                {
                                    continue;
                                }
                            }
                            // `${record%"$token"}`: a token the option
                            // made into commit is no suffix of it.
                            if record.strip_suffix(token.as_slice()).unwrap_or(&record) != b"0" {
                                token = b"commit".to_vec();
                                at.c_dynamic = true;
                                spec = true;
                            }
                        }
                        // Checkout, hooks and the rest may move a path a
                        // later cd follows.
                        if !matches!(
                            token.as_slice(),
                            b"status"
                                | b"log"
                                | b"diff"
                                | b"show"
                                | b"add"
                                | b"stage"
                                | b"rev-parse"
                                | b"config"
                                | b"remote"
                                | b"branch"
                                | b"tag"
                                | b"ls-files"
                                | b"describe"
                                | b"shortlog"
                                | b"blame"
                                | b"grep"
                                | b"fetch"
                        ) {
                            cd.mutable = true;
                            if cd.mutable_by.is_empty() {
                                cd.mutable_by.clone_from(&token);
                                cd.mutable_git = true;
                            }
                        }
                        match token.as_slice() {
                            b"commit" | b"push" => {
                                if !at.root_moved.is_empty() {
                                    out.group();
                                    out.unresolved(&at.root_moved);
                                }
                                if at.wrapper_dynamic {
                                    out.group();
                                    out.unresolved("a wrapper option or operand before git is only known at run time");
                                }
                                // One group per git command.
                                out.group();
                                if head_unknown {
                                    out.unresolved("git is reached through a command name only known at run time");
                                }
                                if !option_unlisted.is_empty() {
                                    out.unresolved(&format!("git is given {}, an option the scan does not know: the word after it may be its value or the subcommand", git_reason_word(&option_unlisted)));
                                }
                                if at.c_dynamic {
                                    out.unresolved("a git option or argument is only known at run time; an unquoted variable may split into more words, so quote it");
                                }
                                if cd.unknown || cd.lost {
                                    let why = if cd.why.is_empty() {
                                        "an earlier cd could not be followed"
                                    } else {
                                        &cd.why
                                    };
                                    out.unresolved(why);
                                }
                                if !cd.dirs.is_empty() {
                                    out.prefixed(b'D', &cd.dirs);
                                }
                                if !at.c_dirs.is_empty() {
                                    out.prefixed(b'D', &at.c_dirs);
                                }
                                if target_changed || at.target_dynamic {
                                    out.unresolved("GIT_DIR or GIT_WORK_TREE changes in a way the scan cannot follow");
                                }
                                if let Some(args) = at.target_args.strip_suffix(b"\n") {
                                    out.prefixed(b'E', args);
                                }
                                // N: a flag that disables hooks or signing.
                                let (off, split) =
                                    self.words_skip_hooks(&token, &records, spec, split_c);
                                if at.hooks_off || off || hooks_moved {
                                    out.line(b"N");
                                } else if split {
                                    out.line(b"S");
                                }
                                if token == b"commit" {
                                    if at.xargs {
                                        out.line(b"I");
                                    }
                                    if index_changed {
                                        out.line(b"I");
                                    }
                                    if index_forced {
                                        out.line(b"X");
                                    }
                                    let stage = git_commit_stage_records(records.make_contiguous());
                                    out.text.extend(stage);
                                }
                                out.matched = true;
                                break;
                            }
                            // Stages after PreToolUse.
                            b"add" | b"stage" | b"rm" | b"mv" => {
                                index_changed = true;
                                if matches!(token.as_slice(), b"add" | b"stage")
                                    && git_add_is_forced(records.make_contiguous())
                                {
                                    index_forced = true;
                                }
                                break;
                            }
                            // It may define an alias a later git command runs.
                            b"config" => {
                                config_mutable = true;
                                hooks_moved |= git_config_sets_hooks(records.make_contiguous());
                                break;
                            }
                            _ => {
                                if self.git_is_builtin(&token) {
                                    break;
                                }
                                // Expand an alias in place. Git refuses an
                                // alias loop.
                                let clean = !(config_mutable
                                    || env_changed
                                    || at.env_dynamic
                                    || at.config_dynamic
                                    || at.c_dynamic
                                    || at.wrapper_dynamic
                                    || cd.unknown
                                    || cd.lost);
                                let mut alias = Alias::Guess;
                                if clean {
                                    let dirs = [&cd.dirs[..], b"\n", &at.c_dirs].concat();
                                    alias = self.git_alias_lookup(
                                        &token,
                                        workdir,
                                        &dirs,
                                        &at.config_args,
                                        &at.env_args,
                                    );
                                }
                                if alias == Alias::Guess {
                                    alias = if external_known && self.git_has_external(&token) {
                                        Alias::No
                                    } else {
                                        Alias::Unreadable
                                    };
                                }
                                match alias {
                                    Alias::Expands(alias) if alias_depth < 10 => {
                                        alias_depth += 1;
                                        self.child_code = true;
                                        prepend(&mut records, git_gate_records(&alias, true));
                                        continue;
                                    }
                                    Alias::No => break,
                                    _ => {}
                                }
                                out.group();
                                out.unresolved(&format!(
                                    "git {} is an alias or external command that could not be expanded",
                                    git_reason_word(&token)
                                ));
                                out.group();
                                out.matched = true;
                                break;
                            }
                        }
                    }
                    at.env_args.clear();
                    at.hooks_off = false;
                    // A command other than git may also relink a path.
                    cd.mutable |= head_unknown;
                    head_unknown = false;
                    at.env_dynamic = false;
                    at.target_args.clear();
                    at.target_dynamic = false;
                    at.root_moved.clear();
                    command_start = false;
                    continue;
                }
                if record == b"3{" {
                    // A brace expansion here is the words it yields.
                    records.pop_front();
                    if !fallback_skip && fallback::is_brace_expansion(records.make_contiguous()) {
                        let mut all = vec![record.clone()];
                        all.extend(records.iter().cloned());
                        let found = self.fallback_scan(true, all);
                        if found.found {
                            out.fallback(token, found.flag || at.hooks_off);
                        }
                    }
                    records.push_front(record.clone());
                } else if record_kind != b'3'
                    && !is_separator_record(&record)
                    && (record_kind != b'0' || !git_gate_inert_head(token))
                {
                    // A command the gate does not know may still run git
                    // commit or push from its arguments.
                    let wanted = *fallback_wanted.get_or_insert_with(|| {
                        let may =
                            |text: &[u8]| text.windows(3).any(|w| w.eq_ignore_ascii_case(b"git"));
                        if may(cmd) || has_any(cmd, b"$`*?[{") {
                            return true;
                        }
                        if !has_any(cmd, b"\\'\"") {
                            return false;
                        }
                        let rest = records.iter().cloned().collect::<Vec<_>>().join(&b' ');
                        may(&rest) || has_any(&rest, b"\\'\"")
                    });
                    if matches!(record_kind, b'0' | b'4') && !fallback_skip && wanted {
                        let all = records.iter().cloned().collect();
                        let found = self.fallback_scan(true, all);
                        if found.found {
                            out.fallback(basename(token), found.flag || at.hooks_off);
                        }
                    }
                    // gh subcommands that only talk to the API.
                    let next = |k: usize| records.get(k).map_or(&b""[..], Vec::as_slice);
                    let spelled =
                        [&record[..1], basename(token), b" ", next(1), b" ", next(2)].concat();
                    let reads = record_kind == b'0'
                        && [
                            "0gh 0auth 0status",
                            "0gh 0api ",
                            "0gh 0search ",
                            "0gh 0status ",
                            "0gh 0pr 0view",
                            "0gh 0pr 0list",
                            "0gh 0pr 0checks",
                            "0gh 0pr 0diff",
                            "0gh 0pr 0status",
                            "0gh 0pr 0edit",
                            "0gh 0pr 0comment",
                            "0gh 0issue 0view",
                            "0gh 0issue 0list",
                            "0gh 0issue 0comment",
                            "0gh 0run 0view",
                            "0gh 0run 0list",
                            "0gh 0run 0watch",
                            "0gh 0repo 0view",
                            "0gh 0release 0view",
                            "0gh 0release 0list",
                        ]
                        .iter()
                        .any(|prefix| {
                            let whole = !prefix.ends_with(' ');
                            if whole {
                                spelled == prefix.as_bytes()
                            } else {
                                spelled.starts_with(prefix.as_bytes())
                            }
                        });
                    if !reads {
                        cd.mutable = true;
                        if cd.mutable_by.is_empty() {
                            cd.mutable_by = basename(token).to_vec();
                        }
                    }
                }
            }

            env_changed |= mentions_git_config_env(token);
            // Only these builtins set a variable named in an argument.
            if command_start {
                shell_head = record.clone();
            }
            if matches!(
                shell_head.as_slice(),
                b"0export"
                    | b"0unset"
                    | b"0declare"
                    | b"0typeset"
                    | b"0readonly"
                    | b"0local"
                    | b"0read"
            ) {
                target_changed |= mentions_git_target_env(token);
            }
            records.pop_front();
            if record_kind == b'3' || is_shell_command_separator(token) {
                // `>&2` and `2>&1` neither background nor start a command.
                if record == b"3&" && matches!(cd.previous.last(), Some(b'>' | b'<')) {
                    cd.previous = token.to_vec();
                    continue;
                }
                let next = records.front().map_or(&b""[..], Vec::as_slice);
                cd.boundary(token, next, command_start);
                command_start = true;
                // An assignment no git command took may stay.
                env_changed |= !at.env_args.is_empty() || at.env_dynamic;
                target_changed |= !at.target_args.is_empty() || at.target_dynamic;
                at = Context::default();
                fallback_skip = false;
                head_sub = false;
            } else {
                command_start = false;
            }
            cd.previous = token.to_vec();
        }
        (out.matched, out.text)
    }

    // The options of a wrapper and what comes before its command.
    fn wrapper(
        &mut self,
        wrapper: &[u8],
        records: &mut VecDeque<Record>,
        at: &mut Context,
        cd: &mut Cd,
        out: &mut Output,
    ) {
        cd.wrapped = true;
        // xargs appends words read from stdin.
        at.xargs |= wrapper == b"xargs";
        let targets = |at: &Context, gate: &Gate| {
            !at.target_args.is_empty()
                || !(gate.host.env)(b"GIT_DIR").is_empty()
                || !(gate.host.env)(b"GIT_WORK_TREE").is_empty()
        };
        match wrapper {
            // sudo and doas may run git with another HOME.
            b"sudo" | b"doas" => {
                at.env_dynamic = true;
                at.target_dynamic |= targets(at, self);
            }
            b"chroot" | b"nsenter" => {
                at.root_moved = format!(
                    "{} runs git under another root or namespace",
                    String::from_utf8_lossy(wrapper)
                );
            }
            _ => {}
        }
        let mut operands = wrapper_operands(wrapper);
        records.pop_front();
        // `env_split` outlives the option that set it, as the shell's does.
        let mut split: Record = Vec::new();
        while let Some(record) = records.front().cloned() {
            let record_kind = kind(&record);
            let token = word(&record);
            if token == b"--" {
                records.pop_front();
                break;
            }
            if token.first() != Some(&b'-') {
                if is_assignment_token(token) {
                    at.env_assignment(&record);
                    records.pop_front();
                    continue;
                }
                // `{}`, as in `xargs -I{}`, is a word.
                if record == b"3{" || record == b"3}" {
                    records.pop_front();
                    continue;
                }
                break;
            }
            let env = wrapper == b"env";
            let glued = |prefix: &[u8]| [&record[..1], &token[prefix.len()..]].concat();
            if env && matches!(token, b"-C" | b"--chdir") {
                records.pop_front();
                let Some(dir) = records.pop_front() else {
                    break;
                };
                at.append_wrapper_c_dir(&dir);
                continue;
            } else if env && token.starts_with(b"--chdir=") {
                at.append_wrapper_c_dir(&glued(b"--chdir="));
                records.pop_front();
                continue;
            } else if env && token.len() > 2 && token.starts_with(b"-C") {
                at.append_wrapper_c_dir(&glued(b"-C"));
                records.pop_front();
                continue;
            } else if env && matches!(token, b"-S" | b"--split-string") {
                records.pop_front();
                let Some(value) = records.front() else { break };
                split.clone_from(value);
            } else if env && token.len() > 2 && token.starts_with(b"-S") {
                split = glued(b"-S");
            } else if env && token.starts_with(b"--split-string=") {
                split = glued(b"--split-string=");
            } else if env
                && (matches!(token, b"-" | b"--ignore-environment" | b"--unset")
                    || token.starts_with(b"--unset=")
                    || glob(b"-[!-]*[iu]*", token)
                    || glob(b"-[iu]*", token))
            {
                // -i and -u remove variables that locate git configuration.
                at.env_dynamic = true;
                at.target_dynamic |= targets(at, self);
                split.clear();
            } else {
                split.clear();
            }
            let mut takes = false;
            if split.is_empty() {
                let (next, option, glued) = wrapper_option(wrapper, token);
                takes = next;
                let mut value = if glued.is_empty() {
                    Vec::new()
                } else {
                    [&record[..1], glued].concat()
                };
                if takes {
                    records.pop_front();
                    value = records.front().cloned().unwrap_or_default();
                }
                match (wrapper, option.as_slice()) {
                    (b"env", b"S") => split = value,
                    (b"env", b"C") | (b"sudo", b"D" | b"--chdir") => {
                        at.root_moved = format!(
                            "{} changes the directory git runs in",
                            String::from_utf8_lossy(wrapper)
                        );
                    }
                    (b"sudo", b"R" | b"--chroot") => {
                        at.root_moved = "sudo --chroot runs git under another root".to_string();
                    }
                    _ => {}
                }
            }
            if !split.is_empty() {
                records.pop_front();
                // env -S has escapes of its own: read it as shell words only
                // when every character means the same to both.
                let plain = split[1..]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"_./=:,+@%^~?*'\" \t-".contains(b));
                if kind(&split) != b'0' || !plain {
                    out.group();
                    out.unresolved("env -S splits a string only known at run time");
                    out.matched = true;
                    break;
                }
                self.child_code = true;
                prepend(records, git_gate_records(&split[1..], true));
                split.clear();
                continue;
            }
            // A word that may split, or be -C, may move the command.
            at.wrapper_dynamic |= record_kind != b'0';
            at.wrapper_dynamic |= takes
                && records
                    .front()
                    .is_some_and(|r| matches!(kind(r), b'1' | b'2'));
            records.pop_front();
        }
        // timeout's duration, flock's lock file and the like.
        while operands > 0 {
            let Some(record) = records.front() else { break };
            if ends_words(record) {
                break;
            }
            at.wrapper_dynamic |= !matches!(kind(record), b'0' | b'4');
            operands -= 1;
            records.pop_front();
        }
        // `flock FILE -c CODE` runs CODE with sh -c.
        if wrapper == b"flock"
            && records
                .front()
                .is_some_and(|r| r == b"0-c" || r == b"0--command")
        {
            let mut found = fallback::Found::default();
            if let Some(code) = records.get(1) {
                let code = word(code).to_vec();
                self.fallback_code(&code, false, &mut found);
            }
            if found.found {
                out.fallback(b"flock", found.flag || at.hooks_off);
            }
            records.drain(..records.len().min(2));
        }
    }
}

// A redirection to anything but a descriptor or /dev/null may write a config
// file.
fn writes_a_file(cmd: &[u8]) -> bool {
    if !cmd.contains(&b'>') {
        return false;
    }
    let ends = |text: &[u8], at: usize| {
        text.get(at)
            .is_none_or(|b| b" \t\n\x0b\x0c\r;&|)".contains(b))
    };
    // sed reads one line at a time.
    cmd.split(|b| *b == b'\n').any(|line| {
        // s/[0-9]*>&([0-9]+|-)([[:space:];&|)]|$)/\2/g
        let mut first = Vec::new();
        let mut i = 0;
        while i < line.len() {
            let digits = line[i..].iter().take_while(|b| b.is_ascii_digit()).count();
            let at = i + digits;
            if line[at..].starts_with(b">&") {
                let target = at + 2;
                let length = match line.get(target) {
                    Some(b'-') => 1,
                    _ => line[target..]
                        .iter()
                        .take_while(|b| b.is_ascii_digit())
                        .count(),
                };
                let end = target + length;
                if length > 0 && ends(line, end) {
                    first.extend(line.get(end));
                    i = end + 1;
                    continue;
                }
            }
            first.push(line[i]);
            i += 1;
        }
        // s/(&|[0-9]*)>>?[|]? *\/dev\/null([[:space:];&|)]|$)/\2/g
        let mut second = Vec::new();
        let mut i = 0;
        while i < first.len() {
            let mut at = i;
            if first[at] == b'&' {
                at += 1;
            } else {
                at += first[at..]
                    .iter()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
            }
            if first.get(at) == Some(&b'>') {
                at += 1;
                at += usize::from(first.get(at) == Some(&b'>'));
                at += usize::from(first.get(at) == Some(&b'|'));
                at += first[at..].iter().take_while(|b| **b == b' ').count();
                if first[at..].starts_with(b"/dev/null") {
                    let end = at + b"/dev/null".len();
                    if ends(&first, end) {
                        second.extend(first.get(end));
                        i = end + 1;
                        continue;
                    }
                }
            }
            second.push(first[i]);
            i += 1;
        }
        second.contains(&b'>')
    })
}

#[cfg(test)]
mod tests;
