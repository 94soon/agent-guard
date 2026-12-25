//! check_bash_command from the live probe's successor to the end of the
//! deny-bash-patterns step: the personal settings write, the exemptions, the
//! container boundary, the pattern match and the block report. The regular
//! expressions are the CLI's, matched by the same grep.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};

use super::code::{neutralize_search_words, shell_code_texts, strip_safe_env_lookups};
use super::guard::writes_personal_config;
use super::heredoc::{consumers_inert, Heredocs};
use super::lines::worth_grepping;
use super::message::{reads_as_written, strip_message_values};
use super::text::*;
use super::tree::judge::{changes_personal_config, World};
use super::words::{
    bash_join_quoted_words, bash_pattern_copies, bash_quoting_may_hide_name, shell_command_words,
};
use crate::Step;

// DENY_PATTERN_PER_COMMAND, the entry read per command, known by its text.
pub(crate) const PER_COMMAND: &[u8] = b"(curl|wget).*(TOKEN|SECRET|PASSWORD|API[_-]?KEY|ACCESS[_-]?KEY)|[$][{]?[#!]?[A-Za-z0-9_]*(TOKEN|SECRET|PASSWORD|API_?KEY|ACCESS_?KEY).*(curl|wget)";

// How the CLI ends a call this step refuses.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub stderr: String,
    pub reason: Option<&'static str>,
}

pub(crate) struct Step3<'a> {
    pub shell: Shell<'a>,
    // The hook input as received.
    pub input: &'a [u8],
    // AGENT_GUARD_SESSION_ROLE and COMPOSE_PROJECT_NAME.
    pub role: &'a [u8],
    pub compose_project: &'a [u8],
    // The plugin root, whose config holds the deny list.
    pub root: &'a Path,
    pub host: &'a str,
    pub grep: PathBuf,
}

fn refused(lines: &[String]) -> Refusal {
    Refusal {
        stderr: lines.join("\n") + "\n",
        reason: None,
    }
}

// A pattern line is one grep -Ev '^[[:space:]]*(#|$)' keeps.
fn active(line: &[u8]) -> bool {
    let start = line.iter().find(|b| !b" \t\r\x0b\x0c".contains(b));
    !matches!(start, None | Some(b'#'))
}

// The result of deny_patterns_match: grep's status, and whether the entry read
// per command took part.
struct Match {
    status: i32,
    scoped: bool,
}

impl Step3<'_> {
    pub(crate) fn grep(&self, args: &[&[u8]], input: &[u8]) -> Step<(i32, Vec<u8>)> {
        let mut command = std::process::Command::new(&self.grep);
        command
            .args(args.iter().map(|a| OsStr::from_bytes(a)))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        let input = input.to_vec();
        let mut reader = None;
        let status = crate::run_child(&mut command, "bash-grep-start", |child| {
            if let Some(mut stdin) = child.stdin.take() {
                // A grep that quits early closes the pipe.
                std::thread::spawn(move || stdin.write_all(&input));
            }
            if let Some(mut stdout) = child.stdout.take() {
                reader = Some(std::thread::spawn(move || {
                    let mut out = Vec::new();
                    stdout.read_to_end(&mut out).map(|_| out)
                }));
            }
        })?;
        let out = reader
            .ok_or("bash-grep-status")?
            .join()
            .map_err(|_| "bash-grep-status")?
            .map_err(|_| "bash-grep-status")?;
        // A grep a signal ended has the shell's status for it: a failed one.
        let code = status.code().or(status.signal().map(|n| 128 + n));
        Ok((code.ok_or("bash-grep-status")?, out))
    }

    pub(crate) fn grep_quiet(&self, input: &[u8], pattern: &str) -> Step<i32> {
        Ok(self
            .grep(&[b"-E", b"-q", b"-e", pattern.as_bytes()], input)?
            .0)
    }

    fn grep_any(&self, patterns: &[&[u8]], text: &[u8]) -> Step<i32> {
        if patterns.is_empty() {
            return Ok(1);
        }
        let mut args: Vec<&[u8]> = vec![b"-E", b"-q"];
        for pattern in patterns {
            args.extend([b"-e".as_slice(), pattern]);
        }
        let input = [&*worth_grepping(patterns, text), b"\n"].concat();
        Ok(self.grep(&args, &input)?.0)
    }

    // deny_patterns_match
    fn deny_match(&self, patterns: &[&[u8]], text: &[u8]) -> Step<Match> {
        let plain = |status| Match {
            status,
            scoped: false,
        };
        let status = self.grep_any(patterns, text)?;
        if status != 0 || !patterns.contains(&PER_COMMAND) {
            return Ok(plain(status));
        }
        let rest: Vec<&[u8]> = patterns
            .iter()
            .copied()
            .filter(|p| *p != PER_COMMAND)
            .collect();
        let status = self.grep_any(&rest, text)?;
        if status != 1 {
            return Ok(plain(status));
        }
        Ok(if network_command_holds(text) {
            Match {
                status: 0,
                scoped: true,
            }
        } else {
            plain(1)
        })
    }

    // bash_match_words: where the entry matches, as `word N` or `words N, M`;
    // Some(None) when the text as written holds no match, None when the search
    // for one failed.
    pub(crate) fn match_words(&self, text: &[u8], pattern: &[u8]) -> Step<Option<Option<String>>> {
        let input = [text, b"\n"].concat();
        let (status, found) = self.grep(&[b"-n", b"-o", b"-E", b"-e", pattern], &input)?;
        if status != 0 {
            return Ok((status == 1).then_some(None));
        }
        let text_lines = lines(text);
        let mut base = vec![0];
        for line in &text_lines {
            base.push(base[base.len() - 1] + line.len() + 1);
        }
        let (mut offsets, mut from, mut last) = (Vec::new(), 0, 0);
        for record in split_lines(found.strip_suffix(b"\n").unwrap_or(&found)) {
            let Some(colon) = record.iter().position(|b| *b == b':') else {
                continue;
            };
            let number = std::str::from_utf8(&record[..colon])
                .ok()
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(0);
            let matched = &record[colon + 1..];
            if number < 1 || number > text_lines.len() || matched.is_empty() {
                continue;
            }
            if number != last {
                (from, last) = (0, number);
            }
            let line = text_lines[number - 1];
            let Some(p) = find(line.get(from..).unwrap_or_default(), matched) else {
                continue;
            };
            let p = p + from;
            from = p + matched.len();
            // The first character of the match that belongs to a word.
            let j = matched
                .iter()
                .position(|b| !b" \t;|&(`".contains(b))
                .unwrap_or(0);
            offsets.push(base[number - 1] + p + j + 1);
            if offsets.len() == 3 {
                break;
            }
        }
        let mut words: Vec<usize> = Vec::new();
        for offset in offsets {
            let prefix = captured(text[..offset.min(text.len())].to_vec());
            let word = shell_command_words(&prefix).map_or(0, |out| {
                split_lines(out.strip_suffix(b"\n").unwrap_or(&out))
                    .into_iter()
                    .filter(|w| *w != b"\x1c")
                    .count()
            });
            if !words.contains(&word) {
                words.push(word);
            }
        }
        let list: Vec<String> = words.iter().map(usize::to_string).collect();
        Ok(Some(match list.len() {
            0 => None,
            1 => Some(format!("word {}", list[0])),
            _ => Some(format!("words {}", list.join(", "))),
        }))
    }

    // The lines a match of the deny list prints, for the host's wording.
    fn report(
        &self,
        file: &[u8],
        path: &Path,
        matched: &[u8],
        where_text: &[u8],
        scoped: bool,
    ) -> Step<Refusal> {
        let mut out = vec!["agent-guard: blocked risky shell command by deny pattern".to_string()];
        for (number, line) in file.split(|b| *b == b'\n').enumerate() {
            if !active(line) || !scoped && line == PER_COMMAND {
                continue;
            }
            if self.grep_any(&[line], matched)? != 0 {
                continue;
            }
            let number = number + 1;
            let at = if where_text.is_empty() {
                " in quoted text that a shell runs".to_string()
            } else {
                self.match_words(where_text, line)?.flatten().map_or(String::new(), |words| {
                    format!(" at {words} of the command (counted over the full command text; operators such as && and ; count as words)")
                })
            };
            out.push(format!(
                "agent-guard: matched deny-bash-patterns line {number} ({}){at}",
                path.display()
            ));
            // cut counts characters; the bundled entries are ASCII.
            let entry = std::str::from_utf8(line).map_err(|_| "bash-patterns")?;
            let entry = match entry.get(..117) {
                Some(head) if entry.len() > 120 => format!("{head}..."),
                _ => entry.to_string(),
            };
            out.push(format!("agent-guard: deny-bash-patterns entry: {entry}"));
            break;
        }
        let (read, next) = if self.host == "codex" {
            (
                "Read an ordinary file with a shell command on that file alone",
                "If the text was only a document body, write the file with apply_patch",
            )
        } else {
            (
                "Read files with the Read tool",
                "If the text was only a document body or a search pattern, write the file with the Write tool, or search with the Grep tool if your session has it and otherwise with grep -f, git grep -f or rg -f given a pattern file written with the Write tool",
            )
        };
        out.push(format!("agent-guard: this command prints, captures or sends a secret value (an environment dump, a credential store read, a token in a request); do not retry it in another form. {read}, and let the program that needs a secret read it from its own environment or config."));
        out.push(format!(
            "agent-guard: {next}; if a secret value itself is needed, ask the user."
        ));
        Ok(refused(&out))
    }

    // The deny-bash-patterns step over `cmd`, the command less its trailing
    // newlines, run in `workdir`.
    fn deny_patterns(&self, cmd: &[u8], workdir: &[u8]) -> Step<Option<Refusal>> {
        let path = self.root.join("config/deny-bash-patterns.txt");
        let file = std::fs::read(&path).map_err(|_| "bash-patterns")?;
        let patterns: Vec<&[u8]> = file.split(|b| *b == b'\n').filter(|l| active(l)).collect();
        if patterns.is_empty() {
            return Ok(None);
        }
        let heredocs = Heredocs {
            shell: self.shell,
            input: self.input,
        };
        let mut pattern_cmd = strip_message_values(self.shell, cmd);
        pattern_cmd = strip_safe_env_lookups(&pattern_cmd);
        if (pattern_cmd.contains(&b'`') || has(&pattern_cmd, "$("))
            && (pattern_cmd.contains(&b'\'') || has(&pattern_cmd, "<<"))
        {
            let literal = heredocs.neutralize_literal_substitutions(&pattern_cmd);
            if !literal.is_empty() {
                pattern_cmd = literal;
            }
        }
        let mut base = pattern_cmd;
        let mut pattern_cmd = bash_pattern_copies(&base);
        if has(&pattern_cmd, "docker")
            || has(&pattern_cmd, "podman")
            || has(&pattern_cmd, "nerdctl")
        {
            if let Some(refusal) = self.container_refusal(&pattern_cmd, workdir)? {
                let mut view = Vec::new();
                if !reads_as_written(&base) {
                    view = neutralize_search_words(self.shell, &base).unwrap_or_default();
                    if bash_quoting_may_hide_name(&view) {
                        let joined = captured(bash_join_quoted_words(&view));
                        if joined != view {
                            view.push(b'\n');
                            view.extend(joined);
                        }
                    }
                }
                let held = if view.is_empty() {
                    Some(refusal)
                } else {
                    self.container_refusal(&view, workdir)?
                };
                if held.is_some() {
                    return Ok(held);
                }
            }
        }
        let mut found = self.deny_match(&patterns, &pattern_cmd)?;
        let mut where_text = cmd.to_vec();
        if found.status == 0 && has(&base, "<<") {
            let data = heredocs.strip_bodies(&base);
            if data != base && consumers_inert(self.shell, &records_of(&data, false), true) {
                base = data;
                pattern_cmd = bash_pattern_copies(&base);
                found = self.deny_match(&patterns, &pattern_cmd)?;
            }
        }
        if found.status == 0 && !reads_as_written(&base) {
            if let Some(view) = neutralize_search_words(self.shell, &base).filter(|v| !v.is_empty())
            {
                pattern_cmd = bash_pattern_copies(&view);
                found = self.deny_match(&patterns, &pattern_cmd)?;
                if base == cmd {
                    where_text = view;
                }
            }
        }
        if found.status == 1 && may_run_quoted_text(&base) {
            if let Some(program) = shell_code_texts(&base, false, 0).map(captured) {
                if !program.is_empty() {
                    let copies = bash_pattern_copies(&program);
                    found = self.deny_match(&patterns, &copies)?;
                    if found.status == 0 {
                        pattern_cmd = copies;
                        where_text.clear();
                    } else if found.status != 1 {
                        found.status = 2;
                    }
                }
            }
        }
        match found.status {
            0 => Ok(Some(self.report(
                &file,
                &path,
                &pattern_cmd,
                &where_text,
                found.scoped,
            )?)),
            1 => Ok(None),
            _ => Ok(Some(refused(&[
                "agent-guard: deny-bash-patterns scan failed; refusing to allow command"
                    .to_string(),
            ]))),
        }
    }

    // check_bash_command after the live probe, up to the variable write check.
    pub(crate) fn check(&self, cmd: &[u8], workdir: &[u8]) -> Step<Option<Refusal>> {
        let here = Path::new(OsStr::from_bytes(workdir));
        if writes_personal_config(cmd)
            && changes_personal_config(cmd, &World::new(self.shell, here))
        {
            let mut refusal = refused(&["agent-guard: blocked command: reason=bash_personal_config_write; it writes to the agent-guard personal configuration (~/.config/agent-guard), whose files can loosen protection, so only the user changes them".to_string()]);
            refusal.reason = Some("bash_personal_config_write");
            return Ok(Some(refusal));
        }
        self.deny_patterns(cmd, workdir)
    }
}

// The two cases that decide whether a command may hold text a shell runs.
fn may_run_quoted_text(base: &[u8]) -> bool {
    if !has_any(base, b"'\"\\`") && !has(base, "$(") && !has(base, "<(") {
        return false;
    }
    let after_blank = |word: &str| {
        (0..base.len()).any(|i| {
            base[i..].starts_with(word.as_bytes())
                && base
                    .get(i + word.len())
                    .is_some_and(|b| b" \t\n\x0b\x0c\r".contains(b))
        })
    };
    let names_sh = base.ends_with(b"sh")
        || (0..base.len()).any(|i| {
            base[i..].starts_with(b"sh")
                && base
                    .get(i + 2)
                    .is_some_and(|b| !(is_name_byte(*b) || b".-".contains(b)))
        });
    names_sh
        || [
            "eval", "source", ". ", "xargs", "python", "perl", "ruby", "node", "php", "$(", "`",
        ]
        .iter()
        .any(|w| has(base, w))
        || ["trap", "watch", "su"].iter().any(|w| after_blank(w))
}

// /[$][{]?[#!]?[A-Za-z0-9_]*(TOKEN|SECRET|PASSWORD|API_?KEY|ACCESS_?KEY)/
fn names_secret_variable(t: &[u8]) -> bool {
    (0..t.len()).any(|i| {
        if t[i] != b'$' {
            return false;
        }
        let mut rest = &t[i + 1..];
        rest = rest.strip_prefix(b"{").unwrap_or(rest);
        if matches!(rest.first(), Some(b'#' | b'!')) {
            rest = &rest[1..];
        }
        let name = &rest[..rest.iter().take_while(|b| is_name_byte(**b)).count()];
        [
            "TOKEN",
            "SECRET",
            "PASSWORD",
            "APIKEY",
            "API_KEY",
            "ACCESSKEY",
            "ACCESS_KEY",
        ]
        .iter()
        .any(|w| has(name, w))
    })
}

// /(curl|wget).*(TOKEN|SECRET|PASSWORD|API[_-]?KEY|ACCESS[_-]?KEY)/
fn sends_secret_name(t: &[u8]) -> bool {
    let Some(at) = [find(t, b"curl"), find(t, b"wget")]
        .into_iter()
        .flatten()
        .min()
    else {
        return false;
    };
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "APIKEY",
        "API_KEY",
        "API-KEY",
        "ACCESSKEY",
        "ACCESS_KEY",
        "ACCESS-KEY",
    ]
    .iter()
    .any(|w| has(&t[at + 4..], w))
}

// bash_network_command_scope: whether the per-command entry's match stands.
pub(crate) fn network_command_holds(text: &[u8]) -> bool {
    let records = records_of(text, true);
    let rec = split_lines(&records);
    let n = rec.len();
    if n == 0 {
        return true;
    }
    let (mut depth, mut command_position, mut start, mut fed) = (0i32, true, 0, false);
    for i in 0..=n {
        let mut separator: &[u8] = b"";
        if i < n {
            let kind = rec[i].first().copied().unwrap_or(0);
            let v = rec[i].get(1..).unwrap_or_default();
            if kind == b'2' {
                return true;
            }
            if kind == b'3' && matches!(v, b"(" | b"{" | b"[") {
                depth += 1;
                command_position = true;
                continue;
            }
            if kind == b'3' && matches!(v, b")" | b"}" | b"]")
                || kind == b'0' && command_position && matches!(v, b"fi" | b"done" | b"esac")
            {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
                command_position = false;
                continue;
            }
            if kind == b'0' && command_position && is_one_of(v, "if while until for case select") {
                depth += 1;
                continue;
            }
            // The & of 2>&1, |& or &> is no separator.
            if kind == b'3'
                && v == b"&"
                && (i > 0
                    && (matches!(rec[i - 1].last(), Some(b'<' | b'>')) || rec[i - 1] == b"0|")
                    || rec.get(i + 1).is_some_and(|r| r.starts_with(b"0>")))
            {
                continue;
            }
            if kind == b'0' && matches!(v, b";" | b"&&" | b"||" | b"|") || kind == b'3' && v == b"&"
            {
                command_position = true;
                if depth > 0 {
                    continue;
                }
                separator = v;
            } else {
                command_position = kind == b'0' && is_one_of(v, "! do then else elif time");
                continue;
            }
        }
        if start < i && stage_holds(&rec[start..i], &mut fed) {
            return true;
        }
        if separator != b"|" {
            fed = false;
        }
        start = i + 1;
    }
    depth != 0
}

// Whether the match holds in the records of one stage of a pipeline; `fed`
// says an earlier stage sent a secret-named variable down it.
fn stage_holds(records: &[&[u8]], fed: &mut bool) -> bool {
    let mut t = Vec::new();
    for r in records {
        t.push(b' ');
        t.extend_from_slice(r.get(1..).unwrap_or_default());
    }
    if !has(&t, "curl") && !has(&t, "wget") {
        *fed |= names_secret_variable(&t);
        return false;
    }
    let program = records.iter().find(|r| {
        !(r.first().is_some_and(|k| b"014".contains(k))
            && is_assignment(r.get(1..).unwrap_or_default()))
    });
    let is_client = program.is_some_and(|r| {
        r.first() == Some(&b'0') && matches!(basename(&r[1..]), b"curl" | b"wget")
    });
    !is_client || *fed || sends_secret_name(&t)
}
