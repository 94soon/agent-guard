//! bash_personal_config_write and container_session_boundary.

use std::os::unix::ffi::OsStrExt;

use serde_json::Value;

use super::patterns::{Refusal, Step3};
use super::text::*;
use crate::Step;

// bash_personal_config_write: whether the text is refused.
pub(crate) fn writes_personal_config(text: &[u8]) -> bool {
    let folded = text.to_ascii_lowercase();
    if ![
        "agent-guard/policies",
        "agent-guard/settings",
        ".config/agent-guard",
    ]
    .iter()
    .any(|p| has(&folded, p))
    {
        return false;
    }
    let mut text = text.to_vec();
    for benign in ["2>&1", "1>&2", ">&2", ">&1", ">/dev/null", "> /dev/null"] {
        while let Some(at) = find(&text, benign.as_bytes()) {
            text.splice(at..at + benign.len(), [b' ']);
        }
    }
    if text.contains(&b'>') {
        return true;
    }
    let mut words = vec![b' '];
    words.extend(captured(
        text.iter()
            .map(|b| if b";&|()`\n\t".contains(b) { b' ' } else { *b })
            .collect(),
    ));
    words.push(b' ');
    let blank = |b: u8| b" \t\n\x0b\x0c\r".contains(&b);
    // `*[[:space:]/]NAME[[:space:]]*`: what follows that blank, for each use.
    let after = |name: &str| -> Vec<&[u8]> {
        (1..words.len())
            .filter_map(|i| {
                let rest = words[i..].strip_prefix(name.as_bytes())?;
                let (first, rest) = rest.split_first()?;
                ((blank(words[i - 1]) || words[i - 1] == b'/') && blank(*first)).then_some(rest)
            })
            .collect()
    };
    // An option word later on: `*[[:space:]]*[[:space:]]-i*`.
    let later = |rest: &[u8], options: &[&str]| {
        (0..rest.len()).any(|i| {
            blank(rest[i])
                && options
                    .iter()
                    .any(|o| rest[i + 1..].starts_with(o.as_bytes()))
        })
    };
    const IN_PLACE: [&str; 4] = ["-i", "-li", "-ni", "-pi"];
    "cp mv ln rm rmdir unlink install tee touch mkdir chmod chown chgrp chflags truncate dd rsync ditto ed ex vi vim nvim nano"
        .split(' ')
        .any(|name| !after(name).is_empty())
        || after("sed")
            .iter()
            .any(|rest| rest.starts_with(b"-i") || later(rest, &["-i"]) || has(rest, "--in-place"))
        || after("perl")
            .iter()
            .any(|rest| IN_PLACE.iter().any(|o| rest.starts_with(o.as_bytes())) || later(rest, &IN_PLACE))
}

const RUNTIME: &str = "(^|[^[:alnum:]_.-])(docker|podman|nerdctl)";
// A piece of one shell word: a plain character, a quoted part, an escape.
const PIECE: &str = r#"([^[:space:];|&"'\\]|"([^"\\]|\\.)*"|'[^']*'|\\.)"#;
const QUOTE: &str = r#"["']?"#;
const DB_CLIENT: &str = "(^|[^[:alnum:]_.-])(psql|pg_dump|pg_dumpall|pg_restore|mysql|mysqldump|mariadb|mariadb-dump|mongosh|mongo|mongodump|mongoexport|redis-cli|valkey-cli|sqlite3|clickhouse-client|clickhouse|cqlsh|sqlcmd)([^[:alnum:]_.-]|$)";
const ROLE_INVALID: &str = "AGENT_GUARD_SESSION_ROLE is set to a value that is not accepted (accepted values: review, or unset or empty for no effect)";

fn held(who: &str, reason: &'static str, text: &str) -> Refusal {
    Refusal {
        stderr: format!("agent-guard: blocked container command{who}: reason={reason}; {text}\n"),
        reason: Some(reason),
    }
}
const REVIEW: &str = " from a review session";

// The joined lines of a command text, as `$(printf | awk)` holds them.
fn joined(text: &[u8]) -> Vec<u8> {
    let mut records = lines(text).into_iter();
    let mut out = Vec::new();
    while let Some(record) = records.next() {
        let mut line = record.to_vec();
        while line.last() == Some(&b'\\') {
            line.pop();
            line.push(b' ');
            match records.next() {
                Some(next) => line.extend_from_slice(next),
                None => break,
            }
        }
        out.extend(line);
        out.push(b'\n');
    }
    captured(out)
}

fn line_of(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(part);
        out.push(b'\n');
    }
    out
}

impl Step3<'_> {
    // container_session_boundary: how it refuses `text`.
    pub(crate) fn container_refusal(&self, text: &[u8], workdir: &[u8]) -> Step<Option<Refusal>> {
        let role = self.role;
        if role.is_empty() {
            if find(self.input, b"\"agent_type\"").is_none() {
                return Ok(None);
            }
            let event: Option<Value> = serde_json::from_slice(self.input).ok();
            let review = event
                .as_ref()
                .and_then(|e| e.get("agent_type"))
                .and_then(Value::as_str)
                .is_some_and(|t| t.to_ascii_lowercase().contains("review"));
            if !review {
                return Ok(None);
            }
        }
        let option = format!("-{PIECE}*([[:space:]]+{PIECE}+)?");
        // A redirection, with the target it may take.
        let redirect = format!("&?[0-9]*[<>]+&?[^[:space:];|&]*([[:space:]]+{PIECE}+)?");
        let words = format!("{option}|{redirect}|[^[:space:];|&]*[$`][^[:space:];|&]*");
        let q = QUOTE;
        let exec = format!(
            "{RUNTIME}(-compose)?{q}([[:space:]]+({words}|{q}(container|compose){q}))*[[:space:]]+{q}exec{q}"
        );
        let text = joined(text);
        let names_runtime = format!("{RUNTIME}(-compose)?([^[:alnum:]_.-]|$)");
        if self.grep_quiet(&line_of(&[&text]), &names_runtime)? == 1 {
            return Ok(None);
        }
        if !role.is_empty() && role != b"review" {
            return Ok(Some(held("", "bash_container_session_role_invalid", &format!(
                "the cause is the session's environment, not this command: {ROLE_INVALID}, so every command that names docker, podman or nerdctl is refused, even as a plain word or a path. To fix it, the user sets AGENT_GUARD_SESSION_ROLE=review or unsets it and restarts the session; do not retry the command in another form."
            ))));
        }
        if !self.shell.home.is_empty() {
            let list = [
                self.shell.home,
                b"/.config/agent-guard/protected-containers.txt",
            ]
            .concat();
            let list = std::path::Path::new(std::ffi::OsStr::from_bytes(&list));
            if std::fs::symlink_metadata(list).is_ok() {
                let readable = std::fs::metadata(list)
                    .ok()
                    .filter(std::fs::Metadata::is_file)
                    .and_then(|_| std::fs::read(list).ok());
                let Some(bytes) = readable else {
                    return Ok(Some(held(REVIEW, "bash_container_policy_unreadable",
                        "protected-containers.txt exists but is not a readable file, so the command cannot be checked against it. Ask the user to repair the file; do not retry the command in another form."
                    )));
                };
                let mut names = Vec::new();
                for record in split_lines(bytes.strip_suffix(b"\n").unwrap_or(&bytes)) {
                    let mut name = trim_blanks(record.strip_suffix(b"\r").unwrap_or(record));
                    while let [rest @ .., b' ' | b'\t'] = name {
                        name = rest;
                    }
                    if !name.is_empty() && name[0] != b'#' {
                        names.extend_from_slice(name);
                        names.push(b'\n');
                    }
                }
                let names = captured(names);
                if !names.is_empty() {
                    let haystack = line_of(&[&text, workdir, self.compose_project]);
                    let args: [&[u8]; 4] = [b"-F", b"-q", b"-e", &names];
                    if self.grep(&args, &haystack)?.0 != 1 {
                        return Ok(Some(held(REVIEW, "bash_container_protected_stack",
                            "the command names a container stack listed in protected-containers.txt, which another session owns. Ask the session that owns the stack to run the check and report the result; do not retry it in another form."
                        )));
                    }
                }
            }
        }
        let exec_end = format!("{exec}([[:space:]]|$)");
        let args: [&[u8]; 3] = [b"-E", b"-e", exec_end.as_bytes()];
        let (status, found) = self.grep(&args, &line_of(&[&text]))?;
        if status == 1 {
            return Ok(None);
        }
        // Lines a failed grep did not print are read as holding an expansion.
        let found = if status == 0 {
            captured(found)
        } else {
            b"$".to_vec()
        };
        if self.grep_quiet(&line_of(&[&text]), DB_CLIENT)? != 1 {
            return Ok(Some(held(REVIEW, "bash_container_db_client",
                "a container exec comes with a database client, and these sessions do not query a database inside a container. Ask the session that owns the database for the rows or the schema you need; do not retry it in another form."
            )));
        }
        if !found.contains(&b'$') && !found.contains(&b'`') {
            // Outside compose, a target of hexadecimal digits can be an ID.
            let hex = format!(
                "{RUNTIME}{q}([[:space:]]+({words}|{q}container{q}))*[[:space:]]+{q}exec{q}([[:space:]]+({option}|{redirect}))*[[:space:]]+{q}[0-9a-f]+{q}([[:space:];|&]|$)"
            );
            if self.grep_quiet(&line_of(&[&found]), &hex)? == 1 {
                return Ok(None);
            }
        }
        Ok(Some(held(REVIEW, "bash_container_unresolved_target",
            "a container exec line holds a variable, a command substitution or a target that can be a container ID, so the stack it reaches cannot be read from the command. Name the container and the compose project literally to have the command checked, or ask the session that owns them to run it."
        )))
    }
}
