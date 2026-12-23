//! Narrow rewrites before the literal and shell-expanded path passes.

use super::{allow, cwd::base, text::Shell, words};
use crate::holds;
use std::path::Path;

pub(super) fn echo_text(text: &[u8]) -> Vec<u8> {
    if !["echo '", "echo -", "printf '", "printf -"]
        .iter()
        .any(|s| text.starts_with(s.as_bytes()))
    {
        return text.to_vec();
    }
    let mut out = Vec::new();
    let mut redirected = false;
    let mut i = 0;
    while i < text.len() {
        let b = text[i];
        i += 1;
        match b {
            b'\'' if !redirected => {
                let Some(end) = text[i..].iter().position(|&c| c == b'\'') else {
                    return text.to_vec();
                };
                i += end + 1;
                out.extend(b"'_'");
            }
            b'>' if !redirected => {
                redirected = true;
                out.push(b);
                if text.get(i) == Some(&b) {
                    out.push(b);
                    i += 1;
                }
            }
            _ if b.is_ascii_alphanumeric() || b" \t_./:@%+,=-".contains(&b) => out.push(b),
            _ => return text.to_vec(),
        }
    }
    out
}

pub(super) fn request_sentence_end(text: &[u8]) -> Vec<u8> {
    let quoted = ["claude -p ", "claude --print ", "codex exec "]
        .iter()
        .find_map(|command| text.strip_prefix(command.as_bytes()));
    let Some((&quote @ (b'\'' | b'"'), quoted)) = quoted.and_then(<[u8]>::split_first) else {
        return text.to_vec();
    };
    let Some(end) = quoted.iter().position(|&b| b == quote) else {
        return text.to_vec();
    };
    let (request, rest) = (&quoted[..end], &quoted[end + 1..]);
    if request.starts_with(b"-")
        || quote == b'"' && request.iter().any(|b| b"$`\\".contains(b))
        || !matches!(rest.first(), None | Some(b' ' | b'\t'))
        || !rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b" \t_./:@%+,=-".contains(b))
    {
        return text.to_vec();
    }
    let mut out = text[..text.len() - quoted.len()].to_vec();
    let mut i = 0;
    while i < request.len() {
        if request[i..].starts_with(b" env.")
            && matches!(request.get(i + 5), None | Some(b' ' | b'\t' | b'\n'))
        {
            out.extend(b" _");
            i += 5;
        } else {
            out.push(request[i]);
            i += 1;
        }
    }
    out.extend(&quoted[end..]);
    out
}

fn excluded(mut value: &[u8], git: bool, newline: u8) -> bool {
    if value.len() >= 2 && matches!(value[0], b'\'' | b'"') && value.last() == value.first() {
        value = &value[1..value.len() - 1];
    } else if value.contains(&b'{') || value.contains(&b'}') {
        return false;
    }
    if git {
        let Some(rest) = [":!", ":^", ":(exclude)"]
            .iter()
            .find_map(|s| value.strip_prefix(s.as_bytes()))
        else {
            return false;
        };
        value = rest;
    } else if !value.starts_with(b"!") {
        return false;
    }
    !value
        .iter()
        .any(|b| *b == newline || b" \t\n\r\x0b\x0c'\"$`\\;|&<>()".contains(b))
}

pub(super) fn exclusions(text: &[u8], literal: bool) -> Vec<u8> {
    let Some(raw) = words::shell_command_words(text) else {
        return text.to_vec();
    };
    let newline = words::shell_words_marker(text);
    enum Git {
        Start,
        Other,
        Subcommand,
        Paths,
        Off,
    }
    let mut git = if literal
        || ["GIT_LITERAL_PATHSPECS", "--literal-pathspecs", "--no-index"]
            .iter()
            .any(|s| holds(&raw, s.as_bytes()))
    {
        Git::Off
    } else {
        Git::Start
    };
    let mut command = Vec::<u8>::new();
    let mut kept = Vec::new();
    let mut tokens = raw
        .split(|&b| b == b'\n')
        .filter(|w| !w.is_empty())
        .peekable();
    while let Some(token) = tokens.next() {
        if token == [newline] || matches!(token, b";" | b"&&" | b"||" | b"|" | b"&") {
            command.clear();
            if !matches!(git, Git::Off) {
                git = Git::Start;
            }
        } else if command.is_empty() {
            let name = base(token);
            if !words::is_assignment(token)
                && !matches!(
                    name,
                    b"env" | b"command" | b"sudo" | b"nice" | b"nohup" | b"time" | b"xargs"
                )
            {
                command.extend(name.iter().filter(|&&b| b != b'\'' && b != b'"'));
            }
        } else if command == b"rg" {
            if matches!(token, b"-g" | b"--glob" | b"--iglob")
                && tokens.next_if(|v| excluded(v, false, newline)).is_some()
            {
                continue;
            }
            if token
                .strip_prefix(b"--glob=")
                .or_else(|| token.strip_prefix(b"--iglob="))
                .is_some_and(|v| excluded(v, false, newline))
            {
                continue;
            }
        } else if command == b"git" {
            match git {
                Git::Start => {
                    git = match token {
                        b"grep" | b"diff" | b"log" | b"show" | b"status" | b"ls-files" | b"add" => {
                            Git::Subcommand
                        }
                        _ => Git::Other,
                    }
                }
                Git::Subcommand if token == b"--" => git = Git::Paths,
                Git::Subcommand | Git::Paths if token.contains(&b'<') || token.contains(&b'>') => {
                    git = Git::Off
                }
                Git::Paths if token.starts_with(b"-") => git = Git::Off,
                Git::Paths if excluded(token, true, newline) => continue,
                _ => (),
            }
        }
        kept.push(token);
    }
    allow::print_words(kept, newline)
}

pub(super) fn prose(text: &[u8], cwd: &Path, shell: Shell<'_>) -> Vec<u8> {
    let records = words::git_command_records(text, false);
    let fields = records
        .split(|&b| b == b'\n')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    let message = match fields.as_slice() {
        [b"0echo", msg]
        | [b"0printf", b"0%s" | b"0%s\\n", msg]
        | [b"0git", b"0commit", b"0-m" | b"0--message", msg] => msg.strip_prefix(b"0"),
        _ => None,
    };
    let Some(message) = message.filter(|s| {
        !s.starts_with(b"-")
            && s.iter().any(|b| b" \t".contains(b))
            && !s.contains(&b'$')
            && !s.contains(&b'\\')
    }) else {
        return text.to_vec();
    };
    let mut out = Vec::new();
    for word in message
        .split(|b| b" \t\n".contains(b))
        .filter(|s| !s.is_empty())
    {
        let mut candidate = word;
        while candidate.first().is_some_and(|b| b"\"'`<(".contains(b)) {
            candidate = &candidate[1..];
        }
        while candidate.last().is_some_and(|b| b"\"'`>,;:)".contains(b)) {
            candidate = &candidate[..candidate.len() - 1];
        }
        if !allow::is_source_module(candidate)
            || !allow::is_safe(&allow::normalize(candidate, shell.home), cwd, shell.path)
        {
            out.push(b' ');
            out.extend(word);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{cases, Outcome};

    #[test]
    fn narrow_rewrites_match_the_shell() {
        let cwd = crate::tests::fresh_dir("exceptions");
        for name in [
            "bash_strip_echo_literal_text",
            "bash_strip_request_sentence_end",
            "bash_strip_exclusion_operands",
            "bash_strip_source_module_prose",
        ] {
            for case in cases(name) {
                let text = case.input.as_bytes();
                let stdout = match name {
                    "bash_strip_echo_literal_text" => echo_text(text),
                    "bash_strip_request_sentence_end" => request_sentence_end(text),
                    "bash_strip_exclusion_operands" => exclusions(text, false),
                    _ => prose(
                        text,
                        &cwd,
                        Shell {
                            home: b"/h",
                            path: b"/bin",
                        },
                    ),
                };
                let got = Outcome {
                    status: 0,
                    stdout,
                    stderr: vec![],
                    globals: vec![],
                };
                for (locale, expected) in case.outcomes {
                    assert_eq!(got, expected, "{locale} {name} {:?}", case.input);
                }
            }
        }
        std::fs::remove_dir(cwd).unwrap();
    }
}
