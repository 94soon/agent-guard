//! Narrow rewrites of a command that names a protected path.

use super::{allow, text::Shell, words};
use std::path::Path;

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
            "bash_strip_request_sentence_end",
            "bash_strip_source_module_prose",
        ] {
            for case in cases(name) {
                let text = case.input.as_bytes();
                let stdout = match name {
                    "bash_strip_request_sentence_end" => request_sentence_end(text),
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
