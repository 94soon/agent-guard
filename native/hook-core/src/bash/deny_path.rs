//! The regex of a deny-read entry (bin/lib/bash-paths.sh). An entry with a
//! character outside printable ASCII is left to the CLI, which reads it once
//! per locale reading; the bundled list holds none.
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};

use crate::{printable_ascii, run_limited, Step};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    Literal,
    ShellExpanded,
    // shell-expanded-starless-positions: no one-character star.
    Starless,
}

const ANY: &str = r"[^[:space:]<>|;&`$()]*";
const GAP: &str = r"\*([^[:space:]<>|;&`$()/]*\*)?";

// A backslash stays as it is: the CLI's '\\' case pattern is two of them.
fn escaped(ch: u8) -> Vec<u8> {
    if br".^$+?()[]{}|".contains(&ch) {
        vec![b'\\', ch]
    } else {
        vec![ch]
    }
}

// deny_path_char_hex_pattern.
fn hex_pattern(ch: u8) -> Option<String> {
    let code = match ch {
        _ if ch.is_ascii_alphanumeric() => ch.to_ascii_lowercase(),
        b'.' | b'_' | b'-' => ch,
        _ => return None,
    };
    let (high, low) = (code >> 4, code & 15);
    Some(if low < 10 {
        format!("{high}[{low}]")
    } else {
        let digit = char::from(b'a' + low - 10);
        format!("{high}[{digit}{}]", digit.to_ascii_uppercase())
    })
}

// deny_path_pin_char_pattern, for a letter or digit.
fn pin(ch: u8) -> String {
    let c = char::from(ch);
    match hex_pattern(ch) {
        Some(hex) => format!(r"({c}|\[[^]]*{c}[^]]*\]|\\x{hex})"),
        None => format!(r"({c}|\[[^]]*{c}[^]]*\])"),
    }
}

// deny_path_shell_expansion_char_pattern.
fn expansion_char(ch: u8) -> String {
    let literal = String::from_utf8_lossy(&escaped(ch)).into_owned();
    let hex = hex_pattern(ch).map_or(String::new(), |hex| format!(r"|\\x{hex}"));
    match ch {
        b'/' => literal,
        b'.' if hex.is_empty() => literal,
        b'.' => format!("({literal}{hex})"),
        _ => {
            let bracket = if ch.is_ascii_alphabetic() {
                r"\[[^]]*[^]0-9-][^]]*\]"
            } else {
                r"\[[^]]+\]"
            };
            format!(r"({literal}{hex}|\?|\*|{bracket})")
        }
    }
}

// deny_path_sx_prefixes: any prefix of the parts, possibly empty.
fn prefixes(parts: &[String]) -> String {
    let open = parts
        .iter()
        .fold(String::new(), |out, part| out + "(" + part);
    open + &")?".repeat(parts.len())
}

// deny_path_sx_suffixes.
fn suffixes(parts: &[String]) -> String {
    parts
        .iter()
        .fold(String::new(), |out, part| format!("({out}{part})?"))
}

// deny_path_shell_expanded_fragment for a printable ASCII entry.
fn expanded_fragment(entry: &[u8], mode: Mode) -> String {
    let n = entry.len();
    // c: the entry character; t: the same, but an entry `*` matches only
    // stars; p: c with each component's first letter pinned.
    let (mut c, mut t, mut p) = (Vec::new(), Vec::new(), Vec::new());
    let (mut full, mut alnum_segments, mut pinned) = (String::new(), 0, false);
    for &ch in entry {
        let (one, tail) = if ch == b'*' {
            (ANY.to_string(), r"\**".to_string())
        } else {
            (expansion_char(ch), expansion_char(ch))
        };
        let mut lead = one.clone();
        if ch == b'/' {
            pinned = false;
        } else if !pinned && ch.is_ascii_alphanumeric() {
            pinned = true;
            alnum_segments += 1;
            lead = pin(ch);
        }
        if mode == Mode::Starless {
            full += &one.replacen(r"|\*|", "|", 1);
        } else {
            full += &one;
        }
        c.push(one);
        t.push(tail);
        p.push(lead);
    }

    // deny_path_spanning_component_alternatives, for each component a..b.
    let mut alternatives = String::new();
    let mut a = 0;
    for b in 0..=n {
        if b < n && entry[b] != b'/' {
            continue;
        }
        let start = std::mem::replace(&mut a, b + 1);
        if b == start {
            continue;
        }
        let component = &entry[start..b];
        let first = component.iter().position(u8::is_ascii_alphanumeric);
        let first = first.map(|at| start + at);
        let last = component.iter().rposition(u8::is_ascii_alphanumeric);
        let dot = entry[start] == b'.';
        let (before, after) = (p[..start].concat(), p[b..].concat());
        let tails = suffixes(&c[start..b]);
        // The leading dot of a component is mandatory in every prefix.
        let from = start + usize::from(dot);
        let heads = c[start..from].concat() + &prefixes(&c[from..b]);
        if alnum_segments > usize::from(first.is_some()) {
            alternatives += &format!("|{before}{heads}{GAP}{tails}{after}");
            continue;
        }
        let (Some(first), Some(last)) = (first, last.map(|at| start + at)) else {
            continue;
        };
        let end = first.max(start + 1);
        if end < b {
            let head = p[start..=end].concat() + &prefixes(&c[end + 1..b]);
            alternatives += &format!("|{before}{head}{GAP}{tails}{after}");
        }
        if dot {
            let tail = suffixes(&t[start..last]) + &pin(entry[last]) + &t[last + 1..b].concat();
            alternatives += &format!("|{before}{heads}{GAP}{tail}{after}");
        }
    }
    if alternatives.is_empty() {
        full
    } else {
        format!("({full}{alternatives})")
    }
}

// deny_path_command_regex: the ERE that finds `entry` in a command.
pub(crate) fn command_regex(entry: &[u8], mode: Mode) -> Step<Vec<u8>> {
    let (converted, lead) = if mode == Mode::Literal {
        let mut out = Vec::new();
        for &ch in entry {
            match ch {
                b'*' => out.extend_from_slice(ANY.as_bytes()),
                _ => out.extend(escaped(ch)),
            }
        }
        (out, r"[^[:alnum:]_./~-]")
    } else {
        if !printable_ascii(entry) {
            return Err("bash-path-entry");
        }
        (
            expanded_fragment(entry, mode).into_bytes(),
            r"[^[:alnum:][_./~-]",
        )
    };
    Ok([
        b"(^|",
        lead.as_bytes(),
        b")(",
        &converted,
        b"|",
        ANY.as_bytes(),
        b"/",
        &converted,
        br")([^[:alnum:]_.-]|$)",
    ]
    .concat())
}

// The lines of a deny list the scan loop reads.
pub(super) fn entries(list: &[u8]) -> impl Iterator<Item = &[u8]> {
    list.split(|b| *b == b'\n')
        .filter(|line| !line.is_empty() && line[0] != b'#')
}

/// A `grep` to run, as the CLI finds it.
pub(crate) type Tool<'a> = dyn Fn(&str) -> Step<Command> + 'a;

pub(super) const SCAN: &str = "bash-path-scan";

// The status and standard output of `command` reading `text` and a newline,
// which text_pipe gives it.
fn piped(mut command: Command, args: &[&OsStr], text: &[u8]) -> Step<(Option<i32>, Vec<u8>)> {
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let input = [text, b"\n"].concat();
    let mut reader = None;
    let status = run_limited(
        &mut command,
        ["bash-path-start", "bash-path-timeout"],
        |child| {
            if let Some(mut stdin) = child.stdin.take() {
                // A grep that quits early closes the pipe; SIGPIPE is ignored.
                std::thread::spawn(move || stdin.write_all(&input));
            }
            if let Some(mut stdout) = child.stdout.take() {
                reader = Some(std::thread::spawn(move || {
                    let mut out = Vec::new();
                    stdout.read_to_end(&mut out).map(|_| out)
                }));
            }
        },
    )?;
    let out = reader.ok_or(SCAN)?.join().map_err(|_| SCAN)?;
    Ok((status.code(), out.map_err(|_| SCAN)?))
}

// Whether grep -E finds `regex` in `text`: any status but 0 and 1 is a failed
// scan, which the CLI blocks on.
pub(super) fn finds(tool: &Tool, regex: &[u8], text: &[u8]) -> Step<bool> {
    let args = [OsStr::new("-Eq"), OsStr::from_bytes(regex)];
    match piped(tool("grep")?, &args, text)?.0 {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(SCAN),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::cases;

    // The table holds the stored regexes, one a line.
    #[test]
    fn deny_path_command_regex_gives_what_the_shell_gives() {
        for case in cases("deny_path_cache_store") {
            let mode = match case.mode.as_str() {
                "literal" => Mode::Literal,
                _ => Mode::ShellExpanded,
            };
            let regexes: Step<Vec<Vec<u8>>> = entries(case.input.as_bytes())
                .map(|entry| command_regex(entry, mode))
                .collect();
            // A list with another byte is the CLI's in the expanded mode.
            let Ok(regexes) = regexes else {
                assert!(!entries(case.input.as_bytes()).all(printable_ascii));
                continue;
            };
            let lines: Vec<u8> = regexes
                .iter()
                .flat_map(|regex| [regex, &b"\n"[..]].concat())
                .collect();
            for (locale, expected) in &case.outcomes {
                assert_eq!(
                    lines, expected.stdout,
                    "{:?} {} {locale}",
                    case.input, case.mode
                );
            }
        }
    }

    #[test]
    fn a_late_grep_answers_only_a_test_that_raises_the_limit() {
        let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let found_after = |seconds: &str| {
            let script = format!("sleep {seconds}; exec /usr/bin/grep \"$@\"");
            let tool = |_: &str| {
                let mut command = Command::new("/bin/sh");
                command.args(["-c", &script, "sh"]);
                Ok(command)
            };
            finds(&tool, b"x", b"x")
        };
        assert_eq!(found_after("30"), Err("bash-path-timeout"));
        crate::TEST_LIMIT.set(std::time::Duration::from_secs(60));
        assert_eq!(found_after("1.2"), Ok(true));
        crate::TEST_LIMIT.set(crate::SCAN_LIMIT);
    }
}
