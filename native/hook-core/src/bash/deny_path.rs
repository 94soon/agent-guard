//! The protected-path text match of the Bash check (bin/lib/bash-paths.sh): the
//! regex of a deny-read entry, the regex cache files and the per-entry grep.
//! An entry with a character outside printable ASCII is left to the CLI, which
//! reads it once per locale reading; the bundled list holds none.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::{printable_ascii, random_suffix, Env, Step, DENY_READ_PATHS};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    Literal,
    ShellExpanded,
    // shell-expanded-starless-positions: no one-character star.
    Starless,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Literal => "literal",
            _ => "shell-expanded",
        }
    }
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
fn entries(list: &[u8]) -> impl Iterator<Item = &[u8]> {
    list.split(|b| *b == b'\n')
        .filter(|line| !line.is_empty() && line[0] != b'#')
}

// deny_path_sx_reads_as_literal: a shell-expanded pass over `text` may use the
// literal regexes.
pub(crate) fn sx_reads_as_literal(list: &[u8], text: &[u8]) -> bool {
    !text.iter().any(|b| br"*?[\".contains(b))
        && entries(list).all(|entry| {
            entry
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"._/~*-".contains(b))
        })
}

// deny_path_cache_store: one regex a line for every entry, published by one
// rename, and the files of other keys removed once more than 6 pile up.
pub(crate) fn store_cache(list: &[u8], mode: Mode, file: &Path) -> Step<()> {
    const R: &str = "bash-path-cache";
    let mut content = Vec::new();
    for entry in entries(list) {
        content.extend(command_regex(entry, mode)?);
        content.push(b'\n');
    }
    if content.is_empty() {
        return Err(R);
    }
    let mut tmp = file.as_os_str().to_owned();
    tmp.push(format!(".{}", random_suffix()?));
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(&content))
        .and_then(|()| fs::rename(&tmp, file));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(R);
    }
    let prefix = format!("deny-path-regex-{}-", mode.name());
    let Some(dir) = file.parent() else {
        return Ok(());
    };
    let others: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .map(|e| e.path())
        .collect();
    if others.iter().filter(|path| path.is_file()).count() > 6 {
        for old in others.iter().filter(|path| *path != file && !path.is_dir()) {
            let _ = fs::remove_file(old);
        }
    }
    Ok(())
}

// deny_path_cache_rules_out's build half, for the passes over `text`: the
// literal cache, and the shell-expanded one a pass may not read as literal. A
// symlink or a directory under the name stays, as the CLI leaves it.
pub(crate) fn build_caches(env: &Env, root: &Path, text: &str) -> Step<()> {
    let id = crate::deny_path_cache_id(root)?;
    let mut modes = vec![Mode::Literal];
    if !sx_reads_as_literal(DENY_READ_PATHS, text.as_bytes()) {
        modes.push(Mode::ShellExpanded);
    }
    for mode in modes {
        let file = format!("{}/deny-path-regex-{}-{id}", env.state_dir, mode.name());
        let file = Path::new(&file);
        match fs::symlink_metadata(file) {
            Ok(m) if m.is_dir() || m.is_symlink() => {}
            Ok(m) if m.is_file() && m.len() > 0 => {}
            _ => store_cache(DENY_READ_PATHS, mode, file)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::cases;
    use crate::tests::fresh_dir;

    fn mode_of(name: &str) -> Mode {
        match name {
            "literal" => Mode::Literal,
            _ => Mode::ShellExpanded,
        }
    }

    #[test]
    fn deny_path_cache_store_writes_what_the_shell_writes() {
        let dir = fresh_dir("store");
        let file = dir.join("cache");
        for case in cases("deny_path_cache_store") {
            let _ = fs::remove_file(&file);
            let mode = mode_of(&case.mode);
            let stored = store_cache(case.input.as_bytes(), mode, &file);
            for (locale, expected) in &case.outcomes {
                // A list with another byte is the CLI's in the expanded mode.
                if stored == Err("bash-path-entry") {
                    assert!(!entries(case.input.as_bytes()).all(printable_ascii));
                    continue;
                }
                let got = fs::read(&file).unwrap_or_default();
                assert_eq!(
                    (i32::from(stored.is_err()), got),
                    (expected.status, expected.stdout.clone()),
                    "{:?} {} {locale}",
                    case.input,
                    case.mode
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_stored_cache_leaves_at_most_the_files_the_shell_leaves() {
        let dir = fresh_dir("prune");
        for i in 0..6 {
            fs::write(dir.join(format!("deny-path-regex-literal-old{i}")), "x\n").unwrap();
        }
        fs::write(dir.join("deny-path-regex-shell-expanded-old"), "x\n").unwrap();
        fs::create_dir(dir.join("deny-path-regex-literal-dir")).unwrap();
        let file = dir.join("deny-path-regex-literal-new");
        store_cache(b"*.pem\n", Mode::Literal, &file).unwrap();
        let mut left: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "deny-path-regex-literal-dir",
                "deny-path-regex-literal-new",
                "deny-path-regex-shell-expanded-old"
            ]
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
