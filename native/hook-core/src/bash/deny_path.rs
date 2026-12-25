//! The protected-path text match of the Bash check (bin/lib/bash-paths.sh): the
//! regex of a deny-read entry, the regex cache files and the per-entry grep.
//! An entry with a character outside printable ASCII is left to the CLI, which
//! reads it once per locale reading; the bundled list holds none.
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use super::lines::worth_grepping;
use crate::{printable_ascii, random_suffix, run_limited, Step, DENY_READ_PATHS};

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
pub(super) fn entries(list: &[u8]) -> impl Iterator<Item = &[u8]> {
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

/// A `grep` or `tr` to run, as the CLI finds it.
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

// bash_shell_expanded_match_is_pinned: a match of the shell-expanded regex
// holds without a one-character star, or a word that matches also pins a
// letter or digit of the entry.
fn pinned(tool: &Tool, text: &[u8], entry: &[u8], regex: &[u8]) -> Step<bool> {
    if finds(tool, &command_regex(entry, Mode::Starless)?, text)? {
        return Ok(true);
    }
    let pins: Vec<String> = entry
        .iter()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| pin(*b))
        .collect();
    if pins.is_empty() {
        return Ok(true);
    }
    let split = [r"-s", r"[:space:]<>|;&`$()", r"[\n*]"].map(OsStr::new);
    let (status, words) = piped(tool("tr")?, &split, text)?;
    if status != Some(0) {
        return Err(SCAN);
    }
    let args = [OsStr::new("-E"), OsStr::from_bytes(regex)];
    let lines = words.strip_suffix(b"\n").unwrap_or(&words);
    let (status, mut words) = piped(tool("grep")?, &args, lines)?;
    match status {
        // A bracket can hold a separator, so a split can lose the match.
        Some(1) => return Ok(true),
        Some(0) => {}
        _ => return Err(SCAN),
    }
    while words.last() == Some(&b'\n') {
        words.pop();
    }
    finds(tool, pins.join("|").as_bytes(), &words)
}

// bash_matches_deny_path_mode: the first entry of `list` that matches `text`,
// with its regex. `cache` is a stored regex file that can rule every entry out.
pub(crate) fn matching_entry(
    tool: &Tool,
    list: &[u8],
    text: &[u8],
    mode: Mode,
    cache: Option<&Path>,
) -> Step<Option<(Vec<u8>, Vec<u8>)>> {
    let mode = if mode == Mode::ShellExpanded && sx_reads_as_literal(list, text) {
        Mode::Literal
    } else {
        mode
    };
    let regexes = entries(list)
        .map(|entry| Ok((entry, command_regex(entry, mode)?)))
        .collect::<Step<Vec<_>>>()?;
    let patterns: Vec<&[u8]> = regexes.iter().map(|(_, regex)| regex.as_slice()).collect();
    // A word that matches in `pinned` is in a line that matches: what splits
    // the words can stand on either side of a match.
    let text = &*worth_grepping(&patterns, text);
    if let Some(file) = cache {
        let args = [OsStr::new("-Eq"), OsStr::new("-f"), file.as_os_str()];
        if piped(tool("grep")?, &args, text)?.0 == Some(1) {
            return Ok(None);
        }
    }
    for (entry, regex) in regexes {
        if finds(tool, &regex, text)?
            && (mode == Mode::Literal || pinned(tool, text, entry, &regex)?)
        {
            return Ok(Some((entry.to_vec(), regex)));
        }
    }
    Ok(None)
}

// Build only when this reading actually reaches the scan. A failed cache
// write never rules a path out: check each rule instead.
pub(super) fn cache(state: &Path, id: &str, mode: Mode) -> Option<std::path::PathBuf> {
    let file = state.join(format!("deny-path-regex-{}-{id}", mode.name()));
    match fs::symlink_metadata(&file) {
        Ok(m) if !m.is_file() => return None,
        Ok(m) if m.len() > 0 => {}
        _ => store_cache(DENY_READ_PATHS, mode, &file).ok()?,
    }
    Some(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::cases;
    use crate::tests::fresh_dir;
    use crate::RUNDIR_TEST;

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
    fn bash_matches_deny_path_mode_gives_what_the_shell_gives() {
        // Holds CHILD, which grep runs through.
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        crate::TEST_LIMIT.set(std::time::Duration::from_secs(60));
        let dir = fresh_dir("match");
        for case in cases("bash_matches_deny_path_mode") {
            let mode = mode_of(&case.mode);
            // The locales differ only in how grep reads bytes outside ASCII.
            let locales = if case.input.is_ascii() { 1 } else { 4 };
            for (locale, expected) in &case.outcomes[..locales] {
                let tool = |name: &str| {
                    let mut command = Command::new(Path::new("/usr/bin").join(name));
                    command.env_clear();
                    if *locale != "unset" {
                        command.env("LC_ALL", locale);
                    }
                    Ok(command)
                };
                // With the cache the CLI's passes have, as built.
                let cache = dir.join(mode.name());
                if !cache.exists() {
                    store_cache(DENY_READ_PATHS, mode, &cache).unwrap();
                }
                let cache = (mode == Mode::Literal
                    || !sx_reads_as_literal(DENY_READ_PATHS, case.input.as_bytes()))
                .then_some(cache.as_path());
                let found =
                    matching_entry(&tool, DENY_READ_PATHS, case.input.as_bytes(), mode, cache)
                        .unwrap();
                let status = i32::from(found.is_none());
                let (entry, regex) = found.unwrap_or_default();
                let report = match status {
                    0 => [b"matched deny-read-paths entry '".as_slice(), &entry, b"'"].concat(),
                    _ => Vec::new(),
                };
                let globals = vec![
                    ("deny_path_report".to_string(), report),
                    ("deny_path_regex".to_string(), regex),
                ];
                let mut shell = expected.globals.clone();
                shell.sort();
                let mut got = globals;
                got.sort();
                assert_eq!(
                    (status, got),
                    (expected.status, shell),
                    "{:?} {} {locale}",
                    case.input,
                    case.mode
                );
            }
        }
        crate::TEST_LIMIT.set(crate::SCAN_LIMIT);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_late_grep_answers_only_a_test_that_raises_the_limit() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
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

    #[test]
    fn a_list_changed_since_the_early_check_stores_no_cache() {
        let root = fresh_dir("changed-root");
        let state = fresh_dir("changed-state");
        fs::create_dir_all(root.join("config")).unwrap();
        fs::create_dir_all(root.join("bin/lib")).unwrap();
        fs::write(root.join("bin/agent-guard"), "x").unwrap();
        fs::write(root.join("bin/lib/bash-paths.sh"), "x").unwrap();
        let list = root.join("config/deny-read-paths.txt");
        let build = || -> Step<_> {
            let id = crate::deny_path_cache_id(&root)?;
            Ok(cache(&state, &id, Mode::Literal))
        };
        let cached = || fs::read_dir(&state).unwrap().count();

        let mut changed = crate::DENY_READ_PATHS.to_vec();
        changed.extend_from_slice(b"extra-protected-name\n");
        fs::write(&list, &changed).unwrap();
        assert_eq!(build(), Err("deny-file"));
        assert_eq!(cached(), 0);

        fs::write(&list, crate::DENY_READ_PATHS).unwrap();
        assert!(build().unwrap().is_some());
        assert!(cached() > 0);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(state).unwrap();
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
