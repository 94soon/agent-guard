//! Template name tokens of the protected-path check (bin/lib/bash-paths.sh):
//! whether a name is deny-listed, and the command with the words that only
//! name an allowed `.env` template dropped. The rules are the bundled list,
//! whose only wildcard is `*`; a custom list is the CLI's.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use super::cwd::{base, may_rebase, rebase_target};
use super::deny_path::entries;
use super::text::Shell;
use super::words::{shell_command_words, shell_words_marker};
use crate::DENY_READ_PATHS;

// A shell `case` pattern of literals and `*`.
pub(super) fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t, mut star) = (0, 0, None);
    while t < text.len() {
        if pattern.get(p) == Some(&b'*') {
            star = Some((p, t));
            p += 1;
        } else if pattern.get(p) == Some(&text[t]) {
            p += 1;
            t += 1;
        } else if let Some((at, from)) = star {
            star = Some((at, from + 1));
            p = at + 1;
            t = from + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|b| *b == b'*')
}

fn rules() -> impl Iterator<Item = &'static [u8]> {
    entries(DENY_READ_PATHS)
}

fn matches_rule(rule: &[u8], path: &[u8]) -> bool {
    glob(rule, path) || glob(&[b"*/", rule].concat(), path)
}

// candidate_is_allowed: an environment placeholder template name.
fn is_template(path: &[u8]) -> bool {
    let name = base(path);
    let bare = name.strip_prefix(b".").unwrap_or(name);
    if [b"example", &b"sample"[..], b"template"]
        .iter()
        .any(|marker| {
            bare.strip_prefix(*marker)
                .is_some_and(|rest| rest == b".env" || rest == b".envrc")
        })
    {
        return true;
    }
    let Some(stem) = [
        &b"example"[..],
        b"sample",
        b"template",
        b"dist",
        b"tpl",
        b"tmpl",
    ]
    .iter()
    .find_map(|marker| name.strip_suffix(*marker))
    .and_then(|stem| match stem.split_last() {
        Some((b'.' | b'_' | b'-', stem)) => Some(stem),
        _ => None,
    }) else {
        return false;
    };
    stem.is_empty()
        || [
            &b".env"[..],
            b".env.*",
            b"env",
            b"env.*",
            b".envrc",
            b".envrc.*",
            b"envrc",
            b"envrc.*",
            b"*.env",
            b"*.envrc",
            b".flaskenv",
            b".flaskenv.*",
            b".dev.vars",
            b".dev.vars.*",
        ]
        .iter()
        .any(|pattern| glob(pattern, stem))
}

// candidate_is_env_source_module: a code file such as `env.d.ts`.
pub(super) fn is_source_module(path: &[u8]) -> bool {
    let name = base(path);
    let Some(dot) = name.iter().rposition(|b| *b == b'.') else {
        return false;
    };
    let (stem, extension) = (&name[..dot], &name[dot + 1..]);
    let code = [
        "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "rb", "go", "rs", "java", "kt", "kts",
        "swift",
    ];
    let env_stem = |stem: &[u8]| {
        stem == b"env"
            || stem == b"envrc"
            || stem.len() > 4 && stem.ends_with(b".env")
            || stem.len() > 6 && stem.ends_with(b".envrc")
    };
    let shorter = stem.iter().rposition(|b| *b == b'.');
    code.iter().any(|c| c.as_bytes() == extension)
        && (env_stem(stem) || env_stem(&stem[..shorter.unwrap_or(stem.len())]))
}

pub(super) fn has_env_exception(path: &[u8]) -> bool {
    is_template(path) || is_source_module(path)
}

// candidate_matches_deny.
pub(crate) fn matches_deny(path: &[u8]) -> bool {
    // candidate_parent_matches_deny: every directory above the path.
    let mut parent = path
        .iter()
        .rposition(|b| *b == b'/')
        .map_or(&b""[..], |at| &path[..at]);
    while !parent.is_empty() && parent != b"/" {
        if rules().any(|rule| matches_rule(rule, parent)) {
            return true;
        }
        parent = match parent.iter().rposition(|b| *b == b'/') {
            Some(0) => b"/",
            Some(at) => &parent[..at],
            None => break,
        };
    }
    let exception = has_env_exception(path);
    // deny_pattern_allows_env_exception.
    let relaxed: [&[u8]; 9] = [
        b".env*",
        b"*.env",
        b"*.env.*",
        b"*.envrc",
        b"*.envrc.*",
        b"env.*",
        b"envrc.*",
        b".flaskenv.*",
        b".dev.vars.*",
    ];
    rules().any(|rule| matches_rule(rule, path) && !(exception && relaxed.contains(&rule)))
}

// normalize_path.
pub(super) fn normalize(path: &[u8], home: &[u8]) -> Vec<u8> {
    let path = path.strip_prefix(b"file://").unwrap_or(path);
    let home = if home.is_empty() { &b"/"[..] } else { home };
    let mut out = match path.strip_prefix(b"~") {
        Some([]) => home.to_vec(),
        Some([b'/', rest @ ..]) => [home, b"/", rest].concat(),
        _ => path.to_vec(),
    };
    while out.starts_with(b"./") {
        out.drain(..2);
    }
    out
}

// bash_env_exception_path_is_safe: neither the name nor the file it resolves
// to is deny-listed. `cwd` is the directory the CLI's scan runs in.
pub(super) fn is_safe(path: &[u8], cwd: &Path, search: &[u8]) -> bool {
    if matches_deny(path) {
        return false;
    }
    // resolve_path: realpath, or the path as written.
    let name = OsStr::from_bytes(path);
    let resolved = match fs::canonicalize(cwd.join(name)) {
        Ok(real) => real.into_os_string().into_vec(),
        Err(_) => {
            // GNU realpath can follow a dangling link through its missing
            // last component. The system realpath on macOS keeps the input.
            let Ok(tool) = crate::path_lookup(search, "realpath") else {
                return false;
            };
            if tool == Path::new("/bin/realpath") {
                return true;
            }
            let mut command = std::process::Command::new(tool);
            command.current_dir(cwd).arg("--").arg(name);
            let Ok((Some(_), out)) = crate::git_command_output(command, crate::INPUT_LIMIT) else {
                return false;
            };
            out
        }
    };
    let resolved = super::text::captured(resolved);
    resolved.is_empty() || resolved == path || !matches_deny(&resolved)
}

// env_exception_literal_shell_token: the name a token gives to the program as
// written, with no expansion left to any shell that reads it again.
fn literal_token(token: &[u8], newline: u8) -> Option<&[u8]> {
    if token.iter().any(|b| b";|&".contains(b) || *b == newline) {
        return None;
    }
    let quoted = |quote: u8| match token {
        [first, value @ .., last] if *first == quote && *last == quote => Some(value),
        _ => None,
    };
    let (value, unquoted) = if let Some(value) = quoted(b'\'') {
        (value, false)
    } else if let Some(value) = quoted(b'"') {
        (value, false)
    } else if token.iter().any(|b| b"'\"".contains(b)) {
        return None;
    } else {
        (token, true)
    };
    let tilde = match value.strip_prefix(b"~/") {
        Some(_) => !unquoted,
        None => value.contains(&b'~'),
    };
    let plain = !tilde
        && !value
            .iter()
            .any(|b| b"'\"$`\\*?[]{}()<> \t\n\x0b\x0c\r".contains(b));
    plain.then_some(value)
}

// env_exception_pathspec_token: the magic word of a quoted `:(glob)` or
// `:(literal)` pathspec and the name under it.
fn pathspec_token(token: &[u8], newline: u8) -> Option<(&'static [u8], Vec<u8>)> {
    let (quote, rest) = token.split_first()?;
    if !b"'\"".contains(quote) {
        return None;
    }
    [&b"glob"[..], b"literal"].into_iter().find_map(|magic| {
        let name = rest
            .strip_prefix(b":(")?
            .strip_prefix(magic)?
            .strip_prefix(b")")?;
        let bare = [&[*quote], name].concat();
        Some((magic, literal_token(&bare, newline)?.to_vec()))
    })
}

// bash_strip_allowed_tokens: the command without the tokens that name an
// allowed template and nothing else, or as it is when its words are not read.
pub(crate) fn strip_allowed_tokens(text: &[u8], cwd: &Path, shell: Shell<'_>) -> Vec<u8> {
    let mut relative_safe = true;
    let mut target = None;
    if may_rebase(text, true) {
        target = rebase_target(text, true);
        relative_safe = target.is_some();
    }
    let newline = shell_words_marker(text);
    let Some(words) = shell_command_words(text) else {
        return text.to_vec();
    };
    // env_token_path_is_safe: from the event workdir and from the one static
    // directory the command may change to.
    let safe = |name: &[u8]| {
        let path = normalize(name, shell.home);
        if path.starts_with(b"/") {
            return is_safe(&path, cwd, shell.path);
        }
        relative_safe
            && is_safe(&path, cwd, shell.path)
            && target.as_ref().is_none_or(|target| {
                is_safe(
                    &normalize(&[target, &b"/"[..], &path].concat(), shell.home),
                    cwd,
                    shell.path,
                )
            })
    };
    let keep = words
        .split(|b| *b == b'\n')
        .filter(|w| !w.is_empty())
        .filter(|&token| {
            let (magic, value) = match literal_token(token, newline) {
                Some(value) => (None, value.to_vec()),
                None => match pathspec_token(token, newline) {
                    Some((magic, value)) => (Some(magic), value),
                    None => (None, Vec::new()),
                },
            };
            !(!value.is_empty()
                && has_env_exception(&value)
                && safe(&value)
                && magic.is_none_or(|magic| {
                    safe(&[b":(", magic, b")", &value].concat())
                        && safe(&[b":", magic, &value].concat())
                }))
        });
    print_words(keep, newline)
}

pub(super) fn print_words<'a>(words: impl IntoIterator<Item = &'a [u8]>, newline: u8) -> Vec<u8> {
    let mut result = Vec::new();
    let mut after_newline = false;
    for token in words {
        let marker = token == [newline];
        if !marker && !after_newline && !result.is_empty() {
            result.push(b' ');
        }
        after_newline = marker;
        result.extend_from_slice(token);
    }
    // shell_words_print.
    if result.contains(&newline) {
        for b in &mut result {
            if *b == newline {
                *b = b'\n';
            }
        }
        if result.last() != Some(&b'\n') {
            result.push(b'\n');
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::cases;
    use crate::tests::fresh_dir;

    #[test]
    fn candidate_matches_deny_gives_what_the_shell_gives() {
        // The port reads only `*` as a wildcard.
        assert!(!rules().any(|rule| rule.iter().any(|b| br"?[\".contains(b))));
        for case in cases("candidate_matches_deny") {
            let status = i32::from(!matches_deny(case.input.as_bytes()));
            for (locale, expected) in &case.outcomes {
                assert_eq!(status, expected.status, "{:?} {locale}", case.input);
            }
        }
    }

    #[test]
    fn bash_strip_allowed_tokens_gives_what_the_shell_gives() {
        let dir = fresh_dir("allow");
        let shell = Shell {
            home: b"/h",
            path: b"/bin",
        };
        for case in cases("bash_strip_allowed_tokens") {
            let got = strip_allowed_tokens(case.input.as_bytes(), &dir, shell);
            for (locale, expected) in &case.outcomes {
                assert_eq!(
                    String::from_utf8_lossy(&got),
                    String::from_utf8_lossy(&expected.stdout),
                    "{:?} {locale}",
                    case.input
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn template_tokens_follow_home_and_the_realpath_on_path() {
        let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("tokens");
        let home = dir.join("home");
        fs::create_dir(&home).unwrap();
        for name in [".env", "plain", ".env.tpl"] {
            fs::write(home.join(name), "").unwrap();
        }
        for (target, link) in [
            (".env", ".env.example"),
            ("plain", ".env.sample"),
            (".env.local", ".env.template"),
        ] {
            std::os::unix::fs::symlink(target, home.join(link)).unwrap();
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let tool = if cfg!(target_os = "macos") {
            "grealpath"
        } else {
            "realpath"
        };
        let gnu = crate::path_lookup(path.as_bytes(), tool);
        if let Ok(tool) = &gnu {
            std::os::unix::fs::symlink(tool, dir.join("realpath")).unwrap();
        }
        for case in cases("bash_strip_allowed_tokens_fs") {
            let bin = match case.mode.as_str() {
                "gnu" if gnu.is_err() => continue,
                "gnu" => dir.as_os_str().as_bytes(),
                _ => b"/bin",
            };
            let home = if case.mode == "empty" {
                &b""[..]
            } else {
                home.as_os_str().as_bytes()
            };
            let shell = Shell { home, path: bin };
            let got = strip_allowed_tokens(case.input.as_bytes(), &dir, shell);
            for (locale, expected) in &case.outcomes {
                assert_eq!(
                    got, expected.stdout,
                    "{:?} {} {locale}",
                    case.input, case.mode
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_template_name_that_links_to_a_protected_file_is_kept() {
        let dir = fresh_dir("link");
        fs::write(dir.join(".env"), "x").unwrap();
        fs::write(dir.join("plain"), "x").unwrap();
        std::os::unix::fs::symlink(".env", dir.join(".env.example")).unwrap();
        std::os::unix::fs::symlink("plain", dir.join(".env.sample")).unwrap();
        fs::create_dir(dir.join("sub")).unwrap();
        std::os::unix::fs::symlink("../.env", dir.join("sub/.env.tpl")).unwrap();
        fs::write(dir.join(".env.tpl"), "x").unwrap();
        let shell = Shell {
            home: b"",
            path: b"/bin",
        };
        let stripped = |text: &str| strip_allowed_tokens(text.as_bytes(), &dir, shell);
        assert_eq!(stripped("cat .env.example"), b"cat .env.example");
        assert_eq!(stripped("cat .env.sample"), b"cat");
        // Safe from the workdir, a protected file from the directory it moves to.
        assert_eq!(stripped("cat .env.tpl"), b"cat");
        assert_eq!(
            stripped("cd ./sub && cat .env.tpl"),
            b"cd ./sub && cat .env.tpl"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
