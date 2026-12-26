//! Whether a name is deny-listed, and whether an allowed `.env` template is no
//! link to such a file. The rules are the bundled list, whose only wildcard is
//! `*`; a custom list is the CLI's.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::sync::LazyLock;

use super::cwd::base;
use super::deny_path::entries;
use super::lines::Matcher;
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

struct Rule {
    entry: &'static [u8],
    // Patterns for a path with a `/` put before it: the entry at its end, and
    // above something.
    itself: Vec<u8>,
    above: Vec<u8>,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let rule = |entry| Rule {
        entry,
        itself: [b"*/", entry].concat(),
        above: [b"*/", entry, b"/*"].concat(),
    };
    entries(DENY_READ_PATHS).map(rule).collect()
});

// deny_pattern_allows_env_exception.
const RELAXED: [&[u8]; 9] = [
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

/// Whether an entry names this path itself. No exception holds for a directory.
pub(super) fn is_listed(path: &[u8]) -> bool {
    let rooted = [b"/", path].concat();
    RULES.iter().any(|rule| glob(&rule.itself, &rooted))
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
    let rooted = [b"/", path].concat();
    if RULES.iter().any(|rule| glob(&rule.above, &rooted)) {
        return true;
    }
    let exception = has_env_exception(path);
    RULES
        .iter()
        .any(|rule| glob(&rule.itself, &rooted) && !(exception && RELAXED.contains(&rule.entry)))
}

/// What matches_deny finds in a path with a `/` put before it: in one whose
/// name has an exception, or in one without.
pub(super) fn matcher(exception: bool) -> Matcher {
    let pattern = |rule: &Rule| {
        let mut pattern = b"/".to_vec();
        for b in rule.entry {
            match b {
                b'*' => pattern.extend(b".*"),
                b'.' => pattern.extend(b"\\."),
                b => pattern.push(*b),
            }
        }
        let itself = !(exception && RELAXED.contains(&rule.entry));
        pattern.extend(if itself { &b"(/|$)"[..] } else { b"/" });
        pattern
    };
    let patterns: Vec<Vec<u8>> = RULES.iter().map(pattern).collect();
    let patterns: Vec<&[u8]> = patterns.iter().map(Vec::as_slice).collect();
    Matcher::new(&patterns).expect("the deny list reads as patterns")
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::cases;
    use crate::tests::fresh_dir;

    #[test]
    fn candidate_matches_deny_gives_what_the_shell_gives() {
        // The port reads only `*` as a wildcard.
        assert!(!RULES
            .iter()
            .any(|rule| rule.entry.iter().any(|b| br"?[\".contains(b))));
        let mut matchers = [matcher(false), matcher(true)];
        for case in cases("candidate_matches_deny") {
            let path = case.input.as_bytes();
            let status = i32::from(!matches_deny(path));
            // The same wherever the path is split.
            let rooted = [b"/", path].concat();
            let matcher = &mut matchers[usize::from(has_env_exception(path))];
            for at in 0..=rooted.len() {
                let place = matcher.after(&matcher.start(), &rooted[..at]);
                let held = matcher.matches_after(&place, &rooted[at..]);
                assert_eq!(status, i32::from(!held), "{:?} at {at}", case.input);
            }
            for (locale, expected) in &case.outcomes {
                assert_eq!(status, expected.status, "{:?} {locale}", case.input);
            }
        }
    }

    #[test]
    fn a_template_name_that_links_to_a_protected_file_is_not_safe() {
        let dir = fresh_dir("link");
        for name in [".env", "plain", ".env.tpl"] {
            fs::write(dir.join(name), "x").unwrap();
        }
        std::os::unix::fs::symlink(".env", dir.join(".env.example")).unwrap();
        std::os::unix::fs::symlink("plain", dir.join(".env.sample")).unwrap();
        for (name, safe) in [
            (".env.example", false),
            (".env.sample", true),
            (".env.tpl", true),
        ] {
            assert_eq!(is_safe(name.as_bytes(), &dir, b"/bin"), safe, "{name}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
