//! Searches for secrets in a command and in the content that it would commit.
//! The messages are those of `secrets_find` in the CLI.
//!
//! `AG_SECRET_EXCEPTIONS` is empty here: only `scan_proposed_write` and the
//! PostToolUse backstop set it.

use crate::secrets::{describe, Error, IgnoreList, SCANNER};
use crate::*;
use secret_filter::Found;

// scan_shell_command_text: the block text, or none for a clean command.
pub(crate) fn command(text: &str) -> Step<Option<String>> {
    let found = finding_text("shell command", SCANNER.find_in_input(text.as_bytes()))?;
    Ok(found.map(|found| found + "agent-guard: shell command contains secret-like values\n"))
}

// The repository's own content, searched from the directory the shell is in
// then, whose .gitleaksignore applies.
pub(crate) fn repo(label: &str, text: &[u8], from: &Path) -> Step<Option<String>> {
    let found = IgnoreList::read(&[from])
        .and_then(|ignored| SCANNER.find_in_repository(text, None, &ignored));
    finding_text(label, found)
}

fn finding_text(label: &str, found: Result<Vec<Found>, Error>) -> Step<Option<String>> {
    let found = found.map_err(|_| "scan-status")?;
    if found.is_empty() {
        return Ok(None);
    }
    let mut text = format!("agent-guard: secret-like value detected in {label}\n");
    for item in &found {
        text += &format!("  {}\n", describe("", item));
    }
    Ok(Some(text))
}

// plain_absolute_path: absolute, no empty, `.` or `..` component and no link in
// it. The caller's path is printable ASCII, so no control character.
pub(crate) fn plain_absolute_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut prefix = String::new();
    for part in rest.split('/') {
        if matches!(part, "" | "." | "..") {
            return false;
        }
        prefix.push('/');
        prefix.push_str(part);
        if fs::symlink_metadata(&prefix).is_ok_and(|m| m.file_type().is_symlink()) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_plain_absolute_path_has_no_link_and_no_dot_part() {
        // The temporary directory itself is behind a link on macOS.
        let dir = fs::canonicalize(crate::tests::fresh_dir("plain")).unwrap();
        fs::create_dir(dir.join("d")).unwrap();
        symlink(dir.join("d"), dir.join("link")).unwrap();
        let path = |p: PathBuf| p.to_str().unwrap().to_string();
        assert!(plain_absolute_path(&path(dir.join("d/file"))));
        assert!(plain_absolute_path(&path(dir.join("missing/file"))));
        assert!(!plain_absolute_path(&path(dir.join("link/file"))));
        assert!(!plain_absolute_path(&path(dir.join("d/../d/file"))));
        assert!(!plain_absolute_path(&path(dir.join("d/./file"))));
        assert!(!plain_absolute_path(&format!("{}//file", dir.display())));
        assert!(!plain_absolute_path("relative/file"));
        fs::remove_dir_all(dir).unwrap();
    }
}
