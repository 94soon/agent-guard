//! Step 6 of `check_bash_command`: `scan_shell_command_text` after a cache
//! miss, and `gitleaks_clean_cache_store` after a clean scan. The key and the
//! hit are the release core's (`clean_cache_key`, `clean_cache_entry_hit`).
//!
//! `AG_SECRET_EXCEPTIONS` is empty here: only `scan_proposed_write` and the
//! PostToolUse backstop set it, and a personal settings file, which defers
//! every call (`personal_settings_absent`), is where they come from.

use crate::*;
use std::io::Seek;

// The CLI's GITLEAKS_CLEAN_CACHE_FORMAT, _CHECKER_FORMAT and _MAX_ENTRIES.
const ENTRY_FORMAT: &str = "1";
const CHECKER_FORMAT: &str = "1";
const MAX_ENTRIES: usize = 256;

// The clean-cache miss of a Bash command's text: the block text when gitleaks
// finds a secret, none when the scan is clean (the verdict is stored), or a
// defer reason. Everything the CLI would report as a scanner that could not
// run defers: a status 2 or another, a scan that printed on a clean exit, a
// signal, the time limit, and a start the helper or gitleaks refused.
pub(crate) fn miss(
    env: &Env,
    root: &Path,
    gitleaks: &str,
    version: &str,
    text: &str,
    key: &CleanKey,
) -> Step<Option<String>> {
    // The CLI checks a config it has not seen with an awk program and leaves a
    // marker; this core leaves the first scan of a config and release to it.
    marker_current(key)?;
    // scan_text_direct: printf '%s\n'.
    let mut scanned = text.as_bytes().to_vec();
    scanned.push(b'\n');
    let here = shell_pwd()?;
    let (code, output) = scan_run(
        env,
        root,
        gitleaks,
        version,
        &scanned,
        ScanFrom::Hook(&here),
    )?;
    match code {
        Some(0) if output.metadata().map_err(|_| "scan-file")?.len() == 0 => {
            store_clean(key, &rundir()?);
            Ok(None)
        }
        Some(0) => Err("scan-output"),
        Some(1) => {
            let found = finding_text(&output, "shell command")?;
            Ok(Some(
                found + "agent-guard: shell command contains secret-like values\n",
            ))
        }
        _ => Err("scan-status"),
    }
}

// scan_text_direct and run_gitleaks_stdin over the repository's own content,
// from the directory the shell is in then: gitleaks's finding, or none. No
// clean cache: only the command text has one.
// The git gate is its caller, which is not wired into the call yet.
#[allow(dead_code)]
pub(crate) fn repo(
    env: &Env,
    root: &Path,
    gitleaks: &str,
    version: &str,
    label: &str,
    text: &[u8],
    from: RepoDir,
) -> Step<Option<String>> {
    let (code, output) = scan_run(env, root, gitleaks, version, text, ScanFrom::Repo(from))?;
    match code {
        Some(0) if output.metadata().map_err(|_| "scan-file")?.len() == 0 => Ok(None),
        Some(1) => finding_text(&output, label).map(Some),
        _ => Err("scan-status"),
    }
}

// gitleaks_scan's finding. The hint of gitleaks_hook_scan_shim_hint is for a
// scan of hook input with no probe-cache key, which this core never starts.
// `sed 's/^/  /'` indents every line and leaves a last line without a newline
// as it is, so the next line follows on it.
fn finding_text(output: &fs::File, label: &str) -> Step<String> {
    let mut printed = Vec::new();
    let mut reader = output;
    reader.rewind().map_err(|_| "scan-file")?;
    reader
        .take(OUTPUT_LIMIT as u64 + 1)
        .read_to_end(&mut printed)
        .map_err(|_| "scan-file")?;
    // sed's treatment of bytes that are not text depends on its locale.
    if printed.len() > OUTPUT_LIMIT || printed.contains(&0) {
        return Err("scan-output");
    }
    let printed = String::from_utf8(printed).map_err(|_| "scan-output")?;
    let mut text = format!("agent-guard: secret-like value detected in {label}\n");
    for line in printed.split_inclusive('\n') {
        text.push_str("  ");
        text.push_str(line);
    }
    Ok(text)
}

// The marker `config-<sum>` that gitleaks_clean_cache_store reads: this release
// and checker format have passed gitleaks_clean_cache_config_cacheable on the
// config of that sum.
fn marker_current(key: &CleanKey) -> Step<()> {
    let marker = format!(
        "{}/config-{}",
        key.dir,
        String::from_utf8_lossy(&key.config_sum)
    );
    let mut head = Vec::new();
    // `read -r` needs the newline: a first line that ends the file reads as none.
    let first = fs::symlink_metadata(&marker)
        .ok()
        .filter(|m| m.is_file())
        .and_then(|_| fs::File::open(&marker).ok())
        .and_then(|f| f.take(1024).read_to_end(&mut head).ok())
        .and_then(|_| head.iter().position(|b| *b == b'\n'))
        .map(|end| &head[..end]);
    if first == Some(format!("{CLI_VERSION}:{CHECKER_FORMAT}").as_bytes()) {
        Ok(())
    } else {
        Err("scan-marker")
    }
}

// gitleaks_clean_cache_store, which never fails the scan: every doubt, and
// every error, leaves the entry unwritten. The marker is current (miss), so
// the shell's marker rewrite is not needed. `run` is AGENT_GUARD_RUNDIR.
fn store_clean(key: &CleanKey, run: &Path) {
    let _ = try_store(key, run);
}

fn try_store(key: &CleanKey, run: &Path) -> Option<()> {
    // gitleaks_hook_scan_dir: an ignore file that appeared there during the
    // scan may have been read by it.
    let ignore = fs::symlink_metadata(run.join(".gitleaksignore"));
    if !fs::symlink_metadata(run).ok()?.is_dir()
        || !matches!(ignore, Err(ref e) if e.kind() == ErrorKind::NotFound)
    {
        return None;
    }
    let dir = Path::new(&key.dir);
    if fs::symlink_metadata(dir).is_err() {
        fs::DirBuilder::new().mode(0o700).create(dir).ok()?;
    }
    if !fs::symlink_metadata(dir).ok()?.is_dir() {
        return None;
    }
    // file_stat entry -L of the tool, its directory, the cache directory and
    // the config (modes_ok, store): the config is read through any link, as
    // gitleaks reads it.
    let (tool, tool_dir, cache, config) = (
        fs::metadata(key.hasher).ok()?,
        fs::metadata(key.hasher.parent()?).ok()?,
        fs::metadata(dir).ok()?,
        fs::metadata(&key.config_path).ok()?,
    );
    if !clean_cache_trusted(&tool, &tool_dir, &cache, key.uid) {
        return None;
    }
    // A config ctime from before this process started means no change since
    // the key was taken; a later one, or a path with a link in it that can be
    // pointed at an older file, hashes the config again.
    let ctime = u64::try_from(config.ctime())
        .ok()
        .filter(|t| *t < 1_000_000_000_000)?;
    if ctime >= key.start || !plain_absolute_path(&key.config_path) {
        let out = clean_cache_hash(key.hasher, &[&key.config_path, "/dev/null"], None).ok()?;
        if clean_cache_sums(&out, 2)?[0] != key.config_sum {
            return None;
        }
    }
    let entry = Path::new(&key.entry);
    if fs::metadata(entry).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    // A new entry is created in place; one that exists is replaced through a
    // temporary name and one rename.
    let tmp = format!("{}/tmp.{}", key.dir, std::process::id());
    let replace = fs::symlink_metadata(entry).is_ok();
    let target = if replace { &tmp } else { &key.entry };
    let text = format!(
        "{ENTRY_FORMAT}\n{}\n{}\n",
        String::from_utf8_lossy(&key.config_sum),
        key.start
    );
    // O_EXCL, and 0600 whatever the umask: private_writes_begin's noclobber.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)
        .ok()?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .ok()?;
    file.write_all(text.as_bytes()).ok()?;
    if replace && fs::rename(&tmp, entry).is_err() {
        let _ = fs::remove_file(&tmp);
        return None;
    }
    prune(dir);
    Some(())
}

// The directory is bounded: past MAX_ENTRIES names, the newest three quarters
// stay, and of the rest only the names this cache writes (an entry, a marker,
// a temporary file) go, never a directory.
fn prune(dir: &Path) {
    let Ok(read) = fs::read_dir(dir) else { return };
    let mut names: Vec<(i64, i64, String)> = read
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let meta = fs::symlink_metadata(e.path()).ok()?;
            (!name.starts_with('.')).then_some((meta.mtime(), meta.mtime_nsec(), name))
        })
        .collect();
    if names.len() <= MAX_ENTRIES {
        return;
    }
    // ls -t: newest first, equal times by name.
    names.sort_by(|a, b| (b.0, b.1, &a.2).cmp(&(a.0, a.1, &b.2)));
    let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| b"0123456789abcdef".contains(&b));
    for (_, _, name) in names.into_iter().skip(MAX_ENTRIES * 3 / 4) {
        let ours = match name.strip_prefix("tmp.") {
            Some(pid) => !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()),
            None => hex(name.strip_prefix("config-").unwrap_or(&name)),
        };
        let path = dir.join(&name);
        if ours && !fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
            let _ = fs::remove_file(path);
        }
    }
}

// plain_absolute_path: absolute, no empty, `.` or `..` component and no link in
// it. The caller's path is printable ASCII, so no control character.
fn plain_absolute_path(path: &str) -> bool {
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

    // A fresh 0700 directory under a real path (/tmp is a link on macOS).
    fn fresh(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("agr-scan-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::canonicalize(dir).unwrap()
    }

    #[test]
    fn the_formats_are_the_clis() {
        for line in [
            format!("\nGITLEAKS_CLEAN_CACHE_FORMAT={ENTRY_FORMAT}\n"),
            format!("\nGITLEAKS_CLEAN_CACHE_CHECKER_FORMAT={CHECKER_FORMAT}\n"),
            format!("\nGITLEAKS_CLEAN_CACHE_MAX_ENTRIES={MAX_ENTRIES}\n"),
        ] {
            assert!(holds(CLI_BIN, line.as_bytes()), "{line:?}");
        }
    }

    // sed 's/^/  /' over the printed bytes, then the two lines around them.
    fn with_sed(printed: &[u8]) -> String {
        let mut sed = std::process::Command::new("sed")
            .arg("s/^/  /")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = sed.stdin.take().unwrap();
        stdin.write_all(printed).unwrap();
        drop(stdin);
        let out = sed.wait_with_output().unwrap();
        format!(
            "agent-guard: secret-like value detected in shell command\n{}agent-guard: shell command contains secret-like values\n",
            String::from_utf8(out.stdout).unwrap()
        )
    }

    #[test]
    fn a_finding_is_what_the_cli_prints() {
        let dir = fresh("finding");
        let text_of = |printed: &[u8]| {
            let file = dir.join("out");
            fs::write(&file, printed).unwrap();
            finding_text(&fs::File::open(file).unwrap(), "shell command")
                .map(|found| found + "agent-guard: shell command contains secret-like values\n")
        };
        for printed in [
            &b"Finding: x\nSecret: REDACTED\n"[..],
            // A last line with no newline stays without one: the next line follows it.
            b"Finding: x",
            b"a\n\nb",
            b"\n",
            b"a\r\n",
            b"",
            "k\u{ae00}\n".as_bytes(),
        ] {
            assert_eq!(text_of(printed).unwrap(), with_sed(printed), "{printed:?}");
        }
        // What sed's locale would read differently, and what is too long to read.
        for printed in [&b"a\0b\n"[..], b"\xff\n", &vec![b'a'; OUTPUT_LIMIT + 1]] {
            assert_eq!(text_of(printed), Err("scan-output"));
        }
        assert!(text_of(&vec![b'a'; OUTPUT_LIMIT]).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    // A key over a config in this directory, as the hash tool names it; none
    // when this system has no hash tool the cache would trust.
    fn key_in(dir: &Path, start: u64) -> Option<CleanKey> {
        let hasher = clean_cache_hasher()?;
        let config = dir.join("gitleaks.toml");
        fs::write(&config, "title = \"x\"\n").unwrap();
        let config_path = config.to_str().unwrap().to_string();
        let out = clean_cache_hash(hasher, &[&config_path, "/dev/null"], None).unwrap();
        let config_sum = clean_cache_sums(&out, 2).unwrap().remove(0);
        let cache = dir.join("gitleaks-clean");
        Some(CleanKey {
            hasher,
            config_path,
            dir: cache.to_str().unwrap().to_string(),
            entry: cache.join("a".repeat(64)).to_str().unwrap().to_string(),
            config_sum,
            start,
            uid: unsafe { geteuid() },
        })
    }

    #[test]
    fn a_marker_is_current_for_this_release_and_checker_format_only() {
        let dir = fresh("marker");
        let Some(key) = key_in(&dir, 2_000_000_000) else {
            return;
        };
        let marker = format!(
            "{}/config-{}",
            key.dir,
            String::from_utf8_lossy(&key.config_sum)
        );
        let current = format!("{CLI_VERSION}:{CHECKER_FORMAT}\n");
        assert_eq!(marker_current(&key), Err("scan-marker"));
        fs::create_dir(&key.dir).unwrap();
        let cases = [
            (current.as_str(), Ok(())),
            // Only the first line counts, and `read -r` needs its newline.
            (&format!("{current}more\n"), Ok(())),
            (
                &format!("{CLI_VERSION}:{CHECKER_FORMAT}"),
                Err("scan-marker"),
            ),
            (&format!("{CLI_VERSION}:2\n"), Err("scan-marker")),
            (&format!("1.0.0:{CHECKER_FORMAT}\n"), Err("scan-marker")),
            (&format!(" {current}"), Err("scan-marker")),
            ("", Err("scan-marker")),
        ];
        for (text, want) in cases {
            fs::write(&marker, text).unwrap();
            assert_eq!(marker_current(&key), want, "{text:?}");
        }
        // A link is not a marker.
        fs::remove_file(&marker).unwrap();
        fs::write(dir.join("elsewhere"), &current).unwrap();
        symlink(dir.join("elsewhere"), &marker).unwrap();
        assert_eq!(marker_current(&key), Err("scan-marker"));
        fs::remove_dir_all(dir).unwrap();
    }

    fn entry_is(key: &CleanKey) -> Option<String> {
        fs::read_to_string(&key.entry).ok()
    }

    #[test]
    fn a_clean_scan_leaves_the_entry_the_cli_reads() {
        let dir = fresh("store");
        let Some(key) = key_in(&dir, 1_900_000_000) else {
            return;
        };
        let sum = String::from_utf8_lossy(&key.config_sum).into_owned();
        // The first store makes the directory (0700), the entry is 0600 with
        // the CLI's three lines, and the CLI's own reader takes it.
        store_clean(&key, &dir);
        assert_eq!(entry_is(&key), Some(format!("1\n{sum}\n1900000000\n")));
        let mode = |p: &str| fs::metadata(p).unwrap().mode() & 0o7777;
        assert_eq!((mode(&key.dir), mode(&key.entry)), (0o700, 0o600));
        assert!(clean_cache_entry_hit(&key));
        // An entry that exists is replaced, through a name that is gone after.
        fs::write(&key.entry, "1\nold\n1\n").unwrap();
        store_clean(&key, &dir);
        assert_eq!(entry_is(&key), Some(format!("1\n{sum}\n1900000000\n")));
        assert_eq!(mode(&key.entry), 0o600);
        let names: Vec<_> = fs::read_dir(&key.dir).unwrap().collect();
        assert_eq!(names.len(), 1);
        // A directory in its place, and a link in its place, are left as they are.
        fs::remove_file(&key.entry).unwrap();
        fs::create_dir(&key.entry).unwrap();
        store_clean(&key, &dir);
        assert!(fs::metadata(&key.entry).unwrap().is_dir());
        fs::remove_dir(&key.entry).unwrap();
        fs::write(dir.join("target"), "1\nold\n1\n").unwrap();
        symlink(dir.join("target"), &key.entry).unwrap();
        store_clean(&key, &dir);
        assert!(fs::symlink_metadata(&key.entry).unwrap().is_file());
        assert_eq!(
            fs::read_to_string(dir.join("target")).unwrap(),
            "1\nold\n1\n"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_store_is_skipped_when_anything_is_in_doubt() {
        let dir = fresh("skip");
        // A start of 1: every change of the config is at or after it.
        let Some(key) = key_in(&dir, 1) else {
            return;
        };
        let run = dir.join("run");
        fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
        let stored = |key: &CleanKey| fs::symlink_metadata(&key.entry).is_ok();
        // An ignore file in the run directory, or a link for it.
        fs::write(run.join(".gitleaksignore"), "").unwrap();
        store_clean(&key, &run);
        assert!(!stored(&key));
        fs::remove_file(run.join(".gitleaksignore")).unwrap();
        symlink(dir.join("nowhere"), run.join(".gitleaksignore")).unwrap();
        store_clean(&key, &run);
        assert!(!stored(&key));
        fs::remove_file(run.join(".gitleaksignore")).unwrap();
        symlink(&run, dir.join("run-link")).unwrap();
        store_clean(&key, &dir.join("run-link"));
        assert!(!stored(&key));
        // A cache directory that is another's mode, or a link.
        fs::DirBuilder::new().mode(0o755).create(&key.dir).unwrap();
        fs::set_permissions(&key.dir, fs::Permissions::from_mode(0o755)).unwrap();
        store_clean(&key, &run);
        assert!(!stored(&key));
        fs::remove_dir(&key.dir).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join("real"))
            .unwrap();
        symlink(dir.join("real"), &key.dir).unwrap();
        store_clean(&key, &run);
        assert!(!stored(&key) && fs::read_dir(dir.join("real")).unwrap().count() == 0);
        fs::remove_file(&key.dir).unwrap();
        // A config that changed since the key is hashed again when its change
        // is at or after the start: the same bytes again store, others do not.
        fs::write(&key.config_path, "title = \"changed\"\n").unwrap();
        store_clean(&key, &run);
        assert!(!stored(&key), "a config changed after the key");
        fs::write(&key.config_path, "title = \"x\"\n").unwrap();
        store_clean(&key, &run);
        assert!(stored(&key), "the same bytes again");
        fs::remove_file(&key.entry).unwrap();
        // A change older than the start is no change: it is not hashed again.
        fs::write(&key.config_path, "title = \"changed\"\n").unwrap();
        let older = CleanKey {
            start: u64::try_from(fs::metadata(&key.config_path).unwrap().ctime()).unwrap() + 1000,
            ..key
        };
        store_clean(&older, &run);
        assert!(stored(&older), "ctime before the start is no change");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_directory_is_bounded_to_the_newest_three_quarters() {
        let dir = fresh("prune");
        let name = |i: usize| format!("{i:064x}");
        // Entry i is i seconds newer than entry 0; every other name is older
        // than all of them.
        let touch = |path: PathBuf, secs: u64| {
            let file = fs::File::create(&path).unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(secs))
                .unwrap();
        };
        let count = || fs::read_dir(&dir).unwrap().count();
        for i in 0..MAX_ENTRIES {
            touch(dir.join(name(i)), 1_000_000 + i as u64);
        }
        // At the limit nothing goes.
        prune(&dir);
        assert_eq!(count(), MAX_ENTRIES);
        for i in MAX_ENTRIES..MAX_ENTRIES + 20 {
            touch(dir.join(name(i)), 1_000_000 + i as u64);
        }
        // Names this cache never writes (a directory named like an entry, a
        // hidden name, other cases and shapes) stay, old as they are; its own
        // temporary and marker names go with the old entries.
        let theirs = [
            "keep-me",
            "tmp.12x",
            "config-short",
            ".hidden",
            "tmp.",
            "TMP.1",
        ];
        for other in theirs {
            touch(dir.join(other), 1);
        }
        fs::create_dir(dir.join("e".repeat(64))).unwrap();
        fs::File::open(dir.join("e".repeat(64)))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(1))
            .unwrap();
        touch(dir.join("tmp.4242"), 1);
        touch(dir.join(format!("config-{}", "b".repeat(64))), 1);
        prune(&dir);
        // The newest 192 names are the 192 newest entries.
        let kept = MAX_ENTRIES * 3 / 4;
        let first = MAX_ENTRIES + 20 - kept;
        for i in 0..MAX_ENTRIES + 20 {
            assert_eq!(dir.join(name(i)).exists(), i >= first, "entry {i}");
        }
        for other in theirs {
            assert!(dir.join(other).exists(), "{other}");
        }
        assert!(dir.join("e".repeat(64)).is_dir());
        assert!(!dir.join("tmp.4242").exists());
        assert!(!dir.join(format!("config-{}", "b".repeat(64))).exists());
        assert_eq!(count(), kept + theirs.len() + 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_plain_absolute_path_has_no_link_and_no_dot_part() {
        let dir = fresh("plain");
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
