//! Open-policy warning interval for unresolved reads. Check the marker
//! only after committing the degraded audit event: a deferred call must
//! leave its notice for the CLI to emit.

use crate::*;

const INTERVAL: u64 = 600;

fn session_id(host: &str, session: Option<OsString>, input: &Value) -> String {
    extern "C" {
        fn getppid() -> c_int;
    }
    let session = match session.filter(|id| !id.is_empty()) {
        Some(id) => id.into_string().unwrap_or_default(),
        None => match &input["session_id"] {
            Value::String(s) => s.replace('\0', "").trim_end_matches('\n').to_owned(),
            Value::Number(n) => n.to_string(),
            Value::Bool(true) => "true".to_string(),
            _ => String::new(),
        },
    };
    if !session.is_empty()
        && session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        session
    } else {
        format!("{host}-{}", unsafe { getppid() })
    }
}

pub(crate) fn notice_due(
    marker: &str,
    tmpdir: &str,
    host: &str,
    input: &Value,
    uid: u32,
    now: u64,
) -> bool {
    let session = session_id(host, std::env::var_os("AGENT_GUARD_SESSION_ID"), input);
    let marker = format!("{marker}-{session}");
    marker_due(&dir(tmpdir, uid), &marker, uid, now)
}

pub(super) fn dir(tmpdir: &str, uid: u32) -> PathBuf {
    std::env::var_os("AGENT_GUARD_WARNING_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(tmpdir).join(format!("agent-guard-warnings-{uid}")))
}

/// Whether the directory, made here when it is missing, is this user's alone.
pub(super) fn is_private(dir: &Path, uid: u32) -> bool {
    if !dir.exists() {
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir);
    }
    fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && bsd_mode_owner_ok(&m, uid, 0o700))
}

fn marker_due(dir: &Path, session: &str, uid: u32, now: u64) -> bool {
    !is_private(dir, uid) || due(&dir.join(session), uid, now)
}

fn due(path: &Path, uid: u32, now: u64) -> bool {
    let create = || {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        writeln!(f, "{now}")
    };
    if create().is_ok() {
        return true;
    }
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return true;
    }
    if let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NONBLOCK)
        .open(path)
    {
        if file.metadata().is_ok_and(|m| m.is_file() && m.uid() == uid) {
            let mut bytes = Vec::new();
            if file.take(12).read_to_end(&mut bytes).is_ok() {
                let first = bytes.split(|&c| c == b'\n').next().unwrap();
                if first.len() <= 11
                    && !first.starts_with(b"0")
                    && first.iter().all(u8::is_ascii_digit)
                {
                    if let Some(last) = std::str::from_utf8(first).ok().and_then(|s| s.parse().ok())
                    {
                        if now
                            .checked_sub(last)
                            .is_some_and(|elapsed| elapsed < INTERVAL)
                        {
                            return false;
                        }
                    }
                }
            }
        }
    }
    if fs::remove_file(path).is_ok() {
        let _ = create();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn session_marker_only_suppresses_a_recent_warning() {
        let dir = crate::tests::fresh_dir("warning");
        let uid = unsafe { geteuid() };
        let marker = dir.join("unresolved-operand-one");
        let input = serde_json::json!({"session_id":"one\n"});
        assert_eq!(session_id("claude", None, &input), "one");
        assert_eq!(session_id("claude", Some("two".into()), &input), "two");
        assert_eq!(
            session_id("codex", Some("../bad".into()), &input),
            session_id("codex", None, &Value::Null)
        );
        let due = |at| marker_due(&dir, "unresolved-operand-one", uid, at);
        assert!(due(1000));
        assert!(!due(1599));
        assert!(marker_due(&dir, "unresolved-operand-two", uid, 1599));
        assert!(due(1600));
        assert_eq!(fs::read(&marker).unwrap(), b"1600\n");
        for value in ["", "01600", "1602", "not-time", "123456789012"] {
            fs::write(&marker, value).unwrap();
            assert!(due(1601));
        }
        fs::remove_file(&marker).unwrap();
        let other = dir.join("unresolved-operand-two");
        symlink(&other, &marker).unwrap();
        assert!(due(1602));
        assert!(marker.is_symlink());
        assert_eq!(fs::read(&other).unwrap(), b"1599\n");
        fs::remove_dir_all(dir).unwrap();
    }
}
