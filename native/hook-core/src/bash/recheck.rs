//! After the tool ran: whether the exclusions a folder search was given are in
//! the command that ran. Another hook that ends later can put the command back
//! as it was, and the output then holds what it read of the protected files.

use super::warning;
use crate::*;

const PREFIX: &str = "search-";
const KEPT: Duration = Duration::from_secs(24 * 60 * 60);

fn marker(input: &Value) -> Option<String> {
    let id = input["tool_use_id"].as_str()?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_-".contains(&b);
    (!id.is_empty() && id.len() <= 128 && id.bytes().all(plain)).then(|| format!("{PREFIX}{id}"))
}

fn markers(dir: &Path) -> impl Iterator<Item = fs::DirEntry> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries.filter(|entry| entry.file_name().as_bytes().starts_with(PREFIX.as_bytes()))
}

/// Keeps what went into the command until its tool has run. False when it could
/// not be kept: the check after the tool would then not know of it. A call
/// without an id has no such check.
pub(crate) fn remember(tmpdir: &str, input: &Value, added: &[String], uid: u32) -> bool {
    if input["tool_use_id"].is_null() {
        return true;
    }
    let dir = warning::dir(tmpdir, uid);
    let Some(name) = marker(input).filter(|_| warning::is_private(&dir, uid)) else {
        return false;
    };
    // A call that was denied or failed leaves its file.
    let part = format!(".{PREFIX}");
    let parts = fs::read_dir(&dir).into_iter().flatten().flatten();
    let parts = parts.filter(|e| e.file_name().as_bytes().starts_with(part.as_bytes()));
    for entry in markers(&dir).chain(parts) {
        let age = entry.metadata().and_then(|m| m.modified()).ok();
        if age.is_some_and(|at| at.elapsed().is_ok_and(|age| age > KEPT)) {
            let _ = fs::remove_file(entry.path());
        }
    }
    // Its name appears once all of it is written.
    let part = dir.join(format!(".{name}.{}", std::process::id()));
    let write = || {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&part)?;
        file.write_all(added.join("\n").as_bytes())?;
        fs::rename(&part, dir.join(name))
    };
    let kept = write().is_ok();
    if !kept {
        let _ = fs::remove_file(&part);
    }
    kept
}

/// For a call that the CLI answers after all, without exclusions.
pub(crate) fn forget(tmpdir: &str, input: &Value, uid: u32) {
    if let Some(name) = marker(input) {
        let _ = fs::remove_file(warning::dir(tmpdir, uid).join(name));
    }
}

/// Whether a call that was given exclusions may still have to be checked.
pub(crate) fn pending(tmpdir: &str, uid: u32) -> bool {
    markers(&warning::dir(tmpdir, uid)).next().is_some()
}

/// The answer to a call whose command ran without them, or for which they
/// cannot be read.
pub(crate) fn withheld(tmpdir: &str, input: &[u8], uid: u32) -> Option<Verdict> {
    let dir = warning::dir(tmpdir, uid);
    markers(&dir).next()?;
    if !warning::is_private(&dir, uid) {
        return None;
    }
    let input: Value = serde_json::from_slice(input).ok()?;
    let path = dir.join(marker(&input)?);
    let added = match fs::read_to_string(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        added => added,
    };
    let _ = fs::remove_file(&path);
    let mut rest = input["tool_input"]["command"].as_str().unwrap_or_default();
    // An empty file was not written to its end.
    let in_order = added.is_ok_and(|added| {
        !added.is_empty()
            && added.lines().all(|word| {
                let at = rest.find(word);
                at.inspect(|at| rest = &rest[at + word.len()..]).is_some()
            })
    });
    if in_order {
        return None;
    }
    let mut output = input["tool_response"].clone();
    hide(&mut output);
    Some(Verdict::Withhold { output })
}

fn hide(value: &mut Value) {
    match value {
        Value::String(text) if !text.is_empty() => *text = "[REDACTED]".into(),
        Value::Array(items) => items.iter_mut().for_each(hide),
        // The host checks the words in `gitOperation`, which is no output.
        Value::Object(fields) => fields
            .iter_mut()
            .filter(|(key, _)| *key != "gitOperation")
            .for_each(|(_, value)| hide(value)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_is_withheld_when_an_exclusion_did_not_run() {
        let dir = crate::tests::fresh_dir("recheck");
        let tmpdir = dir.to_str().unwrap();
        let uid = unsafe { geteuid() };
        let added = ["--exclude='.env'".to_string(), "--iglob='!a.key'".into()];
        let call = |command: &str| {
            serde_json::json!({
                "tool_use_id": "toolu_1",
                "tool_input": {"command": command},
                "tool_response": {"stdout": "A=1", "stderr": "", "interrupted": false},
            })
        };
        let after = |command: &str| {
            remember(tmpdir, &call("x"), &added, uid);
            withheld(tmpdir, call(command).to_string().as_bytes(), uid)
        };
        assert!(after("grep -r x . --exclude='.env'; rg x --iglob='!a.key'").is_none());
        for command in [
            "grep -r x .; rg x",
            "grep -r x . --exclude='.env'; rg x",
            "",
        ] {
            let Some(Verdict::Withhold { output }) = after(command) else {
                panic!("{command}");
            };
            let hidden = r#"{"stdout":"[REDACTED]","stderr":"","interrupted":false}"#;
            assert_eq!(output.to_string(), hidden);
        }
        // Each file is read once, and a call without one is not looked at.
        assert!(withheld(tmpdir, call("rg x").to_string().as_bytes(), uid).is_none());
        assert!(!pending(tmpdir, uid));
        // Exclusions that cannot be read were not shown to have run.
        fs::create_dir(warning::dir(tmpdir, uid).join("search-toolu_1")).unwrap();
        assert!(pending(tmpdir, uid));
        assert!(withheld(tmpdir, call("rg x").to_string().as_bytes(), uid).is_some());
        // Nor were those of a file that was never filled.
        let marker = warning::dir(tmpdir, uid).join("search-toolu_1");
        fs::remove_dir(&marker).unwrap();
        fs::write(&marker, "").unwrap();
        assert!(withheld(tmpdir, call("rg x").to_string().as_bytes(), uid).is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn exclusions_that_cannot_be_kept_are_reported() {
        let dir = crate::tests::fresh_dir("recheck-kept");
        let tmpdir = dir.to_str().unwrap();
        let uid = unsafe { geteuid() };
        let added = ["--exclude='.env'".to_string()];
        let call = |id: Value| serde_json::json!({ "tool_use_id": id });
        let keep = |id: Value| remember(tmpdir, &call(id), &added, uid);
        assert!(keep("toolu_1".into()));
        // The same call again, as two installed copies of the hook give it.
        assert!(keep("toolu_1".into()));
        assert!(keep(Value::Null));
        assert!(!keep("../toolu".into()));
        assert!(!keep("".into()));
        let own = warning::dir(tmpdir, uid);
        let names = || fs::read_dir(&own).unwrap().count();
        assert_eq!(names(), 1);
        // The name is taken by a folder.
        fs::create_dir_all(own.join("search-toolu_2/x")).unwrap();
        assert!(!keep("toolu_2".into()));
        assert_eq!(names(), 2);
        forget(tmpdir, &call("toolu_1".into()), uid);
        assert_eq!(names(), 1);
        // Another user could write there.
        fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!keep("toolu_3".into()));
        fs::remove_dir_all(dir).unwrap();
    }
}
