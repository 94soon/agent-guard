//! What stays between two calls: the log of what the checks answered, and notes
//! from one hook of a session to a later one.
//!
//! The log holds only the words and numbers of [`Record`]. Releases before 4.0
//! read the same files.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use guard::Memory;
use serde_json::{Value, json};

use crate::owned;

const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Once more records than this exist, or one is older than a week, a batch goes,
/// so that the calls after it find nothing to do.
pub const MOST_RECORDS: usize = 999;
const KEPT_RECORDS: usize = 899;
/// How many letters end the name of a record. Older releases read no other.
const SUFFIX: usize = 6;
/// The folder in the private folder that keeps the notes.
const NOTES: &str = "notes";
/// The folder in it with what the checks of changed files remember. No agent may
/// write there: `SETTINGS` in the crate `guard` has the same name.
const CHECKED: &str = "checked-files";
/// The file there with random text, without which nobody can tell or make a
/// hash.
const KEY: &str = "key";
const KEY_LENGTH: usize = 43;
/// No folder is read further than this.
const MOST_ENTRIES: usize = 2000;

/// How a check ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    #[default]
    Pass,
    Warned,
    Masked,
    /// A check did not finish, and the call went on.
    Degraded,
    Blocked,
}

impl Outcome {
    fn word(self) -> &'static str {
        match self {
            Outcome::Pass => "pass",
            Outcome::Warned => "warned",
            Outcome::Masked => "masked",
            Outcome::Degraded => "degraded",
            Outcome::Blocked => "blocked",
        }
    }
}

/// What the log keeps of one run.
pub struct Record<'a> {
    /// `claude`, `codex` or `cli`.
    pub host: &'static str,
    pub command: &'static str,
    pub outcome: Outcome,
    /// The code of the rule that blocked.
    pub rule: Option<&'static str>,
    /// The added rules that fit.
    pub added: &'a [String],
    /// Whether only the values of variables were found in the output. It tells how
    /// often this alone masks one.
    pub only_variables: bool,
    pub exit_code: u8,
    pub start: SystemTime,
}

/// The private folder of the user, made when something has to be kept. None
/// where nothing tells its place.
#[derive(Clone)]
pub struct State(Option<PathBuf>);

impl State {
    /// `base` is `XDG_STATE_HOME`, or `.local/state` in the home folder.
    pub fn open(base: &Path) -> Self {
        State(Some(base.join("agent-guard")))
    }

    pub fn of_user() -> Self {
        let set = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        let home = || set("HOME").map(|home| Path::new(&home).join(".local/state"));
        match set("XDG_STATE_HOME").map(PathBuf::from).or_else(home) {
            Some(base) if base.is_absolute() => State::open(&base),
            _ => State(None),
        }
    }

    /// Where the log is, or None if nothing was kept yet.
    pub fn folder(&self) -> io::Result<Option<&Path>> {
        let folder = self.path()?;
        match is_private(folder) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            done => done.map(|()| Some(folder)),
        }
    }

    fn path(&self) -> io::Result<&Path> {
        let missing = "no variable names the folder of the user";
        self.0
            .as_deref()
            .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, missing))
    }

    /// Adds a record to the log and removes old ones.
    pub fn record(&self, record: &Record<'_>) -> io::Result<()> {
        let folder = self.path()?;
        make_private(folder)?;
        let start = seconds(record.start);
        prune(folder, record.start);
        let id = format!("{start}-{}", random(SUFFIX)?);
        let end = SystemTime::now();
        let took = end.duration_since(record.start).unwrap_or_default();
        let line = |time: u64, phase, outcome, exit_code: Value| {
            json!({
                "schema": 1,
                "run_id": id,
                "time": time,
                "version": env!("CARGO_PKG_VERSION"),
                "command": record.command,
                "host": record.host,
                "phase": phase,
                "outcome": outcome,
                "exit_code": exit_code,
                "duration_seconds": time - start,
                // The releases before 4.0 drop a record with a word they do not
                // know here.
                "reason": null,
            })
        };
        let mut finished = line(
            seconds(end).max(start),
            "finished",
            record.outcome.word(),
            record.exit_code.into(),
        );
        finished["rule"] = record.rule.into();
        if !record.added.is_empty() {
            finished["added"] = record.added.into();
        }
        if record.only_variables {
            finished["only_variables"] = true.into();
        }
        finished["duration_ms"] = (took.as_millis() as u64).into();
        let started = line(start, "started", "pending", Value::Null);
        let text = format!("{started}\n{finished}\n");
        write_new(&folder.join(format!("event-{id}")), text.as_bytes())
    }

    /// Keeps a note until [`State::take`] or for a day.
    pub fn keep(&self, kind: &str, id: &str, text: &str) -> io::Result<()> {
        let folder = self.path()?.join(NOTES);
        make_private(self.path()?)?;
        put(&folder, &name(kind, id)?, text.as_bytes(), DAY)
    }

    /// What the last check of the changes around `folder` remembered. It knows
    /// nothing where that cannot be read, or where another user could have
    /// written it.
    pub fn checked(&self, folder: &Path) -> Checked {
        self.read_checked(folder).unwrap_or_default()
    }

    fn read_checked(&self, folder: &Path) -> io::Result<Checked> {
        let place = self.path()?.join(CHECKED);
        make_private(self.path()?)?;
        make_private(&place)?;
        let mut key = read_private(&place.join(KEY)).unwrap_or_default();
        if key.len() != KEY_LENGTH {
            key = random(KEY_LENGTH)?.into_bytes();
            put(&place, KEY, &key, WEEK)?;
        }
        let file = place.join(Memory::name(&key, folder));
        let kept = read_private(&file).unwrap_or_default();
        Ok(Checked {
            memory: Memory::new(&key, &std::env::current_exe()?, &kept)?,
            file: Some(file),
        })
    }

    /// The note of this kind for `id`, which is gone after that.
    pub fn take(&self, kind: &str, id: &str) -> io::Result<Option<String>> {
        let file = match (self.folder(), name(kind, id)) {
            (Ok(Some(folder)), Ok(name)) if is_private(&folder.join(NOTES)).is_ok() => {
                folder.join(NOTES).join(name)
            }
            // Nothing can be kept there either.
            _ => return Ok(None),
        };
        match fs::read_to_string(&file) {
            Ok(text) => fs::remove_file(&file).map(|()| Some(text)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// The memory of the changed files around a folder.
#[derive(Default)]
pub struct Checked {
    pub memory: Memory,
    /// None where nothing can be kept.
    file: Option<PathBuf>,
}

impl Checked {
    /// Keeps what the check that used the memory learned. Without it, the next
    /// one looks at everything again.
    pub fn save(&self) {
        let file = self.file.as_deref();
        let parts = file.and_then(|file| Some((file.parent()?, file.file_name()?.to_str()?)));
        if let (Some((folder, name)), Some(kept)) = (parts, self.memory.to_keep()) {
            _ = put(folder, name, &kept, WEEK);
        }
    }
}

/// Writes a file of a private folder, and removes those that are older than
/// `most`. The name appears once all of the text is there.
fn put(folder: &Path, name: &str, text: &[u8], most: Duration) -> io::Result<()> {
    make_private(folder)?;
    for entry in fs::read_dir(folder)?.take(MOST_ENTRIES).flatten() {
        let changed = entry.metadata().and_then(|data| data.modified());
        let age = changed.ok().and_then(|at| at.elapsed().ok());
        if age.is_some_and(|age| age > most) {
            _ = fs::remove_file(entry.path());
        }
    }
    let part = folder.join(format!(".{name}.{}", random(SUFFIX)?));
    write_new(&part, text)?;
    fs::rename(&part, folder.join(name)).inspect_err(|_| _ = fs::remove_file(&part))
}

/// Makes a folder that nobody else can use, or tells that it is not one.
fn make_private(folder: &Path) -> io::Result<()> {
    match is_private(folder) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(folder)?;
            is_private(folder)
        }
        done => done,
    }
}

fn is_private(folder: &Path) -> io::Result<()> {
    let data = fs::symlink_metadata(folder)?;
    let is_private = data.is_dir() && data.uid() == owned::user() && data.mode() & 0o777 == 0o700;
    is_private
        .then_some(())
        .ok_or_else(|| ErrorKind::PermissionDenied.into())
}

// A file that only this user can use, as `write_new` makes it.
fn read_private(file: &Path) -> io::Result<Vec<u8>> {
    let data = fs::symlink_metadata(file)?;
    match data.is_file() && data.uid() == owned::user() && data.mode() & 0o077 == 0 {
        true => fs::read(file),
        false => Err(ErrorKind::PermissionDenied.into()),
    }
}

fn write_new(file: &Path, text: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)?;
    file.write_all(text)
}

fn name(kind: &str, id: &str) -> io::Result<String> {
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || b"_-".contains(&b);
    match !id.is_empty() && id.len() <= 128 && id.bytes().all(is_plain) {
        true => Ok(format!("{kind}-{id}")),
        false => Err(ErrorKind::InvalidInput.into()),
    }
}

fn seconds(time: SystemTime) -> u64 {
    let since = time.duration_since(UNIX_EPOCH);
    since.unwrap_or_default().as_secs()
}

/// Letters and digits that nobody can guess.
pub fn random(length: usize) -> io::Result<String> {
    const FROM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = vec![0; length];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let letter = |b: &u8| char::from(FROM[usize::from(*b) % FROM.len()]);
    Ok(bytes.iter().map(letter).collect())
}

/// The names of the records in the folder, with the time of each.
pub fn records(folder: &Path) -> Vec<(u64, String)> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    let time = |name: &str| {
        let (time, suffix) = name.strip_prefix("event-")?.split_once('-')?;
        let is_name = suffix.len() == SUFFIX && suffix.bytes().all(|b| b.is_ascii_alphanumeric());
        time.parse().ok().filter(|_| is_name)
    };
    let names = entries
        .take(MOST_ENTRIES)
        .filter_map(|entry| entry.file_name().into_string().ok());
    names
        .filter_map(|name| Some((time(&name)?, name)))
        .collect()
}

fn prune(folder: &Path, now: SystemTime) {
    let oldest = seconds(now).saturating_sub(WEEK.as_secs());
    let mut records = records(folder);
    if records.len() <= MOST_RECORDS && records.iter().all(|(time, _)| *time >= oldest) {
        return;
    }
    records.sort_unstable_by(|a, b| b.cmp(a));
    let fresh = |(time, _): &(u64, String)| *time >= oldest + HOUR.as_secs();
    let kept = records.iter().take(KEPT_RECORDS).take_while(|r| fresh(r));
    for (_, name) in &records[kept.count()..] {
        _ = fs::remove_file(folder.join(name));
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::tests::Folder;

    fn record(outcome: Outcome, start: SystemTime) -> Record<'static> {
        Record {
            host: "claude",
            command: "hook-pre-tool",
            outcome,
            rule: Some("protected_file"),
            added: &[],
            only_variables: false,
            exit_code: 2,
            start,
        }
    }

    #[test]
    fn a_run_is_two_lines_that_older_releases_read() {
        let base = Folder::new("state-record");
        let state = State::open(base.path());
        let now = SystemTime::now();
        state.record(&record(Outcome::Blocked, now)).unwrap();
        let folder = state.0.as_deref().unwrap();
        let [(time, name)] = &records(folder)[..] else {
            panic!("one record")
        };
        assert_eq!(*time, seconds(now));
        let text = fs::read_to_string(folder.join(name)).unwrap();
        let lines: Vec<Value> = text.lines().map(|l| l.parse().unwrap()).collect();
        assert_eq!(lines[0]["outcome"], "pending");
        assert_eq!(lines[1]["outcome"], "blocked");
        assert_eq!(lines[1]["rule"], "protected_file");
        assert_eq!(lines[1]["reason"], Value::Null);
        assert_eq!(
            format!("event-{}", lines[1]["run_id"].as_str().unwrap()),
            *name
        );
    }

    #[test]
    fn old_records_go_in_a_batch() {
        let base = Folder::new("state-prune");
        let state = State::open(base.path());
        assert_eq!(state.folder().unwrap(), None);
        let folder = state.path().unwrap();
        make_private(folder).unwrap();
        let now = SystemTime::now();
        let add = |time: u64, count: usize| {
            for at in 0..count {
                fs::write(folder.join(format!("event-{time}-{at:06}")), "").unwrap();
            }
        };
        let time = seconds(now);
        add(time - 60, 3);
        add(time - WEEK.as_secs() + 60, 2);
        prune(folder, now);
        assert_eq!(records(folder).len(), 5);
        add(time - WEEK.as_secs() - 60, 1);
        prune(folder, now);
        assert_eq!(records(folder).len(), 3);
        add(time - 30, 1000);
        prune(folder, now);
        assert_eq!(records(folder).len(), KEPT_RECORDS);
    }

    #[test]
    fn a_note_is_taken_once_and_only_from_a_private_folder() {
        let base = Folder::new("state-notes");
        let state = State::open(base.path());
        state.keep("search", "toolu_1", "a\nb").unwrap();
        assert_eq!(state.take("search", "toolu_1").unwrap().unwrap(), "a\nb");
        assert_eq!(state.take("search", "toolu_1").unwrap(), None);
        assert!(state.keep("search", "../x", "a").is_err());
        assert!(state.keep("search", "", "a").is_err());

        let folder = state.0.as_deref().unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
        let state = State::open(base.path());
        assert!(state.folder().is_err());
        assert_eq!(state.take("search", "toolu_1").unwrap(), None);
        assert!(state.keep("search", "toolu_1", "a").is_err());
        assert!(
            state
                .record(&record(Outcome::Pass, SystemTime::now()))
                .is_err()
        );
    }

    #[test]
    fn what_checks_remember_is_only_read_where_no_one_else_can_write() {
        let base = Folder::new("state-checked");
        let state = State::open(base.path());
        let set = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
        let work = base.path().join("work");
        let checked = state.checked(&work);
        // Nothing was looked at.
        checked.save();
        let file = checked.file.unwrap();
        let place = file.parent().unwrap();
        assert!(!file.exists());
        let key = fs::read(place.join(KEY)).unwrap();
        assert_eq!(key.len(), KEY_LENGTH);
        put(
            place,
            file.file_name().unwrap().to_str().unwrap(),
            &[1; 64],
            WEEK,
        )
        .unwrap();

        let is_known = || !state.checked(&work).memory.is_empty();
        assert!(is_known());
        assert!(state.checked(base.path()).memory.is_empty());
        for (path, mode, usual) in [
            (&*file, 0o620, 0o600),
            (&*file, 0o602, 0o600),
            (place, 0o720, 0o700),
            (place, 0o707, 0o700),
            (state.path().unwrap(), 0o770, 0o700),
        ] {
            set(path, mode).unwrap();
            assert!(!is_known(), "{} {mode:o}", path.display());
            set(path, usual).unwrap();
            assert!(is_known());
        }
        // A link leads to a file of another place.
        let other = base.path().join("other");
        fs::rename(&file, &other).unwrap();
        std::os::unix::fs::symlink(&other, &file).unwrap();
        assert!(!is_known());
        fs::rename(&other, &file).unwrap();
        assert!(is_known());

        // Another key makes other names.
        fs::write(place.join(KEY), "short").unwrap();
        assert!(!is_known());
        assert_ne!(fs::read(place.join(KEY)).unwrap(), key);
        fs::write(place.join(KEY), key).unwrap();
        assert!(is_known());
    }
}
