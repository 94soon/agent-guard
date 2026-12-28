//! The settings of the user.
//!
//! A host gives a hook the variables of every settings file it reads, also of
//! the one in the repository. In the commands that an agent reaches, a variable
//! can therefore only make a check stricter. A looser value counts from the
//! personal settings file alone.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::owned;

const PREFIX: &str = "AGENT_GUARD_";

/// The personal folder, in the home folder.
pub const FOLDER: &str = ".config/agent-guard";

pub const CODEX_TRUST_CHECK: &str = "CODEX_TRUST_CHECK";
pub const COMMAND_WRAPPING: &str = "COMMAND_WRAPPING";
pub const DENY_ANY_CASE: &str = "DENY_ANY_CASE";
pub const DENY_BASH_PATTERNS: &str = "DENY_BASH_PATTERNS";
pub const DENY_GLOB_READS: &str = "DENY_GLOB_READS";
pub const DENY_READ_MODE: &str = "DENY_READ_MODE";
pub const DENY_READ_PATHS: &str = "DENY_READ_PATHS";
pub const GITLEAKS_CONFIG: &str = "GITLEAKS_CONFIG";
pub const KNOWN_VALUE_REDACT: &str = "KNOWN_VALUE_REDACT";
pub const LOG_MODE: &str = "LOG_MODE";
pub const MASK_DENY_VALUES: &str = "MASK_DENY_VALUES";
pub const OUTPUT_REDACT: &str = "OUTPUT_REDACT";
pub const PROMPT_GUARD_MODE: &str = "PROMPT_GUARD_MODE";
pub const SCAN_INPUT_MAX_BYTES: &str = "SCAN_INPUT_MAX_BYTES";
pub const TRACKED_FILE_EXCEPTION: &str = "TRACKED_FILE_EXCEPTION";

enum Kind {
    /// The path of a file that replaces a list. Only the personal file sets it.
    File,
    /// One of these words, the loosest first, and the one without a setting. Any
    /// other word counts as the strictest.
    Ranked(&'static [&'static str], &'static str),
    /// The path of a file that adds to a check. All that are set count.
    Added,
    /// A setting that makes no check looser, with what counts without it.
    Free(&'static str),
}

const NAMES: [(&str, Kind); 15] = [
    (CODEX_TRUST_CHECK, Kind::Free("on")),
    (COMMAND_WRAPPING, Kind::Ranked(&["off", "on"], "on")),
    (DENY_ANY_CASE, Kind::Ranked(&["off", "on"], "on")),
    (DENY_BASH_PATTERNS, Kind::File),
    (DENY_GLOB_READS, Kind::Ranked(&["off", "on"], "on")),
    (DENY_READ_MODE, Kind::Ranked(&["mask", "block"], "block")),
    (DENY_READ_PATHS, Kind::File),
    (GITLEAKS_CONFIG, Kind::File),
    (KNOWN_VALUE_REDACT, Kind::Ranked(&["off", "on"], "on")),
    (LOG_MODE, Kind::Free("on")),
    (MASK_DENY_VALUES, Kind::Added),
    (OUTPUT_REDACT, Kind::Ranked(&["off", "on"], "on")),
    (
        PROMPT_GUARD_MODE,
        Kind::Ranked(&["off", "warn", "block"], "block"),
    ),
    (SCAN_INPUT_MAX_BYTES, Kind::Free(NOT_SET)),
    (TRACKED_FILE_EXCEPTION, Kind::Ranked(&["on", "off"], "on")),
];

/// What a user reads for a setting without a value.
const NOT_SET: &str = "(not set)";

/// It turned a check on that this version does not have.
const PII_HOOK_MODE: &str = "PII_HOOK_MODE";

/// The settings of releases before 4.0 that do nothing now.
const RETIRED: [&str; 24] = [
    "BIN",
    "EXPERIMENTAL_REDACTOR",
    "GITLEAKS_BIN",
    "GITLEAKS_BIN_DIR",
    "GITLEAKS_HELPER",
    "GITLEAKS_HELPER_IDLE_SECONDS",
    "GITLEAKS_HELPER_MAX_RSS_MIB",
    "GITLEAKS_HELPER_TRACE",
    "HOOK_TIMING",
    "INFRA_FAILURE_MODE",
    "KEY_NAME_REDACT",
    "MASK_MEASURE",
    "NATIVE_HOOKS",
    PII_HOOK_MODE,
    "PII_LANGUAGE",
    "PII_PROVIDER",
    "PII_REDACT_URL",
    "PII_SKIP",
    "PII_TIMEOUT_SECONDS",
    "RELEASE_CHECK",
    "RUST_CORE_BIN",
    "SCAN_CACHE",
    "SESSION_ROLE",
    "WRITE_SECRET_MODE",
];

#[derive(Debug, Default, PartialEq)]
pub struct Settings {
    values: BTreeMap<&'static str, String>,
    /// The variables that would have made a check looser.
    pub ignored: Vec<&'static str>,
    /// What is set and does nothing now.
    pub retired: Vec<&'static str>,
    /// Whether the user had the check for personal data on.
    pub checked_personal_data: bool,
}

impl Settings {
    /// The settings for a command that an agent reaches, or why the personal
    /// file cannot be used.
    pub fn of_user(home: &Path) -> Result<Self, String> {
        Ok(Settings::merge(personal(home)?, variable))
    }

    /// The settings for a command that the user or a build server runs, where a
    /// variable counts whatever it does.
    pub fn of_command(home: &Path) -> Result<Self, String> {
        let mut values = personal(home)?;
        for (name, _) in &NAMES {
            if let Some(value) = variable(name).filter(|value| !value.is_empty()) {
                values.insert(name, value);
            }
        }
        Ok(Settings {
            values,
            ..Settings::default()
        })
    }

    fn merge(
        mut in_file: BTreeMap<&'static str, String>,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Self {
        let mut ignored = Vec::new();
        for (name, kind) in &NAMES {
            let Some(mut value) = variable(name) else {
                continue;
            };
            let of_file = in_file.get(name).map(String::as_str);
            let counts = match kind {
                Kind::Added if !value.is_empty() => {
                    // No line of the settings file holds a line break.
                    value.extend(of_file.map(|file| format!("\n{file}")));
                    true
                }
                Kind::Added | Kind::Free(_) => !value.is_empty(),
                _ if of_file == Some(&value) => true,
                Kind::File if value.is_empty() => continue,
                Kind::File => false,
                Kind::Ranked(words, default) => {
                    let rank = |word: &str| words.iter().position(|w| *w == word);
                    rank(&value).unwrap_or(words.len()) >= rank(of_file.unwrap_or(default)).unwrap()
                }
            };
            if counts {
                in_file.insert(name, value);
            } else if !value.is_empty() {
                ignored.push(*name);
            }
        }
        let modes = [in_file.get(PII_HOOK_MODE).cloned(), variable(PII_HOOK_MODE)];
        let is_on = |mode: &String| !mode.is_empty() && mode != "off";
        let checked_personal_data = modes.iter().flatten().any(is_on);
        let is_retired = |name: &&&'static str| {
            let is_told_apart = checked_personal_data && **name == PII_HOOK_MODE;
            !is_told_apart && (in_file.contains_key(**name) || variable(name).is_some())
        };
        let retired = RETIRED.iter().filter(is_retired).copied().collect();
        Settings {
            values: in_file,
            ignored,
            retired,
            checked_personal_data,
        }
    }

    /// The word of a setting that takes one of a few.
    pub fn word(&self, name: &str) -> &'static str {
        let kind = NAMES.iter().find(|(known, _)| *known == name);
        let Some((_, Kind::Ranked(words, default))) = kind else {
            unreachable!("{name} takes no word");
        };
        let Some(value) = self.values.get(name) else {
            return default;
        };
        let known = words.iter().find(|word| *word == value);
        known.unwrap_or(&words[words.len() - 1])
    }

    pub fn is_off(&self, name: &str) -> bool {
        self.values.get(name).is_some_and(|value| value == "off")
    }

    pub fn path(&self, name: &str) -> Option<&Path> {
        self.values.get(name).map(Path::new)
    }

    /// The number of a setting that is not smaller than `least`.
    pub fn at_least(&self, name: &str, least: usize) -> usize {
        let number = self.values.get(name).and_then(|value| value.parse().ok());
        number.map_or(least, |number: usize| number.max(least))
    }

    /// The files of a setting that can have several.
    pub fn paths(&self, name: &str) -> impl Iterator<Item = &Path> {
        let value = self.values.get(name).map_or("", String::as_str);
        value.lines().map(Path::new)
    }

    /// Each setting with its value, as a user reads it. A user may have put
    /// anything into one, and an agent can read what this prints, so it holds only
    /// words that are known and numbers.
    pub fn shown(&self) -> impl Iterator<Item = (&'static str, String)> {
        NAMES.iter().map(|(name, kind)| {
            let value = self.values.get(name).map(String::as_str);
            let shown = match (kind, value) {
                (Kind::Ranked(..), _) => self.word(name).to_owned(),
                (Kind::Free(default), None) => (*default).to_owned(),
                (Kind::Free(_), Some(value)) => {
                    let is_known = matches!(value, "on" | "off") || value.parse::<usize>().is_ok();
                    let shown = if is_known { value } else { "(another value)" };
                    shown.to_owned()
                }
                (_, None) => NOT_SET.to_owned(),
                (_, Some(files)) => match files.lines().count() {
                    1 => "(a file)".to_owned(),
                    count => format!("({count} files)"),
                },
            };
            (*name, shown)
        })
    }
}

fn variable(name: &str) -> Option<String> {
    let value = env::var_os(format!("{PREFIX}{name}"))?;
    Some(value.to_string_lossy().into_owned())
}

/// What the personal settings file sets, if there is one.
fn personal(home: &Path) -> Result<BTreeMap<&'static str, String>, String> {
    let file = home.join(FOLDER).join("settings");
    match fs::symlink_metadata(&file) {
        Ok(_) => read_file(&file).map_err(|why| format!("{}: {why}", file.display())),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(BTreeMap::new())
        }
        Err(e) => Err(format!("{} cannot be read: {e}", file.display())),
    }
}

fn read_file(file: &Path) -> Result<BTreeMap<&'static str, String>, String> {
    let real = owned::check(file)?;
    let text = fs::read_to_string(real).map_err(|e| format!("it cannot be read: {e}"))?;
    let mut values = read_lines(&text)?;
    // A file that a line names must not be one of a repository either.
    for (name, kind) in &NAMES {
        if let (Kind::File, Some(path)) = (kind, values.get_mut(name)) {
            let real: PathBuf = owned::check(Path::new(path))
                .map_err(|why| format!("the file in {PREFIX}{name}: {why}"))?;
            *path = real.to_string_lossy().into_owned();
        }
    }
    Ok(values)
}

fn read_lines(text: &str) -> Result<BTreeMap<&'static str, String>, String> {
    let mut values = BTreeMap::new();
    for (at, line) in text.lines().enumerate() {
        let failed = |why: &str| Err(format!("line {} {why}", at + 1));
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains(|c: char| c.is_control()) {
            return failed("holds a control character");
        }
        let Some((name, value)) = line
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.split_once('='))
        else {
            return failed("is not AGENT_GUARD_NAME=value");
        };
        let known = NAMES.iter().find(|(known, _)| *known == name);
        let (name, fits) = match known {
            Some((name, Kind::Ranked(words, _))) => {
                (*name, words.contains(&value) || is_old_word(name, value))
            }
            Some((name, Kind::File | Kind::Added)) => (*name, value.starts_with('/')),
            Some((name, Kind::Free(_))) => (*name, !value.is_empty()),
            None => match RETIRED.iter().find(|retired| **retired == name) {
                Some(retired) => (*retired, true),
                None => return failed("names a setting that this version does not know"),
            },
        };
        if !fits {
            return failed("has a value that this setting does not take");
        }
        if values.insert(name, value.to_owned()).is_some() {
            return failed("sets a name again");
        }
    }
    Ok(values)
}

// The prompt check never masked, and blocked in its place.
fn is_old_word(name: &str, value: &str) -> bool {
    name == PROMPT_GUARD_MODE && value == "mask"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Folder;

    fn merged(file: &str, variables: &[(&str, &str)]) -> Settings {
        let variable = |name: &str| {
            let set = variables.iter().find(|(known, _)| *known == name);
            set.map(|(_, value)| (*value).to_owned())
        };
        Settings::merge(read_lines(file).unwrap(), variable)
    }

    #[test]
    fn a_variable_only_makes_a_check_stricter() {
        for (file, name, value, word, ignored) in [
            ("", PROMPT_GUARD_MODE, "warn", "block", true),
            ("", PROMPT_GUARD_MODE, "block", "block", false),
            ("", PROMPT_GUARD_MODE, "blok", "block", false),
            ("", PROMPT_GUARD_MODE, "", "block", false),
            ("", TRACKED_FILE_EXCEPTION, "off", "off", false),
            ("", TRACKED_FILE_EXCEPTION, "no", "off", false),
            ("", DENY_READ_MODE, "mask", "block", true),
            ("", OUTPUT_REDACT, "off", "on", true),
            (
                "AGENT_GUARD_PROMPT_GUARD_MODE=warn",
                PROMPT_GUARD_MODE,
                "warn",
                "warn",
                false,
            ),
            (
                "AGENT_GUARD_PROMPT_GUARD_MODE=warn",
                PROMPT_GUARD_MODE,
                "off",
                "warn",
                true,
            ),
            (
                "AGENT_GUARD_PROMPT_GUARD_MODE=off",
                PROMPT_GUARD_MODE,
                "warn",
                "warn",
                false,
            ),
        ] {
            let settings = merged(file, &[(name, value)]);
            assert_eq!(settings.word(name), word, "{file} {name}={value}");
            assert_eq!(!settings.ignored.is_empty(), ignored, "{name}={value}");
        }
    }

    #[test]
    fn only_the_personal_file_names_another_list() {
        let list = [(DENY_READ_PATHS, "/tmp/empty")];
        let settings = merged("", &list);
        assert_eq!(settings.path(DENY_READ_PATHS), None);
        assert_eq!(settings.ignored, [DENY_READ_PATHS]);
        let settings = merged("AGENT_GUARD_DENY_READ_PATHS=/l", &list);
        assert_eq!(settings.path(DENY_READ_PATHS), Some(Path::new("/l")));
        assert_eq!(settings.ignored, [DENY_READ_PATHS]);
        let settings = merged("AGENT_GUARD_DENY_READ_PATHS=/tmp/empty", &list);
        assert_eq!(settings.ignored, [""; 0]);
    }

    #[test]
    fn a_file_that_adds_to_a_check_counts_beside_another() {
        let variables = [(MASK_DENY_VALUES, "b")];
        let settings = merged("AGENT_GUARD_MASK_DENY_VALUES=/a", &variables);
        let files: Vec<_> = settings.paths(MASK_DENY_VALUES).collect();
        assert_eq!(files, [Path::new("b"), Path::new("/a")]);
        assert_eq!(merged("", &[]).paths(MASK_DENY_VALUES).count(), 0);
    }

    #[test]
    fn a_retired_setting_is_told_and_does_nothing() {
        let file = "# mine\n\nAGENT_GUARD_INFRA_FAILURE_MODE=open\n";
        let settings = merged(file, &[("GITLEAKS_HELPER", "off")]);
        assert_eq!(settings.retired, ["GITLEAKS_HELPER", "INFRA_FAILURE_MODE"]);
        assert!(!settings.checked_personal_data);
        for (file, variable, was_on) in [
            ("AGENT_GUARD_PII_HOOK_MODE=mask", "off", true),
            ("AGENT_GUARD_PII_HOOK_MODE=off", "block", true),
            ("AGENT_GUARD_PII_HOOK_MODE=off", "", false),
        ] {
            let settings = merged(file, &[(PII_HOOK_MODE, variable)]);
            assert_eq!(settings.checked_personal_data, was_on, "{file} {variable}");
        }
    }

    #[test]
    fn a_line_that_cannot_be_read_is_told_by_its_number() {
        for (text, why) in [
            ("\nLOG_MODE=off", "line 2 is not"),
            ("export AGENT_GUARD_LOG_MODE=off", "line 1 is not"),
            ("AGENT_GUARD_LOG_MODE=\toff", "control character"),
            ("AGENT_GUARD_NEW=1", "does not know"),
            ("AGENT_GUARD_OUTPUT_REDACT=no", "does not take"),
            ("AGENT_GUARD_DENY_READ_PATHS=a", "does not take"),
            (
                "AGENT_GUARD_LOG_MODE=off\nAGENT_GUARD_LOG_MODE=on",
                "line 2 sets a name again",
            ),
        ] {
            let error = read_lines(text).unwrap_err();
            assert!(error.contains(why), "{text:?}: {error}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_used_is_an_error() {
        let home = Folder::new("settings");
        let folder = home.path().join(FOLDER);
        let read = || Settings::of_user(home.path());
        assert!(read().is_ok());
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("settings"), "AGENT_GUARD_LOG_MODE=off\n").unwrap();
        assert!(read().unwrap().is_off(LOG_MODE));
        let list = folder.join("names");
        let line = format!("AGENT_GUARD_DENY_READ_PATHS={}\n", list.display());
        fs::write(folder.join("settings"), line).unwrap();
        assert!(read().unwrap_err().contains("AGENT_GUARD_DENY_READ_PATHS"));
        fs::write(&list, "x\n").unwrap();
        assert_eq!(read().unwrap().path(DENY_READ_PATHS), Some(&*list));
        fs::create_dir(home.path().join(".git")).unwrap();
        assert!(read().unwrap_err().contains("repository"));
    }
}
