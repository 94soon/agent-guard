//! The files with the rules that a company or a user adds.

pub mod check;
mod old_pack;

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use guard::added::{self, Added};
use guard::secrets::Scanner;

use crate::owned;
use crate::settings;

/// Where the administrator of the computer puts the files of a company.
#[cfg(target_os = "macos")]
pub const COMPANY: &str = "/Library/Application Support/agent-guard";
#[cfg(not(target_os = "macos"))]
pub const COMPANY: &str = "/etc/agent-guard";

/// Where releases before 4.0 looked for the packs of a company, on every system.
const PACKS: [&str; 2] = [
    "/Library/Application Support/agent-guard",
    "/etc/agent-guard",
];

/// What calls to deny, to ask about and to count.
const RULES: &str = "rules.toml";
/// What values to find.
const SECRETS: &str = "secrets.toml";

/// Who may change the files of a folder.
#[derive(Clone, Copy)]
enum Owner {
    Administrator,
    User,
}

/// The rules for calls of the company and those of the user, or which file is
/// wrong and why.
pub fn of_user(home: &Path) -> Result<[Added; 2], String> {
    let [company, user] = folders(home);
    let company = in_file(&company, RULES, |_, text| added::read(text))?.unwrap_or_default();
    let read = |_: &Path, text: &str| match added::read(text)? {
        added if added.forbids_personal => Err(FORBIDS_ITSELF.to_owned()),
        added => Ok(added),
    };
    let mut user = in_file(&user, RULES, read)?.unwrap_or_default();
    if company.forbids_personal {
        user.allows.clear();
    }
    Ok([company, user])
}

const FORBIDS_ITSELF: &str = "only the file of a company has `personal_exceptions`";

/// Adds the rules for values of the company and of the user, or tells which file
/// is wrong and why.
pub fn add_to(scanner: &mut Scanner, home: &Path) -> Result<(), String> {
    for folder in folders(home) {
        in_file(&folder, SECRETS, |file, text| {
            scanner.add_rules(file.display().to_string(), text)
        })?;
    }
    Ok(())
}

/// What `read` makes of the file `name`, if it is there.
fn in_file<T>(
    (folder, owner): &(PathBuf, Owner),
    name: &str,
    read: impl FnOnce(&Path, &str) -> Result<T, String>,
) -> Result<Option<T>, String> {
    let file = folder.join(name);
    text_of(&file, Some(*owner))
        .and_then(|text| text.map(|text| read(&file, &text)).transpose())
        .map_err(|why| format!("{}: {why}", file.display()))
}

/// The folder of the company and that of the user.
fn folders(home: &Path) -> [(PathBuf, Owner); 2] {
    [
        (PathBuf::from(COMPANY), Owner::Administrator),
        (home.join(settings::FOLDER), Owner::User),
    ]
}

/// What a file says, or None if it is not there. Without an `owner` anybody may
/// change it.
fn text_of(file: &Path, owner: Option<Owner>) -> Result<Option<String>, String> {
    match fs::symlink_metadata(file) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(None);
        }
        _ => {}
    }
    match owner {
        Some(Owner::Administrator) => owned::check_in_place(file, 0)?,
        Some(Owner::User) => drop(owned::check(file)?),
        None => {}
    }
    let text = fs::read_to_string(file);
    text.map(Some)
        .map_err(|e| format!("it cannot be read: {e}"))
}

/// The first policy pack that an older release left behind. No check reads it
/// any more.
pub fn old_pack(home: &Path) -> Option<PathBuf> {
    let personal = home.join(settings::FOLDER);
    let mut folders = PACKS.iter().map(Path::new).chain([&*personal]);
    folders.find_map(|folder| packs(folder).into_iter().next())
}

/// The policy packs in a folder, or the folder that may hold some if it cannot be
/// read.
fn packs(folder: &Path) -> Vec<PathBuf> {
    let folder = folder.join("policies");
    let entries: Result<Vec<_>, _> = fs::read_dir(&folder).and_then(Iterator::collect);
    let mut files: Vec<PathBuf> = match entries {
        Ok(entries) => entries.iter().map(fs::DirEntry::path).collect(),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Vec::new(),
        Err(_) => return vec![folder],
    };
    files.retain(|path| {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        name.ends_with(".json") && !name.starts_with('.')
    });
    files.sort();
    files
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::tests::Folder;

    #[test]
    fn a_file_that_cannot_be_used_is_told_by_its_name() {
        let home = Folder::new("rules");
        let folder = home.path().join(settings::FOLDER);
        let file = folder.join(RULES);
        let count = || of_user(home.path()).unwrap().map(|added| added.rules.len());
        assert_eq!(count(), [0, 0]);
        fs::create_dir_all(&folder).unwrap();
        fs::write(
            &file,
            "version = 1\n[[rule]]\nid = \"a\"\ntool = \"b\"\neffect = \"ask\"",
        )
        .unwrap();
        assert_eq!(count(), [0, 1]);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
        let why = of_user(home.path()).unwrap_err();
        assert!(why.contains("other users can change"), "{why}");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&file, "version = 1\nrules = 2\n").unwrap();
        let why = of_user(home.path()).unwrap_err();
        assert!(
            why.starts_with(&format!("{}: line 2: ", file.display())),
            "{why}"
        );
    }

    #[test]
    fn a_file_of_the_company_stands_in_its_place() {
        let folder = Folder::new("rules-company");
        let file = folder.path().join(RULES);
        let other = folder.path().join("other.toml");
        fs::write(&other, "version = 1\n").unwrap();
        symlink(&other, &file).unwrap();
        let check = |file: &Path| owned::check_in_place(file, owned::user());
        assert!(check(&file).unwrap_err().ends_with("is a link"));
        assert_eq!(check(&other), Ok(()));
        let why = owned::check_in_place(&other, owned::user() + 1).unwrap_err();
        assert!(why.ends_with("belongs to another user"), "{why}");
        assert!(
            text_of(&folder.path().join("none"), Some(Owner::Administrator))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn every_wrong_line_of_a_file_is_told() {
        let home = Folder::new("rules-secrets");
        let folder = home.path().join(settings::FOLDER);
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join(SECRETS);
        let add = || add_to(&mut Scanner::default(), home.path());
        fs::write(
            &file,
            "version = 1\n[[rules]]\nid = \"a\"\nregex = 'a-[0-9]'\n",
        )
        .unwrap();
        assert_eq!(add(), Ok(()));
        fs::write(&file, "version = 1\nuseDefault = false\nallowlist = 1\n").unwrap();
        let why = add().unwrap_err();
        assert!(
            why.starts_with(&format!("{}: line 2: ", file.display())) && why.contains("; line 3: "),
            "{why}"
        );
    }

    #[test]
    fn an_old_pack_is_found() {
        let home = Folder::new("rules-pack");
        let folder = home.path().join(settings::FOLDER).join("policies");
        fs::create_dir_all(&folder).unwrap();
        for name in ["README.md", ".a.json"] {
            fs::write(folder.join(name), "").unwrap();
        }
        assert_eq!(old_pack(home.path()), None);
        fs::write(folder.join("a.json"), "").unwrap();
        assert_eq!(old_pack(home.path()), Some(folder.join("a.json")));
    }
}
