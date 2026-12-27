//! The files with the rules that a company or a user adds.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use guard::added::{self, Rule};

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

const RULES: &str = "rules.toml";

/// Who may change the files of a folder.
#[derive(Clone, Copy)]
enum Owner {
    Administrator,
    User,
}

/// The rules of the company, then those of the user, or which file is wrong and
/// why.
pub fn of_user(home: &Path) -> Result<Vec<Rule>, String> {
    let personal = home.join(settings::FOLDER);
    let folders = [
        (Path::new(COMPANY), Owner::Administrator),
        (&personal, Owner::User),
    ];
    let mut all = Vec::new();
    for (folder, owner) in folders {
        all.extend(read(&folder.join(RULES), owner)?);
    }
    Ok(all)
}

fn read(file: &Path, owner: Owner) -> Result<Vec<Rule>, String> {
    match fs::symlink_metadata(file) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(Vec::new());
        }
        _ => {}
    }
    let owned = match owner {
        Owner::Administrator => owned::check_in_place(file, 0),
        Owner::User => owned::check(file).map(drop),
    };
    let text = owned
        .and_then(|()| fs::read_to_string(file).map_err(|e| format!("it cannot be read: {e}")));
    text.and_then(|text| added::read(&text))
        .map_err(|why| format!("{}: {why}", file.display()))
}

/// The first policy pack that an older release left behind. No check reads it
/// any more.
pub fn old_pack(home: &Path) -> Option<PathBuf> {
    let personal = home.join(settings::FOLDER);
    let mut folders = PACKS.iter().map(Path::new).chain([&*personal]);
    folders.find_map(|folder| {
        let mut files: Vec<PathBuf> = fs::read_dir(folder.join("policies"))
            .ok()?
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                name.ends_with(".json") && !name.starts_with('.')
            })
            .collect();
        files.sort();
        files.into_iter().next()
    })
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
        assert!(of_user(home.path()).unwrap().is_empty());
        fs::create_dir_all(&folder).unwrap();
        fs::write(
            &file,
            "version = 1\n[[rule]]\nid = \"a\"\ntool = \"b\"\neffect = \"ask\"",
        )
        .unwrap();
        assert_eq!(of_user(home.path()).unwrap().len(), 1);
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
            read(&folder.path().join("none"), Owner::Administrator)
                .unwrap()
                .is_empty()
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
