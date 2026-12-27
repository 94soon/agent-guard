//! The Grep tool, which takes its exclusions as more words of `glob`.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use serde_json::Value;

use super::{Answers, Folders, Names, Search, Takes, Tool, shown, shown_entry};
use crate::held::{Below, Disk, NEAR, Walk};
use crate::lists::{Lists, normalize};
use crate::world::World;

/// What the tool has to leave out.
#[derive(Debug, PartialEq)]
pub enum LeftOut {
    Nothing,
    /// These names, or the whole list where the folder was not looked through.
    Names {
        names: Vec<String>,
        is_whole: bool,
    },
    /// Every file of the folder is protected, or which folder it is cannot be
    /// told.
    All,
}

/// What a search with `input` has to leave out.
pub fn left_out(input: &Value, lists: &Lists, world: &World<'_>) -> LeftOut {
    let path = match &input["path"] {
        Value::Null if input.is_object() => ".",
        // The host may drop blanks around the path, and then search elsewhere.
        Value::String(path) if path.trim() == path && !path.contains('\n') => path,
        _ => return LeftOut::All,
    };
    let path = normalize(path.as_bytes(), world.home);
    let folder = world.folder().join(OsStr::from_bytes(&path));
    // The one file that a path names was judged by its name.
    if folder.exists() && !folder.is_dir() {
        return LeftOut::Nothing;
    }
    let mut answers = Answers {
        lists,
        world,
        disk: Disk::new(lists),
        known: HashMap::new(),
    };
    let search = Search {
        tool: Tool::Rg,
        place: None,
        folders: Folders::default(),
        walk: Walk::default(),
        takes: Takes::All,
        is_top: false,
        reads_commits: false,
    };
    let names = match answers.disk.below(&folder, search.walk, NEAR) {
        // `link/..` is one folder by its name and another through the link.
        _ if path.split(|b| *b == b'/').any(|part| part == b"..") && goes_through_link(&folder) => {
            None
        }
        Below::Every => return LeftOut::All,
        Below::These(held) => Some(answers.names(&held, &folder, &search)),
        Below::Unsure(_) => None,
    };
    match names.filter(|names: &Names| names.len() <= super::MOST_TOOL_NAMES) {
        Some(names) if names.is_empty() => LeftOut::Nothing,
        Some(names) => LeftOut::Names {
            names: names.iter().map(|(name, _)| shown(name)).collect(),
            is_whole: false,
        },
        None => LeftOut::Names {
            names: every_name(lists),
            is_whole: true,
        },
    }
}

fn goes_through_link(folder: &Path) -> bool {
    folder.ancestors().any(|part| part.is_symlink())
}

/// `glob` with the exclusions it lacks at its end, where they win over what
/// stands before them. None if it lacks none.
pub fn with_exclusions(glob: &str, names: &[String]) -> Option<String> {
    let is_plain = |word: &&str| {
        word.strip_prefix('!')
            .is_some_and(|name| !name.contains(['{', ',']))
    };
    let last: Vec<&str> = glob.split_whitespace().rev().take_while(is_plain).collect();
    let missing: Vec<String> = names
        .iter()
        .map(|name| format!("!{name}"))
        .filter(|word| !last.contains(&word.as_str()))
        .collect();
    if missing.is_empty() {
        return None;
    }
    let words = Some(glob).filter(|glob| !glob.is_empty()).into_iter();
    let words = words.chain(missing.iter().map(String::as_str));
    Some(words.collect::<Vec<_>>().join(" "))
}

// The host gives each word to ripgrep as it is, so that a letter needs both
// cases.
fn every_name(lists: &Lists) -> Vec<String> {
    let last = |entry: &str| shown_entry(entry.rsplit('/').next().unwrap_or(entry));
    let mut names: Vec<String> = lists
        .names()
        .map(|e| super::in_any_case(&last(e)))
        .collect();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tests::Folder;

    #[test]
    fn the_exclusions_are_added_once_at_the_end() {
        let names = [".env".to_owned(), "a.key".to_owned()];
        for (glob, expected) in [
            ("", Some("!.env !a.key")),
            ("*.ts", Some("*.ts !.env !a.key")),
            ("*.ts !.env", Some("*.ts !.env !a.key")),
            ("!.env !a.key", None),
            ("!.env !a.key *", Some("!.env !a.key * !.env !a.key")),
            ("!{.env,x} !a.key", Some("!{.env,x} !a.key !.env")),
        ] {
            assert_eq!(with_exclusions(glob, &names).as_deref(), expected, "{glob}");
        }
    }

    #[test]
    fn what_is_protected_below_the_path_is_left_out() {
        let folder = Folder::new("grep-tool");
        for file in [
            "src/a.ts",
            "src/.env",
            "src/A b.KEY",
            "plain/a.ts",
            "home/.aws/credentials",
        ] {
            folder.write(file);
        }
        folder.link("home", "linked");
        let home = folder.path().join("home");
        let world = World {
            home: home.as_os_str().as_bytes(),
            cwd: folder.path().as_os_str().as_bytes(),
            path: b"/usr/bin:/bin",
            is_set: &|_| false,
        };
        let lists = Lists::default();
        let left_out = |input: Value| left_out(&input, &lists, &world);
        let names = |names: &[&str]| LeftOut::Names {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            is_whole: false,
        };
        assert_eq!(
            left_out(json!({"path": "src"})),
            names(&[".env", "A?b.KEY"])
        );
        assert_eq!(
            left_out(json!({})),
            names(&[".env", "A?b.KEY", "credentials"])
        );
        assert_eq!(left_out(json!({"path": "~"})), names(&["credentials"]));
        assert_eq!(left_out(json!({"path": "plain"})), LeftOut::Nothing);
        assert_eq!(left_out(json!({"path": "plain/a.ts"})), LeftOut::Nothing);
        assert_eq!(left_out(json!({"path": " src"})), LeftOut::All);
        assert_eq!(left_out(json!({"path": 1})), LeftOut::All);
        assert_eq!(left_out(json!("src")), LeftOut::All);
        assert_eq!(left_out(json!({"path": "src/../plain"})), LeftOut::Nothing);
        assert_eq!(left_out(json!({"path": "linked"})), names(&["credentials"]));
        // The whole list.
        match left_out(json!({"path": "linked/../plain"})) {
            LeftOut::Names { names, is_whole } => {
                assert!(is_whole);
                assert!(names.contains(&"*.[pP][eE][mM]".to_owned()), "{names:?}");
                assert_eq!(names.len(), every_name(&lists).len());
            }
            other => panic!("{other:?}"),
        }
    }
}
