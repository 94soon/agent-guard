//! Finds the protected files below the folders that a search reads.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::lists::Lists;
use crate::matcher::Matcher;

/// How many entries all walks may meet, and how long that may take.
#[derive(Clone, Copy)]
pub struct Limit {
    entries: usize,
    time: Duration,
}

/// For a call that blocks without their answer.
pub const FAR: Limit = Limit {
    entries: 200_000,
    time: Duration::from_millis(300),
};
/// For one where the whole list can take its place. The number of entries sets
/// the end, about 8 ms, so that the same folder gets the same answer.
pub const NEAR: Limit = Limit {
    entries: 6_000,
    time: Duration::from_millis(50),
};
/// How many entries the opening of a folder counts for, as it takes that long.
const FOLDER: usize = 8;

/// A protected file, or a link to one.
pub struct Held {
    /// What leaves it out, and whether that is a folder above it.
    pub name: Vec<u8>,
    pub is_folder: bool,
    /// The name of the file itself.
    pub own: Vec<u8>,
    /// None where git cannot vouch for it.
    pub path: Option<PathBuf>,
    pub repository: Rc<Path>,
}

/// The protected files below a folder.
#[derive(Clone)]
pub enum Below {
    These(Rc<Vec<Held>>),
    /// Every file below a protected folder is protected.
    Every,
    /// Not all of it was looked through. Those found until then.
    Unsure(Rc<Vec<Held>>),
}

/// How a search goes through a folder.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Walk {
    pub follows_links: bool,
    /// Only the files in the folder itself.
    pub is_flat: bool,
    /// Not the files that git keeps for itself.
    pub skips_git: bool,
}

pub struct Disk<'a> {
    lists: &'a Lists,
    last_names: Matcher,
    begun: Instant,
    limit: Limit,
    /// The entries met since then.
    met: usize,
    /// What each walk found, by the real path of its folder.
    walked: HashMap<(PathBuf, Walk), Below>,
    /// The same by the name that a command gives the folder.
    named: HashMap<(OsString, Walk), Below>,
}

impl<'a> Disk<'a> {
    pub fn new(lists: &'a Lists) -> Self {
        Disk {
            lists,
            last_names: lists.last_names(),
            begun: Instant::now(),
            limit: FAR,
            met: 0,
            walked: HashMap::new(),
            named: HashMap::new(),
        }
    }

    /// The protected files below a folder. `limit` counts from the first walk.
    pub fn below(&mut self, folder: &Path, walk: Walk, limit: Limit) -> Below {
        let key = (folder.as_os_str().to_owned(), walk);
        if let Some(below) = self.named.get(&key) {
            return below.clone();
        }
        self.limit = limit;
        let below = match folder.canonicalize() {
            _ if self.count().is_none() => return Below::Unsure(Rc::default()),
            Ok(root) if self.is_inside(&root) => Below::Every,
            Ok(root) => {
                let key = (root, walk);
                match self.walked.get(&key) {
                    Some(below) => below.clone(),
                    None => {
                        let mut held = Vec::new();
                        // With more time it may still reach the end.
                        if self.walk(&key.0, walk, &mut held).is_none() {
                            return Below::Unsure(Rc::new(held));
                        }
                        let below = Below::These(Rc::new(held));
                        self.walked.insert(key, below.clone());
                        below
                    }
                }
            }
            Err(e) if leads_nowhere(&e) => Below::These(Rc::default()),
            Err(_) => Below::Unsure(Rc::default()),
        };
        self.named.insert(key, below.clone());
        below
    }

    // None where this is one look at the disk too many.
    fn count(&mut self) -> Option<()> {
        self.met += 1;
        let is_late = || self.met % 256 == 0 && self.begun.elapsed() > self.limit.time;
        (self.met <= self.limit.entries && !is_late()).then_some(())
    }

    fn is_inside(&self, root: &Path) -> bool {
        self.is_protected(root, root.is_dir())
    }

    fn is_protected(&self, path: &Path, is_folder: bool) -> bool {
        let mut path = path.as_os_str().as_bytes().to_vec();
        if is_folder {
            path.extend(b"/_");
        }
        // Disks that do not tell the cases apart open `.ENV` as `.env`.
        self.lists.protects(&path) || self.lists.protects(&path.to_ascii_lowercase())
    }

    // Puts what it finds into `out`. None where the walk did not reach the end.
    // Only a folder this user may not read is passed over, as the search cannot
    // read it either.
    fn walk(&mut self, root: &Path, walk: Walk, out: &mut Vec<Held>) -> Option<()> {
        if !root.metadata().ok()?.is_dir() {
            return Some(());
        }
        let mut entered = HashSet::from([root.to_path_buf()]);
        let mut left: Vec<(PathBuf, Option<Vec<u8>>, Rc<Path>)> =
            vec![(root.to_path_buf(), None, root.into())];
        while let Some((folder, owner, mut repository)) = left.pop() {
            self.met += FOLDER;
            // One more than it may still meet ends the walk.
            let most = self.limit.entries.saturating_sub(self.met) + 1;
            let entries = match entries(&folder, most) {
                Ok(entries) => entries,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => continue,
                Err(_) => return None,
            };
            if folder != root && entries.iter().any(|entry| entry.file_name() == ".git") {
                repository = folder.as_path().into();
            }
            for entry in entries {
                self.count()?;
                let name = entry.file_name().into_vec();
                let kind = entry.file_type().ok()?;
                let may_hit = self.last_names.is_in_one(&name);
                if kind.is_file() && !may_hit && owner.is_none()
                    || walk.skips_git && name == b".git"
                {
                    continue;
                }
                let path = folder.join(OsStr::from_bytes(&name));
                let (target, is_folder) = if kind.is_symlink() {
                    let end = path.canonicalize();
                    match end.and_then(|end| Ok((end.metadata()?.is_dir(), end))) {
                        Ok((is_folder, end)) => (Some(end), is_folder),
                        Err(e) if leads_nowhere(&e) => continue,
                        Err(_) => return None,
                    }
                } else {
                    (None, kind.is_dir())
                };
                // Nothing above it is protected, or it has an owner. Most names
                // meet no entry of the list.
                let hit = may_hit && self.is_protected(&path, is_folder)
                    || target
                        .as_ref()
                        .is_some_and(|end| self.is_protected(end, is_folder));
                let is_link = target.is_some();
                if is_folder && !(is_link && hit) {
                    let next = target.unwrap_or(path);
                    if !walk.is_flat
                        && (!is_link || walk.follows_links && entered.insert(next.clone()))
                    {
                        let owner = owner.clone().or_else(|| hit.then_some(name));
                        left.push((next, owner, repository.clone()));
                    }
                } else if hit || owner.is_some() {
                    let lower = path.as_os_str().as_bytes().to_ascii_lowercase();
                    let vouched = !is_link && !self.lists.names_folder(&lower);
                    out.push(Held {
                        name: owner.clone().unwrap_or_else(|| name.clone()),
                        is_folder: owner.is_some() || is_folder,
                        own: name,
                        path: vouched.then_some(path),
                        repository: repository.clone(),
                    });
                }
            }
        }
        Some(())
    }
}

// What a folder holds, as far as this user may read it and up to `most`.
fn entries(folder: &Path, most: usize) -> io::Result<Vec<fs::DirEntry>> {
    let readable = |entry: &io::Result<fs::DirEntry>| {
        let error = entry.as_ref().err().map(io::Error::kind);
        error != Some(ErrorKind::PermissionDenied)
    };
    let entries = fs::read_dir(folder)?.take_while(readable);
    entries.take(most).collect()
}

// Whether a path has nothing at its end that the search could open.
fn leads_nowhere(e: &io::Error) -> bool {
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;
    #[cfg(not(target_os = "macos"))]
    const ELOOP: i32 = 40;
    matches!(
        e.kind(),
        ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::PermissionDenied
    ) || e.raw_os_error() == Some(ELOOP)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Folder;

    const LONG: Duration = Duration::from_secs(60);

    // The names of the files below the folder, or None where that is not sure.
    fn names(lists: &Lists, folder: &Path, walk: Walk, limit: Limit) -> Option<Vec<String>> {
        let Below::These(held) = Disk::new(lists).below(folder, walk, limit) else {
            return None;
        };
        let own = |held: &Held| String::from_utf8(held.own.clone()).unwrap();
        let mut names: Vec<String> = held.iter().map(own).collect();
        names.sort();
        Some(names)
    }

    #[test]
    fn a_walk_that_does_not_reach_the_end_says_so() {
        let folder = Folder::new("held-limit");
        for i in 0..300 {
            folder.write(&i.to_string());
        }
        let names = |entries, time| {
            let limit = Limit { entries, time };
            names(&Lists::default(), folder.path(), Walk::default(), limit)
        };
        // One for the folder itself, and what its opening counts for.
        let all = 1 + FOLDER + 300;
        assert_eq!(names(all, LONG), Some(Vec::new()));
        assert_eq!(names(all - 1, LONG), None);
        assert_eq!(names(1, LONG), None);
        assert_eq!(names(0, LONG), None);
        assert_eq!(names(all, Duration::ZERO), None);
    }

    #[test]
    fn a_walk_finds_what_the_search_would_read() {
        let folder = Folder::new("held-walk");
        for name in [
            "a.key",
            "sub/b.key",
            "sub/deep/c.key",
            "other/d.key",
            ".git/e.key",
        ] {
            folder.write(name);
        }
        folder.write("sub/.git/HEAD");
        let limit = Limit {
            entries: 100,
            time: LONG,
        };
        let lists = Lists::default();
        let names = |walk| names(&lists, folder.path(), walk, limit).unwrap();
        let all = ["a.key", "b.key", "c.key", "d.key", "e.key"];
        assert_eq!(names(Walk::default()), all);
        let skips_git = Walk {
            skips_git: true,
            ..Walk::default()
        };
        assert_eq!(names(skips_git), all[..4]);

        // Each belongs to the repository it is in.
        let below = Disk::new(&lists).below(folder.path(), skips_git, limit);
        let Below::These(held) = below else { panic!() };
        for held in held.iter() {
            let inner = [&b"b.key"[..], b"c.key"].contains(&&held.own[..]);
            let expected = folder.path().join(if inner { "sub" } else { "" });
            assert_eq!(*held.repository, *expected.components().as_path());
        }
    }

    #[test]
    fn a_name_the_disk_cannot_look_up_leaves_the_walk_unsure() {
        let folder = Folder::new("held-error");
        let names = |path: &Path| names(&Lists::default(), path, Walk::default(), FAR);
        let long = "a".repeat(300);
        assert_eq!(names(&folder.path().join("none")), Some(Vec::new()));
        assert_eq!(names(&folder.path().join(&long)), None);
        folder.link("none", "a/leads-nowhere");
        assert_eq!(names(&folder.path().join("a")), Some(Vec::new()));
        folder.link(&long, "b/too-long");
        assert_eq!(names(&folder.path().join("b")), None);
    }

    #[test]
    fn another_case_of_a_protected_name_is_found_whatever_the_setting() {
        let folder = Folder::new("held-case");
        folder.write("a.KEY");
        let mut lists = Lists::default();
        for in_any_case in [true, false] {
            lists.in_any_case = in_any_case;
            let found = names(&lists, folder.path(), Walk::default(), FAR);
            assert_eq!(found, Some(vec!["a.KEY".to_owned()]));
        }
    }
}
