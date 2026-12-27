//! Finds the protected files below the folders that a search reads.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::lists::Lists;

/// How long all walks may take, and how many entries they may meet.
const TIME: Duration = Duration::from_millis(300);
const MOST_ENTRIES: usize = 200_000;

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
    /// Not all of it was looked through.
    Unsure,
}

/// How a search goes through a folder.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Walk {
    pub follows_links: bool,
    /// Only the files in the folder itself.
    pub is_flat: bool,
}

pub struct Disk<'a> {
    lists: &'a Lists,
    begun: Instant,
    left: usize,
    /// What each walk found, by the real path of its folder.
    walked: HashMap<(PathBuf, Walk), Below>,
    /// The same by the name that a command gives the folder.
    named: HashMap<(OsString, Walk), Below>,
}

impl<'a> Disk<'a> {
    pub fn new(lists: &'a Lists) -> Self {
        Disk {
            lists,
            begun: Instant::now(),
            left: MOST_ENTRIES,
            walked: HashMap::new(),
            named: HashMap::new(),
        }
    }

    pub fn below(&mut self, folder: &Path, walk: Walk) -> Below {
        let key = (folder.as_os_str().to_owned(), walk);
        if let Some(below) = self.named.get(&key) {
            return below.clone();
        }
        let below = match folder.canonicalize() {
            _ if self.count().is_none() => Below::Unsure,
            Ok(root) if self.is_inside(&root) => Below::Every,
            Ok(root) => {
                let key = (root, walk);
                match self.walked.get(&key) {
                    Some(below) => below.clone(),
                    None => {
                        let held = self.walk(&key.0, walk);
                        let below = held.map_or(Below::Unsure, |all| Below::These(Rc::new(all)));
                        self.walked.insert(key, below.clone());
                        below
                    }
                }
            }
            Err(e) if leads_nowhere(&e) => Below::These(Rc::default()),
            Err(_) => Below::Unsure,
        };
        self.named.insert(key, below.clone());
        below
    }

    // None where this is one look at the disk too many.
    fn count(&mut self) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        (self.left % 256 != 0 || self.begun.elapsed() <= TIME).then_some(())
    }

    fn is_inside(&self, root: &Path) -> bool {
        self.is_protected(root, root.is_dir())
    }

    fn is_protected(&self, path: &Path, is_folder: bool) -> bool {
        // Disks that do not tell the cases apart open `.ENV` as `.env`.
        let mut path = path.as_os_str().as_bytes().to_ascii_lowercase();
        if is_folder {
            path.extend(b"/_");
        }
        self.lists.protects(&path)
    }

    // None where the walk did not reach the end. Only a folder this user may not
    // read is passed over, as the search cannot read it either.
    fn walk(&mut self, root: &Path, walk: Walk) -> Option<Vec<Held>> {
        match root.metadata() {
            Ok(root) if root.is_dir() => {}
            Ok(_) => return Some(Vec::new()),
            Err(e) if leads_nowhere(&e) => return Some(Vec::new()),
            Err(_) => return None,
        }
        let mut out = Vec::new();
        let mut entered = HashSet::from([root.to_path_buf()]);
        let mut left: Vec<(PathBuf, Option<Vec<u8>>, Rc<Path>)> =
            vec![(root.to_path_buf(), None, root.into())];
        while let Some((folder, owner, mut repository)) = left.pop() {
            let entries = match entries(&folder) {
                Ok(entries) => entries,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => continue,
                Err(_) => return None,
            };
            if folder != root && entries.iter().any(|entry| entry.file_name() == ".git") {
                repository = folder.as_path().into();
            }
            for entry in entries {
                self.count()?;
                let (path, name) = (entry.path(), entry.file_name().as_bytes().to_vec());
                let kind = entry.file_type().ok()?;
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
                let hit = self.lists.may_end_with(&name.to_ascii_lowercase())
                    && self.is_protected(&path, is_folder)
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
        Some(out)
    }
}

// What a folder holds, as far as this user may read it.
fn entries(folder: &Path) -> io::Result<Vec<fs::DirEntry>> {
    let readable = |entry: &io::Result<fs::DirEntry>| {
        let error = entry.as_ref().err().map(io::Error::kind);
        error != Some(ErrorKind::PermissionDenied)
    };
    fs::read_dir(folder)?.take_while(readable).collect()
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
