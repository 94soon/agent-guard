//! The folders a command may run in. A `cd` can fail, so that each one can double
//! them. A command keeps a short list, and says so where there can be more.

use std::cell::Cell;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::braces::ANY_NUMBER;
use crate::glob::meets;

/// The longest path macOS opens. Linux takes longer ones, which makes a folder
/// below one of them unsure and no name in it less protected.
const PATH_MAX: usize = 1024;
const MOST_DIRS: usize = 64;
/// Of the folders of a command that can run in any other too.
const MOST_SOME: usize = 8;

/// The names on the disk, which decide what a glob or a `cd` leads to.
pub trait Disk {
    fn exists(&self, path: &Path) -> bool;
    fn is_folder(&self, path: &Path) -> bool;
    /// The paths of what a folder holds; none if it cannot be read.
    fn list(&self, folder: &Path) -> Vec<PathBuf>;
    /// The path without links and `..`, if something is there.
    fn real(&self, path: &Path) -> Option<PathBuf>;
    /// The top folder that git tells of `folder`, if that is certain.
    fn top(&self, folder: &Path) -> Option<PathBuf>;
}

/// Where a command may run.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Cwd {
    /// The one where every `cd` worked comes first.
    pub dirs: Vec<Vec<u8>>,
    /// It can be any other folder too.
    pub unsure: bool,
    pub made: Made,
}

/// What the commands before may have made: a folder that is missing now can be
/// there by then.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, PartialOrd)]
pub enum Made {
    #[default]
    Nothing,
    Any,
    /// Files that are there now, under another name.
    Copies,
}

impl Cwd {
    pub fn at(dir: &[u8]) -> Self {
        Cwd {
            dirs: vec![dir.to_vec()],
            ..Cwd::default()
        }
    }

    pub(crate) fn unknown() -> Self {
        Cwd {
            unsure: true,
            ..Cwd::default()
        }
    }

    /// The only folder it can be.
    pub fn one(&self) -> Option<&[u8]> {
        match &self.dirs[..] {
            [one] if !self.unsure => Some(one),
            _ => None,
        }
    }

    pub(crate) fn join(&mut self, other: Cwd) {
        for dir in other.dirs {
            if !self.dirs.contains(&dir) {
                self.dirs.push(dir);
            }
        }
        self.unsure |= other.unsure || self.dirs.len() > MOST_DIRS;
        if self.unsure {
            self.dirs.truncate(MOST_SOME);
        }
    }

    /// Where `path` leads from here, as `cd` takes its `..`.
    pub fn below(&self, path: &[u8]) -> Self {
        if path.starts_with(b"/") {
            return Cwd::at(&clean(path));
        }
        let mut to = Cwd {
            unsure: self.unsure,
            ..Cwd::default()
        };
        for dir in &self.dirs {
            let mut dir = clean(&[dir, &b"/"[..], path].concat());
            if let Some(extra) = dir.len().checked_sub(PATH_MAX) {
                let cut = dir[extra..].iter().position(|b| *b == b'/');
                dir.drain(..extra + cut.unwrap_or(0));
                to.unsure = true;
            }
            to.join(Cwd::at(&dir));
        }
        to
    }

    /// Where a program is that goes to `path` from here. It follows links before
    /// it takes `..`, so only the disk tells where that leads.
    pub(crate) fn entered(&self, path: &[u8], disk: &dyn Disk) -> Self {
        let to = self.below(path);
        if !climbs(path) {
            return to;
        }
        let real = |path: &[u8]| disk.real(Path::new(OsStr::from_bytes(path)));
        let is_there = |dir: &Vec<u8>| {
            let there = real(&[dir, &b"/"[..], path].concat());
            there.is_some() && there == real(&clean(&[dir, &b"/"[..], path].concat()))
        };
        // A folder made before can be a link that a later `..` leaves.
        let steps = path.split(|b| *b == b'/');
        let climbs_first = !climbs(
            &steps
                .skip_while(|s| *s == b"..")
                .collect::<Vec<_>>()
                .join(&b'/'),
        );
        let is_sure = climbs_first || self.made == Made::Nothing;
        match is_sure && self.dirs.iter().all(is_there) {
            true => to,
            false => Cwd::unknown(),
        }
    }

    /// The same, but only for the folders that have a folder `path`.
    pub(crate) fn folder(&self, path: &[u8], disk: &dyn Disk, looks: &Looks) -> Self {
        let there = |dir: &&Vec<u8>| {
            looks.spend(1) && {
                let path = Path::new(OsStr::from_bytes(dir)).join(OsStr::from_bytes(path));
                disk.is_folder(&path)
            }
        };
        let dirs: Vec<_> = self.dirs.iter().filter(there).cloned().collect();
        if dirs.is_empty() {
            return Cwd::default();
        }
        let from = Cwd {
            dirs,
            ..Cwd::default()
        };
        from.entered(path, disk)
    }

    /// The names of the folders that a shell here puts in place of `glob`.
    pub(crate) fn folders(&self, glob: &[u8], disk: &dyn Disk, looks: &Looks) -> Vec<Vec<u8>> {
        let mut names = Vec::new();
        for dir in &self.dirs {
            let from = if glob.starts_with(b"/") {
                b"/"
            } else {
                &dir[..]
            };
            let from = Path::new(OsStr::from_bytes(from));
            looks.spend(LOOKS_OF_A_GLOB);
            walk(disk, from, glob, &mut |path, last| {
                if last && disk.is_folder(path) {
                    let name = match glob.starts_with(b"/") {
                        true => path,
                        false => path.strip_prefix(from).unwrap_or(path),
                    };
                    names.push(name.as_os_str().as_bytes().to_vec());
                }
                !looks.spend(LOOKS_OF_A_GLOB)
            });
        }
        names
    }

    /// Whether it can be a folder that is not among `dirs`, or one of them that
    /// holds what only the running shell knows.
    pub fn is_open(&self, disk: &dyn Disk) -> bool {
        let missing = |dir: &Vec<u8>| !disk.is_folder(Path::new(OsStr::from_bytes(dir)));
        self.unsure || self.made != Made::Nothing && self.dirs.iter().any(missing)
    }
}

/// How often the folders that words name may still be looked for on disk, for
/// the whole text. Then any folder is possible.
pub struct Looks(Cell<usize>);

const MOST_FOLDER_LOOKS: usize = 100_000;
/// What reading a folder costs next to a look at one name.
const LOOKS_OF_A_GLOB: usize = 20;

impl Default for Looks {
    fn default() -> Self {
        Looks(Cell::new(MOST_FOLDER_LOOKS))
    }
}

impl Looks {
    // Whether there were as many left.
    fn spend(&self, looks: usize) -> bool {
        let left = self.0.get().checked_sub(looks);
        self.0.set(left.unwrap_or(0));
        left.is_some()
    }

    pub(crate) fn are_over(&self) -> bool {
        self.0.get() == 0
    }
}

/// Whether one of the paths below `dir` that `glob` stands for is `found`, which
/// also gets the folders on the way there. Its second argument tells the two
/// apart: it is true for a whole path.
pub fn walk(
    disk: &dyn Disk,
    dir: &Path,
    glob: &[u8],
    found: &mut dyn FnMut(&Path, bool) -> bool,
) -> bool {
    let glob = &glob[glob.iter().take_while(|b| **b == b'/').count()..];
    let end = glob.iter().position(|b| *b == b'/').unwrap_or(glob.len());
    let (first, rest) = glob.split_at(end);
    if !first.iter().any(|b| b"*?[".contains(b)) {
        let path = dir.join(OsStr::from_bytes(first));
        return if rest.is_empty() {
            disk.exists(&path) && found(&path, true)
        } else {
            walk(disk, &path, rest, found)
        };
    }
    disk.list(dir).iter().any(|path| {
        let name = path.file_name().unwrap_or_default().as_bytes();
        let hidden = name.starts_with(b".") && !first.starts_with(b".");
        let starts = !first.starts_with(ANY_NUMBER)
            || name
                .first()
                .is_some_and(|b| b.is_ascii_digit() || *b == b'-');
        !hidden && starts && meets(first, name) && {
            found(path, rest.is_empty()) || !rest.is_empty() && walk(disk, path, rest, found)
        }
    })
}

pub(crate) fn climbs(path: &[u8]) -> bool {
    path.split(|b| *b == b'/').any(|name| name == b"..")
}

/// `path` without `.`, and without `..` but at the start of a relative one.
pub fn clean(path: &[u8]) -> Vec<u8> {
    let absolute = path.starts_with(b"/");
    let mut names: Vec<&[u8]> = Vec::new();
    for name in path.split(|b| *b == b'/') {
        match name {
            b"" | b"." => {}
            b".." if names.last().is_some_and(|last| *last != b"..") => {
                names.pop();
            }
            b".." if absolute => {}
            _ => names.push(name),
        }
    }
    [if absolute { &b"/"[..] } else { b"" }, &names.join(&b'/')].concat()
}
