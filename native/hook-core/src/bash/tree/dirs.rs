//! The directories a command may run in, and whether a relative name is a
//! protected file in one of them. A `cd` can fail, so that each one can double
//! the directories. A command keeps a short list of them; where there are more,
//! or where only the running shell knows them, a name is read below every
//! directory the `cd`s of the whole text can lead to, in any order. How far a
//! path leads into the deny list is all that counts for that, and it is the
//! same for nearly all.

use std::cell::Cell;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::rc::Rc;

use indexmap::IndexSet;

use super::judge::meets;
use crate::bash::allow;
use crate::bash::lines::{Matcher, Place};

/// Of macOS, the only system with this core.
const PATH_MAX: usize = 1024;
const MOST_DIRS: usize = 64;
/// Of the directories of a command that can run in any other too. Only a
/// search of a folder looks into them.
const MOST_SOME: usize = 8;
/// More names than this in several directories are not looked for on disk.
const MOST_LOOKS: usize = 4096;
/// How often a `cd` is read from a place in the deny list.
const MOST_STEPS: usize = 1_000_000;

/// Where a command may run.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Cwd {
    /// The one where every `cd` worked comes first.
    pub dirs: Vec<Vec<u8>>,
    /// It can be any other directory too.
    pub unsure: bool,
    pub made: Made,
}

/// What the commands before may have made: a directory that is missing now can
/// be there by then.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, PartialOrd)]
pub(crate) enum Made {
    #[default]
    Nothing,
    Any,
    /// Files that are there now, under another name.
    Copies,
}

impl Cwd {
    pub(super) fn at(dir: &[u8]) -> Self {
        Cwd {
            dirs: vec![dir.to_vec()],
            ..Cwd::default()
        }
    }

    pub(super) fn unknown() -> Self {
        Cwd {
            unsure: true,
            ..Cwd::default()
        }
    }

    /// The only directory it can be.
    pub(super) fn one(&self) -> Option<&[u8]> {
        match &self.dirs[..] {
            [one] if !self.unsure => Some(one),
            _ => None,
        }
    }

    pub(super) fn join(&mut self, other: Cwd) {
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
    pub(super) fn below(&self, path: &[u8]) -> Self {
        if path.starts_with(b"/") {
            return Cwd::at(&clean(path));
        }
        let mut to = Cwd {
            unsure: self.unsure,
            ..Cwd::default()
        };
        for dir in &self.dirs {
            let mut dir = clean(&[dir, &b"/"[..], path].concat());
            // No system opens a longer path by its name.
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
    /// it takes `..`.
    pub(super) fn entered(&self, path: &[u8]) -> Self {
        if climbs(path) {
            return Cwd::unknown();
        }
        self.below(path)
    }

    /// The same, but only for the directories that have a folder `path`.
    pub(super) fn folder(&self, path: &[u8], looks: &Looks) -> Self {
        let there = |dir: &&Vec<u8>| {
            looks.spend(1)
                && Path::new(OsStr::from_bytes(dir))
                    .join(OsStr::from_bytes(path))
                    .is_dir()
        };
        let dirs: Vec<_> = self.dirs.iter().filter(there).cloned().collect();
        if dirs.is_empty() {
            return Cwd::default();
        }
        let from = Cwd {
            dirs,
            ..Cwd::default()
        };
        from.entered(path)
    }

    /// The names of the folders that a shell here puts in place of `glob`.
    pub(super) fn folders(&self, glob: &[u8], looks: &Looks) -> Vec<Vec<u8>> {
        let mut names = Vec::new();
        for dir in &self.dirs {
            let from = if glob.starts_with(b"/") {
                b"/"
            } else {
                &dir[..]
            };
            let from = Path::new(OsStr::from_bytes(from));
            looks.spend(LOOKS_OF_A_GLOB);
            walk(from, glob, &mut |path, last| {
                if last && path.is_dir() {
                    let name = path.strip_prefix(from).unwrap_or(path);
                    names.push(match glob.starts_with(b"/") {
                        true => path.as_os_str().as_bytes().to_vec(),
                        false => name.as_os_str().as_bytes().to_vec(),
                    });
                }
                !looks.spend(LOOKS_OF_A_GLOB)
            });
        }
        names
    }

    /// Whether it can be a directory that is not among `dirs`, or one of them
    /// that holds what only the running shell knows.
    pub(super) fn is_open(&self) -> bool {
        let missing = |dir: &Vec<u8>| !Path::new(OsStr::from_bytes(dir)).is_dir();
        self.unsure || self.made != Made::Nothing && self.dirs.iter().any(missing)
    }
}

/// How often the folders that words name may still be looked for on disk, for
/// the whole text. Then any folder is possible.
pub(super) struct Looks(Cell<usize>);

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

    pub(super) fn are_over(&self) -> bool {
        self.0.get() == 0
    }
}

/// Whether one of the paths below `dir` that `glob` stands for is `found`, which
/// also gets the folders on the way there. `last` tells the two apart.
pub(super) fn walk(dir: &Path, glob: &[u8], found: &mut dyn FnMut(&Path, bool) -> bool) -> bool {
    let glob = &glob[glob.iter().take_while(|b| **b == b'/').count()..];
    let end = glob.iter().position(|b| *b == b'/').unwrap_or(glob.len());
    let (first, rest) = glob.split_at(end);
    if !first.iter().any(|b| b"*?[".contains(b)) {
        let path = dir.join(OsStr::from_bytes(first));
        return if rest.is_empty() {
            path.exists() && found(&path, true)
        } else {
            walk(&path, rest, found)
        };
    }
    let Ok(names) = fs::read_dir(dir) else {
        return false;
    };
    names.flatten().any(|entry| {
        let name = entry.file_name();
        let hidden = name.as_bytes().starts_with(b".") && !first.starts_with(b".");
        !hidden && meets(first, name.as_bytes()) && {
            let path = entry.path();
            found(&path, rest.is_empty()) || !rest.is_empty() && walk(&path, rest, found)
        }
    })
}

pub(super) fn climbs(path: &[u8]) -> bool {
    path.split(|b| *b == b'/').any(|name| name == b"..")
}

/// `path` without `.`, and without `..` but at the start of a relative one.
pub(super) fn clean(path: &[u8]) -> Vec<u8> {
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

#[derive(Default)]
pub(super) struct Dirs {
    /// Where the command that is read now runs.
    pub now: Rc<Cwd>,
    // Where it can start, and where the `cd`s of the whole text go.
    steps: IndexSet<Vec<u8>>,
    // For a name no exception holds for, and for one with an exception.
    lists: [List; 2],
    tried: HashSet<(Made, Vec<u8>)>,
}

#[derive(Default)]
struct List {
    matcher: Option<Matcher>,
    // The places the directories of `read` lead to, each with the first one.
    read: Rc<Cwd>,
    places: Vec<(Place, Vec<u8>)>,
    // The same for all that `steps` lead to.
    all: Option<Vec<(Place, Vec<u8>)>>,
}

impl List {
    fn first(
        &mut self,
        now: &Rc<Cwd>,
        steps: &IndexSet<Vec<u8>>,
        path: &[u8],
        exempt: bool,
    ) -> Option<Vec<u8>> {
        let matcher = self.matcher.get_or_insert_with(|| allow::matcher(exempt));
        let places = if now.unsure {
            self.all.get_or_insert_with(|| all_places(matcher, steps))
        } else {
            if self.read != *now {
                self.places.clear();
                for dir in &now.dirs {
                    let place = matcher.after(&matcher.start(), &[dir, &b"/"[..]].concat());
                    add(&mut self.places, place, dir.clone());
                }
                self.read = now.clone();
            }
            &mut self.places
        };
        let mut places = places.iter();
        let held = places.find(|(place, _)| matcher.matches_after(place, path));
        held.map(|(_, dir)| [dir, &b"/"[..], path].concat())
    }
}

fn add(places: &mut Vec<(Place, Vec<u8>)>, place: Place, dir: Vec<u8>) {
    if !places.iter().any(|(known, _)| *known == place) {
        places.push((place, dir));
    }
}

// The places every directory leads to that `steps` reach in any order.
fn all_places(matcher: &mut Matcher, steps: &IndexSet<Vec<u8>>) -> Vec<(Place, Vec<u8>)> {
    let (from_root, relative): (Vec<_>, Vec<_>) =
        steps.iter().partition(|step| step.starts_with(b"/"));
    // `..` can lead to any directory above one of them.
    let up = steps.iter().any(|step| step.starts_with(b".."));
    let mut places = Vec::new();
    let root = matcher.after(&matcher.start(), b"/");
    let mut walk = |from: (Place, Vec<u8>), step: &[u8], places: &mut Vec<_>| {
        let (mut place, mut dir) = from;
        let names = step.split(|b| *b == b'/');
        let mut names = names
            .filter(|name| !matches!(*name, b"" | b".."))
            .peekable();
        loop {
            if up || names.peek().is_none() {
                add(places, place.clone(), dir.clone());
            }
            let Some(name) = names.next() else { break };
            place = matcher.after(&place, &[name, b"/"].concat());
            dir.extend([b"/", name].concat());
        }
    };
    for step in from_root {
        walk((root.clone(), Vec::new()), step, &mut places);
    }
    let mut at = 0;
    while at < places.len() {
        if at * relative.len() > MOST_STEPS {
            return vec![(None, Vec::new())];
        }
        for step in &relative {
            walk(places[at].clone(), step, &mut places);
        }
        at += 1;
    }
    places
}

impl Dirs {
    pub(super) fn new(start: &Path, home: &[u8], mut steps: IndexSet<Vec<u8>>) -> Self {
        let start = start.as_os_str().as_bytes();
        // A `cd` alone goes home.
        steps.extend([start, home].map(clean));
        Dirs {
            now: Rc::new(Cwd::at(start)),
            steps,
            ..Dirs::default()
        }
    }

    /// The first full path of the relative `path` that is protected.
    pub(super) fn protected(&mut self, path: &[u8], here: &Path, search: &[u8]) -> Option<Vec<u8>> {
        let exempt = allow::has_env_exception(path);
        let list = &mut self.lists[usize::from(exempt)];
        let held = list.first(&self.now, &self.steps, path, exempt);
        if held.is_some() || !exempt {
            return held;
        }
        // The name can link to a protected file.
        let copied = if self.now.made == Made::Copies {
            Made::Copies
        } else {
            Made::Nothing
        };
        self.look(path, copied, |dir, path| {
            let there = || fs::symlink_metadata(OsStr::from_bytes(path)).is_ok();
            (dir == here.as_os_str().as_bytes() || there()) && !allow::is_safe(path, here, search)
        })
    }

    /// The first full path of the relative `glob` that `opens` a protected file.
    pub(super) fn glob(&mut self, glob: &[u8], opens: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        self.look(glob, self.now.made, |_, path| opens(path))
    }

    // The first full path of `path` that is `held`, or `path` itself where it
    // can be in a directory that only the running shell knows.
    fn look(
        &mut self,
        path: &[u8],
        made: Made,
        held: impl Fn(&[u8], &[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        let now = self.now.clone();
        if now.unsure {
            return Some(path.to_vec());
        }
        for dir in &now.dirs {
            let full = [dir, &b"/"[..], path].concat();
            if !self.tried.insert((made, full.clone())) {
                continue;
            }
            let missing = || !Path::new(OsStr::from_bytes(dir)).is_dir();
            if now.dirs.len() > 1 && self.tried.len() > MOST_LOOKS
                || made != Made::Nothing && missing()
            {
                return Some(path.to_vec());
            }
            if held(dir, &full) {
                return Some(full);
            }
        }
        None
    }
}
