//! The directories a command may run in, and whether a relative name is a
//! protected file in one of them. A command can change to thousands: what is
//! kept of a directory is how far its path leads into the deny list, which is
//! the same for nearly all, and a name is read on from there.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use indexmap::IndexSet;

use crate::bash::allow;
use crate::bash::lines::{Matcher, Place};

#[derive(Default)]
pub(super) struct Dirs {
    // In the order the command names them.
    all: IndexSet<Vec<u8>>,
    // For a name no exception holds for, and for one with an exception.
    lists: [List; 2],
    // Those to look for files in: the ones that are there, and one that is
    // missing for all that are.
    to_look: Vec<usize>,
    looked: usize,
    missing: bool,
    // In how many of `to_look` a name, or a glob, was looked for.
    tried: HashMap<(bool, Vec<u8>), usize>,
}

#[derive(Default)]
struct List {
    matcher: Option<Matcher>,
    // How many directories were read, and the first one that leads to a place.
    read: usize,
    places: Vec<(Place, usize)>,
}

impl List {
    fn first(&mut self, dirs: &IndexSet<Vec<u8>>, path: &[u8], exempt: bool) -> Option<usize> {
        let matcher = self.matcher.get_or_insert_with(|| allow::matcher(exempt));
        for (at, dir) in dirs.iter().enumerate().skip(self.read) {
            let place = matcher.after(&[b"/", &dir[..], b"/"].concat());
            if !self.places.iter().any(|(known, _)| *known == place) {
                self.places.push((place, at));
            }
        }
        self.read = dirs.len();
        let mut places = self.places.iter();
        let held = places.find(|(place, _)| matcher.matches_after(place, path));
        held.map(|(_, at)| *at)
    }
}

impl Dirs {
    pub(super) fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    pub(super) fn add(&mut self, dir: &[u8]) {
        self.all.insert(dir.to_vec());
    }

    pub(super) fn forget(&mut self) {
        let lists = std::mem::take(&mut self.lists).map(|list| List {
            matcher: list.matcher,
            ..List::default()
        });
        *self = Dirs {
            lists,
            ..Dirs::default()
        };
    }

    /// The first full path of the relative `path` that is protected.
    pub(super) fn protected(&mut self, path: &[u8], here: &Path, search: &[u8]) -> Option<Vec<u8>> {
        let exempt = allow::has_env_exception(path);
        let mut held = self.lists[usize::from(exempt)].first(&self.all, path, exempt);
        if exempt {
            // The name can link to a protected file.
            let mut dirs = self.not_tried(path, false, here).into_iter();
            let links = dirs.find(|at| !allow::is_safe(&self.below(*at, path), here, search));
            held = held.into_iter().chain(links).min();
        }
        held.map(|at| self.below(at, path))
    }

    /// The full paths of the relative `glob` that can be there and were not
    /// asked for before.
    pub(super) fn globs(&mut self, glob: &[u8], here: &Path) -> Vec<Vec<u8>> {
        let dirs = self.not_tried(glob, true, here);
        dirs.iter().map(|at| self.below(*at, glob)).collect()
    }

    fn below(&self, at: usize, path: &[u8]) -> Vec<u8> {
        [&self.all[at], &b"/"[..], path].concat()
    }

    fn not_tried(&mut self, path: &[u8], glob: bool, here: &Path) -> Vec<usize> {
        for (at, dir) in self.all.iter().enumerate().skip(self.looked) {
            let there = fs::canonicalize(here.join(OsStr::from_bytes(dir))).is_ok();
            // The name of a directory is read as a glob too.
            if there || !self.missing || dir.iter().any(|b| b"*?[".contains(b)) {
                self.to_look.push(at);
            }
            self.missing |= !there;
        }
        self.looked = self.all.len();
        let tried = self.tried.entry((glob, path.to_vec())).or_default();
        let from = std::mem::replace(tried, self.to_look.len());
        self.to_look[from..].to_vec()
    }
}
