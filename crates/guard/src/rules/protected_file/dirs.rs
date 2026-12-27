//! Whether a relative name is a protected file in one of the folders its command
//! may run in. Where there are too many of them, or where only the running shell
//! knows them, a name is read below every folder the `cd`s of the whole text can
//! lead to, in any order. How far a path leads into the protected names is all
//! that counts for that, and it is the same for nearly all.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::rc::Rc;

use cmdfacts::{Cwd, Made, clean};
use indexmap::IndexSet;

use crate::lists::{Lists, is_exempt};
use crate::matcher::{Matcher, Place};
use crate::world::World;

/// More names than this in several folders are not looked for on disk.
const MOST_LOOKS: usize = 4096;
/// How often a `cd` is read from a place in the protected names.
const MOST_STEPS: usize = 1_000_000;

#[derive(Default)]
pub struct Dirs {
    /// Where the command that is read now runs.
    pub now: Rc<Cwd>,
    // Where it can start, and where the `cd`s of the whole text go.
    steps: IndexSet<Vec<u8>>,
    // For a name that is not exempt, and for one that is.
    lists: [List; 2],
    tried: HashSet<(Made, Vec<u8>)>,
}

#[derive(Default)]
struct List {
    matcher: Option<Matcher>,
    // The places the folders of `read` lead to, each with the first one.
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
        build: impl FnOnce() -> Matcher,
    ) -> Option<Vec<u8>> {
        let matcher = self.matcher.get_or_insert_with(build);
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

// The places every folder leads to that `steps` reach in any order.
fn all_places(matcher: &mut Matcher, steps: &IndexSet<Vec<u8>>) -> Vec<(Place, Vec<u8>)> {
    let (from_root, relative): (Vec<_>, Vec<_>) =
        steps.iter().partition(|step| step.starts_with(b"/"));
    // `..` can lead to any folder above one of them.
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
    pub fn new(world: &World<'_>, mut steps: IndexSet<Vec<u8>>) -> Self {
        // A `cd` alone goes home.
        steps.extend([world.cwd, world.home].map(clean));
        Dirs {
            now: Rc::new(Cwd::at(world.cwd)),
            steps,
            ..Dirs::default()
        }
    }

    /// The first full path of the relative `path` that is protected.
    pub fn protected(
        &mut self,
        path: &[u8],
        protected: &Lists,
        world: &World<'_>,
    ) -> Option<Vec<u8>> {
        let exempt = is_exempt(path);
        let list = &mut self.lists[usize::from(exempt)];
        let held = list.first(&self.now, &self.steps, path, || protected.matcher(exempt));
        if held.is_some() || !exempt {
            return held;
        }
        // The name can link to a protected file.
        let copied = if self.now.made == Made::Copies {
            Made::Copies
        } else {
            Made::Nothing
        };
        self.look(
            path,
            copied,
            || true,
            |dir, path| {
                let there = || fs::symlink_metadata(OsStr::from_bytes(path)).is_ok();
                (dir == world.cwd || there()) && !protected.is_safe(path, world.folder())
            },
        )
    }

    /// The first full path of the relative `glob` that `opens` a protected file.
    /// `anywhere` tells whether a folder that only the running shell knows counts.
    pub fn glob(
        &mut self,
        glob: &[u8],
        anywhere: impl FnMut() -> bool,
        opens: impl Fn(&[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        self.look(glob, self.now.made, anywhere, |_, path| opens(path))
    }

    // The first full path of `path` that is `held`, or `path` itself where it
    // can be in a folder that only the running shell knows.
    fn look(
        &mut self,
        path: &[u8],
        made: Made,
        mut anywhere: impl FnMut() -> bool,
        held: impl Fn(&[u8], &[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        let now = self.now.clone();
        if now.unsure && anywhere() {
            return Some(path.to_vec());
        }
        for dir in &now.dirs {
            let full = [dir, &b"/"[..], path].concat();
            if !self.tried.insert((made, full.clone())) {
                continue;
            }
            let missing = || !Path::new(OsStr::from_bytes(dir)).is_dir();
            if now.dirs.len() > 1 && self.tried.len() > MOST_LOOKS
                || made != Made::Nothing && missing() && anywhere()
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
