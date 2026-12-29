//! What stays between two looks at the changed files of a repository, so that the
//! second need not search again through a file that held nothing.
//!
//! It is one hash for each such file, of all that the answer depends on: the
//! program, the rules, the settings of git and the content. So a change of any of
//! these is a new file, and a memory that is lost or damaged is a full look. A
//! file with a secret is never remembered.

use std::collections::HashSet;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::sha256::{Hash, hash_all};

const HASH: usize = size_of::<Hash>();
/// Stands among the hashes if much is new. No file has it.
const MUCH: Hash = [0; HASH];

/// What changes when another program takes the place of this one.
pub(crate) fn identity(program: &Path) -> io::Result<Vec<u8>> {
    let data = program.metadata()?;
    let numbers = [data.dev(), data.ino(), data.size()];
    let times = [data.mtime(), data.mtime_nsec()];
    let changes = [data.ctime(), data.ctime_nsec()];
    let numbers = format!("{numbers:?}{times:?}{changes:?}");
    Ok([program.as_os_str().as_bytes(), numbers.as_bytes()].concat())
}

/// The default one knows nothing.
#[derive(Default)]
pub struct Memory {
    /// What only this user and this program have.
    pub(crate) owner: Vec<u8>,
    known: HashSet<Hash>,
    /// The files without a secret that this look met.
    met: Mutex<HashSet<Hash>>,
    is_done: AtomicBool,
}

impl Memory {
    /// `kept` is what [`Memory::to_keep`] gave before, or anything else. `key` is
    /// text that only this user has, and `program` is the one that runs.
    pub fn new(key: &[u8], program: &Path, kept: &[u8]) -> io::Result<Self> {
        // Half a hash at the end was not written whole.
        let hashes = kept.chunks_exact(HASH);
        let known = hashes.map(|hash| hash.try_into().expect("it has this length"));
        Ok(Memory {
            owner: [key, &identity(program)?].concat(),
            known: known.collect(),
            ..Memory::default()
        })
    }

    /// A name for what is kept of a folder, which does not tell the folder.
    pub fn name(key: &[u8], folder: &Path) -> String {
        let hash = hash_all(&[key, folder.as_os_str().as_bytes()]);
        hash.map(|byte| format!("{byte:02x}")).concat()
    }

    /// What to keep for the next look, if this one ended and changes anything.
    pub fn to_keep(&self) -> Option<Vec<u8>> {
        let met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        let is_new = self.is_done.load(Ordering::Relaxed) && *met != self.known;
        is_new.then(|| {
            // In an order that says nothing of the files.
            let mut hashes: Vec<&Hash> = met.iter().collect();
            hashes.sort_unstable();
            hashes.into_iter().flatten().copied().collect()
        })
    }

    /// Whether this file held nothing before. It is then met again.
    pub(crate) fn knows(&self, file: &Hash) -> bool {
        let knows = self.known.contains(file);
        if knows {
            self.keep(*file);
        }
        knows
    }

    pub(crate) fn keep(&self, file: Hash) {
        let mut met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        met.insert(file);
    }

    /// Nothing was kept, also not that much is new.
    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }

    /// The look is over, and nothing was left out. Where little is new, the next
    /// one needs no memory.
    pub(crate) fn end(&self, is_little: bool) {
        let mut met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        match is_little {
            true => met.clear(),
            false => _ = met.insert(MUCH),
        }
        self.is_done.store(true, Ordering::Relaxed);
    }
}
