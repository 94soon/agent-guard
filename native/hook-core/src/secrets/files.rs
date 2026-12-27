//! `scan-path`: searches the files under a path.
//!
//! The files that are skipped are those that `gitleaks dir` 8.30.1 skips, so that
//! the same files are searched as before this program did it.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use super::{describe, Error, IgnoreList, Scanner};

/// How much of a file its type is read from.
const HEAD_BYTES: usize = 100_000;

/// Returns one line for each finding, in the order of the paths.
///
/// A file or folder that may not be read, or is gone, is named on standard error
/// and skipped. Any other failure is an error.
pub(super) fn scan(
    scanner: &Scanner,
    root: &Path,
    config: Option<&Path>,
) -> Result<Vec<String>, Error> {
    let ignored = IgnoreList::read(&[Path::new("."), root])?;
    let mut files = files_under(scanner, root)?;
    files.retain(|file| config != Some(file) && !is_archive_name(file) && !is_lockfile(file));

    // Each thread takes the next file until none is left.
    let next = AtomicUsize::new(0);
    let search_files = || {
        let mut done = Vec::new();
        while let Some((i, file)) = {
            let i = next.fetch_add(1, Ordering::Relaxed);
            files.get(i).map(|file| (i, file))
        } {
            done.push((i, search_file(scanner, file, &ignored)?));
        }
        Ok(done)
    };
    let threads = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(files.len());
    let results: Vec<Result<Vec<_>, Error>> = thread::scope(|scope| {
        let running: Vec<_> = (0..threads).map(|_| scope.spawn(search_files)).collect();
        running
            .into_iter()
            .map(|thread| {
                thread
                    .join()
                    .unwrap_or_else(|_| Err("a search crashed".into()))
            })
            .collect()
    });

    let mut findings = Vec::new();
    for result in results {
        findings.extend(result?);
    }
    findings.sort_unstable_by_key(|(i, _)| *i);
    Ok(findings.into_iter().flat_map(|(_, lines)| lines).collect())
}

/// Returns the regular files under `root` that the configuration does not
/// exclude. Symbolic links are not followed.
fn files_under(scanner: &Scanner, root: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut files = Vec::new();
    let mut paths = vec![root.to_owned()];
    while let Some(path) = paths.pop() {
        let name = path.to_string_lossy();
        if scanner
            .filter
            .excludes_path(&name)
            .map_err(|e| format!("{name}: {e}"))?
        {
            continue;
        }
        let Some(meta) = unless_skipped(&path, fs::symlink_metadata(&path))? else {
            continue;
        };
        if meta.is_file() {
            files.push(path);
        } else if meta.is_dir() {
            let folder = clean(&path);
            let inside = fs::read_dir(&path).and_then(|entries| {
                entries
                    .map(|entry| Ok(folder.join(entry?.file_name())))
                    .collect::<Result<Vec<_>, _>>()
            });
            if let Some(mut inside) = unless_skipped(&path, inside)? {
                inside.sort_unstable_by(|a, b| b.cmp(a));
                paths.extend(inside);
            }
        }
    }
    Ok(files)
}

fn search_file(scanner: &Scanner, file: &Path, ignored: &IgnoreList) -> Result<Vec<String>, Error> {
    let Some(text) = unless_skipped(file, fs::read(file))? else {
        return Ok(Vec::new());
    };
    if is_binary(&text[..text.len().min(HEAD_BYTES)]) {
        return Ok(Vec::new());
    }
    let name = file.to_string_lossy();
    let found = scanner
        .find_in_repository(&text, Some(&name), ignored)
        .map_err(|e| format!("{name}: {e}"))?;
    Ok(found.iter().map(|item| describe(&name, item)).collect())
}

/// Returns `None` for a path that may not be read or is gone, and says so.
fn unless_skipped<T>(path: &Path, result: std::io::Result<T>) -> Result<Option<T>, Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound) => {
            eprintln!("skipped {}: {e}", path.display());
            Ok(None)
        }
        Err(e) => Err(format!("{} cannot be read: {e}", path.display())),
    }
}

/// The shortest name of a folder, without looking at the disk. Entries of ignore
/// files and allowlists were written for the names that this gives: `src/main.rs`
/// under `./` and not `./src/main.rs`.
fn clean(folder: &Path) -> PathBuf {
    let mut clean = PathBuf::new();
    for part in folder.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir
                if !matches!(
                    clean.components().next_back(),
                    None | Some(Component::ParentDir)
                ) =>
            {
                clean.pop();
            }
            part => clean.push(part),
        }
    }
    clean
}

/// Whether this is a lockfile. Its checksums look like secrets, so the CLI takes
/// them out and searches the rest itself (`scan_lockfiles_under`).
fn is_lockfile(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| crate::LOCKFILES.iter().any(|lockfile| name == *lockfile))
}

/// Whether the file name says that this is an archive or a compressed file.
///
/// Most of the endings count anywhere in the name, as in `backup.tar.old`.
fn is_archive_name(path: &Path) -> bool {
    const ANYWHERE: [&str; 13] = [
        ".7z", ".br", ".bz2", ".gz", ".lz4", ".rar", ".s2", ".sz", ".tar", ".xz", ".zip", ".zst",
        ".zz",
    ];
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    ANYWHERE.iter().any(|part| name.contains(part))
        || name.ends_with(".lz")
        || name.ends_with(".mz")
}

/// Whether the first bytes are those of a program, an archive, a document, a
/// font or a database.
fn is_binary(head: &[u8]) -> bool {
    const STARTS: [&[u8]; 28] = [
        b"\x1f\x8b\x08",
        b"\x1f\xa0",
        b"\x1f\x9d",
        b"BZh",
        b"7z\xbc\xaf\x27\x1c",
        b"\xfd7zXZ\0",
        b"\x28\xb5\x2f\xfd",
        b"LZIP",
        b"Rar!\x1a\x07\x00",
        b"Rar!\x1a\x07\x01",
        b"MSCF",
        b"ISc(",
        b"!<arch>",
        b"%PDF",
        b"%!",
        b"{\\rtf",
        b"MZ",
        b"CWS",
        b"FWS",
        b"SQLi",
        b"NES\x1a",
        b"Cr24",
        b"\0asm\x01\0\0\0",
        b"wOFF\0\x01\0\0",
        b"wOF2\0\x01\0\0",
        b"\0\x01\0\0\0",
        b"OTTO\0",
        b"\xd0\xcf\x11\xe0",
    ];
    const MACH_O: [&[u8]; 6] = [
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbe",
    ];
    let at = |place: usize, bytes: &[u8]| head.get(place..).is_some_and(|s| s.starts_with(bytes));
    let zip = at(0, b"PK")
        && head.len() > 3
        && matches!(head[2], 3 | 5 | 7)
        && matches!(head[3], 4 | 6 | 8);
    let embedded_font = at(34, b"LP")
        && [b"\x02\0\x01", b"\x01\0\0", b"\x02\0\x02"]
            .iter()
            .any(|version| at(8, *version));
    // Outlook and others use the container of the old Office formats too.
    let other_container = at(0, b"\xd0\xcf\x11\xe0")
        && head.len() > 513
        && ![b"\xec\xa5", b"\x09\x08", b"\xa0\x46"]
            .iter()
            .any(|kind| at(512, *kind));
    (STARTS.iter().chain(&MACH_O).any(|start| at(0, start)) && !other_container)
        || zip
        || embedded_font
        || (at(0, b"\x7fELF") && head.len() > 52)
        || (at(0, b"\xed\xab\xee\xdb") && head.len() > 96)
        || (at(0, b"dex\n") && head.get(36) == Some(&0x70))
        || (at(0, b"dey\n") && at(40, b"dex\n") && head.get(76) == Some(&0x70))
        || at(257, b"ustar")
        || at(128, b"DICM")
        || at(32769, b"CD001")
        || skippable_zstd(head)
}

/// Whether zstd data follows one or more of the frames a reader skips.
fn skippable_zstd(mut head: &[u8]) -> bool {
    let number = |bytes: &[u8]| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    while head.len() >= 8 && number(head) & 0xffff_fff0 == 0x184d_2a50 {
        let Some(next) = (number(&head[4..]) as usize)
            .checked_add(8)
            .and_then(|size| head.get(size..))
        else {
            return false;
        };
        if next.starts_with(b"\x28\xb5\x2f\xfd") {
            return true;
        }
        head = next;
    }
    false
}
