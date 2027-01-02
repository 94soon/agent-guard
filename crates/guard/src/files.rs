//! Looks for secrets in the files under a path.
//!
//! What is passed over is what `gitleaks dir` 8.30.1 passes over, because users
//! chose their ignore files and settings with it.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::secrets::{Error, IgnoreList, Scanner, Secret};

/// How much of a file its type is read from.
const HEAD_BYTES: usize = 100_000;

/// How long the rules of the rule files may take for one file.
const TIME_FOR_ADDED: Duration = Duration::from_secs(10);

/// What a search through files found.
#[derive(Debug, Default, PartialEq)]
pub struct Searched {
    /// In the order of the paths.
    pub secrets: Vec<Secret>,
    /// The paths that could not be read, each with the reason.
    pub skipped: Vec<String>,
}

/// Looks through the files under `root`, but for `config`, the file with the
/// rules.
pub fn in_files(scanner: &Scanner, root: &Path, config: Option<&Path>) -> Result<Searched, Error> {
    let ignored = IgnoreList::read(&[Path::new("."), root])?;
    let mut searched = Searched::default();
    let mut files = files_under(scanner, root, &mut searched.skipped)?;
    files.retain(|file| config != Some(file) && !is_archive_name(file));

    let done = share_out(&files, usize::MAX, |file| in_file(scanner, file, &ignored));
    for (file, found) in files.iter().zip(done) {
        match found? {
            Ok(found) => searched.secrets.extend(found),
            Err(e) => searched.skipped.push(format!("{}: {e}", file.display())),
        }
    }
    Ok(searched)
}

/// What `work` makes of each of `all`, in their order, on `most` threads or as
/// many as the computer runs at once.
pub(crate) fn share_out<T: Sync, R: Send>(
    all: &[T],
    most: usize,
    work: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    // Each thread takes the next one until none is left.
    let next = AtomicUsize::new(0);
    let take = || {
        let mut done = Vec::new();
        loop {
            let at = next.fetch_add(1, Ordering::Relaxed);
            let Some(one) = all.get(at) else {
                return done;
            };
            done.push((at, work(one)));
        }
    };
    let threads = thread::available_parallelism().map_or(1, usize::from);
    let mut done: Vec<_> = thread::scope(|scope| {
        let threads = threads.min(most).min(all.len());
        let running: Vec<_> = (0..threads).map(|_| scope.spawn(take)).collect();
        let done = running.into_iter().map(|t| t.join().expect("no panic"));
        done.flatten().collect()
    });
    done.sort_unstable_by_key(|(at, _)| *at);
    done.into_iter().map(|(_, made)| made).collect()
}

/// The files that the rules do not leave out. Links are not followed.
fn files_under(
    scanner: &Scanner,
    root: &Path,
    skipped: &mut Vec<String>,
) -> Result<Vec<PathBuf>, Error> {
    let mut files = Vec::new();
    let mut paths = vec![root.to_owned()];
    while let Some(path) = paths.pop() {
        if scanner.excludes_path(&path.to_string_lossy())? {
            continue;
        }
        let inside = match fs::symlink_metadata(&path) {
            Ok(data) if data.is_file() => {
                files.push(path);
                continue;
            }
            Ok(data) if data.is_dir() => fs::read_dir(&path).and_then(|entries| {
                let folder = clean(&path);
                let paths = entries.map(|entry| Ok(folder.join(entry?.file_name())));
                paths.collect::<io::Result<Vec<_>>>()
            }),
            Ok(_) => continue,
            Err(e) => Err(e),
        };
        match unless_lost(&path, inside)? {
            Ok(mut inside) => {
                inside.sort_unstable_by(|a, b| b.cmp(a));
                paths.extend(inside);
            }
            Err(e) => skipped.push(format!("{}: {e}", path.display())),
        }
    }
    Ok(files)
}

fn in_file(
    scanner: &Scanner,
    file: &Path,
    ignored: &IgnoreList,
) -> Result<io::Result<Vec<Secret>>, Error> {
    let text = match unless_lost(file, fs::read(file))? {
        Ok(text) => text,
        Err(e) => return Ok(Err(e)),
    };
    if is_binary(&text[..text.len().min(HEAD_BYTES)]) {
        return Ok(Ok(Vec::new()));
    }
    let path = file.to_string_lossy();
    let mut for_added = TIME_FOR_ADDED;
    let found = scanner.find_in_repository(&text, Some(&path), &[], ignored, &mut for_added);
    let found = found.and_then(|(found, added)| added.map(|()| found));
    let found = found.map_err(|e| Error::new(format!("{path}: {e}")))?;
    let secrets = found.iter().map(|found| Secret::new(&path, found));
    Ok(Ok(secrets.collect()))
}

// A path that is gone or that the user may not read is passed over. Any other
// failure leaves the search unfinished.
fn unless_lost<T>(path: &Path, read: io::Result<T>) -> Result<io::Result<T>, Error> {
    match read {
        Err(e) if !matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound) => {
            let path = path.display();
            Err(Error::new(format!("{path} cannot be read: {e}")))
        }
        read => Ok(read),
    }
}

/// The shortest name of a folder. The entries of ignore files were written for
/// `src/main.rs` under `./`, and not for `./src/main.rs`.
fn clean(folder: &Path) -> PathBuf {
    let mut clean = PathBuf::new();
    for part in folder.components() {
        let last = clean.components().next_back();
        match part {
            Component::CurDir => {}
            Component::ParentDir if !matches!(last, None | Some(Component::ParentDir)) => {
                clean.pop();
            }
            part => clean.push(part),
        }
    }
    clean
}

/// Whether the name says that this is a compressed file. Most of the endings
/// count anywhere in it, as in `backup.tar.old`.
fn is_archive_name(path: &Path) -> bool {
    const ANYWHERE: [&str; 13] = [
        ".7z", ".br", ".bz2", ".gz", ".lz4", ".rar", ".s2", ".sz", ".tar", ".xz", ".zip", ".zst",
        ".zz",
    ];
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let name = name.to_lowercase();
    ANYWHERE.iter().any(|part| name.contains(part))
        || name.ends_with(".lz")
        || name.ends_with(".mz")
}

/// Whether the first bytes are those of a program, an archive, a document, a
/// font or a database.
fn is_binary(head: &[u8]) -> bool {
    const STARTS: [&[u8]; 34] = [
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
        // The six kinds of programs for macOS.
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbe",
    ];
    let at = |place: usize, bytes: &[u8]| head.get(place..).is_some_and(|s| s.starts_with(bytes));
    let is_zip = at(0, b"PK")
        && head.len() > 3
        && matches!(head[2], 3 | 5 | 7)
        && matches!(head[3], 4 | 6 | 8);
    let is_embedded_font = at(34, b"LP")
        && [b"\x02\0\x01", b"\x01\0\0", b"\x02\0\x02"]
            .iter()
            .any(|version| at(8, *version));
    // Outlook and others use the container of the old Office formats too.
    let is_other_container = at(0, b"\xd0\xcf\x11\xe0")
        && head.len() > 513
        && ![b"\xec\xa5", b"\x09\x08", b"\xa0\x46"]
            .iter()
            .any(|kind| at(512, *kind));
    STARTS.iter().any(|start| at(0, start)) && !is_other_container
        || is_zip
        || is_embedded_font
        || at(0, b"\x7fELF") && head.len() > 52
        || at(0, b"\xed\xab\xee\xdb") && head.len() > 96
        || at(0, b"dex\n") && head.get(36) == Some(&0x70)
        || at(0, b"dey\n") && at(40, b"dex\n") && head.get(76) == Some(&0x70)
        || at(257, b"ustar")
        || at(128, b"DICM")
        || at(32769, b"CD001")
        || is_zstd_after_frames(head)
}

/// Whether zstd data follows one or more of the frames that a reader skips.
fn is_zstd_after_frames(mut head: &[u8]) -> bool {
    let number = |at: usize| {
        let bytes = head.get(at..at + 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    match (number(0), number(4)) {
        (Some(mark), Some(size)) if mark & 0xffff_fff0 == 0x184d_2a50 => {
            head = head.get(size as usize + 8..).unwrap_or_default();
            head.starts_with(b"\x28\xb5\x2f\xfd") || is_zstd_after_frames(head)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use secret_filter_fake::{fake, seed};

    use super::*;
    use crate::tests::Folder;

    #[test]
    fn the_files_that_gitleaks_reads_are_looked_through() {
        let folder = Folder::new("files");
        let secret = fake("jwt", seed());
        let write = |name: &str, before: &[u8]| {
            folder.write(name);
            let text = [before, b"\n", secret.value().as_bytes(), b"\n"].concat();
            fs::write(folder.path().join(name), text).unwrap();
        };
        for name in [
            "b/two",
            "a",
            "x.tar.old",
            "own.toml",
            "node_modules/x",
            "yarn.lock",
            "locked",
        ] {
            write(name, b"");
        }
        write("program", b"MZ");
        write("database", b"SQLite format 3\0");
        folder.link("a", "link");
        let locked = folder.path().join("locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let config = folder.path().join("own.toml");
        let search = || in_files(&Scanner::default(), folder.path(), Some(&config)).unwrap();
        let searched = search();
        let place = |name: &str| format!("{}:jwt:2", folder.path().join(name).display());
        let found: Vec<String> = searched.secrets.iter().map(Secret::to_string).collect();
        assert_eq!(found, [place("a"), place("b/two"), place("yarn.lock")]);
        assert_eq!(searched.skipped.len(), 1);
        assert!(searched.skipped[0].contains("locked: "));

        let ignored = folder.path().join(".gitleaksignore");
        fs::write(ignored, place("a")).unwrap();
        assert_eq!(search().secrets.len(), 2);
    }

    #[test]
    fn a_folder_has_its_shortest_name() {
        for (folder, name) in [
            (".", ""),
            ("./a", "a"),
            ("a/../b/", "b"),
            ("../../a", "../../a"),
            ("/a/./b", "/a/b"),
        ] {
            assert_eq!(clean(Path::new(folder)), Path::new(name), "{folder}");
        }
    }

    #[test]
    fn only_a_file_that_is_gone_or_locked_is_passed_over() {
        let read = |kind: ErrorKind| unless_lost(Path::new("a"), Err::<(), _>(kind.into()));
        assert!(read(ErrorKind::NotFound).is_ok_and(|lost| lost.is_err()));
        assert!(read(ErrorKind::PermissionDenied).is_ok_and(|lost| lost.is_err()));
        assert!(read(ErrorKind::InvalidData).is_err());
    }

    #[test]
    fn a_compressed_file_is_known_by_its_name() {
        for (name, is_archive) in [
            ("a.tar.old", true),
            ("A.ZIP", true),
            ("a.lz", true),
            ("a.mz", true),
            ("a.lz.txt", false),
            ("a.zip/b.txt", false),
        ] {
            assert_eq!(is_archive_name(Path::new(name)), is_archive, "{name}");
        }
    }

    #[test]
    fn a_binary_file_is_known_by_its_bytes() {
        // Each piece of a file stands at its place, in a file of this length.
        let is_binary = |length: usize, pieces: &[(usize, &[u8])]| {
            let mut head = vec![b' '; length];
            for (at, bytes) in pieces {
                head[*at..at + bytes.len()].copy_from_slice(bytes);
            }
            is_binary(&head)
        };
        let office = b"\xd0\xcf\x11\xe0";
        for (length, pieces, expected) in [
            (4, &[(0, &b"PK\x03\x04"[..])][..], true),
            (4, &[(0, b"PK\x03 ")], false),
            (4, &[(0, b"PK \x04")], false),
            (4, &[(0, b"  \x03\x04")], false),
            (3, &[(0, b"PK\x03")], false),
            (40, &[(34, b"LP"), (8, b"\x02\0\x01")], true),
            (40, &[(34, b"LP")], false),
            (40, &[(8, b"\x02\0\x01")], false),
            (600, &[(0, office), (512, b"\xec\xa5")], true),
            (600, &[(0, office)], false),
            (513, &[(0, office)], true),
            (514, &[(0, office)], false),
            (53, &[(0, b"\x7fELF")], true),
            (52, &[(0, b"\x7fELF")], false),
            (60, &[], false),
            (97, &[(0, b"\xed\xab\xee\xdb")], true),
            (96, &[(0, b"\xed\xab\xee\xdb")], false),
            (120, &[], false),
            (40, &[(0, b"dex\n"), (36, b"\x70")], true),
            (40, &[(0, b"dex\n")], false),
            (40, &[(36, b"\x70")], false),
            (80, &[(0, b"dey\n"), (40, b"dex\n"), (76, b"\x70")], true),
            (80, &[(0, b"dey\n"), (40, b"dex\n")], false),
            (80, &[(0, b"dey\n"), (76, b"\x70")], false),
            (80, &[(40, b"dex\n"), (76, b"\x70")], false),
            (300, &[(257, b"ustar")], true),
            (300, &[(128, b"DICM")], true),
            (40000, &[(32769, b"CD001")], true),
        ] {
            assert_eq!(is_binary(length, pieces), expected, "{length} {pieces:?}");
        }
    }

    #[test]
    fn zstd_data_is_known_behind_other_frames() {
        let frame = b"\x51\x2a\x4d\x18\x02\0\0\0ab";
        assert!(is_binary(
            &[&frame[..], frame, b"\x28\xb5\x2f\xfd"].concat()
        ));
        assert!(!is_binary(frame));
        // Not the first bytes of such a frame.
        assert!(!is_binary(b"\x51\x2a\x4d\x19\x02\0\0\0ab\x28\xb5\x2f\xfd"));
        assert!(!is_binary(b"\x51\x2a\x4d\x18\xff\xff\xff\xff"));
    }
}
