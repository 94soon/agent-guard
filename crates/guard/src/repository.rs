//! What git says of files in the repository around a folder.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::running::Running;

/// Settings of the environment that lead git to another repository.
const LEADS_ELSEWHERE: [&str; 11] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_CONFIG",
    "GIT_REPLACE_REF_BASE",
];

/// What a repository says of a file.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct State {
    pub is_indexed: bool,
    /// The file has the content it has in the last commit.
    pub is_committed: bool,
}

/// The state of each of `files`, or None where no repository answers for them.
/// `folder` and `files` are paths without links, and `path` is where git is
/// looked for.
pub fn states(path: &[u8], folder: &Path, files: &[&Path]) -> Option<Vec<State>> {
    let git = program(path, "git")?;
    let run = |dir: &Path, args: &[&str], paths: &[&Path]| {
        let mut command = Command::new(&git);
        command
            .current_dir(dir)
            .args(args)
            .args(paths)
            .env("PWD", dir)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        for name in LEADS_ELSEWHERE {
            command.env_remove(name);
        }
        let out = Running::start(&mut command).ok()?.output().ok()?;
        out.status.success().then_some(out.stdout)
    };
    let top = run(folder, &["rev-parse", "--show-toplevel"], &[])?;
    let top = Path::new(OsStr::from_bytes(top.strip_suffix(b"\n")?));
    let top = top.canonicalize().ok()?;
    if !folder.starts_with(&top) {
        return None;
    }
    let names = files.iter().map(|file| file.strip_prefix(&top).ok());
    let names: Vec<&Path> = names.collect::<Option<_>>()?;
    let bytes = |name: &Path| name.as_os_str().as_bytes().to_vec();

    let list = [
        "-c",
        "core.fsmonitor=false",
        "--literal-pathspecs",
        "ls-files",
        "-z",
        "--",
    ];
    let listed = run(&top, &list, &names)?;
    let listed: HashSet<&[u8]> = listed.split(|b| *b == 0).collect();
    let is_indexed: Vec<bool> = names
        .iter()
        .map(|n| listed.contains(&bytes(n)[..]))
        .collect();
    let mut states: Vec<State> = is_indexed
        .iter()
        .map(|is_indexed| State {
            is_indexed: *is_indexed,
            is_committed: false,
        })
        .collect();
    if !is_indexed.contains(&true) {
        return Some(states);
    }

    let tree = [
        "--literal-pathspecs",
        "ls-tree",
        "-z",
        "--full-tree",
        "HEAD",
        "--",
    ];
    let tree = run(&top, &tree, &names).unwrap_or_default();
    // `100644 blob ID<TAB>NAME`
    let blobs: HashSet<(&[u8], &[u8])> = tree
        .split(|b| *b == 0)
        .filter_map(|line| {
            let blob = line.strip_prefix(b"100644 blob ");
            let blob = blob.or(line.strip_prefix(b"100755 blob "))?;
            let tab = blob.iter().position(|b| *b == b'\t')?;
            Some((&blob[tab + 1..], &blob[..tab]))
        })
        .collect();
    let ids = run(&top, &["hash-object", "--no-filters", "--"], files).unwrap_or_default();
    let ids: Vec<&[u8]> = ids
        .split(|b| *b == b'\n')
        .filter(|id| !id.is_empty())
        .collect();
    if ids.len() == files.len() {
        for ((state, name), id) in states.iter_mut().zip(&names).zip(ids) {
            state.is_committed = state.is_indexed && blobs.contains(&(&bytes(name)[..], id));
        }
    }
    Some(states)
}

/// The file that runs as `name`. A relative folder in the path is passed over,
/// because the working directory would choose the program there.
pub fn program(path: &[u8], name: &str) -> Option<PathBuf> {
    let folders = path
        .split(|b| *b == b':')
        .map(|f| Path::new(OsStr::from_bytes(f)));
    let mut files = folders.filter(|f| f.is_absolute()).map(|f| f.join(name));
    files.find(|file| is_program(file))
}

fn is_program(file: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let data = file.metadata();
    data.is_ok_and(|data| data.is_file() && data.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
pub mod tests {
    use std::fs;

    use super::*;
    use crate::tests::Folder;

    pub const PATH: &[u8] = b"/usr/bin:/bin";

    /// Makes `folder` a repository and commits what is there.
    pub fn commit(folder: &Path) {
        for args in [
            &["init", "-q"][..],
            &["add", "-f", "."],
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                "one",
            ],
        ] {
            let mut git = Command::new(program(PATH, "git").unwrap());
            git.current_dir(folder).args(args).env("HOME", folder);
            for name in LEADS_ELSEWHERE {
                git.env_remove(name);
            }
            assert!(git.status().unwrap().success());
        }
    }

    #[test]
    fn a_program_is_a_file_that_may_run() {
        use std::os::unix::fs::PermissionsExt;
        let folder = Folder::new("program");
        folder.make("folder/tool");
        folder.write("text/tool");
        folder.write("bin/tool");
        let tool = folder.path().join("bin/tool");
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let place = |name| folder.path().join(name).as_os_str().as_bytes().to_vec();
        let places = ["folder", "none", "text", "bin"].map(place);
        assert_eq!(program(&places.join(&b':'), "tool"), Some(tool));
        assert_eq!(program(&places[..3].join(&b':'), "tool"), None);
    }

    #[test]
    fn a_file_is_committed_while_it_has_the_content_of_the_last_commit() {
        let folder = Folder::new("states");
        for name in ["a.key", "deep/b [1].key", "changed.key"] {
            folder.write(name);
        }
        assert_eq!(
            states(PATH, folder.path(), &[&folder.path().join("a.key")]),
            None
        );
        commit(folder.path());
        folder.write("new.key");
        fs::write(folder.path().join("changed.key"), "x").unwrap();
        let files = ["a.key", "deep/b [1].key", "changed.key", "new.key"];
        let files = files.map(|name| folder.path().join(name));
        let files: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
        let state = |is_indexed, is_committed| State {
            is_indexed,
            is_committed,
        };
        let expected = [
            state(true, true),
            state(true, true),
            state(true, false),
            state(false, false),
        ];
        assert_eq!(states(PATH, folder.path(), &files), Some(expected.to_vec()));
        assert_eq!(
            states(PATH, folder.path(), &[Path::new("/usr/bin/git")]),
            None
        );
        assert_eq!(states(b"bin:.", folder.path(), &files), None);
        // What another object stands for is not in the last commit.
        let blob = |text: &str| {
            fs::write(folder.path().join("text"), text).unwrap();
            let mut git = Command::new(program(PATH, "git").unwrap());
            git.args(["hash-object", "-w", "text"]);
            let id = git.current_dir(folder.path()).output().unwrap().stdout;
            String::from_utf8(id).unwrap().trim().to_owned()
        };
        let mut git = Command::new(program(PATH, "git").unwrap());
        git.args(["replace", &blob(""), &blob("x")]);
        assert!(git.current_dir(folder.path()).status().unwrap().success());
        assert_eq!(states(PATH, folder.path(), &files), Some(expected.to_vec()));
    }
}
