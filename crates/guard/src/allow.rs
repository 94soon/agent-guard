//! The exceptions of a `rules.toml`. Each lets one value pass that a rule found by
//! the text around it, in some files of one repository, when a tool writes it
//! there. A commit of the file is judged without them: what a repository allows is
//! in its `.gitleaksignore`, for everyone who works on it.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use secret_filter::Found;
use serde::Deserialize;
use serde_json::Value;

use crate::added::fits;
use crate::gate::content::{Git, Repository};
use crate::guard::Guard;
use crate::secrets::is_guess;
use crate::sha256;
use crate::tools;
use crate::world::World;

/// One `[[allow]]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allow {
    pub id: String,
    value_sha256: String,
    /// The `origin` as `github.com/owner/name`, or the path of the folder.
    repository: String,
    /// The path in the repository, where `*` stands for any text.
    path: String,
}

impl Allow {
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        let is_digit = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        if self.value_sha256.len() != 64 || !self.value_sha256.bytes().all(is_digit) {
            return Err("`value_sha256` has 64 digits, 0-9 and a-f");
        }
        if !self.repository.contains('/') {
            return Err("`repository` is like github.com/owner/name, or the path of its folder");
        }
        if self.path.starts_with('/') || !self.path.contains(char::is_alphanumeric) {
            return Err("`path` names files in the repository, such as `tests/*.ts`");
        }
        Ok(())
    }

    /// What the exception does, for the one who wrote it.
    pub fn explain(&self) -> String {
        let Allow {
            repository, path, ..
        } = self;
        format!("lets an edit put one value into the files {path} of {repository}")
    }

    fn covers(&self, place: &Place, hash: &str) -> bool {
        let is_there = match self.repository.starts_with('/') {
            true => Path::new(&self.repository) == place.top,
            false => place.origin.as_ref() == Some(&self.repository),
        };
        is_there && self.value_sha256 == hash && fits(&self.path, place.path.as_bytes())
    }
}

impl Guard {
    /// The exceptions by which an edit passes that the secrets in it block, or
    /// None if one of the secrets has no exception.
    pub fn exceptions(&self, tool: &str, input: &Value, world: &World<'_>) -> Option<Vec<&str>> {
        if self.allows.is_empty() {
            return None;
        }
        let mut used = BTreeSet::new();
        for edit in tools::edits(tool, input)? {
            let text = edit.text.as_bytes();
            let path = edit.path.as_deref();
            let found = self.scanner.find_all_in_input(text, path).ok()?;
            if found.is_empty() {
                continue;
            }
            let place = Place::of(path?, world)?;
            for item in found {
                used.insert(&*self.allow_for(&place, text, &item)?.id);
            }
        }
        Some(used.into_iter().collect())
    }

    /// Drops what an exception lets stand in the file `path`.
    pub(crate) fn drop_allowed(
        &self,
        found: &mut Vec<Found>,
        path: &str,
        text: &[u8],
        world: &World<'_>,
    ) {
        if self.allows.is_empty() || found.is_empty() {
            return;
        }
        if let Some(place) = Place::of(path, world) {
            found.retain(|item| self.allow_for(&place, text, item).is_none());
        }
    }

    fn allow_for(&self, place: &Place, text: &[u8], item: &Found) -> Option<&Allow> {
        if !is_guess(item) {
            return None;
        }
        let hash = sha256::hex(&text[item.start..item.end]);
        self.allows.iter().find(|allow| allow.covers(place, &hash))
    }
}

/// Where a file is, or will be.
struct Place {
    top: PathBuf,
    origin: Option<String>,
    /// The path of the file in the repository.
    path: String,
}

impl Place {
    fn of(path: &str, world: &World<'_>) -> Option<Self> {
        let file = world.folder().join(path);
        let is_plain = |part| !matches!(part, Component::ParentDir | Component::CurDir);
        if !file.components().all(is_plain) || file.is_symlink() {
            return None;
        }
        let folder = file.ancestors().skip(1).find(|folder| folder.is_dir())?;
        let real = folder.canonicalize().ok()?;
        let git = Git::new(world.path, &real, &[]).ok()?;
        let repository = Repository::open(git).ok()??;
        let top = repository.top.canonicalize().ok()?;
        let file = real.join(file.strip_prefix(folder).ok()?);
        Some(Place {
            path: file.strip_prefix(&top).ok()?.to_str()?.to_owned(),
            origin: repository.origin().ok()?.and_then(|url| name_of(&url)),
            top,
        })
    }
}

/// `https://github.com/a/b.git` and `git@github.com:a/b` as `github.com/a/b`.
fn name_of(url: &str) -> Option<String> {
    let url = url.trim().trim_end_matches('/');
    let url = url.strip_suffix(".git").unwrap_or(url);
    let (host, path) = match url.split_once("://") {
        Some((_, rest)) => rest.split_once('/')?,
        None => url.split_once(':')?,
    };
    let host = host.rsplit('@').next()?;
    Some(format!("{host}/{path}"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::process::Command;

    use secret_filter_fake::{fake, seed};
    use serde_json::json;

    use super::*;
    use crate::tests::Folder;
    use crate::{Host, added};

    const PROGRAMS: &[u8] = b"/usr/bin:/bin:/sbin";

    #[test]
    fn an_exception_is_for_one_value_in_one_place() {
        let folder = Folder::new("allow");
        let work = folder.path().canonicalize().unwrap();
        let git = |args: &[&str]| {
            let mut git = Command::new("git");
            assert!(
                git.args(args)
                    .current_dir(&work)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q"]);
        git(&["remote", "add", "origin", "git@example.com:acme/shop.git"]);
        let world = World {
            home: b"/home",
            cwd: work.as_os_str().as_bytes(),
            path: PROGRAMS,
            variable: &|_| None,
        };
        let guard = |repository: &str, value: &str| {
            let hash = sha256::hex(value.as_bytes());
            let file = format!(
                "version = 1\n[[allow]]\nid = \"a\"\nvalue_sha256 = \"{hash}\"\n\
                 repository = \"{repository}\"\npath = \"tests/*.txt\"\n"
            );
            let mut guard = Guard::new(Host::Claude);
            guard.add(added::read(&file).unwrap());
            guard
        };
        let write = |path: &str, text: &str| json!({ "file_path": path, "content": text });
        let guess = fake("generic-api-key", seed());
        let key = fake("jwt", seed());
        let (name, value) = ("example.com/acme/shop", guess.value());

        let ours = guard(name, value);
        let input = write("tests/a/b.txt", &guess.text);
        assert!(ours.check_call("Write", &input, &world).is_err());
        assert_eq!(ours.exceptions("Write", &input, &world), Some(vec!["a"]));
        let top = guard(work.to_str().unwrap(), value);
        assert!(top.exceptions("Write", &input, &world).is_some());

        let both = format!("{}\n{}\n", guess.text, key.text);
        for (path, text) in [
            ("a.txt", &guess.text),
            ("tests/../tests/a.txt", &guess.text),
            ("/tmp/tests/a.txt", &guess.text),
            ("tests/a.txt", &both),
        ] {
            let used = ours.exceptions("Write", &write(path, text), &world);
            assert_eq!(used, None, "{path}, seed {}", seed());
        }
        let other = guard("example.com/acme/other", value);
        assert_eq!(other.exceptions("Write", &input, &world), None);
        assert_eq!(guard(name, "x").exceptions("Write", &input, &world), None);
        // A value with a sure shape has none.
        let sure = guard(name, key.value());
        let input = write("tests/a.txt", &key.text);
        assert_eq!(sure.exceptions("Write", &input, &world), None);

        fs::create_dir(work.join("tests")).unwrap();
        // It also counts in a file that git passes over, once that is written.
        fs::write(work.join(".gitignore"), "*.txt\n").unwrap();
        for (path, passes) in [("tests/a.txt", true), ("a.txt", false)] {
            fs::write(work.join(path), &guess.text).unwrap();
            let input = write(path, &guess.text);
            let written = ours.check_written("Write", &input, &world);
            assert_eq!(written.is_ok(), passes, "{path}, seed {}", seed());
        }
        std::os::unix::fs::symlink("/tmp", work.join("tests/link")).unwrap();
        let input = write("tests/link/a.txt", &guess.text);
        assert_eq!(ours.exceptions("Write", &input, &world), None);
    }

    #[test]
    fn an_origin_has_one_name() {
        for url in [
            "https://github.com/a/b.git",
            "https://user@github.com/a/b/",
            "ssh://git@github.com/a/b.git",
            "git@github.com:a/b.git\n",
        ] {
            assert_eq!(name_of(url).as_deref(), Some("github.com/a/b"), "{url}");
        }
    }
}
