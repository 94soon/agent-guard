//! Where this program is installed.

use std::env;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process;

/// The link beside the versions of the plugin. It names the one in use.
const CURRENT: &str = "current";

/// The folder of one installation, which has `bin/agent-guard` in it.
pub struct Install {
    root: PathBuf,
}

impl Install {
    /// The program runs as `ROOT/libexec/SYSTEM/agent-guard`.
    pub fn find() -> io::Result<Self> {
        let program = env::current_exe()?.canonicalize()?;
        let root = program.ancestors().nth(3);
        let root = root.ok_or(ErrorKind::NotFound)?.to_owned();
        Ok(Install { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether Homebrew owns the files. The first formulas left no mark.
    pub fn is_of_homebrew(&self) -> bool {
        self.root.join(".agent-guard-homebrew").exists()
            || self.root.to_string_lossy().contains("/Cellar/agent-guard/")
    }

    /// The folder where the host keeps each version of the plugin, if this is a
    /// plugin.
    pub fn versions(&self) -> Option<&Path> {
        is_version(self.root.file_name()?.to_str()?).then(|| self.root.parent())?
    }

    /// The command to run agent-guard with. For a plugin it stays right after an
    /// update.
    pub fn command(&self) -> PathBuf {
        let versions = self.versions().map(|folder| folder.join(CURRENT));
        versions
            .filter(|current| current.exists())
            .unwrap_or_else(|| self.root.clone())
            .join("bin/agent-guard")
    }

    /// Makes the link beside the versions name this one, which the host chose.
    pub fn select(&self) -> io::Result<()> {
        let (Some(folder), Some(version)) = (self.versions(), self.root.file_name()) else {
            return Ok(());
        };
        let link = folder.join(CURRENT);
        match fs::read_link(&link) {
            Ok(target) if target == Path::new(version) => return Ok(()),
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let new = folder.join(format!(".{CURRENT}.{}", process::id()));
        symlink(version, &new)?;
        fs::rename(&new, &link).inspect_err(|_| _ = fs::remove_file(&new))
    }
}

// `4.0.0`, or `4.0.0-rc.1` for a candidate.
fn is_version(name: &str) -> bool {
    let is_number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || b == b'.';
    let (numbers, candidate) = name.split_once('-').unwrap_or((name, "rc"));
    numbers.split('.').count() == 3
        && numbers.split('.').all(is_number)
        && !candidate.is_empty()
        && candidate.bytes().all(is_plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Folder;

    #[test]
    fn the_link_names_the_version_in_use() {
        let folder = Folder::new("install");
        let at = |version: &str| Install {
            root: folder.path().join(version),
        };
        let command = |version: &str| folder.path().join(version).join("bin/agent-guard");
        for version in ["4.0.0-rc.1", "4.0.0", "4.10.0", "4.9.0"] {
            fs::create_dir(folder.path().join(version)).unwrap();
            assert!(at(version).command().starts_with(folder.path()));
            at(version).select().unwrap();
            let target = fs::read_link(folder.path().join(CURRENT)).unwrap();
            assert_eq!(target, Path::new(version));
            assert_eq!(at(version).command(), command(CURRENT));
        }
        fs::remove_file(folder.path().join(CURRENT)).unwrap();
        assert_eq!(at("4.0.0").command(), command("4.0.0"));

        // Anything else of that name is not of agent-guard.
        fs::create_dir(folder.path().join(CURRENT)).unwrap();
        assert!(at("4.0.0").select().is_err());

        let alone = at("libexec");
        alone.select().unwrap();
        assert_eq!(alone.versions(), None);
        assert_eq!(alone.command(), command("libexec"));
    }
}
