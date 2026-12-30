//! Asks for the answer to commands in a repository with files of many kinds.
//! No command here is run.

#[path = "../../src/tests.rs"]
mod common;

mod commits;
mod direct_code;
mod names;
mod reads;
mod searches;
mod stores;

use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

use common::Folder;
use guard::{Block, Change, Guard, Host, World};

const PATH: &[u8] = b"/usr/bin:/bin";

/// A home folder `h`, and a repository `w` beside it.
struct Place(Folder);

impl Place {
    fn new(name: &str) -> Self {
        let folder = Folder::new(name);
        folder.make("h");
        folder.make("w");
        let place = Place(folder);
        place.git("w", "init -q -b main .");
        place
    }

    fn git(&self, folder: &str, args: &str) {
        let mut git = Command::new("git");
        git.current_dir(self.0.path().join(folder))
            .args(args.split(' '))
            .env("HOME", self.0.path().join("h"))
            .env("GIT_CONFIG_NOSYSTEM", "1");
        for role in ["AUTHOR", "COMMITTER"] {
            git.env(format!("GIT_{role}_NAME"), "test");
            git.env(format!("GIT_{role}_EMAIL"), "test@example.invalid");
        }
        let output = git.output().unwrap();
        assert!(output.status.success(), "git {args}: {output:?}");
    }

    fn ask(&self, guard: &Guard, command: &str, set: &str) -> Result<Option<Change>, Block> {
        let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
        let world = World {
            home: &bytes(&self.0.path().join("h")),
            cwd: &bytes(&self.0.path().join("w")),
            path: PATH,
            variable: &|name| (name == set.as_bytes()).then(|| b"1".to_vec()),
        };
        guard.check_command(command, &world)
    }

    fn answer(&self, command: &str) -> &'static str {
        match self.ask(&Guard::new(Host::Claude), command, "") {
            Ok(None) => "pass",
            Ok(Some(_)) => "rewritten",
            Err(block) => block.reason.code(),
        }
    }

    /// Every command has to get this answer.
    fn all<T: AsRef<str>>(&self, expected: &str, commands: &[T]) {
        let mut others = Vec::new();
        for command in commands.iter().map(AsRef::as_ref) {
            let answer = self.answer(command);
            if answer != expected {
                others.push(format!("{answer}: {command}"));
            }
        }
        assert!(others.is_empty(), "not {expected}:\n{}", others.join("\n"));
    }
}
