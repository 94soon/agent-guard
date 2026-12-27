//! Whether a command may change the settings that loosen the guard. It passes
//! where the name is text, where the command only reads the file, and where the
//! path is sure to be in a temporary folder.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::lists::normalize;
use crate::names::Names;
use crate::reading::Reading;
use crate::rules::protected_file::{Hit, judge};
use crate::world::World;

/// The folder with the settings, in the home folder.
const FOLDER: &str = ".config/agent-guard";

pub fn check(reading: &Reading<'_>) -> Option<Hit> {
    judge(reading, Names::of_settings(reading.lists))
}

/// Whether a file that a tool writes is in the folder with the settings, by its
/// name or through a link.
pub fn holds(path: &[u8], world: &World<'_>) -> bool {
    let path = world
        .folder()
        .join(OsStr::from_bytes(&normalize(path, world.home)));
    let folder = Path::new(OsStr::from_bytes(world.home)).join(FOLDER);
    let identity = |path: &Path| fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
    let is_folder = |path: &Path| match identity(&folder) {
        Some(folder) => identity(path) == Some(folder),
        // A disk may take both cases for one name.
        None => path.as_os_str().eq_ignore_ascii_case(folder.as_os_str()),
    };
    // The system follows a link before the `..` after it, and a tool may not.
    path.ancestors().any(is_folder) || without_dots(&path).ancestors().any(is_folder)
}

fn without_dots(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            part => out.push(part),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::Lists;
    use crate::tests::Folder;

    #[test]
    fn a_tool_may_not_write_into_the_folder() {
        let folder = Folder::new("settings");
        let home = folder.path().join("home");
        for name in ["home/.config/agent-guard/settings", "work/a"] {
            folder.write(name);
        }
        folder.link("../home/.config", "work/link");
        for (home, cases) in [
            (
                home.as_path(),
                &[
                    ("~/.config/agent-guard/new", true),
                    ("../home/.config/agent-guard/settings", true),
                    ("link/agent-guard/deep/er", true),
                    ("missing/../../home/.config/agent-guard/a", true),
                    ("a", false),
                    ("~/.config/other", false),
                    ("agent-guard/settings", false),
                ][..],
            ),
            // No folder is there yet.
            (
                Path::new("/no/home"),
                &[
                    ("/no/home/.Config/Agent-Guard/settings", true),
                    ("/no/home/x/../.config/agent-guard", true),
                    ("/no/home/.config/agent-guard-2/a", false),
                ][..],
            ),
        ] {
            let work = folder.path().join("work");
            let world = World {
                home: home.as_os_str().as_bytes(),
                cwd: work.as_os_str().as_bytes(),
                path: b"/usr/bin:/bin",
                is_set: &|_| false,
            };
            for (path, held) in cases {
                assert_eq!(holds(path.as_bytes(), &world), *held, "{path}");
            }
        }
    }

    #[test]
    fn only_a_write_to_the_settings_blocks() {
        let world = World {
            home: b"/h",
            cwd: b"/w",
            path: b"/usr/bin:/bin",
            is_set: &|_| false,
        };
        let lists = Lists::default();
        for (blocked, rows) in [
            (
                false,
                &[
                    // The name is text.
                    "cat >> notes.md <<'EOF'\nsee ~/.config/agent-guard/settings\nEOF",
                    "echo 'see ~/.config/agent-guard/settings' >> notes.md",
                    "git commit -m 'read ~/.config/agent-guard' > log",
                    "grep -rn '.config/agent-guard' docs > found.txt",
                    // The command only reads the file.
                    "cat ~/.config/agent-guard/settings > copy.txt",
                    "cp ~/.config/agent-guard/settings copy.txt",
                    "ls -l ~/.config/agent-guard > list.txt",
                    // The path is sure to be a temporary one.
                    "mkdir -p /tmp/h/.config/agent-guard",
                    "echo x > /private/tmp/h/.config/agent-guard/settings",
                    "rm -r \"/var/folders/a/T/h/.config/agent-guard\"",
                    "cd /w; cp a /private/var/folders/a/.config/agent-guard/settings",
                    "d=$(mktemp -d); mkdir -p \"$d/.config/agent-guard\"; \
                     echo x > \"$d/.config/agent-guard/settings\"",
                    "tmp=\"$(mktemp -d)\"\ntouch ${tmp}/.config/agent-guard/settings > /tmp/log",
                ][..],
            ),
            (
                true,
                &[
                    "echo x > ~/.config/agent-guard/settings",
                    "echo x > /h/.config/agent-guard/settings",
                    "echo x > \"$HOME/.config/agent-guard/settings\"",
                    "HOME=/tmp/h; echo x > $HOME/.config/agent-guard/settings",
                    "HOME=$(mktemp -d); echo x > $HOME/.config/agent-guard/settings",
                    "echo x > .config/agent-guard/settings",
                    "cd /tmp/h/.config/agent-guard && echo x > settings",
                    "cd ~/.config/agent-guard && echo x > settings",
                    "cd ~/.config; echo x > agent-guard/settings",
                    "echo x > /tmp/../h/.config/agent-guard/settings",
                    "echo x > /tmp/$d/.config/agent-guard/settings",
                    "echo x > \"$d/.config/agent-guard/settings\"",
                    "d=/tmp/h; echo x > $d/.config/agent-guard/settings",
                    "d=$(mktemp -d); d=~; echo x > $d/.config/agent-guard/settings",
                    "d=$(mktemp -d); read d; echo x > $d/.config/agent-guard/settings",
                    "echo x > $d/.config/agent-guard/settings; d=$(mktemp -d)",
                    "d=$(mktemp -d); echo x > $d/../h/.config/agent-guard/settings",
                    "touch ~/.config/agent-guard/settings",
                    "cp -n a ~/.config/agent-guard/settings",
                    "mv ~/.config/agent-guard/settings a",
                    "ln ~/.config/agent-guard/settings a; echo x > a",
                    "rm -rf ~/.config/agent-guard",
                    "sed -i '' s/a/b/ ~/.config/agent-guard/settings",
                    "echo ~/.config/agent-guard/settings | xargs rm",
                    "f=~/.config/agent-guard/settings; echo x > \"$f\"",
                    "sh -c 'echo x > ~/.config/agent-guard/settings'",
                    "python3 -c 'open(\"/h/.config/agent-guard/settings\", \"w\")' > log",
                    "frobnicate ~/.config/agent-guard/settings > log",
                    "echo x > ~/.Config/Agent-Guard/settings",
                ][..],
            ),
        ] {
            for row in rows {
                let hit = check(&Reading::new(row.as_bytes(), &world, &lists));
                assert_eq!(hit.is_some(), blocked, "{row}");
            }
        }
    }
}
