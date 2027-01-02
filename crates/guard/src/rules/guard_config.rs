//! Whether a command may change the settings that loosen the guard, or what the
//! checks of changed files remember. It passes
//! where the name is text, where the command only reads the file, and where the
//! path is sure to be in a temporary folder.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use cmdfacts::glob::fits;
use cmdfacts::output::after_name;
use cmdfacts::{Command, Fact, Item, Kind, Value, Word, literal, visit};

use crate::lists::normalize;
use crate::names::Names;
use crate::reading::Reading;
use crate::rules::protected_file::judge;
use crate::world::World;

/// The folder with the settings, in the home folder.
const FOLDER: &str = ".config/agent-guard";
/// The folder with what the checks of changed files remember, where no variable
/// names another place. Without it they look at everything, so it may go.
const CHECKED: &str = ".local/state/agent-guard/checked-files";

/// Whether a command may write to a file of the folder, or put another folder in
/// its place.
pub fn check(reading: &Reading<'_>) -> bool {
    judge(reading, Names::of_settings(reading.lists)).is_some() || replaces(reading)
}

// Whether a command moves, removes or links the folder or one above it, or
// copies one onto it.
fn replaces(reading: &Reading<'_>) -> bool {
    let home = Path::new(OsStr::from_bytes(reading.world.home));
    let folders = [(FOLDER, false), (CHECKED, true)].map(|(folder, may_go)| Paths {
        home: reading.world.home,
        folder: home.join(folder),
        may_go,
    });
    let mut found = false;
    visit(&reading.script, reading.text, &mut |item, _| {
        let Item::Nodes(nodes) = item else { return };
        for node in nodes {
            if let Kind::Command(command) = &node.kind {
                found = found || folders.iter().any(|f| f.are_replaced_by(command));
            }
        }
    });
    found
}

struct Paths<'a> {
    home: &'a [u8],
    folder: PathBuf,
    /// It may be moved or removed.
    may_go: bool,
}

impl Paths<'_> {
    fn are_replaced_by(&self, command: &Command) -> bool {
        let Fact::Known(name) = &command.name else {
            return false;
        };
        let (takes, puts) = match name.as_slice() {
            b"rm" | b"trash" => (true, false),
            b"mv" | b"ln" => (true, true),
            b"cp" | b"rsync" | b"ditto" => (false, true),
            _ => return false,
        };
        let is_option = |word: &&Word| literal(word).is_some_and(|word| word.starts_with(b"-"));
        let (options, names): (Vec<&Word>, Vec<&Word>) = after_name(command).partition(is_option);
        let mut names: Vec<Vec<PathBuf>> = names.iter().map(|w| self.paths(w, command)).collect();
        let into = puts.then(|| names.pop()).flatten().unwrap_or_default();
        if takes && !self.may_go && names.iter().flatten().any(|path| self.at(path).is_some()) {
            return true;
        }
        // Without this option, `ln` and `mv` put a file into a folder.
        let as_file = options.iter().filter_map(|word| literal(word)).any(|word| {
            word == b"--no-target-directory"
                || !word.starts_with(b"--") && word.iter().any(|b| b"nhT".contains(b))
        });
        into.iter().any(|into| {
            let Some(below) = self.at(into) else {
                return false;
            };
            if below.as_os_str().is_empty() {
                return true;
            }
            let is_new = !into.is_dir() || takes && as_file;
            is_new && takes
                || names.iter().flatten().any(|from| {
                    // `cp -r a/ b` puts what is in `a` there, and `cp -r a b` puts `a`.
                    let named = below.strip_prefix(from.file_name().unwrap_or_default());
                    let named =
                        named.map(|rest| rest.as_os_str().is_empty() || from.join(rest).exists());
                    named.unwrap_or(false) || from.join(&below).exists()
                })
        })
    }

    fn paths(&self, word: &Word, command: &Command) -> Vec<PathBuf> {
        let Fact::Known(values) = &word.value else {
            return Vec::new();
        };
        let path = |bytes: &[u8]| PathBuf::from(OsStr::from_bytes(bytes));
        let dirs = command.cwd.dirs.iter();
        dirs.flat_map(|dir| {
            let join = |value: &Value| {
                without_dots(&path(dir).join(path(&normalize(&value.bytes, self.home))))
            };
            values.iter().map(join)
        })
        .collect()
    }

    /// The way from this folder to the settings, if they are in it. Its name may
    /// be a glob.
    fn at(&self, path: &Path) -> Option<PathBuf> {
        let mut rest = self.folder.components();
        for part in path.components() {
            let (part, name) = (
                part.as_os_str().as_bytes(),
                rest.next()?.as_os_str().as_bytes(),
            );
            let is_hidden = name.starts_with(b".") && !part.starts_with(b".");
            let fits = fits(&part.to_ascii_lowercase(), &name.to_ascii_lowercase());
            if is_hidden || !fits {
                return None;
            }
        }
        Some(rest.as_path().to_owned())
    }
}

/// Whether a file that a tool writes is in one of the folders, by its name or
/// through a link.
pub fn holds(path: &[u8], world: &World<'_>) -> bool {
    let path = world
        .folder()
        .join(OsStr::from_bytes(&normalize(path, world.home)));
    let home = Path::new(OsStr::from_bytes(world.home));
    let identity = |path: &Path| fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
    let folders = [FOLDER, CHECKED].map(|folder| {
        let folder = home.join(folder);
        (identity(&folder), folder)
    });
    // A variable of the hook can name another place for it.
    let is_checked = |path: &Path| {
        let path = path.as_os_str().to_ascii_lowercase();
        Path::new(&path).ends_with("agent-guard/checked-files")
    };
    let is_folder = |path: &Path| {
        is_checked(path)
            || folders.iter().any(|(id, folder)| match id {
                Some(_) => identity(path) == *id,
                // A disk may take both cases for one name.
                None => path.as_os_str().eq_ignore_ascii_case(folder.as_os_str()),
            })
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
        for name in [
            "home/.config/agent-guard/settings",
            "home/.local/state/agent-guard/checked-files/key",
            "work/a",
        ] {
            folder.write(name);
        }
        folder.link("../home/.config", "work/link");
        let checked = "../home/.local/state/agent-guard/checked-files";
        folder.link(checked, "work/checked");
        for (home, cases) in [
            (
                home.as_path(),
                &[
                    ("~/.config/agent-guard/new", true),
                    ("../home/.config/agent-guard/settings", true),
                    ("link/agent-guard/deep/er", true),
                    ("missing/../../home/.config/agent-guard/a", true),
                    ("~/.local/state/agent-guard/checked-files/a", true),
                    ("checked/a", true),
                    ("/other/state/Agent-Guard/checked-files/a", true),
                    ("~/.local/state/agent-guard/event-1", false),
                    ("checked-files/a", false),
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
                variable: &|_| None,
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
            variable: &|_| None,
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
                    "ls ~/.local/state/agent-guard/checked-files",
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
                    "export d=$(mktemp -d); echo x > $d/.config/agent-guard/settings",
                    "frob d=$(mktemp -d); echo x > $d/.config/agent-guard/settings",
                    "d=$(mktemp -d); d=~; echo x > $d/.config/agent-guard/settings",
                    "d=$(mktemp -d); read d; echo x > $d/.config/agent-guard/settings",
                    "echo x > $d/.config/agent-guard/settings; d=$(mktemp -d)",
                    "echo x > $d/.config/agent-guard/settings; sh <<'E'\nd=$(mktemp -d)\nE",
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
                    "sh -c \"echo x > $HOME/.config/agent-guard/settings\"",
                    "bash <<E\necho x >> \"$HOME/.config/agent-guard/settings\"\nE",
                    "bash <<E\ncp a ${HOME}/.config/agent-guard/settings\nE",
                    "python3 -c 'open(\"/h/.config/agent-guard/settings\", \"w\")' > log",
                    "frobnicate ~/.config/agent-guard/settings > log",
                    "echo x > ~/.Config/Agent-Guard/settings",
                    "cp a ~/.local/state/agent-guard/checked-files/b",
                    "cd /s/agent-guard/checked-files && echo x > b",
                    "mv new \"$XDG_STATE_HOME/agent-guard/checked-files\"",
                ][..],
            ),
        ] {
            for row in rows {
                let writes = check(&Reading::new(row.as_bytes(), &world, &lists));
                assert_eq!(writes, blocked, "{row}");
            }
        }
    }

    #[test]
    fn no_other_folder_takes_the_place_of_the_settings() {
        let folder = Folder::new("settings-moved");
        for name in [
            "home/.config/agent-guard/settings",
            "home/dots/.config/agent-guard/settings",
            "home/plain/.config/fish/a",
            "home/.local/state/agent-guard/checked-files/key",
            "home/new/agent-guard/checked-files/key",
        ] {
            folder.write(name);
        }
        let home = folder.path().join("home");
        let lists = Lists::default();
        for (command, blocked) in [
            ("mv ~/.config old", true),
            ("cd ~ && mv .config old", true),
            ("cd ~/.config; mv agent-guard old", true),
            ("rm -rf \"$HOME/.config\"", true),
            ("rm -rf ~/.conf*", true),
            ("rm -rf ~/.config/*", true),
            ("sh -c 'rm -rf ~/.config/'", true),
            ("ln -s ~/.config here", true),
            ("ln -sfn /w/new ~/.config", true),
            ("mv new/agent-guard ~/.config/", true),
            ("cp -r new/agent-guard ~/.config", true),
            ("cp -r dots/.config ~", true),
            ("rsync -a dots/ ~/", true),
            ("cp -r new/agent-guard ~/.local/state", true),
            ("cp -r new/agent-guard/ ~/.local/state/agent-guard", true),
            ("ln -sfn /w/new ~/.local/state/agent-guard", true),
            // A look without it is a full one.
            ("rm -rf ~/.local/state/agent-guard", false),
            ("mv ~/.local/state/agent-guard old", false),
            ("cp a ~/.local/state/", false),
            ("rm -rf ~/.config/fish", false),
            ("rm -rf ~/.cache ~/*.tmp", false),
            ("mv starship.toml ~/.config/", false),
            ("ln -s ~/dots/starship.toml ~/.config/", false),
            ("cp -r plain/.config ~", false),
            ("cp a ~/", false),
            ("echo mv ~/.config old", false),
            ("ls ~/.config", false),
            ("mv /tmp/h/.config /tmp/old", false),
        ] {
            let world = World {
                home: home.as_os_str().as_bytes(),
                cwd: home.as_os_str().as_bytes(),
                path: b"/usr/bin:/bin",
                variable: &|_| None,
            };
            let reading = Reading::new(command.as_bytes(), &world, &lists);
            assert_eq!(check(&reading), blocked, "{command}");
        }
    }
}
