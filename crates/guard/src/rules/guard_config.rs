//! Whether a command may change the settings that loosen the guard. It passes
//! where the name is text, where the command only reads the file, and where the
//! path is sure to be in a temporary folder.

use crate::names::Names;
use crate::reading::Reading;
use crate::rules::protected_file::{Hit, judge};

pub fn check(reading: &Reading<'_>) -> Option<Hit> {
    judge(reading, Names::of_settings(reading.lists))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::Lists;
    use crate::world::World;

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
