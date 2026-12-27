//! Tells whether a command may change a file. The check of the changed files
//! starts git, which most commands need not wait for.

use cmdfacts::text::is_one_of;
use cmdfacts::{Command, Fact, Item, Kind, literal, visit, words_of};

use crate::reading::Reading;

/// Programs that change no file, whatever their options are.
const READERS: &str = "[ [[ : basename cat cd cksum cmp comm cut date df diff dirname du echo \
                       egrep expr false fgrep file grep head hostname id jq let ls md5sum nl od \
                       popd printf ps pushd pwd readlink realpath rg seq sha256sum shasum sleep \
                       stat strings tac tail test tr true type uname wait wc which whoami";
const GIT_READERS: &str = "blame cat-file describe grep log ls-files ls-tree merge-base rev-list \
                           rev-parse shortlog show status";

pub fn may_change_files(reading: &Reading<'_>) -> bool {
    let mut may_change = false;
    visit(&reading.script, reading.text, &mut |item, text| {
        let Item::Nodes(nodes) = item else { return };
        may_change |= nodes.iter().any(|node| match &node.kind {
            Kind::Unread(_) => true,
            Kind::Command(command) => !only_reads(command),
            Kind::Redirect(redirect) => {
                let into = literal(&redirect.target);
                !text[redirect.op.clone()].starts_with(b"<")
                    && !into.is_some_and(|name| {
                        name == b"/dev/null" || name.iter().all(u8::is_ascii_digit)
                    })
            }
            _ => false,
        });
    });
    may_change
}

fn only_reads(command: &Command) -> bool {
    let Fact::Known(name) = &command.name else {
        return false;
    };
    let is_git_reader = || {
        let mut words = words_of(command).filter_map(literal);
        words.any(|word| word == b"git")
            && words.next().is_some_and(|sub| is_one_of(sub, GIT_READERS))
    };
    command.trusted && (name.is_empty() || is_one_of(name, READERS))
        || command.trusted && name == b"git" && is_git_reader()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Lists, World};

    #[test]
    fn only_a_command_that_reads_is_not_followed_by_a_check() {
        let world = World {
            home: b"/h",
            cwd: b"/w",
            path: b"/usr/bin:/bin",
            is_set: &|_| false,
        };
        let lists = Lists::default();
        for (command, expected) in [
            ("ls -la | grep x 2>/dev/null", false),
            ("cd a && git status --short; echo \"$x\"", false),
            ("cat <<'E' 2>&1\na > b\nE", false),
            ("x=$(git log -1)", false),
            ("for f in *; do wc -l \"$f\"; done", false),
            ("echo x > a", true),
            ("ls &> out", true),
            ("x=$(make)", true),
            ("git checkout main", true),
            ("sed -i s/a/b/ c", true),
            ("sh -c 'cp a b'", true),
            ("$x a", true),
            ("cat 'a", true),
            ("grep() { rm x; }; grep a", true),
        ] {
            let reading = Reading::new(command.as_bytes(), &world, &lists);
            assert_eq!(may_change_files(&reading), expected, "{command}");
        }
    }
}
