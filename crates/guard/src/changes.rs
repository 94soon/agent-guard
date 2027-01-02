//! Tells whether a command may change a file. The check of the changed files
//! starts git, which most commands need not wait for.

use cmdfacts::text::is_one_of;
use cmdfacts::{Command, Fact, Item, Kind, Redirect, literal, visit, words_of};

use crate::reading::Reading;

/// Programs that change no file, whatever their options are.
const READERS: &str = "[ [[ : basename cat cd cksum cmp comm cut date df diff dirname du echo \
                       egrep expr false fgrep file grep head hostname id jq let ls md5sum nl od \
                       popd printf ps pushd pwd readlink realpath rg seq sha256sum shasum sleep \
                       stat strings tac tail test tr true type uname wait wc which whoami";
const GIT_READERS: &str = "blame cat-file describe diff grep log ls-files ls-tree merge-base \
                           rev-list rev-parse shortlog show status";

pub fn may_change_files(reading: &Reading<'_>) -> bool {
    let mut may_change = false;
    visit(&reading.script, reading.text, &mut |item, text| {
        let Item::Nodes(nodes) = item else { return };
        may_change |= nodes.iter().any(|node| match &node.kind {
            Kind::Unread(_) => true,
            Kind::Command(command) => !only_reads(command),
            Kind::Redirect(redirect) => writes_to_file(redirect, text),
            _ => false,
        });
    });
    may_change
}

/// Whether the output goes into a file.
pub(crate) fn writes_to_file(redirect: &Redirect, text: &[u8]) -> bool {
    let into = literal(&redirect.target);
    let is_screen = |name: &[u8]| name == b"/dev/null" || name.iter().all(u8::is_ascii_digit);
    !text[redirect.op.clone()].starts_with(b"<") && !into.is_some_and(is_screen)
}

/// Whether the subcommand `name` of git changes no file with these words behind it.
pub(crate) fn git_only_reads<'a>(name: &[u8], mut words: impl Iterator<Item = &'a [u8]>) -> bool {
    is_one_of(name, GIT_READERS)
        // `--output=FILE`, and `git grep -O PROGRAM`.
        && !words.any(|word| {
            let starts = |option: &str| word.starts_with(option.as_bytes());
            starts("--ou") || starts("--op") || starts("-O")
        })
}

pub(crate) fn only_reads(command: &Command) -> bool {
    let Fact::Known(name) = &command.name else {
        return false;
    };
    let is_git_reader = || {
        let mut words = words_of(command).filter_map(literal);
        words.any(|word| word == b"git")
            && words.next().is_some_and(|sub| git_only_reads(sub, words))
    };
    command.trusted
        && (name.is_empty()
            || is_one_of(name, READERS)
            || name == b"git" && is_git_reader()
            || name == b"find" && only_finds(command)
            || name == b"sort" && only_sorts(command)
            || name == b"sed" && only_prints(command))
}

// The words after the name, or None if only the shell or `xargs` knows one.
fn arguments(command: &Command) -> Option<Vec<&[u8]>> {
    let words: Vec<&[u8]> = words_of(command).map(literal).collect::<Option<_>>()?;
    let is_name = |word: &&[u8]| matches!(&command.name, Fact::Known(name) if name == word);
    let at = words.iter().position(is_name)?;
    (command.wrappers.is_empty()).then(|| words[at + 1..].to_vec())
}

// `-exec`, `-ok`, `-delete`, `-fprint` and `-fls` are all that does more.
fn only_finds(command: &Command) -> bool {
    let acts: [&[u8]; 4] = [b"-exec", b"-ok", b"-delete", b"-f"];
    let is_safe = |word: &&[u8]| {
        !acts.iter().any(|act| word.starts_with(act)) || [&b"-follow"[..], b"-f"].contains(word)
    };
    arguments(command).is_some_and(|words| words.iter().all(is_safe))
}

// Only `-o FILE` writes, and it may stand among other letters. The programs that
// options such as `--compress-program` start have long names.
fn only_sorts(command: &Command) -> bool {
    let is_safe =
        |word: &&[u8]| !word.starts_with(b"-") || !word.starts_with(b"--") && !word.contains(&b'o');
    arguments(command).is_some_and(|words| words.iter().all(is_safe))
}

// `sed -n 1,5p FILE`. Other scripts can write.
fn only_prints(command: &Command) -> bool {
    let is_range = |b: &u8| b.is_ascii_digit() || b",$p; ".contains(b);
    matches!(arguments(command).as_deref(), Some([b"-n", script, files @ ..])
        if script.iter().all(is_range) && !files.iter().any(|file| file.starts_with(b"-")))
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
            variable: &|_| None,
        };
        let lists = Lists::default();
        for (command, expected) in [
            ("ls -la | grep x 2>/dev/null", false),
            ("cd a && git status --short; echo \"$x\"", false),
            ("cat <<'E' 2>&1\na > b\nE", false),
            ("x=$(git log -1)", false),
            ("for f in *; do wc -l \"$f\"; done", false),
            ("git diff --stat main | tail -3", false),
            ("git diff --output=a", true),
            ("git log -p --outp a", true),
            ("git grep -O'tee a' x", true),
            ("find . -name '*.rs' -follow -type f", false),
            ("find . -name a -delete", true),
            ("find . -execdir rm {} +", true),
            ("find . -okdir rm {} +", true),
            ("find . -fprintf a %p", true),
            ("find . $x", true),
            ("echo . | xargs find", true),
            ("LC_ALL=C sort -t: -k2,2 -un a", false),
            ("sort -uo a a", true),
            ("sort --outp=a a", true),
            ("sed -n '1,5p; $p' a", false),
            ("sed -n '1w b' a", true),
            ("sed -n 1p a -i", true),
            ("sed 1d a", true),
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
