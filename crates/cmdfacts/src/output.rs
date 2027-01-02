//! What a command does with the text of a file and what it prints, as output.tsv
//! says, and which files something runs without being told their names.

use std::sync::OnceLock;

use crate::facts::{arg, literal, words_of};
use crate::roles::{self, Arg, Role, listed};
use crate::text::{basename, holds, is_one_of};
use crate::tree::{Command, Fact, Part, Word};

const TABLE: &str = include_str!("output.tsv");

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum File {
    Text,
    Name,
    Moves,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Prints {
    Nothing,
    Outside,
    Words,
    Text,
    Unknown,
}

#[derive(Debug, PartialEq)]
pub struct Row {
    commands: &'static str,
    under: &'static str,
    options: &'static str,
    when: &'static str,
    pub file: File,
    pub prints: Prints,
    pub hooks: bool,
}

fn rows() -> &'static [Row] {
    static ROWS: OnceLock<Vec<Row>> = OnceLock::new();
    ROWS.get_or_init(|| {
        TABLE
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .filter_map(row)
            .collect()
    })
}

fn row(line: &'static str) -> Option<Row> {
    let mut fields = line.split('\t');
    let mut field = || fields.next();
    Some(Row {
        commands: field()?,
        under: field()?,
        options: field()?,
        when: field()?,
        file: match field()? {
            "text" => File::Text,
            "name" => File::Name,
            "moves" => File::Moves,
            _ => return None,
        },
        prints: match field()? {
            "nothing" => Prints::Nothing,
            "outside" => Prints::Outside,
            "words" => Prints::Words,
            "text" => Prints::Text,
            "unknown" => Prints::Unknown,
            _ => return None,
        },
        hooks: field()? == "yes",
    })
}

/// A word after the command name: its role, and its text if that is known.
type Given<'a> = (Role, Option<&'a [u8]>);

fn given_of(command: &Command) -> Vec<Given<'_>> {
    after_name(command).map(|w| (w.role, literal(w))).collect()
}

/// The words after the name of the program behind the wrappers.
pub fn after_name(command: &Command) -> impl Iterator<Item = &Word> {
    let is_name = |w: &&Word| match (&command.name, literal(w)) {
        (Fact::Known(name), Some(word)) => {
            w.role == Role::Name && basename(word) == name.as_slice()
        }
        _ => false,
    };
    let at = words_of(command).position(|w| is_name(&w));
    words_of(command).skip(at.map_or(0, |at| at + 1))
}

/// The line for a command, or None if it is not known what it does.
pub fn of(command: &Command, text: &[u8]) -> Option<&'static Row> {
    let Fact::Known(name) = &command.name else {
        return None;
    };
    if !command.trusted {
        return None;
    }
    if name == b"find" {
        return find(command, text);
    }
    line(name, &given_of(command))
}

/// Whether a program of this name prints the text that it reads. It may have
/// options that no line knows, and something else may have its name.
pub fn prints_text(command: &Command) -> bool {
    let Fact::Known(name) = &command.name else {
        return false;
    };
    let mut of_name = rows().iter().filter(|r| listed(r.commands, ',', name));
    match line(name, &given_of(command)) {
        Some(row) => row.prints == Prints::Text,
        None => of_name.next().is_some_and(|r| r.prints == Prints::Text),
    }
}

fn line(name: &[u8], given: &[Given<'_>]) -> Option<&'static Row> {
    let of_name: Vec<&Row> = rows()
        .iter()
        .filter(|r| listed(r.commands, ',', name))
        .collect();
    let mut first = 0;
    if of_name.iter().any(|r| r.under != "-") {
        while let Some((_, Some([b'-', option @ ..]))) = given.get(first) {
            first += 1 + usize::from(option == b"C");
        }
    }
    let word = |at: usize| given.get(first + at).and_then(|g| g.1).unwrap_or_default();
    let subs = [3, 2, 1].map(|len| (0..len).map(word).collect::<Vec<_>>().join(&b' '));
    let sub_of = |r: &Row| subs.iter().find(|sub| listed(r.under, ',', sub));
    let fits = |r: &&&Row| r.under == "-" || sub_of(r).is_some();
    let under: &[u8] = sub_of(of_name.iter().find(fits)?).map_or(b"", |sub| sub);
    let options = || {
        let options = given.iter().take_while(|g| g.1 != Some(b"--"));
        options.filter(|g| g.0 == Role::Option)
    };
    let has = |option: &str| {
        let is_it = |g: &Given<'_>| {
            g.1.is_some_and(|w| roles::has_option(name, under, w, option.as_bytes()))
        };
        // An option that roles.tsv gives a value or does not know stands as it is.
        options().any(is_it) || given.iter().any(|g| g.1 == Some(option.as_bytes()))
    };
    let knows = |row: &Row, w: &[u8]| {
        let start = w.iter().position(|b| *b == b'=').map_or(w, |at| &w[..at]);
        listed(row.options, ' ', w)
            || listed(row.options, ' ', start) && start.starts_with(b"--")
            || roles::takes(name, under, w)
    };
    let first_word = first + usize::from(!under.is_empty());
    let from_outside = |row: &Row| {
        let is_it = |w: &[u8]| {
            if w.starts_with(b"-") {
                knows(row, w)
            } else {
                stands_outside(w)
            }
        };
        let mut words = given.iter().skip(first_word);
        words.all(|g| g.1.is_some_and(is_it))
    };
    let counts = |r: &&&Row| {
        (r.when == "-" || r.when.split(' ').any(|both| both.split('+').all(&has)))
            && (r.prints != Prints::Outside || from_outside(r))
    };
    let row = of_name.iter().filter(fits).find(counts)?;
    let is_known = |g: &Given<'_>| g.1.is_some_and(|w| knows(row, w));
    let is_plain = |g: &Given<'_>| g.0 != Role::Unknown || row.file != File::Text;
    let opens = |g: &Given<'_>| match g.0 {
        Role::Program(language) => g.1.is_none_or(|text| roles::can_open(language, text)),
        // It may be any option.
        Role::Option => g.1.is_none(),
        _ => false,
    };
    (options().all(is_known) && given.iter().all(is_plain) && !given.iter().any(opens))
        .then_some(*row)
}

// Whether an operand is a commit, a setting of the machine or a date in
// numbers, so that a program that prints it back prints no name of a file.
fn stands_outside(word: &[u8]) -> bool {
    if let Some(format) = word.strip_prefix(b"+") {
        let mut bytes = format.iter();
        while let Some(byte) = bytes.next() {
            let is_number = match byte {
                b'%' => bytes
                    .next()
                    .is_some_and(|b| b"sFTYmdHMSjyCeGgVuwk".contains(b)),
                byte => b"-_.:/TZ ".contains(byte),
            };
            if !is_number {
                return false;
            }
        }
        return true;
    }
    let commit = word.strip_prefix(b"origin/").unwrap_or(word);
    let is_step = |b: &u8| b.is_ascii_digit() || b"~^".contains(b);
    is_one_of(commit, "main master develop")
        || commit
            .strip_prefix(b"HEAD")
            .is_some_and(|steps| steps.iter().all(is_step))
        || word.starts_with(b"hw.")
}

/// Whether a git command changes what later ones do, with a file of settings.
/// `git config NAME` and `git config --get NAME` only read.
pub fn changes_settings(command: &Command) -> bool {
    let words: Vec<Option<&[u8]>> = after_name(command).map(literal).collect();
    let Some(at) = words.iter().position(|w| *w == Some(b"config")) else {
        return false;
    };
    let is_option = |w: &Option<&[u8]>| w.is_some_and(|w| w.starts_with(b"-"));
    let (options, operands): (Vec<_>, Vec<_>) =
        words[at + 1..].iter().copied().partition(is_option);
    let reads = "--get --get-all --get-regexp --get-urlmatch --list -l";
    let is_read = |w: &Option<&[u8]>| w.is_some_and(|w| is_one_of(w, reads));
    let only_scope = |w: &Option<&[u8]>| {
        w.is_some_and(|w| is_one_of(w, "--global --local --system --worktree --null -z"))
    };
    let only_reads = options.iter().any(is_read)
        || matches!(operands.first(), Some(Some(b"get" | b"list")))
        || operands.len() < 2 && options.iter().all(only_scope);
    !only_reads
}

// `find` without an action only lists, `-delete` removes, and after `-exec`
// stands a command of its own.
fn find(command: &Command, text: &[u8]) -> Option<&'static Row> {
    let mut own: Vec<Arg<'_>> = Vec::new();
    let mut runs: Option<&'static Row> = None;
    let mut words = after_name(command);
    while let Some(word) = words.next() {
        match literal(word) {
            Some(b"-delete") => {}
            Some(b"-exec" | b"-execdir" | b"-ok" | b"-okdir") => {
                let name = literal(words.next()?)?;
                let mut args = Vec::new();
                loop {
                    let word = words.next()?;
                    match literal(word) {
                        Some(b";" | b"+") => break,
                        Some(b"{}") => args.push(Arg::One),
                        // `x{}` is one word that `find` makes.
                        Some(w) if holds(w, b"{}") => return None,
                        _ => args.push(arg(word, text)),
                    }
                }
                let roles = roles::assign(name, &args);
                if roles.len() != args.len() || roles.iter().any(|r| r.0 == Role::Command) {
                    return None;
                }
                let given: Vec<Given<'_>> = roles
                    .iter()
                    .zip(&args)
                    .map(|(role, arg)| (role.0, arg.known()))
                    .collect();
                let row = line(name, &given)?;
                if row.file == File::Moves {
                    return None;
                }
                // Of two, the one that prints more.
                let prints_text = |r: &&Row| matches!(r.prints, Prints::Text | Prints::Unknown);
                runs = runs.filter(prints_text).or(Some(row));
            }
            _ => own.push(arg(word, text)),
        }
    }
    let given: Vec<Given<'_>> = roles::assign(b"find", &own)
        .iter()
        .zip(&own)
        .map(|(role, arg)| (role.0, arg.known()))
        .collect();
    if given.iter().any(|g| g.0 == Role::Unknown) {
        return None;
    }
    let row = line(b"find", &given)?;
    Some(runs.unwrap_or(row))
}

/// Whether what a search prints is without the text of its pattern: it leaves
/// out the lines that match, or prints only names and counts.
pub fn hides_pattern(command: &Command, text: &[u8]) -> bool {
    let Some(row) = of(command, text) else {
        return false;
    };
    let Fact::Known(name) = &command.name else {
        return false;
    };
    let under: &[u8] = if name == b"git" { b"grep" } else { b"" };
    row.prints == Prints::Words
        || given_of(command)
            .iter()
            .take_while(|g| g.1 != Some(b"--"))
            .filter(|g| g.0 == Role::Option)
            .filter_map(|g| g.1)
            .any(|w| {
                [&b"-v"[..], b"--invert-match"]
                    .iter()
                    .any(|o| roles::has_option(name, under, w, o))
            })
}

/// What `echo` or `printf` prints, as far as its words are known. `printf` can
/// put each of its words on a line of its own.
pub fn printed(command: &Command) -> Vec<Vec<u8>> {
    let words = words_of(command).filter(|w| w.role == Role::Printed);
    let words: Vec<&[u8]> = words.filter_map(literal).collect();
    let texts = match &command.name {
        Fact::Known(name) if name == b"echo" => vec![words.join(&b' ')],
        _ => words.into_iter().map(<[u8]>::to_vec).collect(),
    };
    texts.iter().map(|text| with_lines(text)).collect()
}

// With the ends of lines and the tabs that `\n` and `\t` stand for.
fn with_lines(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'\\' if bytes.next_if_eq(&b'n').is_some() => b'\n',
            b'\\' if bytes.next_if_eq(&b't').is_some() => b'\t',
            _ => byte,
        });
    }
    out
}

/// Whether a command prints the variables of the shell with their values.
pub fn prints_variables(command: &Command) -> bool {
    let Fact::Known(name) = &command.name else {
        return false;
    };
    if !is_one_of(
        name,
        "export declare typeset local readonly integer float set",
    ) {
        return false;
    }
    let words: Vec<&Word> = after_name(command).collect();
    let is_p = |w: &Word| match literal(w) {
        Some([b'-' | b'+', letters @ ..]) => letters.contains(&b'p') || letters.is_empty(),
        // `typeset x` prints x in zsh.
        Some(word) => !word.contains(&b'='),
        // It may be `-p`, or no word at all.
        None => {
            w.role != Role::Name && !matches!(w.pieces.first(), Some(p) if p.part == Part::Text)
        }
    };
    if name == b"set" {
        return words.is_empty();
    }
    let is_option = |w: &&Word| matches!(literal(w), Some([b'-' | b'+', ..]));
    words.iter().all(is_option) || words.iter().any(|w| is_p(w))
}

// Files that hold commands, or name files to read, for a program that finds
// them by their own name. Source and settings of a project are not here.
const RUN_BY_THEMSELVES: &str = "makefile gnumakefile bsdmakefile package.json justfile .justfile \
    rakefile rakefile.rb taskfile.yml taskfile.yaml taskfile.dist.yml taskfile.dist.yaml .envrc \
    .zshenv .zshrc .zprofile .zlogin .zlogout .bashrc .bash_profile .bash_login .bash_logout \
    .bash_aliases .profile .inputrc conftest.py sitecustomize.py usercustomize.py \
    .npmrc .yarnrc .yarnrc.yml .irbrc .pryrc .gdbinit .lldbinit .psqlrc .sqliterc \
    .vimrc .exrc .tmux.conf .screenrc \
    .pre-commit-config.yaml .pre-commit-config.yml .huskyrc .huskyrc.json .overcommit.yml \
    .lintstagedrc .lintstagedrc.json .lintstagedrc.yml .lintstagedrc.yaml";

// They read these before their own arguments.
const FETCH: &str = ".curlrc _curlrc .wgetrc .netrc _netrc";

const HOOKS: &str = "applypatch-msg pre-applypatch post-applypatch pre-commit pre-merge-commit \
    prepare-commit-msg commit-msg post-commit pre-rebase post-checkout post-merge pre-push \
    pre-receive post-receive post-update reference-transaction push-to-checkout pre-auto-gc \
    post-rewrite post-index-change fsmonitor-watchman";

/// Whether something runs a file of this path that is not told its name.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Runs {
    No,
    /// A program: `make`, `npm`, a shell that starts, git with its hooks.
    Programs,
    /// These, and almost every git command.
    Git,
    /// These, and `curl` and `wget`.
    Fetches,
}

pub fn run_by_itself(path: &[u8]) -> Runs {
    let path = path.to_ascii_lowercase();
    let steps: Vec<&[u8]> = path.split(|b| *b == b'/').collect();
    let (name, dirs) = steps.split_last().expect("a split gives one part");
    let git = dirs.iter().position(|d| *d == b".git");
    let in_git = git.is_some_and(|at| dirs[at + 1..].contains(&&b"hooks"[..]))
        || dirs.last() == Some(&&b".git"[..]) && name.starts_with(b"config")
        || path.ends_with(b"git/config")
        || path.ends_with(b".ssh/config");
    // `lefthook.yml`, `.lefthook-local.toml` and the like.
    let lefthook = name.strip_prefix(b".").unwrap_or(name);
    if in_git || is_one_of(name, HOOKS) || is_one_of(name, ".gitconfig .gitmodules") {
        Runs::Git
    } else if is_one_of(name, FETCH) {
        Runs::Fetches
    } else if dirs.contains(&&b".husky"[..])
        || is_one_of(name, RUN_BY_THEMSELVES)
        || lefthook.starts_with(b"lefthook.")
        || lefthook.starts_with(b"lefthook-local.")
        || name.ends_with(b".mk")
    {
        Runs::Programs
    } else {
        Runs::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_of_the_table_is_a_row() {
        let lines = TABLE
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        for line in lines {
            assert!(row(line).is_some(), "{line}");
            assert_eq!(line.split('\t').count(), 7, "{line}");
        }
    }

    #[test]
    fn the_first_line_that_fits_counts() {
        let get = |text: &str| {
            let words: Vec<&[u8]> = text.split(' ').map(str::as_bytes).collect();
            let args: Vec<Arg<'_>> = words[1..].iter().map(|w| Arg::Known(w)).collect();
            let roles = roles::assign(words[0], &args);
            let given: Vec<Given<'_>> = roles
                .iter()
                .zip(&words[1..])
                .map(|(role, word)| (role.0, Some(*word)))
                .collect();
            line(words[0], &given).map(|r| (r.file, r.prints, r.hooks))
        };
        for (text, row) in [
            ("grep -rln x src", Some((File::Text, Prints::Words, false))),
            // The l is the pattern.
            ("grep -el src", Some((File::Text, Prints::Text, false))),
            ("grep -A l x src", Some((File::Text, Prints::Text, false))),
            ("grep --pre x src", None),
            (
                "sort --files0-from=l",
                Some((File::Text, Prints::Text, false)),
            ),
            ("sort --compress-program=x l", None),
            ("sed -f x l", None),
            ("sed -n 1p l", Some((File::Text, Prints::Text, false))),
            ("sed w l", None),
            (
                "git -C a commit -m x",
                Some((File::Text, Prints::Unknown, true)),
            ),
            ("git -c a=b commit -m x", None),
            (
                "git push -u origin x",
                Some((File::Name, Prints::Unknown, true)),
            ),
            ("git push --receive-pack=x a", None),
            (
                "git diff --name-only x",
                Some((File::Text, Prints::Words, false)),
            ),
            (
                "git log --name-only",
                Some((File::Text, Prints::Unknown, false)),
            ),
            ("git mv a b", None),
            ("git rebase -x a b", None),
            ("git clone -u a b", None),
            (
                "git cherry-pick -x a",
                Some((File::Name, Prints::Unknown, true)),
            ),
            (
                "git -C g rev-parse --short=7 HEAD~2",
                Some((File::Name, Prints::Outside, false)),
            ),
            ("git rev-parse a", Some((File::Name, Prints::Words, false))),
            ("date +%F-%H%M", Some((File::Name, Prints::Outside, false))),
            ("date +%F.md", Some((File::Name, Prints::Words, false))),
            (
                "sysctl -n hw.ncpu",
                Some((File::Name, Prints::Outside, false)),
            ),
            ("sysctl -n a", None),
            (
                "gh pr view 1 --json a",
                Some((File::Name, Prints::Unknown, false)),
            ),
            ("date -f l", None),
            ("npm test", None),
        ] {
            assert_eq!(get(text), row, "{text}");
        }
    }

    #[test]
    fn hooks_makefiles_and_startup_files_run_by_themselves() {
        for (path, runs) in [
            (".git/hooks/x", Runs::Git),
            ("a/.git/modules/b/hooks/pre-push", Runs::Git),
            ("pre-commit", Runs::Git),
            (".git/config", Runs::Git),
            (".git/info/exclude", Runs::No),
            (".git/MSG", Runs::No),
            (".husky/x", Runs::Programs),
            ("a/Makefile", Runs::Programs),
            ("a.mk", Runs::Programs),
            ("package.json", Runs::Programs),
            ("/h/.zshenv", Runs::Programs),
            (".pre-commit-config.yaml", Runs::Programs),
            ("a/.lefthook-local.toml", Runs::Programs),
            ("/h/.config/git/config", Runs::Git),
            ("/h/.curlrc", Runs::Fetches),
            ("notes.md", Runs::No),
        ] {
            assert_eq!(run_by_itself(path.as_bytes()), runs, "{path}");
        }
    }
}
