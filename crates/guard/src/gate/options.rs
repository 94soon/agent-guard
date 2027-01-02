//! Reads the words of `git add`, `git commit` and `git push`.

use std::ffi::{OsStr, OsString};
use std::ops::Deref;
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use cmdfacts::glob::bracket;
use cmdfacts::text::{holds, is_one_of, name_len};
use cmdfacts::{Fact, Part, Piece, Quote, Word};

use super::content::{ALL_REFS, Moved, Push, source};

/// A word as git gets it, or None where only the running shell knows it.
pub type Arg = Option<Given>;

#[derive(Clone, Debug, PartialEq)]
pub struct Given {
    bytes: Vec<u8>,
    /// The places that stand for more than themselves in some shell.
    live: Vec<usize>,
}

impl Deref for Given {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<&[u8]> for Given {
    fn from(bytes: &[u8]) -> Self {
        Given {
            bytes: bytes.to_vec(),
            live: Vec::new(),
        }
    }
}

/// What a subcommand does.
#[derive(Debug, PartialEq)]
pub enum Act {
    Add {
        files: Files,
        /// Those that git does not know yet too.
        untracked: bool,
        ignored: bool,
    },
    /// What is staged, and these files.
    Commit {
        files: Files,
        /// Those that git does not know yet too.
        untracked: bool,
    },
    Push(Push),
    /// The subcommand is not known, so that it may be a commit.
    Any,
}

#[derive(Debug, PartialEq)]
pub enum Files {
    None,
    All,
    Named(Vec<OsString>),
}

/// The options between `git` and the subcommand.
#[derive(Debug, Default, PartialEq)]
pub struct Globals {
    /// The values of `-C`.
    pub folders: Vec<OsString>,
    /// The options that name the repository, and those that make git trust it.
    pub repository: Vec<OsString>,
    /// The aliases that `-c` makes.
    pub aliases: Vec<(String, String)>,
    /// More aliases can come from somewhere else.
    pub leads_config: bool,
    pub turns_off: bool,
    /// Which repository it is cannot be told.
    pub is_unsure: bool,
}

impl Given {
    /// What the shell can choose by this word, as paths of git. Git itself reads a
    /// pattern by other rules: its `*` also stands for a `/`, and a folder that fits
    /// does not bring what is in it.
    fn chosen(&self) -> Vec<Vec<u8>> {
        let Some(first) = self.live.first() else {
            return Vec::new();
        };
        let mut path = b":(glob)".to_vec();
        let start = path.len();
        let mut folder = start;
        let mut name = &self.bytes[..];
        let mut at = 0;
        while let Some(byte) = self.bytes.get(at) {
            let is_live = self.live.binary_search(&at).is_ok();
            let mut end = at + 1;
            let mut is_wide = is_live && *byte == b'?';
            if is_live && !b"*?]".contains(byte) {
                let len = bracket(&self.bytes[at..]);
                let len = len.filter(|len| !holds(&self.bytes[at..at + len], b"[:"));
                let Some(len) = len else {
                    // The shells differ here, or know more signs than these.
                    path.truncate(folder);
                    return vec![[&path, &b"**"[..]].concat()];
                };
                end = at + len;
                let signs = &self.bytes[at + 1..end - 1];
                is_wide = matches!(signs[0], b'!' | b'^')
                    || signs.iter().any(|b| *b == b'-' || !b.is_ascii());
            } else if !is_live && b"*?[]\\".contains(byte) {
                path.push(b'\\');
            }
            if is_wide {
                // A letter can be more than one byte, which is what git counts, and
                // the letters of a range depend on the locale.
                path.extend_from_slice(b"?*");
            } else {
                path.extend_from_slice(&self.bytes[at..end]);
            }
            if *byte == b'/' && at < *first {
                folder = path.len();
                name = &self.bytes[end..];
            }
            at = end;
        }
        let above = &path[..folder];
        let inside: &[u8] = match &path[start..] {
            b"**/" | [.., b'/', b'*', b'*', b'/'] => b"*/**",
            [.., b'/'] => b"**",
            _ => b"/**",
        };
        let mut paths = vec![[&path, inside].concat()];
        // In some shells `.*` also names the folder above.
        let is_above = matches!(name, b".*" | b".?" | b".?*" | b".*?");
        let last = above[start..].rsplit(|b| *b == b'/').nth(1);
        if is_above && above.get(start) != Some(&b'/') && last.is_some_and(|last| !is_dots(last)) {
            paths.push([above, b"../**"].concat());
        }
        paths.push(path);
        paths
    }
}

fn is_dots(name: &[u8]) -> bool {
    matches!(name, b"" | b"." | b"..")
}

/// The words as git gets them.
pub fn args(words: &[&Word]) -> Vec<Arg> {
    let mut args = Vec::new();
    for word in words {
        let Fact::Known(values) = &word.value else {
            args.push(None);
            continue;
        };
        let is_bare = |piece: &Piece| piece.part == Part::Text && piece.quote == Quote::None;
        let is_bare = word.pieces.iter().any(is_bare);
        for value in values {
            let is_option = value.bytes.starts_with(b"-");
            // `-?` can stand for `-a`, and for more than one word.
            if is_option && !value.globs.is_empty() {
                args.extend([None, None]);
                continue;
            }
            let mut live = value.globs.clone();
            if is_bare && !is_option {
                // These are signs of a pattern too where zsh has `extendedglob`.
                let signs = value.bytes.iter().enumerate();
                let signs = signs.filter(|(_, byte)| b"^#~".contains(byte));
                live.extend(signs.map(|(at, _)| at));
                live.sort_unstable();
            }
            let bytes = value.bytes.clone();
            args.push(Some(Given { bytes, live }));
        }
    }
    args
}

/// Splits the words behind `git`: the options, then the subcommand with its
/// own words. The subcommand is None where there is none.
pub fn globals(args: &[Arg]) -> (Globals, Option<(&Arg, &[Arg])>) {
    let mut globals = Globals::default();
    let mut at = 0;
    while let Some(arg) = args.get(at) {
        at += 1;
        let option = match arg {
            Some(option) if option.starts_with(b"-") => &option[..],
            _ => return (globals, Some((arg, &args[at..]))),
        };
        let equals = option.iter().position(|b| *b == b'=');
        let name = &option[..equals.unwrap_or(option.len())];
        const WITH_VALUE: &str = "-C -c --config-env --git-dir --work-tree --namespace \
                                  --attr-source --super-prefix";
        if !is_one_of(name, WITH_VALUE) {
            continue;
        }
        let value = match equals {
            Some(equals) => Some(option[equals + 1..].to_vec()),
            None => {
                at += 1;
                args.get(at - 1)
                    .and_then(|arg| Some(arg.as_ref()?.to_vec()))
            }
        };
        match (name, value) {
            (b"-c" | b"--config-env", Some(setting)) => {
                globals.turns_off |= skips_checks(&setting);
                let setting = String::from_utf8_lossy(&setting);
                if let Some((key, value)) = setting.split_once('=') {
                    // Without it, git finds no repository where the command does.
                    if name == b"-c" && key.eq_ignore_ascii_case("safe.directory") {
                        let options = ["-c".into(), setting.as_ref().into()];
                        globals.repository.extend(options);
                    }
                    let is_alias = key
                        .get(..6)
                        .is_some_and(|k| k.eq_ignore_ascii_case("alias."));
                    if is_alias && name == b"-c" {
                        globals
                            .aliases
                            .push((key[6..].to_owned(), value.to_owned()));
                    }
                    globals.leads_config |= match is_alias {
                        true => name != b"-c",
                        false => leads_to_aliases(key.as_bytes()),
                    };
                }
            }
            (b"-c" | b"--config-env", None) => globals.leads_config = true,
            (b"--attr-source" | b"--super-prefix", _) => {}
            (_, None) => globals.is_unsure = true,
            (b"-C", Some(folder)) => globals.folders.push(OsString::from_vec(folder)),
            (name, Some(value)) => {
                let option = [name, b"=", &value].concat();
                globals.repository.push(OsString::from_vec(option));
            }
        }
    }
    (globals, None)
}

/// What the subcommand `name` does with its words, and whether they turn off
/// the checks of the repository. None for one that records nothing. With
/// `is_filled` it gets more words, from the input of xargs.
pub fn act(name: &Arg, args: &[Arg], is_filled: bool) -> Option<(Act, bool)> {
    let Some(name) = name else {
        return Some((Act::Any, args.iter().flatten().any(|arg| skips_hooks(arg))));
    };
    match &name[..] {
        b"add" | b"stage" => Some((add(args, is_filled), false)),
        b"commit" => Some(commit(args, is_filled)),
        b"push" => Some(push(args, is_filled)),
        _ => None,
    }
}

/// `--no-verify` and `--no-gpg-sign`, which git also takes shortened.
fn skips_hooks(option: &[u8]) -> bool {
    let is_short_for = |full: &[u8]| option.len() > "--no-".len() && full.starts_with(option);
    is_short_for(b"--no-verify") || is_short_for(b"--no-gpg-sign")
}

// The files among the operands of a subcommand.
#[derive(Default)]
struct Operands {
    named: Vec<OsString>,
    /// What the shell can choose by those that are patterns.
    chosen: Vec<OsString>,
    is_open: bool,
}

impl Operands {
    fn add(&mut self, arg: &Arg) {
        match arg {
            Some(name) => {
                self.named.push(OsStr::from_bytes(name).to_owned());
                let chosen = name.chosen().into_iter();
                self.chosen.extend(chosen.map(OsString::from_vec));
            }
            None => self.is_open = true,
        }
    }

    fn files(self) -> Files {
        Files::Named([self.named, self.chosen].concat())
    }
}

/// The options of a subcommand that count here.
struct Known {
    /// The short ones with a value.
    letters: &'static [u8],
    /// Those that take it only from their own word.
    attached: &'static [u8],
    /// The long ones with a value, and without one. An option that does not
    /// count is named too if it is the start of one that does.
    long: &'static str,
    flags: &'static str,
}

impl Known {
    // Git takes the start of a long option for the whole one, if no other option
    // starts the same way. It fails where one does, so that any will do.
    fn full<'a>(&self, name: &'a [u8]) -> &'a [u8] {
        let all = || self.long.split(' ').chain(self.flags.split(' '));
        if all().any(|option| option.as_bytes() == name) {
            return name;
        }
        let mut meant = all().filter(|option| option.as_bytes().starts_with(name));
        meant.next().map_or(name, str::as_bytes)
    }
}

// Goes through the words of a subcommand. `option` gets each option by its full
// name, a short one alone.
fn walk(args: &[Arg], known: &Known, mut option: impl FnMut(&[u8], Option<&[u8]>)) -> Operands {
    let (letters, attached, long) = (known.letters, known.attached, known.long);
    let mut operands = Operands::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_deref() {
            Some(b"--") => {
                args.by_ref().for_each(|arg| operands.add(arg));
            }
            Some([b'-', b'-', ..]) => {
                let word = arg.as_deref().unwrap_or_default();
                let equals = word.iter().position(|b| *b == b'=');
                let name = known.full(&word[..equals.unwrap_or(word.len())]);
                match equals {
                    Some(equals) => option(name, Some(&word[equals + 1..])),
                    None if is_one_of(name, long) => {
                        option(name, args.next().and_then(|value| value.as_deref()));
                    }
                    None => option(name, None),
                }
            }
            Some([b'-', cluster @ ..]) if !cluster.is_empty() => {
                for (at, letter) in cluster.iter().enumerate() {
                    let rest = Some(&cluster[at + 1..]).filter(|rest| !rest.is_empty());
                    let name = [b'-', *letter];
                    if letters.contains(letter) {
                        let next = || args.next().and_then(|value| value.as_deref());
                        option(&name, rest.or_else(next));
                    } else {
                        option(&name, None);
                        if !attached.contains(letter) {
                            continue;
                        }
                    }
                    break;
                }
            }
            _ => operands.add(arg),
        }
    }
    operands
}

fn add(args: &[Arg], is_filled: bool) -> Act {
    let (mut is_all, mut untracked, mut ignored) = (is_filled, true, false);
    let known = Known {
        letters: b"",
        attached: b"",
        long: "--chmod --pathspec-from-file",
        flags: "--all --no-ignore-removal --update --force --interactive --patch --edit",
    };
    let operands = walk(args, &known, |name, _| match name {
        b"-A" | b"--all" | b"--no-ignore-removal" | b"--pathspec-from-file" => is_all = true,
        // Their menus go through all files.
        b"-i" | b"--interactive" | b"-p" | b"--patch" | b"-e" | b"--edit" => is_all = true,
        b"-u" | b"--update" => untracked = false,
        b"-f" | b"--force" => ignored = true,
        _ => {}
    });
    let files = match operands {
        Operands { is_open: true, .. } => Files::All,
        operands if !operands.named.is_empty() && !is_filled => operands.files(),
        _ if is_all || !untracked => Files::All,
        _ => Files::None,
    };
    Act::Add {
        files,
        untracked,
        ignored,
    }
}

fn commit(args: &[Arg], is_filled: bool) -> (Act, bool) {
    let known = Known {
        letters: b"mFcCt",
        attached: b"uS",
        long: "--message --file --author --date --template --cleanup --reuse-message \
               --reedit-message --fixup --squash --trailer --pathspec-from-file",
        flags: "--all --patch --interactive",
    };
    let (mut is_all, mut turns_off) = (is_filled, false);
    let mut is_interactive = false;
    let operands = walk(args, &known, |name, _| match name {
        b"-n" => turns_off = true,
        // Its menu can add a file.
        b"--interactive" => (is_all, is_interactive) = (true, true),
        b"-a" | b"-p" | b"--all" | b"--patch" | b"--pathspec-from-file" => is_all = true,
        name => turns_off |= skips_hooks(name),
    });
    // A word that is not known can be this option.
    let untracked = is_interactive || operands.is_open;
    let files = match operands {
        _ if is_all => Files::All,
        Operands { is_open: true, .. } => Files::All,
        operands if !operands.named.is_empty() => operands.files(),
        _ => Files::None,
    };
    (Act::Commit { files, untracked }, turns_off)
}

fn push(args: &[Arg], is_filled: bool) -> (Act, bool) {
    let known = Known {
        letters: b"o",
        attached: b"",
        long: "--repo --receive-pack --exec --push-option --recurse-submodules",
        flags: "--all --branches --mirror --tags --follow-tags --delete",
    };
    let mut push = Push {
        any_branch: is_filled,
        ..Push::default()
    };
    let (mut turns_off, mut deletes) = (false, false);
    let mut remote = None;
    let operands = walk(args, &known, |name, value| match name {
        b"--all" | b"--branches" | b"--mirror" => {
            push.any_branch = true;
            if name == b"--mirror" {
                push.patterns.push(OsString::from_vec(ALL_REFS.to_vec()));
            }
        }
        b"--tags" | b"--follow-tags" => push.tags = true,
        b"-d" | b"--delete" => deletes = true,
        b"--repo" => remote = value.map(<[u8]>::to_vec),
        name => turns_off |= skips_hooks(name),
    });
    push.any_branch |= operands.is_open;
    let mut named = operands.named.into_iter().map(OsString::into_vec);
    let remote = named.next().or(remote);
    push.remote = remote.map(|name| String::from_utf8_lossy(&name).into_owned());
    // `tag NAME` is one refspec of two words, and the name alone is another.
    let refspecs: Vec<Vec<u8>> = named.filter(|refspec| refspec != b"tag").collect();
    if deletes {
        push.sources = Some(Vec::new());
    } else if !refspecs.is_empty() {
        push.any_branch |= refspecs
            .iter()
            .any(|refspec| refspec.contains(&b'*') || refspec == b":");
        let (patterns, sources): (Vec<_>, _) = refspecs
            .iter()
            .filter_map(|refspec| source(refspec))
            .map(|source| OsString::from_vec(source.to_vec()))
            .partition(|source| source.as_bytes().contains(&b'*'));
        push.patterns.extend(patterns);
        push.sources = Some(sources);
    }
    (Act::Push(push), turns_off)
}

/// Adds what the subcommand `name` can give a branch.
pub fn note_moves(name: &[u8], args: &[Arg], moved: &mut Moved) {
    let letters: &[u8] = match name {
        b"am" => return moved.is_open = true,
        // What comes from a remote was published there.
        b"fetch" | b"pull" => {
            moved.is_open |= args.iter().any(|arg| arg.as_deref() == Some(b"."));
            return;
        }
        b"checkout" | b"switch" => b"bBcC",
        b"merge" => b"mFsX",
        b"cherry-pick" | b"revert" => b"mX",
        b"rebase" => b"sxX",
        b"branch" | b"reset" | b"update-ref" => b"",
        _ => return,
    };
    // Files follow.
    let files = args.iter().position(|arg| arg.as_deref() == Some(b"--"));
    let args = &args[..files.unwrap_or(args.len())];
    let known = Known {
        letters,
        attached: b"",
        long: "--create --force-create --orphan --strategy --strategy-option --exec",
        flags: "--force",
    };
    let mut operands = walk(args, &known, |option, value| {
        let makes = is_one_of(option, "-b -B -c -C --create --force-create");
        if let Some(value) = value.filter(|_| makes) {
            moved.made.push(OsStr::from_bytes(value).to_owned());
        }
    });
    if name == b"branch" && !operands.named.is_empty() {
        moved.made.push(operands.named.remove(0));
    }
    moved.to.append(&mut operands.named);
    moved.is_open |= operands.is_open;
}

// Whether a setting, as `-c` takes it, turns off hooks or signatures.
fn skips_checks(setting: &[u8]) -> bool {
    let equals = setting.iter().position(|b| *b == b'=');
    let (key, value) = setting.split_at(equals.unwrap_or(setting.len()));
    key.eq_ignore_ascii_case(b"core.hooksPath")
        || key.eq_ignore_ascii_case(b"commit.gpgSign")
            && !value.is_empty()
            && !is_one_of(&value[1..].to_ascii_lowercase(), "1 true yes on")
}

/// Whether an assignment such as `HUSKY=0` turns off the hooks of git.
pub fn assignment_skips_checks(raw: &[u8]) -> bool {
    let (name, value) = raw.split_at(name_len(raw));
    match name {
        b"HUSKY" => value == b"=0",
        b"LEFTHOOK" => matches!(value, b"=0" | b"=false"),
        b"HUSKY_SKIP_HOOKS" | b"OVERCOMMIT_DISABLE" => true,
        b"GIT_CONFIG_PARAMETERS" => holds(&value.to_ascii_lowercase(), b"hookspath"),
        _ if name.starts_with(b"GIT_CONFIG_KEY_") => {
            skips_checks(value.get(1..).unwrap_or_default())
        }
        _ => false,
    }
}

/// Whether an assignment leads git to another repository.
pub fn assignment_leads_elsewhere(raw: &[u8]) -> bool {
    let names = "GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY";
    is_one_of(&raw[..name_len(raw)], names)
}

/// Whether an assignment gives git other settings.
pub fn assignment_leads_config(raw: &[u8]) -> bool {
    let name = &raw[..name_len(raw)];
    name.starts_with(b"GIT_CONFIG") || is_one_of(name, "HOME XDG_CONFIG_HOME")
}

/// Whether `git config` with these words changes where the hooks are.
pub fn sets_hooks(args: &[Arg]) -> bool {
    let is_key = |arg: &Arg| {
        arg.as_ref()
            .is_some_and(|a| a.eq_ignore_ascii_case(b"core.hooksPath"))
    };
    let Some(at) = args.iter().position(is_key) else {
        return false;
    };
    let unsets = |arg: &Arg| {
        arg.as_ref()
            .is_some_and(|a| a.starts_with(b"--uns") || **a == *b"unset")
    };
    at + 1 < args.len() || args.iter().any(unsets)
}

/// Whether `git config` with these words may give git another alias.
pub fn sets_aliases(args: &[Arg]) -> bool {
    let is_key = |arg: &Arg| arg.as_ref().is_none_or(|key| leads_to_aliases(key));
    args.iter().any(is_key)
}

// Whether git may take a name for another command once this is set.
fn leads_to_aliases(key: &[u8]) -> bool {
    let key = key.to_ascii_lowercase();
    key.starts_with(b"alias.") || key.starts_with(b"include") || key == b"help.autocorrect"
}

/// The word as text that a shell reads as this one word, or as the same pattern.
pub fn quoted(arg: &Arg) -> Vec<u8> {
    let Some(arg) = arg else {
        return b"\"$word\"".to_vec();
    };
    let quote = |text: &[u8]| {
        let parts: Vec<&[u8]> = text.split(|b| *b == b'\'').collect();
        [b"'", &parts.join(&br"'\''"[..])[..], b"'"].concat()
    };
    let (mut text, mut from) = (Vec::new(), 0);
    for at in &arg.live {
        text.extend(quote(&arg[from..*at]));
        text.push(arg[*at]);
        from = at + 1;
    }
    text.extend(quote(&arg[from..]));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<Arg> {
        let words = text.split_whitespace();
        words
            .map(|word| Some(word.as_bytes().into()).filter(|_| word != "?"))
            .collect()
    }

    fn act_of(text: &str) -> (Act, bool) {
        let args = args(text);
        act(&args[0], &args[1..], false).unwrap()
    }

    #[test]
    fn the_files_of_a_commit_are_read_from_its_words() {
        let named = |names: &[&str]| Files::Named(names.iter().map(Into::into).collect());
        for (text, files, turns_off) in [
            ("commit -m x", Files::None, false),
            ("commit -mnote -q", Files::None, false),
            ("commit -m -n", Files::None, false),
            ("commit --message --no-verify", Files::None, false),
            ("commit -uno -Sn --fixup HEAD", Files::None, false),
            ("commit -am x", Files::All, false),
            ("commit --al -m x", Files::All, false),
            ("commit --pathspec-from-f=l -m x", Files::All, false),
            ("commit --pathspec-from-f l", Files::All, false),
            ("commit --mes --al", Files::None, false),
            ("commit -m x a b", named(&["a", "b"]), false),
            ("commit -m ? -- -n", named(&["-n"]), false),
            ("commit -", named(&["-"]), false),
            ("commit ?", Files::All, false),
            ("commit -qnm x", Files::None, true),
            ("commit --no-ver -m x", Files::None, true),
            ("commit --no-gpg-sign", Files::None, true),
            ("commit --no-edit", Files::None, false),
        ] {
            // Only a word that is not known can add a new file here.
            let untracked = text == "commit ?";
            let commit = Act::Commit { files, untracked };
            assert_eq!(act_of(text), (commit, turns_off), "{text}");
        }
        for text in ["commit --interactive", "commit --inter -m x"] {
            let commit = Act::Commit {
                files: Files::All,
                untracked: true,
            };
            assert_eq!(act_of(text), (commit, false), "{text}");
        }
    }

    #[test]
    fn the_commits_of_a_push_are_read_from_its_words() {
        for (text, patterns) in [
            ("push --mirror", "refs/*"),
            ("push --mir", "refs/*"),
            (
                "push origin +refs/heads/*:refs/x/* refs/y/* a ^refs/y/b",
                "refs/heads/* refs/y/*",
            ),
        ] {
            let Act::Push(push) = act_of(text).0 else {
                panic!("{text}");
            };
            assert_eq!(push.patterns.join(OsStr::new(" ")), patterns, "{text}");
            assert!(push.any_branch, "{text}");
        }
        for (text, remote, sources, any_branch, tags) in [
            ("push", None, None, false, false),
            ("push -u origin", Some("origin"), None, false, false),
            ("push --repo=up", Some("up"), None, false, false),
            ("push --repo up", Some("up"), None, false, false),
            (
                "push origin a +b:c :d",
                Some("origin"),
                Some("a b"),
                false,
                false,
            ),
            (
                "push -o x origin tag v1",
                Some("origin"),
                Some("v1"),
                false,
                false,
            ),
            (
                "push origin --delete a",
                Some("origin"),
                Some(""),
                false,
                false,
            ),
            ("push origin ?", Some("origin"), None, true, false),
            ("push --ta origin", Some("origin"), None, false, true),
            ("push --rep up", Some("up"), None, false, false),
        ] {
            let push = Push {
                remote: remote.map(str::to_owned),
                sources: sources.map(|all| all.split_whitespace().map(Into::into).collect()),
                any_branch,
                tags,
                ..Push::default()
            };
            assert_eq!(act_of(text), (Act::Push(push), false), "{text}");
        }
        assert!(act_of("push --no-verify").1);
        assert!(!act_of("push -n").1);
    }

    #[test]
    fn the_files_of_an_add_are_read_from_its_words() {
        for (text, files, untracked, ignored) in [
            ("add a", Files::Named(vec!["a".into()]), true, false),
            ("add -A", Files::All, true, false),
            ("add -u", Files::All, false, false),
            ("add --al", Files::All, true, false),
            ("add --upd", Files::All, false, false),
            ("add --for a", Files::Named(vec!["a".into()]), true, true),
            ("add --pathspec-from-f l", Files::All, true, false),
            ("add -f a", Files::Named(vec!["a".into()]), true, true),
            ("stage ?", Files::All, true, false),
            ("add", Files::None, true, false),
        ] {
            let add = Act::Add {
                files,
                untracked,
                ignored,
            };
            assert_eq!(act_of(text), (add, false), "{text}");
        }
    }

    #[test]
    fn the_options_before_the_subcommand_are_read() {
        let args = args("-C a --no-pager --git-dir=g -C b -c alias.X=commit -c a=b ci -m x");
        let (globals, sub) = globals(&args);
        let expected = Globals {
            folders: vec!["a".into(), "b".into()],
            repository: vec!["--git-dir=g".into()],
            aliases: vec![("X".into(), "commit".into())],
            ..Globals::default()
        };
        assert_eq!(globals, expected);
        assert_eq!(sub.unwrap().0.as_deref(), Some(&b"ci"[..]));
        let of = |text: &str| super::globals(&self::args(text)).0;
        assert!(of("-C ? commit").is_unsure);
        let trusted = of("-c a=b -c Safe.Directory=/x commit").repository;
        assert_eq!(trusted, ["-c", "Safe.Directory=/x"]);
        let args = self::args("--attr-source HEAD commit");
        assert_eq!(super::globals(&args).1, Some((&args[2], &args[3..])));
        for (text, leads) in [
            ("-c ? ci", true),
            ("-c include.path=a ci", true),
            ("-c help.autoCorrect=1 ci", true),
            ("--config-env=alias.ci=X ci", true),
            ("-c alias.ci=commit ci", false),
            ("-c user.name=a ci", false),
        ] {
            assert_eq!(of(text).leads_config, leads, "{text}");
        }
        assert!(of("-c core.hookspath=/dev/null commit").turns_off);
        assert!(of("--config-env=core.hooksPath=X commit").turns_off);
        assert!(of("-c commit.gpgsign=false commit").turns_off);
        assert!(!of("-c commit.gpgsign=true commit").turns_off);
    }

    #[test]
    fn the_commits_a_branch_can_get_are_read_from_the_words() {
        for (text, to, made, is_open) in [
            ("am a.patch", "", "", true),
            ("pull origin main", "", "", false),
            ("pull . main", "", "", true),
            ("checkout -b new old", "old", "new", false),
            ("switch --create=new", "", "new", false),
            ("merge -m note a b", "a b", "", false),
            ("cherry-pick -m 1 a", "a", "", false),
            ("revert -X ours a", "a", "", false),
            ("rebase ?", "", "", true),
            ("branch new old", "old", "new", false),
            ("branch", "", "", false),
            ("reset --hard a -- b", "a", "", false),
            ("status a", "", "", false),
        ] {
            let args = args(text);
            let mut moved = Moved::default();
            note_moves(args[0].as_deref().unwrap(), &args[1..], &mut moved);
            let names = |all: &str| all.split_whitespace().map(Into::into).collect();
            let expected = Moved {
                to: names(to),
                made: names(made),
                is_open,
            };
            assert_eq!(moved, expected, "{text}");
        }
    }

    #[test]
    fn an_assignment_that_turns_off_the_hooks_is_known() {
        for (text, skips) in [
            ("HUSKY=0", true),
            ("HUSKY=1", false),
            ("LEFTHOOK=false", true),
            ("HUSKY_SKIP_HOOKS=1", true),
            ("OVERCOMMIT_DISABLE=1", true),
            ("GIT_CONFIG_PARAMETERS='core.hooksPath=x'", true),
            ("GIT_CONFIG_PARAMETERS='user.name=x'", false),
            ("GIT_CONFIG_KEY_0=core.hooksPath", true),
            ("GIT_CONFIG_KEY_0=user.name", false),
            ("X=core.hooksPath", false),
        ] {
            assert_eq!(assignment_skips_checks(text.as_bytes()), skips, "{text}");
        }
    }

    #[test]
    fn words_that_xargs_adds_can_name_any_branch() {
        let args = args("push origin");
        let (act, _) = act(&args[0], &args[1..], true).unwrap();
        assert!(matches!(act, Act::Push(push) if push.any_branch));
    }

    #[test]
    fn a_word_is_quoted_so_that_a_shell_reads_it_as_it_is() {
        assert_eq!(quoted(&Some(b"it's $x"[..].into())), br"'it'\''s $x'");
        let pattern = quoted(&Some(given(r"a*/b\**")));
        assert_eq!(pattern, b"'a'*'/b*'*''");
    }

    // A sign of a pattern behind a `\` stands for itself.
    fn given(text: &str) -> Given {
        let (mut bytes, mut live) = (Vec::new(), Vec::new());
        let mut text = text.bytes();
        while let Some(byte) = text.next() {
            if b"*?[]^#~".contains(&byte) {
                live.push(bytes.len());
            }
            bytes.push(if byte == b'\\' {
                text.next().unwrap()
            } else {
                byte
            });
        }
        Given { bytes, live }
    }

    #[test]
    fn a_pattern_chooses_files_and_folders_with_all_in_them() {
        for (pattern, paths) in [
            ("a/b", ""),
            (r"a\*", ""),
            ("p/*/src", "p/*/src/** p/*/src"),
            ("*/", "*/** */"),
            ("**/", "**/*/** **/"),
            ("a/**", "a/**/** a/**"),
            (r"a\[1\]/\?[bc]", r"a\[1\]/\?[bc]/** a\[1\]/\?[bc]"),
            // Git counts bytes, and a range is another one elsewhere.
            ("a/?.b", "a/?*.b/** a/?*.b"),
            ("[^a]/[!b]*", "?*/?**/** ?*/?**"),
            ("[b-d]/[é]/", "?*/?*/** ?*/?*/"),
            ("?*/", "?**/** ?**/"),
            (r"\[*", r"\[*/** \[*"),
            (r"a\\*", r"a\\*/** a\\*"),
            // Not read in full.
            ("^a", "**"),
            ("a/b/c#/d", "a/b/**"),
            ("a/*/b~c", "a/**"),
            (r"a\*/b~", r"a\*/**"),
            ("../a/[[:alpha:]]*", "../a/**"),
            ("a/[^]b]", "a/**"),
            // The folder above.
            ("a/.*", "a/.*/** a/../** a/.*"),
            ("a/../.*", "a/../.*/** a/../.*"),
            (".*", ".*/** .*"),
            ("a/.?", "a/.?*/** a/../** a/.?*"),
            ("/a/.?", "/a/.?*/** /a/.?*"),
            ("a/.b*", "a/.b*/** a/.b*"),
        ] {
            let chosen = given(pattern).chosen();
            let paths: Vec<Vec<u8>> = paths
                .split_whitespace()
                .map(|path| format!(":(glob){path}").into_bytes())
                .collect();
            assert_eq!(chosen, paths, "{pattern}");
        }
    }

    #[test]
    fn only_a_pattern_that_names_files_chooses_some() {
        let of = |words: &[&str]| {
            let args: Vec<Arg> = words.iter().map(|word| Some(given(word))).collect();
            act(&args[0], &args[1..], false).unwrap().0
        };
        let named = |names: &[&str]| Files::Named(names.iter().map(Into::into).collect());
        for (words, files) in [
            (&["commit", "-m", "what?"][..], Files::None),
            (
                &["commit", "-m", "x", "a?"],
                named(&["a?", ":(glob)a?*/**", ":(glob)a?*"]),
            ),
        ] {
            let untracked = false;
            assert_eq!(of(words), Act::Commit { files, untracked }, "{words:?}");
        }
    }
}
