//! Finds the `git commit` and `git push` of a command, and looks for secrets in
//! what they would record.

pub mod changed;
pub(crate) mod content;
mod options;
#[cfg(test)]
mod tests;
mod written;

use std::collections::HashSet;
use std::collections::hash_map::{Entry, HashMap};
use std::ffi::{OsStr, OsString};
use std::iter;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use cmdfacts::text::{basename, is_one_of};
use cmdfacts::{
    Command, Fact, Item, Kind, Made, Node, Role, Script, Word, assigns, literal, makes, visit,
    words_of,
};

use self::content::{Added, Error, Git, Moved, Push, Repository, Sent};
use self::options::{Act, Arg, Files, Globals};
use crate::folders::is_shell;
use crate::reading::Reading;
use crate::repository;
use crate::secrets::{IgnoreList, Scanner, Secret};
use crate::world::World;

/// How long the rules of the rule files may take for all that is new. A hook that
/// runs out of time could not tell what the built-in rules found.
pub(crate) const TIME_FOR_ADDED: Duration = Duration::from_secs(10);

/// How many aliases one command may stand behind.
const MOST_ALIASES: usize = 8;

/// The subcommands that record nothing, and that no alias can replace. A name
/// that is missing here costs one question to git.
const OTHERS: &str = "am apply archive bisect blame branch bundle cat-file check-ignore checkout \
                      cherry cherry-pick clean clone config describe diff diff-tree difftool fetch \
                      for-each-ref format-patch fsck gc grep hash-object help init log ls-files \
                      ls-remote ls-tree merge merge-base mergetool mv name-rev notes prune pull \
                      range-diff read-tree rebase reflog remote repack replace reset restore \
                      rev-list rev-parse revert rm shortlog show show-ref sparse-checkout stash \
                      status submodule switch symbolic-ref tag update-index update-ref var version \
                      worktree write-tree";

/// Why a commit or a push does not pass.
#[derive(Debug, PartialEq)]
pub enum Stop {
    /// It leaves out the hooks or the signature of the repository.
    ChecksOff,
    Secret(Secret),
    /// What it would record cannot be told.
    Unknown(&'static str),
    /// A check did not finish.
    Failed(String),
}

impl From<Error> for Stop {
    fn from(why: Error) -> Self {
        Stop::Failed(why)
    }
}

const UNREAD: Stop = Stop::Unknown("it stands in text that this check cannot read");

/// Judges every commit and push of a command.
pub fn check(reading: &Reading<'_>, scanner: &Scanner) -> Result<(), Stop> {
    let mut gate = Gate {
        home: reading.world,
        calls: Vec::new(),
        turns_off: false,
        leads_elsewhere: false,
        drops_git_dir: false,
        moved: Moved::default(),
        others_ran: false,
        aliases: 0,
        config_is_led: false,
        is_guess: false,
        is_behind_writes: false,
        texts: Vec::new(),
        folders: Vec::new(),
    };
    gate.read(&reading.script, reading.text, reading.world)?;
    if gate.others_ran {
        gate.read_texts();
    }
    if gate
        .calls
        .iter()
        .all(|call| matches!(call.act, Act::Add { .. }))
    {
        return Ok(());
    }
    let is_sure = |call: &Call| !call.is_guess && !matches!(call.act, Act::Add { .. });
    if gate.turns_off && gate.calls.iter().any(is_sure) {
        return Err(Stop::ChecksOff);
    }
    let has_commit = gate
        .calls
        .iter()
        .any(|call| matches!(call.act, Act::Commit { .. } | Act::Any));
    let mut opened = Opened::new();
    let mut scanned: Vec<&Call> = Vec::new();
    for call in &gate.calls {
        // The same look at the same repository has the same answer.
        if scanned.contains(&call) {
            continue;
        }
        scanned.push(call);
        if !call.is_remote && (has_commit || !matches!(call.act, Act::Add { .. })) {
            match gate.scan(call, scanner, &mut opened) {
                // Git cannot do it, as far as it was read right.
                Err(Stop::Failed(_)) if call.is_guess => {
                    let act = Act::Any;
                    let folders = call.folders.clone();
                    let options = Vec::new();
                    let index = Call {
                        act,
                        folders,
                        options,
                        ..*call
                    };
                    gate.scan(&index, scanner, &mut opened)?;
                }
                scanned => scanned?,
            }
        }
    }
    Ok(())
}

/// Those of `files`, given without links, that `in_changes` does not look at:
/// outside the repository around `folder`, in another one, or passed over by git.
pub(crate) fn unseen<'a>(
    files: &'a [PathBuf],
    folder: &Path,
    programs: &[u8],
) -> Result<Vec<&'a PathBuf>, Error> {
    let folder = folder.canonicalize().map_err(|e| e.to_string())?;
    let top = top_of(&folder);
    let name_of = |file: &'a PathBuf| file.strip_prefix(top?).ok().map(Path::as_os_str);
    let names: Vec<&OsStr> = files.iter().filter_map(name_of).collect();
    let seen = match top {
        Some(top) if !names.is_empty() => Git::new(programs, top, &[])?.seen(&names)?,
        _ => HashSet::new(),
    };
    let is_unseen = |file: &&'a PathBuf| name_of(file).is_none_or(|name| !seen.contains(name));
    Ok(files.iter().filter(is_unseen).collect())
}

// Where the repository around this folder most likely begins, without git.
fn top_of(folder: &Path) -> Option<&Path> {
    folder.ancestors().find(|top| top.join(".git").exists())
}

/// Finds the secrets in what is staged in the repository around `folder`, or
/// None where there is no repository.
pub fn in_index(
    folder: &Path,
    programs: &[u8],
    scanner: &Scanner,
) -> Result<Option<Vec<Secret>>, Error> {
    let git = Git::new(programs, folder, &[])?;
    let asked = Asked {
        staged: Some(git.staged()?),
        ..Asked::default()
    };
    let Some(repository) = Repository::open(git)? else {
        return Ok(None);
    };
    let search = Search::new(&repository, folder, scanner)?;
    scan(&repository, asked, search).map(Some)
}

/// The pattern for the whole repository, also from a folder in it.
const WHOLE: &str = ":/";

/// The gits that say what an act would record. They start before anything waits
/// for one of them, also before it is known whether there is a repository.
#[derive(Default)]
struct Asked<'a> {
    staged: Option<content::Asked>,
    changed: Option<content::Asked>,
    /// The names of the files that git does not know.
    unknown: Option<content::Asked>,
    push: Option<&'a Push>,
    /// What the push sends, where that is known already.
    sent: Option<Sent>,
}

impl<'a> Asked<'a> {
    fn about(act: &'a Act, git: &Git) -> Result<Self, Error> {
        let (files, ignored) = match act {
            Act::Commit { files, untracked } => (files, untracked.then_some(false)),
            Act::Add {
                files,
                untracked,
                ignored,
            } => (files, untracked.then_some(*ignored)),
            Act::Push(_) | Act::Any => (&Files::None, None),
        };
        let whole = [OsString::from(WHOLE)];
        let specs = match files {
            Files::None => None,
            Files::All => Some(&whole[..]),
            Files::Named(specs) => Some(&specs[..]),
        };
        let records_index = matches!(act, Act::Commit { .. } | Act::Any);
        let unknown = specs.zip(ignored);
        Ok(Asked {
            staged: records_index.then(|| git.staged()).transpose()?,
            changed: specs.map(|specs| git.changed(specs)).transpose()?,
            unknown: unknown
                .map(|(specs, ignored)| git.unknown(specs, ignored))
                .transpose()?,
            push: match act {
                Act::Push(push) => Some(push),
                _ => None,
            },
            sent: None,
        })
    }
}

/// One use of git that puts something into a commit or sends commits.
#[derive(PartialEq)]
struct Call {
    act: Act,
    /// Where it may run. None where only the running shell knows.
    folders: Option<Vec<PathBuf>>,
    /// Commands before it may have made the folder, or the repository.
    may_be_new: bool,
    /// Another machine runs it.
    is_remote: bool,
    /// It may be no use of git at all, so that only a secret stops it.
    is_guess: bool,
    /// The options that name the repository.
    options: Vec<OsString>,
    /// It runs without the `GIT_DIR` of the session.
    drops_git_dir: bool,
}

/// The repository, if any, around each folder that git was asked about with these
/// options, and with or without `GIT_DIR`.
type Opened = HashMap<(PathBuf, Vec<OsString>, bool), Option<Repository>>;

struct Gate<'a> {
    /// The world of the whole command.
    home: &'a World<'a>,
    calls: Vec<Call>,
    /// Something in the text turns off the checks of a repository.
    turns_off: bool,
    /// A variable leads git to another repository.
    leads_elsewhere: bool,
    /// What is read now runs without the `GIT_DIR` of the session.
    drops_git_dir: bool,
    /// What the commands before may have given a branch.
    moved: Moved,
    /// One of them may have made a repository.
    others_ran: bool,
    aliases: usize,
    /// A variable gives git other settings, and with them other aliases.
    config_is_led: bool,
    /// What is read now may be run by no one.
    is_guess: bool,
    /// A command before the one that is read now may have written a file.
    is_behind_writes: bool,
    /// The texts that hold a commit or a push, each with the folders in which a
    /// program could run it.
    texts: Vec<(Vec<u8>, Vec<PathBuf>)>,
    /// Where the last command ran.
    folders: Vec<PathBuf>,
}

impl Gate<'_> {
    fn read(&mut self, script: &Script, text: &[u8], world: &World<'_>) -> Result<(), Stop> {
        let behind = written::behind_writes(script, text, self.is_behind_writes);
        // The lists of nodes that another machine reads.
        let mut remote: HashSet<*const Node> = HashSet::new();
        let mut found = Ok(());
        visit(script, text, &mut |item, text| {
            let Item::Nodes(nodes) = item else { return };
            let is_remote = remote.contains(&nodes.as_ptr());
            for node in nodes {
                if found.is_err() {
                    return;
                }
                found = match &node.kind {
                    Kind::Command(command) => {
                        if command.name == Fact::Known(b"ssh".to_vec()) {
                            for script in words_of(command).filter_map(|w| w.script.as_ref()) {
                                visit(script, text, &mut |item, _| {
                                    if let Item::Nodes(nodes) = item {
                                        remote.insert(nodes.as_ptr());
                                    }
                                });
                            }
                        }
                        self.is_behind_writes = behind.contains(&ptr::from_ref(command));
                        self.command(command, text, is_remote, world)
                    }
                    Kind::Body(body) => {
                        if body.script.is_none() {
                            self.note_text(&body.text, text);
                        }
                        Ok(())
                    }
                    Kind::Unread(_) if mentions_commit(&text[node.span.clone()]) => Err(UNREAD),
                    _ => Ok(()),
                };
            }
        });
        found
    }

    fn note_text(&mut self, word: &Word, text: &[u8]) {
        let text = literal(word).unwrap_or(&text[word.span.clone()]);
        if !self.is_guess && word.script.is_none() && mentions_commit(text) {
            self.texts.push((text.to_vec(), self.folders.clone()));
        }
    }

    // Reads the texts that a program of the command may run, such as the script
    // that it writes first. Most are none, so that nothing but a secret stops one.
    fn read_texts(&mut self) {
        let home = self.home;
        let (turns_off, leads_elsewhere) = (self.turns_off, self.leads_elsewhere);
        (self.is_guess, self.is_behind_writes) = (true, false);
        for (text, folders) in std::mem::take(&mut self.texts) {
            let calls = self.calls.len();
            for folder in &folders {
                let world = World {
                    cwd: folder.as_os_str().as_bytes(),
                    ..*home
                };
                // What it cannot read is no reason to block.
                _ = self.read(&world.read(&text), &text, &world);
            }
            if self.calls.len() == calls {
                for act in [Act::Any, Act::Push(Push::default())] {
                    self.guess(act, Some(folders.clone()), Vec::new());
                }
            }
        }
        self.is_guess = false;
        (self.turns_off, self.leads_elsewhere) = (turns_off, leads_elsewhere);
    }

    fn guess(&mut self, act: Act, folders: Option<Vec<PathBuf>>, options: Vec<OsString>) {
        self.calls.push(Call {
            act,
            folders,
            may_be_new: false,
            is_remote: false,
            is_guess: true,
            options,
            drops_git_dir: self.drops_git_dir,
        });
    }

    fn command(
        &mut self,
        command: &Command,
        text: &[u8],
        is_remote: bool,
        world: &World<'_>,
    ) -> Result<(), Stop> {
        let words: Vec<&Word> = words_of(command).collect();
        let at = git_at(command, &words);
        // `HUSKY=0 git commit`, and `export HUSKY=0` before it.
        let sets = at.is_some()
            || matches!(&command.name, Fact::Known(name)
                if name.is_empty() || is_one_of(name, "export declare typeset"));
        let had_git_dir_out = self.drops_git_dir;
        let before = &words[..at.unwrap_or(words.len())];
        for (i, word) in before.iter().enumerate().filter(|_| sets) {
            if at.is_some() && command.trusted && takes_out_git_dir(&before[..i], word) {
                self.drops_git_dir = true;
                continue;
            }
            let raw = literal(word).unwrap_or(&text[word.span.clone()]);
            if assigns(word, text) || literal(word).is_some() {
                self.turns_off |= options::assignment_skips_checks(raw);
                self.leads_elsewhere |= options::assignment_leads_elsewhere(raw);
                self.config_is_led |= options::assignment_leads_config(raw);
            }
        }
        self.folders = folders(command, &Globals::default())
            .unwrap_or_else(|| vec![world.folder().to_owned()]);
        let may_be_new = command.cwd.made != Made::Nothing && self.others_ran;
        let Some(at) = at else {
            for word in &words {
                self.note_text(word, text);
            }
            self.others_ran |= !command.trusted
                || !matches!(&command.name, Fact::Known(name) if makes(name) == Made::Nothing);
            // `f() { ...; }; sh -c '...'`: what the shell gets is not read.
            let is_code =
                |w: &&&Word| w.script.is_none() && literal(w).is_some_and(mentions_commit);
            let is_unread = !command.trusted && words.iter().any(|word| is_shell(word));
            if is_unread && words.iter().any(|word| is_code(&word)) {
                return Err(UNREAD);
            }
            // The program may run its words as a command.
            let is_run = |word: &Word| {
                matches!(word.role, Role::Unknown | Role::Command | Role::Program(_))
                    && literal(word).is_some_and(is_git)
            };
            let was_guess = std::mem::replace(&mut self.is_guess, true);
            for at in (0..words.len()).filter(|at| is_run(words[*at])) {
                _ = self.git(command, git_args(&words, at), is_remote, false, world);
            }
            self.is_guess = was_guess;
            return Ok(());
        };
        let judged = self.git(command, git_args(&words, at), is_remote, may_be_new, world);
        self.drops_git_dir = had_git_dir_out;
        judged
    }

    // One use of git with these words.
    fn git(
        &mut self,
        command: &Command,
        args: Vec<Arg>,
        is_remote: bool,
        may_be_new: bool,
        world: &World<'_>,
    ) -> Result<(), Stop> {
        // What git records goes into a repository that is there.
        const MAKERS: &str = "clone init submodule worktree";
        let is_filled = command.wrappers.iter().any(|name| name == b"xargs");
        let (globals, sub) = options::globals(&args);
        let folders = folders(command, &globals);
        let Some((name, rest)) = sub else {
            if is_filled {
                self.guess(Act::Any, folders, globals.repository);
            }
            return Ok(());
        };
        let Some((mut act, turns_off)) = options::act(name, rest, is_filled) else {
            let name = name.as_deref().unwrap_or_default();
            self.others_ran |= !is_one_of(name, OTHERS) || is_one_of(name, MAKERS);
            if !is_one_of(name, OTHERS) {
                let calls = self.calls.len();
                let is_known = self.alias(name, rest, &globals, folders.as_deref(), world)?;
                if !is_known || self.config_is_led || globals.leads_config {
                    self.guess_alias(rest, folders.as_deref(), &globals);
                }
                for call in &mut self.calls[calls..] {
                    call.is_remote |= is_remote;
                    call.may_be_new |= may_be_new;
                }
            }
            self.config_is_led |= name == b"config" && options::sets_aliases(rest);
            options::note_moves(name, rest, &mut self.moved);
            self.turns_off |= !self.is_guess && name == b"config" && options::sets_hooks(rest);
            return Ok(());
        };
        self.turns_off |= !self.is_guess && (turns_off || globals.turns_off);
        if let Act::Push(push) = &mut act {
            push.moved = self.moved.clone();
        }
        // What it names may still be in another file.
        let untracked = match &act {
            Act::Add { files, .. } if *files != Files::None => Some(true),
            Act::Commit { files, .. } if *files != Files::None => Some(false),
            _ => None,
        };
        let others = untracked.filter(|_| self.is_behind_writes);
        let others = others.map(|untracked| Act::Add {
            files: Files::All,
            untracked,
            ignored: false,
        });
        for act in iter::once(act).chain(others) {
            self.calls.push(Call {
                act,
                folders: folders.clone(),
                may_be_new,
                is_remote,
                is_guess: self.is_guess,
                options: globals.repository.clone(),
                drops_git_dir: self.drops_git_dir,
            });
        }
        Ok(())
    }

    // Git may take a name that nothing here explains for a commit or a push.
    fn guess_alias(&mut self, rest: &[Arg], folders: Option<&[PathBuf]>, globals: &Globals) {
        let folders = folders.map(<[PathBuf]>::to_vec);
        for name in ["commit", "push"] {
            let act = options::act(&Some(name.as_bytes().into()), rest, false);
            let mut act = act.expect("both record something").0;
            if let Act::Commit { files, untracked } = &mut act {
                (*files, *untracked) = (Files::All, true);
            }
            self.guess(act, folders.clone(), globals.repository.clone());
        }
    }

    // Reads what git runs for a name that is not its own, and tells whether that
    // is all git may do with it.
    fn alias(
        &mut self,
        name: &[u8],
        rest: &[Arg],
        globals: &Globals,
        folders: Option<&[PathBuf]>,
        world: &World<'_>,
    ) -> Result<bool, Stop> {
        self.aliases += 1;
        if self.aliases > MOST_ALIASES {
            return Err(Stop::Unknown("git goes through too many aliases"));
        }
        let name = String::from_utf8_lossy(name);
        let is_program = repository::program(world.path, &format!("git-{name}")).is_some();
        let mut is_all = true;
        // An alias of the user is the same in every folder.
        let start = [world.folder().to_owned()];
        for folder in folders
            .unwrap_or(&start)
            .iter()
            .filter(|folder| folder.is_dir())
        {
            let mut git = Git::new(world.path, folder, &globals.repository)?;
            git.drops_git_dir = self.drops_git_dir;
            let given = globals
                .aliases
                .iter()
                .rfind(|(given, _)| given.eq_ignore_ascii_case(&name));
            let value = match given {
                Some((_, value)) => Some(value.clone()),
                None => {
                    let (value, corrects) = git.alias(&name)?;
                    is_all &= value.is_some() || is_program || !corrects;
                    value
                }
            };
            let Some(value) = value else { continue };
            // Git gives a shell the top of the repository.
            let (code, folder) = match value.strip_prefix('!') {
                Some(code) => {
                    let top = Repository::open(git)?.map(|repository| repository.top);
                    (code.to_owned(), top.unwrap_or(folder.clone()))
                }
                None => (format!("git {value}"), folder.clone()),
            };
            let mut code = code.into_bytes();
            for arg in rest {
                code.push(b' ');
                code.extend(options::quoted(arg));
            }
            self.turns_off |= !self.is_guess && globals.turns_off;
            let calls = self.calls.len();
            let world = World {
                cwd: folder.as_os_str().as_bytes(),
                ..*world
            };
            self.read(&world.read(&code), &code, &world)?;
            if folders.is_none() {
                self.calls[calls..]
                    .iter_mut()
                    .for_each(|call| call.folders = None);
            }
        }
        Ok(is_all)
    }

    fn scan(&self, call: &Call, scanner: &Scanner, opened: &mut Opened) -> Result<(), Stop> {
        let folders = call.folders.as_ref().filter(|_| !self.leads_elsewhere);
        let here = vec![self.home.folder().to_owned()];
        let Some(folders) = folders.or(call.is_guess.then_some(&here)) else {
            return match call.act {
                Act::Any => Ok(()),
                _ => Err(Stop::Unknown("only the running shell knows its repository")),
            };
        };
        for folder in folders {
            let mut asked = Asked::default();
            let key = (folder.clone(), call.options.clone(), call.drops_git_dir);
            let repository = match opened.entry(key) {
                Entry::Occupied(known) => {
                    let known = known.into_mut();
                    if let Some(repository) = known {
                        asked = Asked::about(&call.act, &repository.git)?;
                    }
                    known
                }
                Entry::Vacant(new) if folder.is_dir() => {
                    let mut git = Git::new(self.home.path, folder, &call.options)?;
                    git.drops_git_dir = call.drops_git_dir;
                    asked = Asked::about(&call.act, &git)?;
                    let mut sent = None;
                    // Git answers both at once.
                    let repository = thread::scope(|scope| {
                        let push = asked.push;
                        let asked = push.map(|push| scope.spawn(|| git.sent_by(push)));
                        let repository = Repository::open(git.clone());
                        sent = asked.map(|asked| asked.join().expect("it does not panic"));
                        repository
                    })?;
                    if repository.is_some() {
                        asked.sent = sent.transpose()?;
                    }
                    new.insert(repository)
                }
                Entry::Vacant(new) => new.insert(None),
            };
            match repository {
                Some(repository) => {
                    let search = Search::new(repository, folder, scanner)?;
                    let found = scan(repository, asked, search)?;
                    if let Some(first) = found.into_iter().next() {
                        return Err(Stop::Secret(first));
                    }
                }
                None if call.may_be_new && folders.len() == 1 && call.act != Act::Any => {
                    return Err(Stop::Unknown("its repository is not there yet"));
                }
                // Git fails there.
                None => {}
            }
        }
        Ok(())
    }
}

// Looks through all that git says of the acts it was asked about.
fn scan(
    repository: &Repository,
    asked: Asked<'_>,
    search: Search<'_>,
) -> Result<Vec<Secret>, Error> {
    let secrets = look_at(repository, asked, &search)?;
    search.end(secrets)
}

fn look_at(
    repository: &Repository,
    asked: Asked<'_>,
    search: &Search<'_>,
) -> Result<Vec<Secret>, Error> {
    let mut secrets = Vec::new();
    let look = |file: Added, secrets: &mut Vec<Secret>| {
        search.count(&file)?;
        secrets.extend(search.look(&file)?.secrets);
        Ok(())
    };
    if let Some(push) = asked.push {
        let found = repository.outgoing(push, asked.sent, look)?;
        secrets.extend(found.into_iter().flatten());
    }
    let mut each = |file: Added| look(file, &mut secrets);
    if let Some(staged) = asked.staged {
        repository.staged(staged, &mut each)?;
    }
    if let Some(changed) = asked.changed {
        changed.patch(&mut each)?;
    }
    if let Some(names) = asked.unknown {
        repository.unknown(names, search.scanner.most_new_bytes, &mut each)?;
    }
    Ok(secrets)
}

/// One search through what is new in a repository, on any number of threads.
struct Search<'a> {
    scanner: &'a Scanner,
    ignored: IgnoreList,
    files: AtomicUsize,
    bytes: AtomicUsize,
    /// The time that is left for the rules of the rule files.
    for_added: Mutex<Duration>,
    /// Why these did not finish.
    unfinished: OnceLock<String>,
}

/// What a search says of one file.
struct Looked {
    secrets: Vec<Secret>,
    /// Every rule finished.
    is_whole: bool,
}

impl<'a> Search<'a> {
    fn new(repository: &Repository, folder: &Path, scanner: &'a Scanner) -> Result<Self, Error> {
        let ignored = IgnoreList::read(&[&repository.top, folder]);
        Ok(Search {
            scanner,
            ignored: ignored.map_err(|e| e.to_string())?,
            files: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            for_added: Mutex::new(TIME_FOR_ADDED),
            unfinished: OnceLock::new(),
        })
    }

    /// Whether there is still not too much new text with this file.
    fn count(&self, file: &Added) -> Result<(), Error> {
        let (size, most) = (file.text.len(), self.scanner.most_new_bytes);
        self.files.fetch_add(1, Ordering::Relaxed);
        match self.bytes.fetch_add(size, Ordering::Relaxed) + size > most {
            true => Err(content::too_much(most)),
            false => Ok(()),
        }
    }

    fn look(&self, file: &Added) -> Result<Looked, Error> {
        let path = Some(&*file.path).filter(|path| !path.is_empty());
        let given = *self.for_added.lock().expect("no panic");
        let mut left = given;
        let (text, lines) = (&file.text, &file.lines);
        let found = (self.scanner).find_in_repository(text, path, lines, &self.ignored, &mut left);
        let mut for_added = self.for_added.lock().expect("no panic");
        *for_added = for_added.saturating_sub(given - left);
        let (found, added) = found.map_err(|e| e.to_string())?;
        if let Err(e) = &added {
            self.unfinished.get_or_init(|| e.to_string());
        }
        Ok(Looked {
            secrets: found.iter().map(|f| Secret::new(&file.path, f)).collect(),
            is_whole: added.is_ok(),
        })
    }

    /// All that was found, or why that may not be all.
    fn end(self, secrets: Vec<Secret>) -> Result<Vec<Secret>, Error> {
        match self.unfinished.into_inner() {
            Some(why) if secrets.is_empty() => Err(why),
            _ => Ok(secrets),
        }
    }
}

// Where a use of git may run.
fn folders(command: &Command, globals: &Globals) -> Option<Vec<PathBuf>> {
    if command.cwd.unsure || globals.is_unsure {
        return None;
    }
    // The tree follows `-C` only where it knows all the options.
    let is_followed = words_of(command).any(|word| word.role == Role::Chdir);
    let to: PathBuf = globals.folders.iter().filter(|_| !is_followed).collect();
    let dirs = command.cwd.dirs.iter();
    Some(
        dirs.map(|dir| Path::new(OsStr::from_bytes(dir)).join(&to))
            .collect(),
    )
}

// The place of `git` among the words of a command that runs it.
fn git_at(command: &Command, words: &[&Word]) -> Option<usize> {
    let at = words
        .iter()
        .position(|word| literal(word).is_some_and(is_git));
    match &command.name {
        Fact::Known(name) if is_git(name) => at,
        // A wrapper after which the tree does not look.
        Fact::Known(name) => at.filter(|_| {
            !command.trusted
                && is_one_of(name, "command doas env exec nice nohup sudo time timeout")
        }),
        // `$x commit`: x may be git.
        _ => {
            let at = words
                .iter()
                .position(|w| literal(w).is_none() && w.value != Fact::Unread)?;
            let next = words.get(at + 1).and_then(|w| literal(w))?;
            matches!(next, b"commit" | b"push").then_some(at)
        }
    }
}

// `env -u GIT_DIR`, whose last word stands behind the words `before`.
fn takes_out_git_dir(before: &[&Word], last: &Word) -> bool {
    let program = before.iter().rfind(|w| w.role == Role::Name);
    program
        .and_then(|w| literal(w))
        .is_some_and(|name| basename(name) == b"env")
        && match literal(last) {
            Some(b"-uGIT_DIR") => true,
            Some(b"GIT_DIR") => before.last().and_then(|w| literal(w)) == Some(b"-u"),
            _ => false,
        }
}

// `git`, `=git` in zsh, and the programs of its own subcommands.
fn is_git(name: &[u8]) -> bool {
    is_one_of(
        basename(name),
        "git =git git-add git-stage git-commit git-push",
    )
}

// What git gets, where its name is the word `at`.
fn git_args(words: &[&Word], at: usize) -> Vec<Arg> {
    let name = literal(words[at]).map(basename);
    let sub = name.and_then(|name| name.strip_prefix(b"git-"));
    let sub = sub.map(|sub| Some(sub.into()));
    sub.into_iter()
        .chain(options::args(&words[at + 1..]))
        .collect()
}

// Whether a text that is not read as commands holds `git` and a commit or push
// after it.
fn mentions_commit(text: &[u8]) -> bool {
    let apart = |b: &u8| !b.is_ascii_alphanumeric() && !b"-_./".contains(b);
    let mut words = text.split(apart).map(basename);
    words.any(|word| word == b"git") && words.any(|word| matches!(word, b"commit" | b"push"))
}
