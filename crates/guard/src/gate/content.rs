//! What a commit or a push would record: the lines it adds, file by file.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::iter;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use cmdfacts::text::is_one_of;

use super::top_of;
use crate::files::share_out;
use crate::memory::identity;
use crate::repository;
use crate::running::Running;

/// The lines that a change adds to one file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Added {
    /// From the top of the repository. Empty for the message of a commit
    /// or a tag.
    pub path: String,
    pub text: Vec<u8>,
    /// The number in the file of each line of `text`. Empty for a whole file.
    pub lines: Vec<usize>,
}

/// What is pushed.
#[derive(Debug, Default, PartialEq)]
pub struct Push {
    /// None for the one git chooses.
    pub remote: Option<String>,
    /// The commits to push. None for those git chooses.
    pub sources: Option<Vec<OsString>>,
    /// Those that name the refs to push with a `*`.
    pub patterns: Vec<OsString>,
    /// Any local branch may be pushed.
    pub any_branch: bool,
    pub tags: bool,
    pub moved: Moved,
}

/// What the commands before may have given the branches that are pushed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Moved {
    /// The commits, as revisions.
    pub to: Vec<OsString>,
    /// New branches, each with the commits of `HEAD` or of `to`.
    pub made: Vec<OsString>,
    /// Others that cannot be told.
    pub is_open: bool,
}

/// Why git gave no answer, or not all of it was looked at.
pub type Error = String;

/// Gets each file.
type Each<'a> = &'a mut dyn FnMut(Added) -> Result<(), Error>;

pub fn too_much(most: usize) -> Error {
    format!(
        "more than {most} bytes are new in this repository. Name large files in .gitignore, or \
         set AGENT_GUARD_SCAN_INPUT_MAX_BYTES to a larger number"
    )
}

/// How to ask git about a folder.
#[derive(Clone)]
pub struct Git {
    program: PathBuf,
    /// The options that name the repository, from the command.
    options: Vec<OsString>,
    folder: PathBuf,
    /// The command takes `GIT_DIR` out of the environment.
    pub drops_git_dir: bool,
}

impl Git {
    /// `programs` is the `PATH` to look for git in.
    pub fn new(programs: &[u8], folder: &Path, options: &[OsString]) -> Result<Self, Error> {
        Ok(Git {
            program: repository::program(programs, "git").ok_or("there is no git in PATH")?,
            options: options.to_vec(),
            folder: folder.to_owned(),
            drops_git_dir: false,
        })
    }

    /// What the alias `name` stands for, and whether git takes a wrong name for
    /// the one that is most like it.
    pub fn alias(&self, name: &str) -> Result<(Option<String>, bool), Error> {
        let is_plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        let name = match name.bytes().all(is_plain) {
            true => name.to_ascii_lowercase(),
            // No alias has this name.
            false => "-".to_owned(),
        };
        let names = format!(r"^(alias\.{name}(\.command)?|help\.autocorrect)$");
        let answer = self.ask(&["config", "-z", "--get-regexp", &names])?;
        let answer = String::from_utf8_lossy(&answer.unwrap_or_default()).into_owned();
        // The last one counts: `alias.NAME<LF>VALUE<NUL>`.
        let last = |section: &str| {
            let mut entries = answer
                .split('\0')
                .filter(|entry| entry.starts_with(section));
            let (_, value) = entries.next_back()?.split_once('\n')?;
            Some(value.to_owned())
        };
        let corrects = last("help.").is_some_and(|value| {
            let value = value.to_ascii_lowercase();
            !is_one_of(value.as_bytes(), "0 false no off never show prompt")
        });
        Ok((last("alias."), corrects))
    }

    /// Which git this is. Another one may say something else.
    pub fn identity(&self) -> Result<Vec<u8>, Error> {
        identity(&self.program).map_err(failed)
    }

    fn command(&self) -> Command {
        let mut git = Command::new(&self.program);
        git.current_dir(&self.folder)
            .env("PWD", &self.folder)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            // The objects as git sends and stores them.
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_GRAFT_FILE", "/dev/null")
            .env_remove("GIT_LITERAL_PATHSPECS")
            .args(["-c", "core.fsmonitor=false", "-c", "core.quotePath=false"])
            // A diff would write the index of the user again.
            .args(["-c", "diff.autoRefreshIndex=false"])
            .args(&self.options)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        if self.drops_git_dir {
            git.env_remove("GIT_DIR");
        }
        git
    }

    // The output of git, or None if it says no.
    fn ask(&self, args: &[&str]) -> Result<Option<Vec<u8>>, Error> {
        self.start(args)?.answer()
    }

    // The same without waiting for it, so that git can answer several at once.
    fn start(&self, args: &[&str]) -> Result<Asked, Error> {
        let mut git = self.command();
        git.args(args);
        Asked::start(git)
    }

    /// Asks for the lines that the index adds to the last commit.
    pub fn staged(&self) -> Result<Asked, Error> {
        self.diff(&["--cached".into()])
    }

    /// Asks for the lines that the files that git knows add to the index. To read
    /// these files, git may start a filter that the repository names. So it does not
    /// do that where only the command trusts the repository, which the user may
    /// still refuse.
    pub fn changed(&self, specs: &[OsString]) -> Result<Asked, Error> {
        let mut own = self.clone();
        own.options.retain(names_repository);
        if own.options != self.options {
            let opens = |git: &Git| Ok::<_, Error>(git.ask(&["rev-parse", "--git-dir"])?.is_some());
            if !opens(&own)? && opens(self)? {
                return Err(format!(
                    "git trusts the repository in {} only because of the safe.directory in this \
                     command, and to read its changed files git could start programs that it \
                     names. Stage the files with `git add` as a call of its own, then commit \
                     without `-a` and without paths",
                    self.folder.display()
                ));
            }
        }
        own.diff(&[&["--".into()], specs].concat())
    }

    /// Asks for the names of the files that git does not know, with those it
    /// ignores if `ignored`.
    pub fn unknown(&self, specs: &[OsString], ignored: bool) -> Result<Asked, Error> {
        let mut git = self.command();
        git.args(["ls-files", "-z", "--others", "--full-name"]);
        if !ignored {
            git.arg("--exclude-standard");
        }
        git.arg("--").args(specs);
        Asked::start(git)
    }

    /// Those of the files `names`, from the top of the repository, whose changes
    /// git tells.
    pub fn seen(&self, names: &[&OsStr]) -> Result<HashSet<OsString>, Error> {
        let mut git = self.command();
        git.args(["--literal-pathspecs", "ls-files", "-z", "-v", "--cached"]);
        git.args(["--others", "--exclude-standard", "--"])
            .args(names);
        let answer = Asked::start(git)?.answer()?.unwrap_or_default();
        let lines = answer.split(|b| *b == 0);
        // Other letters stand for a file that the user told git to pass over.
        let names = lines.filter_map(|line| line.strip_prefix(b"H ").or(line.strip_prefix(b"? ")));
        Ok(names
            .map(|name| OsStr::from_bytes(name).to_owned())
            .collect())
    }

    fn diff(&self, args: &[OsString]) -> Result<Asked, Error> {
        let mut git = self.command();
        git.arg("diff").args(DIFF_OPTIONS).args(args);
        Asked::start(git)
    }

    /// Asks for one line for each file that `diff` shows with these arguments:
    /// `:MODE MODE ID ID LETTER<TAB>PATH`, with the objects of both sides. That
    /// takes git much less time than the patch.
    pub fn list(&self, args: &[OsString]) -> Result<Asked, Error> {
        let mut git = self.command();
        // The first two options are for a patch.
        git.args(["diff", "--raw", "--no-abbrev"])
            .args(&DIFF_OPTIONS[2..])
            .args(args);
        Asked::start(git)
    }

    /// Asks for the same lines and the patch at once, so that both tell of the
    /// same state.
    pub fn list_with_patch(&self, args: &[OsString]) -> Result<Asked, Error> {
        self.diff(&[&["--raw".into(), "--no-abbrev".into()], args].concat())
    }

    /// Asks for the same of what the index adds to the last commit, and only of what
    /// is staged. From the files of the user, git takes a file that looks as it was
    /// staged for the staged content, also where another program put other text
    /// into it. `place` is the folder where git keeps the index, and none of these
    /// files is there.
    pub fn staged_alone(&self, place: &Path) -> Result<Asked, Error> {
        let mut git = self.command();
        for option in ["--git-dir=", "--work-tree="] {
            git.arg(OsString::from_vec(
                [option.as_bytes(), place.as_os_str().as_bytes()].concat(),
            ));
        }
        git.args(["diff", "--raw", "--no-abbrev"])
            .args(DIFF_OPTIONS)
            // A file with the order would be looked for in the wrong folder.
            .args(["-O/dev/null", "--cached"])
            .current_dir(place)
            .env("PWD", place);
        Asked::start(git)
    }

    /// Asks for all settings.
    pub fn settings(&self) -> Result<Asked, Error> {
        self.start(&["config", "-z", "--list"])
    }

    /// Asks for the attributes of the files that [`Asked::answer_to`] gets.
    pub fn attributes(&self) -> Result<Asked, Error> {
        let mut git = self.command();
        git.args(["check-attr", "-z", "--all", "--stdin"]);
        git.stdin(Stdio::piped());
        Asked::start(git)
    }

    /// The commits that a push sends.
    pub fn sent_by(&self, push: &Push) -> Result<Sent, Error> {
        let head = ["rev-parse", "--verify", "--quiet", "HEAD"];
        let head = self.start(&head)?;
        let settings = r"^(push\.default|remote\..*\.(push|mirror))$";
        let settings = ["config", "-z", "--get-regexp", settings];
        let settings = self.start(&settings)?;
        let commit = |source: &OsStr| {
            let mut git = self.command();
            git.args(["rev-parse", "--verify", "--quiet", "--end-of-options"]);
            git.arg(OsString::from_vec(
                [source.as_bytes(), b"^{commit}"].concat(),
            ));
            Asked::start(git)
        };
        let sources = push.sources.iter().flatten().chain(&push.moved.to);
        let sources = sources.map(|source| Ok((source, commit(source)?)));
        let sources: Vec<_> = sources.collect::<Result<_, Error>>()?;
        let known = self.known_to(push)?;
        let mut revisions: Vec<OsString> = Vec::new();
        let mut any_branch = push.any_branch || push.moved.is_open;
        let mut from_head = push.sources.is_none();
        for (source, asked) in sources {
            match asked.answer()? {
                Some(id) => revisions.push(OsString::from_vec(id.trim_ascii().to_vec())),
                None if push.moved.made.contains(source) => from_head = true,
                // The command may make it before it pushes.
                None => any_branch = true,
            }
        }
        let settings = settings.answer()?.unwrap_or_default();
        let mut patterns = push.patterns.clone();
        let mut names = push.sources.clone().unwrap_or_default();
        if push.sources.is_none() {
            any_branch |= push_more_than_head(&settings);
            for source in pushed_by(&settings) {
                if source.contains(&b'*') {
                    patterns.push(OsString::from_vec(source.to_vec()));
                } else if let Some(id) = commit(OsStr::from_bytes(source))?.answer()? {
                    revisions.push(OsString::from_vec(id.trim_ascii().to_vec()));
                    names.push(OsStr::from_bytes(source).to_owned());
                }
            }
        }
        if head.answer()?.is_some() && (from_head || any_branch) {
            revisions.push("HEAD".into());
        }
        if any_branch {
            revisions.push("--branches".into());
        }
        names.retain(|name| name != "HEAD");
        if push.tags {
            revisions.push("--tags".into());
            names.push("refs/tags/*".into());
        }
        names.extend_from_slice(&patterns);
        for pattern in patterns {
            // Git does not send this one by a pattern.
            revisions.push("--exclude=refs/stash".into());
            revisions.push(OsString::from_vec(
                [b"--glob=", pattern.as_bytes()].concat(),
            ));
        }
        Ok(Sent {
            revisions,
            known,
            names,
        })
    }

    /// Asks for the tags among these refs, each of which may have a `*`.
    fn tags(&self, names: &[OsString]) -> Result<Asked, Error> {
        let mut git = self.command();
        // A tag without a message is no object of its own.
        let message = "%(if:equals=tag)%(objecttype)%(then)%(contents)%(end)";
        git.args([
            "for-each-ref",
            &format!("--format=%(refname)%00{message}%00"),
        ]);
        // A `*` of git stops at a `/` here, and not in what is pushed.
        git.args(names.iter().map(|name| {
            let name = full_name(name);
            let folder = name.iter().position(|b| *b == b'*');
            let folder = folder.map(|at| name[..at].iter().rposition(|b| *b == b'/'));
            let end = folder.map_or(name.len(), Option::unwrap_or_default);
            OsString::from_vec(name[..end].to_vec())
        }));
        Asked::start(git)
    }

    // The option for the commits that the remote has already, as far as this
    // repository knows. A remote it knows nothing of may still be sent only
    // what was not published before.
    fn known_to(&self, push: &Push) -> Result<OsString, Error> {
        let one_of = |remote: &str| {
            let refs = format!("refs/remotes/{remote}/");
            self.start(&["for-each-ref", "--count=1", &refs])
        };
        let origin = one_of("origin")?;
        let remote = match &push.remote {
            Some(remote) => remote.clone(),
            None => {
                let format = "--format=%(HEAD)%(push:remotename)";
                let args = ["for-each-ref", format, "refs/heads"];
                let answer = self.ask(&args)?.unwrap_or_default();
                let mut lines = answer.split(|b| *b == b'\n');
                let own = lines.find_map(|line| line.strip_prefix(b"*"));
                String::from_utf8_lossy(own.unwrap_or_default()).into_owned()
            }
        };
        let remote = if remote.is_empty() { "origin" } else { &remote };
        let origin = origin.answer()?;
        let found = match remote {
            "origin" => origin,
            _ => one_of(remote)?.answer()?,
        };
        Ok(match found.is_some_and(|found| !found.is_empty()) {
            true => format!("--remotes={remote}").into(),
            false => "--remotes".into(),
        })
    }
}

/// The commits that a push sends, as arguments of `git log`.
pub struct Sent {
    revisions: Vec<OsString>,
    /// The option for those the remote has already.
    known: OsString,
    /// The refs that are named, some with a `*`.
    names: Vec<OsString>,
}

// The ref that a push means if the name is that of a tag.
fn full_name(name: &OsStr) -> Vec<u8> {
    let name = name.as_bytes();
    match name.starts_with(b"refs/") {
        true => name.to_vec(),
        false => [b"refs/tags/", name.strip_prefix(b"tags/").unwrap_or(name)].concat(),
    }
}

fn is_named(name: &OsStr, by: &[u8]) -> bool {
    let name = full_name(name);
    match name.iter().position(|b| *b == b'*') {
        Some(at) => {
            let (start, end) = (&name[..at], &name[at + 1..]);
            by.len() >= start.len() + end.len() && by.starts_with(start) && by.ends_with(end)
        }
        None => by == name,
    }
}

/// A git that runs and will answer.
pub struct Asked(Running);

impl Asked {
    fn start(mut git: Command) -> Result<Self, Error> {
        Running::start(&mut git).map(Asked).map_err(failed)
    }

    // Its output, or None if it says no.
    pub fn answer(self) -> Result<Option<Vec<u8>>, Error> {
        let out = self.0.output().map_err(failed)?;
        match out.status.code() {
            Some(0) => Ok(Some(out.stdout)),
            Some(_) => Ok(None),
            None => Err("git was stopped".into()),
        }
    }

    /// Its answer to `input`.
    pub fn answer_to(mut self, input: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let mut to = self.0.take_stdin().expect("it is piped");
        // It may answer before it has read all.
        thread::scope(|scope| {
            // A git that ended reads no more, and its status tells that.
            scope.spawn(move || _ = to.write_all(input));
            self.answer()
        })
    }

    /// Gives `each` the files of the patches it prints, and returns the lines of
    /// the list before them.
    pub fn patch(mut self, each: Each<'_>) -> Result<Vec<Vec<u8>>, Error> {
        let out = self.0.take_stdout().expect("it is piped");
        let read = read_patch(BufReader::new(out), each);
        let status = self.0.wait().map_err(failed)?;
        let listed = read?;
        match status.success() {
            true => Ok(listed),
            false => Err(format!("git ended with {status}")),
        }
    }
}

pub struct Repository {
    pub git: Git,
    pub top: PathBuf,
    /// Where git keeps the index.
    pub place: PathBuf,
    /// The other parents of the commit that ends a merge.
    pub merged: Vec<OsString>,
}

/// How often git is asked again for a repository that seems to be there.
const MORE_TRIES: usize = 3;
const BETWEEN_TRIES: Duration = Duration::from_millis(30);

impl Repository {
    /// The repository around the folder of `git`, or None where there is none. One
    /// that seems to be there and that git does not find is an error: nothing in
    /// it was looked at.
    pub fn open(git: Git) -> Result<Option<Self>, Error> {
        let mut repository = Repository {
            top: git.folder.clone(),
            place: git.folder.clone(),
            merged: Vec::new(),
            git,
        };
        let git = &repository.git;
        let args = ["rev-parse", "--show-toplevel", "--git-path", "MERGE_HEAD"];
        let mut answer = git.ask(&args)?;
        let seems_there =
            || git.options.iter().any(names_repository) || top_of(&git.folder).is_some();
        // A git that fails for a moment also says that there is none.
        for _ in 0..MORE_TRIES {
            if answer.is_some() || !seems_there() {
                break;
            }
            thread::sleep(BETWEEN_TRIES);
            answer = git.ask(&args)?;
        }
        let Some(answer) = answer else {
            let has_files = git.ask(&["rev-parse", "--is-inside-work-tree"])?;
            return match has_files.as_deref().map(<[u8]>::trim_ascii) {
                // One without files can still push.
                Some(b"false") => Ok(Some(repository)),
                Some(_) => Err(format!(
                    "git does not tell where the repository around {} begins",
                    git.folder.display()
                )),
                None if seems_there() => Err(format!(
                    "git finds no repository in {}, although one seems to be there. \
                     `git status` in that folder may tell why. If git has to trust the folder \
                     first, run `git config --global --add safe.directory` with its path as a \
                     call of its own, before the commit or push",
                    git.folder.display()
                )),
                None => Ok(None),
            };
        };
        // A folder may have a line break in its name, the path of git may not.
        let answer = answer.strip_suffix(b"\n").unwrap_or(&answer);
        let cut = answer.iter().rposition(|b| *b == b'\n');
        let (top, merge) = answer.split_at(cut.ok_or("git named no folder")?);
        let merge = git.folder.join(OsStr::from_bytes(&merge[1..]));
        repository.top = PathBuf::from(OsStr::from_bytes(top));
        repository.place = merge.parent().ok_or("git named no folder")?.to_owned();
        match fs::read(merge) {
            Ok(heads) => {
                let heads = heads.split(|b| *b == b'\n').filter(|head| !head.is_empty());
                repository.merged = heads.map(|h| OsStr::from_bytes(h).to_owned()).collect();
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("the state of a merge cannot be read: {e}")),
        }
        Ok(Some(repository))
    }

    /// The lines that the index adds to the last commit, which `asked` says, or
    /// to every parent of a merge.
    pub fn staged(&self, asked: Asked, each: Each<'_>) -> Result<(), Error> {
        let mut added = Vec::new();
        asked.patch(&mut |file| {
            added.push(file);
            Ok(())
        })?;
        for parent in &self.merged {
            let mut new = Vec::new();
            let asked = self.git.diff(&["--cached".into(), parent.clone()])?;
            asked.patch(&mut |file| {
                new.push(file);
                Ok(())
            })?;
            for file in &mut added {
                let other = new.iter().find(|other| other.path == file.path);
                file.keep(other.map_or(&[], |other| &other.lines));
            }
        }
        added.into_iter().try_for_each(each)
    }

    /// The address of the remote `origin`.
    pub fn origin(&self) -> Result<Option<String>, Error> {
        let answer = self.git.ask(&["config", "--get", "remote.origin.url"])?;
        Ok(answer.and_then(|url| String::from_utf8(url).ok()))
    }

    /// The files that `names` says git does not know. One of more than `most`
    /// bytes is an error.
    pub fn unknown(&self, names: Asked, most: usize, each: Each<'_>) -> Result<(), Error> {
        let names = names.answer()?.ok_or("git ls-files failed")?;
        for name in names.split(|b| *b == 0).filter(|name| !name.is_empty()) {
            let file = self.top.join(OsStr::from_bytes(name));
            let read = match file.symlink_metadata() {
                // Git keeps the path that a link leads to.
                Ok(data) if data.is_symlink() => {
                    fs::read_link(&file).map(|to| to.into_os_string().into_vec())
                }
                // A repository in this one, of which git keeps the commit.
                Ok(data) if data.is_dir() => continue,
                Ok(data) if data.len() > most as u64 => return Err(too_much(most)),
                Ok(_) => fs::read(&file),
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => Err(e),
            };
            each(Added {
                path: String::from_utf8_lossy(name).into_owned(),
                text: read.map_err(|e| format!("{} cannot be read: {e}", file.display()))?,
                lines: Vec::new(),
            })?;
        }
        Ok(())
    }

    /// The lines that each commit adds that the remote does not have, and the
    /// messages of these commits and of the tags. `sent` is what `Git::sent_by`
    /// says of the push, where it was asked already. Several threads call `look`,
    /// and what it makes of the files comes in the order of the commits.
    pub fn outgoing<T: Default + Send>(
        &self,
        push: &Push,
        sent: Option<Sent>,
        look: impl Fn(Added, &mut T) -> Result<(), Error> + Sync,
    ) -> Result<Vec<T>, Error> {
        let Sent {
            revisions,
            known,
            names,
        } = match sent {
            Some(sent) => sent,
            None => self.git.sent_by(push)?,
        };
        if revisions.is_empty() {
            return Ok(Vec::new());
        }
        let tags = (!names.is_empty()).then(|| self.git.tags(&names));
        let tags = tags.transpose()?;
        // Nothing here knows which tags the remote has.
        let read_tags = |tags: Asked| {
            let mut made = T::default();
            let answer = tags.answer()?.ok_or("git for-each-ref failed")?;
            let fields: Vec<&[u8]> = answer.split(|b| *b == 0).collect();
            for field in fields.chunks_exact(2) {
                let (name, message) = (field[0].trim_ascii_start(), field[1]);
                if !message.is_empty() && names.iter().any(|by| is_named(by, name)) {
                    let message = Added {
                        text: message.to_vec(),
                        ..Added::default()
                    };
                    look(message, &mut made)?;
                }
            }
            Ok::<_, Error>(made)
        };
        let ask = |options: &[&str], commits: &[OsString]| {
            let mut git = self.git.command();
            git.args(options).args(commits).arg("--");
            Asked::start(git)
        };
        let log = |option: &str, shown: &[&str], commits: &[OsString]| {
            // `-c` shows for a merge what none of its parents has.
            let options = ["-c", "log.showRoot=true", "log", "-c", option];
            let more = ["--no-show-signature", "--no-notes", "--no-decorate"];
            ask(&[&options[..], &more, shown].concat(), commits)
        };
        let start = |option: &str, commits: &[OsString]| {
            let format = ["--encoding=UTF-8", "--format=%x00%n%B%n%e%x00"];
            log(option, &[&format[..], &DIFF_OPTIONS].concat(), commits)
        };
        let read = |asked: Asked, option: &str, commits: &[OsString]| {
            let mut made = T::default();
            let mut names_encoding = false;
            asked.patch(&mut |file| {
                names_encoding |= file.path.is_empty() && !file.text.ends_with(b"\n");
                look(file, &mut made)
            })?;
            // The bytes of a message need not be in the encoding that it names.
            if names_encoding {
                let raw = ["--encoding=none", "--format=raw", "--no-patch"];
                let raw = log(option, &raw, commits)?.answer()?;
                let raw = raw.ok_or("git log failed")?;
                let lines = raw.split_inclusive(|b| *b == b'\n');
                // In this format four blanks stand before each line of a message.
                let messages: Vec<&[u8]> = lines.filter_map(|l| l.strip_prefix(b"    ")).collect();
                let messages = Added {
                    text: messages.concat(),
                    ..Added::default()
                };
                look(messages, &mut made)?;
            }
            Ok(made)
        };
        // Most pushes send one commit, so that one does not wait for the list of
        // the others.
        let sent = [&revisions[..], &["--not".into(), known]].concat();
        let last = start("--max-count=1", &sent)?;
        let others = ask(&["rev-list", "--parents", "--skip=1"], &sent)?;
        thread::scope(|scope| {
            let last = scope.spawn(|| read(last, "--max-count=1", &sent));
            let others = others.answer()?.ok_or("git rev-list failed")?;
            let parts = parts(&others);
            let others = share_out(&parts, MOST_GITS, |part| {
                let option = "--no-walk=unsorted";
                read(start(option, part)?, option, part)
            });
            let last = last.join().expect("it does not panic");
            let tags = tags.map(read_tags);
            iter::once(last).chain(others).chain(tags).collect()
        })
    }
}

/// How many gits show the commits of a push at once.
const MOST_GITS: usize = 8;

// Cuts the output of `git rev-list --parents` into parts that take git about as
// long as each other.
fn parts(list: &[u8]) -> Vec<Vec<OsString>> {
    // Git compares a merge with every parent, and in many files.
    const MERGE: usize = 8;
    // Their names are arguments, for which a system has a limit.
    const MOST_COMMITS: usize = 1000;
    let commits: Vec<_> = list
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let mut ids = line.split(|b| *b == b' ');
            let id = OsStr::from_bytes(ids.next().unwrap_or_default());
            let cost = if ids.count() > 1 { MERGE } else { 1 };
            (id.to_owned(), cost)
        })
        .collect();
    let whole: usize = commits.iter().map(|(_, cost)| cost).sum();
    // More parts than gits, so that none waits long for the slowest.
    let most = (whole / (4 * MOST_GITS)).clamp(MERGE, MOST_COMMITS);
    let mut parts = Vec::new();
    let mut size = most;
    for (id, cost) in commits {
        if size + cost > most {
            parts.push(Vec::new());
            size = 0;
        }
        size += cost;
        parts.last_mut().expect("the first one begins").push(id);
    }
    parts
}

impl Added {
    // Drops the lines whose number is not in `lines`.
    fn keep(&mut self, lines: &[usize]) {
        let text = std::mem::take(&mut self.text);
        let numbers = std::mem::take(&mut self.lines);
        for (line, number) in text.split_inclusive(|b| *b == b'\n').zip(numbers) {
            if lines.binary_search(&number).is_ok() {
                self.text.extend_from_slice(line);
                self.lines.push(number);
            }
        }
    }
}

// Whether these settings make `git push` alone push another branch.
fn push_more_than_head(settings: &[u8]) -> bool {
    let safe: [&[u8]; 5] = [
        b"push.default\nsimple",
        b"push.default\ncurrent",
        b"push.default\nupstream",
        b"push.default\ntracking",
        b"push.default\nnothing",
    ];
    let mut entries = settings.split(|b| *b == 0).filter(|e| !e.is_empty());
    entries.any(|entry| !safe.contains(&entry))
}

// The refs that these settings name for `git push` alone.
fn pushed_by(settings: &[u8]) -> impl Iterator<Item = &[u8]> {
    let entries = settings.split(|b| *b == 0);
    entries.filter_map(|entry| {
        // One without a value is on, as in `[remote "origin"] mirror`.
        let cut = entry.iter().position(|b| *b == b'\n');
        let (name, value) = entry.split_at(cut.unwrap_or(entry.len()));
        if name.ends_with(b".mirror") {
            return (!is_one_of(value.trim_ascii(), "0 false no off")).then_some(ALL_REFS);
        }
        let refspec = value.trim_ascii();
        source(refspec).filter(|_| name.starts_with(b"remote."))
    })
}

/// What `git push --mirror` sends.
pub const ALL_REFS: &[u8] = b"refs/*";

/// What a refspec such as `+FROM:TO` sends. `:TO` deletes, and `^FROM` is not
/// sent.
pub fn source(refspec: &[u8]) -> Option<&[u8]> {
    let refspec = refspec.strip_prefix(b"+").unwrap_or(refspec);
    let source = refspec.split(|b| *b == b':').next()?;
    (!source.is_empty() && source[0] != b'^').then_some(source)
}

// The others are `-c` and the `safe.directory` behind it.
fn names_repository(option: &OsString) -> bool {
    option.as_bytes().starts_with(b"--")
}

/// The form of a diff, whatever the settings of the user say.
const DIFF_OPTIONS: [&str; 11] = [
    "--patch",
    "--unified=0",
    "--text",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--no-relative",
    "--submodule=short",
    "--ignore-submodules=dirty",
    "--src-prefix=a/",
    "--dst-prefix=b/",
];

fn failed(e: io::Error) -> Error {
    format!("git did not run: {e}")
}

// Reads what `git diff` and `git log` print with `DIFF_OPTIONS`. Every line of a
// hunk starts with a blank, `+`, `-` or `\`, so that no content can be taken for
// what stands around it.
fn read_patch(mut from: impl BufRead, each: Each<'_>) -> Result<Vec<Vec<u8>>, Error> {
    enum In {
        Header,
        // The parents, and the number of the next line of the new file.
        Hunk(usize, usize),
        Message,
    }
    let mut place = In::Header;
    let mut listed = Vec::new();
    let mut file = Added::default();
    let mut line = Vec::new();
    let mut done = |file: &mut Added| {
        let file = std::mem::take(file);
        match file.text.is_empty() {
            true => Ok(()),
            false => each(file),
        }
    };
    while from.read_until(b'\n', &mut line).map_err(failed)? > 0 {
        let bare = line.strip_suffix(b"\n").unwrap_or(&line);
        match &mut place {
            // A message need not end with a line break.
            In::Message if bare.ends_with(b"\0") => {
                file.text.extend_from_slice(&bare[..bare.len() - 1]);
                done(&mut file)?;
                place = In::Header;
            }
            In::Message => file.text.extend_from_slice(&line),
            _ if bare == b"\0" => {
                done(&mut file)?;
                place = In::Message;
            }
            _ if bare.starts_with(b"diff --") => {
                done(&mut file)?;
                place = In::Header;
            }
            _ if bare.starts_with(b"@@") => {
                place = hunk(bare).map_or(In::Header, |(a, b)| In::Hunk(a, b))
            }
            In::Header => {
                if let Some(path) = bare.strip_prefix(b"+++ ") {
                    // A name with a tab or a quote in it stands in quotes, and
                    // one with a blank has a tab behind it.
                    let path = path.strip_suffix(b"\t").unwrap_or(path);
                    let path = path.strip_prefix(b"\"").unwrap_or(path);
                    let path = path.strip_prefix(b"b/").unwrap_or(path);
                    file.path = String::from_utf8_lossy(path).into_owned();
                } else if bare.starts_with(b":") {
                    listed.push(bare.to_vec());
                }
            }
            In::Hunk(parents, number) => {
                let marks = &bare[..bare.len().min(*parents)];
                if marks.contains(&b'-') || marks.starts_with(b"\\") {
                } else {
                    if marks.len() == *parents && marks.iter().all(|mark| *mark == b'+') {
                        file.text.extend_from_slice(&bare[*parents..]);
                        file.text.push(b'\n');
                        file.lines.push(*number);
                    }
                    *number += 1;
                }
            }
        }
        line.clear();
    }
    done(&mut file)?;
    Ok(listed)
}

// `@@ -1 +2,3 @@`, with one `@` and one `-` more for each parent more.
fn hunk(line: &[u8]) -> Option<(usize, usize)> {
    let parents = line.iter().take_while(|b| **b == b'@').count() - 1;
    let mut fields = line.split(|b| *b == b' ');
    let new = fields.find_map(|field| field.strip_prefix(b"+"))?;
    let start = new.split(|b| *b == b',').next()?;
    Some((parents, std::str::from_utf8(start).ok()?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(patch: &str) -> Vec<(String, String, Vec<usize>)> {
        let mut files = Vec::new();
        let mut each = |file: Added| {
            let text = String::from_utf8(file.text).unwrap();
            files.push((file.path, text, file.lines));
            Ok(())
        };
        read_patch(patch.as_bytes(), &mut each).unwrap();
        files
    }

    #[test]
    fn the_added_lines_keep_their_file_and_number() {
        let patch = "\
diff --git a/a b.txt b/a b.txt
index 1..2 100644
--- a/a b.txt
+++ b/a b.txt\t
@@ -1,0 +2,2 @@ fn x
+two
+diff --git a/x b/x
@@ -9 +11 @@
-+++ b/old
+++ b/new
\\ No newline at end of file
diff --git a/gone b/gone
--- a/gone
+++ /dev/null
@@ -1 +0,0 @@
-gone
";
        assert_eq!(
            read(patch),
            [(
                "a b.txt".to_owned(),
                "two\ndiff --git a/x b/x\n++ b/new\n".to_owned(),
                vec![2, 3, 11]
            )]
        );
    }

    #[test]
    fn a_merge_adds_what_no_parent_has_and_a_message_is_text() {
        let patch = "\
\0
fix it
diff --git a/x b/x
\0
diff --cc f
index 1,2..3
--- a/f
+++ b/f
@@@ -1,2 -1,1 +1,4 @@@
  both
+ of the second
 +of the first
++of the merge
--gone
";
        assert_eq!(
            read(patch),
            [
                (
                    String::new(),
                    "fix it\ndiff --git a/x b/x\n".to_owned(),
                    vec![]
                ),
                ("f".to_owned(), "of the merge\n".to_owned(), vec![4]),
            ]
        );
    }

    #[test]
    fn a_message_ends_with_or_without_a_line_break() {
        let diff = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n";
        let messages = ["one\n", "two", "", "three\n\nfour", "\n", "five"];
        let (mut patch, mut expected) = (String::new(), Vec::new());
        for message in messages {
            patch += &format!("\0\n{message}\0\n\n{diff}");
            if !message.is_empty() {
                expected.push((String::new(), message.to_owned(), vec![]));
            }
            expected.push(("x".to_owned(), "new\n".to_owned(), vec![1]));
        }
        assert_eq!(read(&patch), expected);
    }
}
