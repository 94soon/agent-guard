//! What a commit or a push would record: the lines it adds, file by file.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::repository;

/// The lines that a change adds to one file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Added {
    /// From the top of the repository. Empty for the message of a commit.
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
    /// Any local branch may be pushed.
    pub any_branch: bool,
    pub tags: bool,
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
pub struct Git {
    program: PathBuf,
    /// The options that name the repository, from the command.
    options: Vec<OsString>,
    folder: PathBuf,
}

impl Git {
    /// `programs` is the `PATH` to look for git in.
    pub fn new(programs: &[u8], folder: &Path, options: &[OsString]) -> Result<Self, Error> {
        Ok(Git {
            program: repository::program(programs, "git").ok_or("there is no git in PATH")?,
            options: options.to_vec(),
            folder: folder.to_owned(),
        })
    }

    /// What the alias `name` stands for.
    pub fn alias(&self, name: &str) -> Result<Option<String>, Error> {
        let is_plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        if !name.bytes().all(is_plain) {
            return Ok(None);
        }
        let names = format!(r"^alias\.{}(\.command)?$", name.to_ascii_lowercase());
        let answer = self.ask(&["config", "-z", "--get-regexp", &names])?;
        let answer = answer.unwrap_or_default();
        // The last one counts: `alias.NAME<LF>VALUE<NUL>`.
        let last = answer.split(|b| *b == 0).rfind(|entry| !entry.is_empty());
        let value = last.and_then(|entry| {
            let at = entry.iter().position(|b| *b == b'\n')?;
            Some(String::from_utf8_lossy(&entry[at + 1..]).into_owned())
        });
        Ok(value)
    }

    fn command(&self) -> Command {
        let mut git = Command::new(&self.program);
        git.current_dir(&self.folder)
            .env("PWD", &self.folder)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env_remove("GIT_LITERAL_PATHSPECS")
            .args(["-c", "core.fsmonitor=false", "-c", "core.quotePath=false"])
            .args(&self.options)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        git
    }

    // The output of git, or None if it says no.
    fn ask(&self, args: &[&str]) -> Result<Option<Vec<u8>>, Error> {
        let mut git = self.command();
        git.args(args);
        output(git)
    }
}

pub struct Repository {
    git: Git,
    pub top: PathBuf,
    /// The other parents of the commit that ends a merge.
    merged: Vec<OsString>,
}

impl Repository {
    /// The repository around the folder of `git`, or None where there is none.
    pub fn open(git: Git) -> Result<Option<Self>, Error> {
        let mut repository = Repository {
            top: git.folder.clone(),
            merged: Vec::new(),
            git,
        };
        let git = &repository.git;
        let args = ["rev-parse", "--show-toplevel", "--git-path", "MERGE_HEAD"];
        let Some(answer) = git.ask(&args)? else {
            // One without files can still push.
            let is_bare = git.ask(&["rev-parse", "--git-dir"])?.is_some();
            return Ok(is_bare.then_some(repository));
        };
        // A folder may have a line break in its name, the path of git may not.
        let answer = answer.strip_suffix(b"\n").unwrap_or(&answer);
        let cut = answer.iter().rposition(|b| *b == b'\n');
        let (top, merge) = answer.split_at(cut.ok_or("git named no folder")?);
        let merge = git.folder.join(OsStr::from_bytes(&merge[1..]));
        repository.top = PathBuf::from(OsStr::from_bytes(top));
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

    /// The lines that the index adds to the last commit, or to every parent of
    /// a merge.
    pub fn staged(&self, each: Each<'_>) -> Result<(), Error> {
        let cached = OsString::from("--cached");
        let mut added = Vec::new();
        self.diff(&[cached.clone()], &mut |file| {
            added.push(file);
            Ok(())
        })?;
        for parent in &self.merged {
            let mut new = Vec::new();
            self.diff(&[cached.clone(), parent.clone()], &mut |file| {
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

    /// The lines that the files that git knows add to the index.
    pub fn changed(&self, specs: &[OsString], each: Each<'_>) -> Result<(), Error> {
        self.diff(&[&["--".into()], specs].concat(), each)
    }

    /// The files git does not know, with those it ignores if `ignored`. One of
    /// more than `most` bytes is an error.
    pub fn untracked(
        &self,
        specs: &[OsString],
        ignored: bool,
        most: usize,
        each: Each<'_>,
    ) -> Result<(), Error> {
        let mut git = self.git.command();
        git.args(["ls-files", "-z", "--others", "--full-name"]);
        if !ignored {
            git.arg("--exclude-standard");
        }
        git.arg("--").args(specs);
        let names = output(git)?.ok_or("git ls-files failed")?;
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
    /// messages of these commits.
    pub fn outgoing(&self, push: &Push, each: Each<'_>) -> Result<(), Error> {
        let mut revisions: Vec<OsString> = Vec::new();
        let mut any_branch = push.any_branch;
        match &push.sources {
            Some(sources) => {
                for source in sources {
                    let mut git = self.git.command();
                    git.args(["rev-parse", "--verify", "--quiet", "--end-of-options"]);
                    git.arg(OsString::from_vec(
                        [source.as_bytes(), b"^{commit}"].concat(),
                    ));
                    match output(git)? {
                        Some(id) => revisions.push(OsString::from_vec(id.trim_ascii().to_vec())),
                        // The command may make it before it pushes.
                        None => any_branch = true,
                    }
                }
            }
            None => any_branch |= self.pushes_more_than_head()?,
        }
        if (push.sources.is_none() || any_branch)
            && self
                .git
                .ask(&["rev-parse", "--verify", "--quiet", "HEAD"])?
                .is_some()
        {
            revisions.push("HEAD".into());
        }
        if any_branch {
            revisions.push("--branches".into());
        }
        if push.tags {
            revisions.push("--tags".into());
        }
        if revisions.is_empty() {
            return Ok(());
        }
        let mut git = self.git.command();
        // `-c` shows for a merge what none of its parents has.
        git.args([
            "-c",
            "log.showRoot=true",
            "log",
            "-c",
            "--no-show-signature",
        ]);
        git.args(["--no-notes", "--no-decorate", "--format=%x00%n%B%x00"]);
        git.args(DIFF_OPTIONS).args(revisions);
        git.arg("--not").arg(self.known_to(push)?).arg("--");
        stream(git, each)
    }

    // The option for the commits that the remote has already, as far as this
    // repository knows. A remote it knows nothing of may still be sent only
    // what was not published before.
    fn known_to(&self, push: &Push) -> Result<OsString, Error> {
        let remote = match &push.remote {
            Some(remote) => remote.clone(),
            None => {
                let format = "--format=%(HEAD)%(push:remotename)";
                let args = ["for-each-ref", format, "refs/heads"];
                let answer = self.git.ask(&args)?.unwrap_or_default();
                let mut lines = answer.split(|b| *b == b'\n');
                let own = lines.find_map(|line| line.strip_prefix(b"*"));
                String::from_utf8_lossy(own.unwrap_or_default()).into_owned()
            }
        };
        let remote = if remote.is_empty() { "origin" } else { &remote };
        let is_name = |b: u8| b.is_ascii_alphanumeric() || b"._-/".contains(&b);
        if remote.bytes().all(is_name) && !remote.starts_with(['.', '/', '-']) {
            let refs = format!("refs/remotes/{remote}/");
            let found = self.git.ask(&["for-each-ref", "--count=1", &refs])?;
            if found.is_some_and(|found| !found.is_empty()) {
                return Ok(format!("--remotes={remote}").into());
            }
        }
        Ok("--remotes".into())
    }

    // Whether the settings make `git push` alone push another branch.
    fn pushes_more_than_head(&self) -> Result<bool, Error> {
        let names = r"^(push\.default|remote\..*\.(push|mirror))$";
        let answer = self.git.ask(&["config", "-z", "--get-regexp", names])?;
        let answer = answer.unwrap_or_default();
        let mut entries = answer.split(|b| *b == 0).filter(|entry| !entry.is_empty());
        let safe: [&[u8]; 5] = [
            b"push.default\nsimple",
            b"push.default\ncurrent",
            b"push.default\nupstream",
            b"push.default\ntracking",
            b"push.default\nnothing",
        ];
        Ok(entries.any(|entry| !safe.contains(&entry)))
    }

    fn diff(&self, args: &[OsString], each: Each<'_>) -> Result<(), Error> {
        let mut git = self.git.command();
        git.arg("diff").args(DIFF_OPTIONS).args(args);
        stream(git, each)
    }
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

fn output(mut git: Command) -> Result<Option<Vec<u8>>, Error> {
    let out = git.output().map_err(failed)?;
    match out.status.code() {
        Some(0) => Ok(Some(out.stdout)),
        Some(_) => Ok(None),
        None => Err("git was stopped".into()),
    }
}

fn failed(e: io::Error) -> Error {
    format!("git did not run: {e}")
}

fn stream(mut git: Command, each: Each<'_>) -> Result<(), Error> {
    let mut child = git.stdout(Stdio::piped()).spawn().map_err(failed)?;
    let out = child.stdout.take().expect("it is piped");
    let read = read_patch(BufReader::new(out), each);
    let status = child.wait().map_err(failed)?;
    read?;
    match status.success() {
        true => Ok(()),
        false => Err(format!("git ended with {status}")),
    }
}

// Reads what `git diff` and `git log` print with `DIFF_OPTIONS`. Every line of a
// hunk starts with a blank, `+`, `-` or `\`, so that no content can be taken for
// what stands around it.
fn read_patch(mut from: impl BufRead, each: Each<'_>) -> Result<(), Error> {
    enum In {
        Header,
        // The parents, and the number of the next line of the new file.
        Hunk(usize, usize),
        Message,
    }
    let mut place = In::Header;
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
            In::Message if bare == b"\0" => {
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
    done(&mut file)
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
}
