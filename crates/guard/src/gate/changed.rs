//! Looks for secrets in all that is new in the files of a repository. This runs
//! after each call that may change a file, so it is where the time counts.
//!
//! Git says each time which files are new or changed, and each of them is read.
//! Only for one that the memory does not know, git also makes the patch and the
//! rules search in it.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use super::content::{Asked, Error, Git, Repository};
use super::{Search, WHOLE, look_at, top_of};
use crate::files::share_out;
use crate::memory::Memory;
use crate::secrets::{Scanner, Secret};
use crate::sha256::{Hash, hash, hash_all};

/// How many threads read files or search in them.
const MOST_THREADS: usize = 8;
/// How many files git is asked about by name. A system has a limit for the
/// arguments of a program.
const MOST_NAMES: usize = 500;

/// Finds the secrets in all that is new in the files of the repository around
/// `folder`, or None where there is no repository. `named` are files that have
/// most likely changed, without links in their paths.
pub fn in_changes(
    folder: &Path,
    programs: &[u8],
    scanner: &Scanner,
    memory: &Memory,
    named: &[PathBuf],
) -> Result<Option<Vec<Secret>>, Error> {
    let git = Git::new(programs, folder, &[])?;
    if memory.is_empty() {
        return in_everything(git, folder, scanner, memory);
    }
    // All start before anything waits for one of them.
    let all = [OsString::from("--"), OsString::from(WHOLE)];
    let staged = git.list(&["--cached".into()])?;
    let changed = git.list(&all)?;
    let unknown = git.unknown(&all[1..], false)?;
    let settings = git.settings()?;
    let attributes = git.attributes()?;
    let named = Named::ask(&git, folder, named)?;
    let Some(repository) = Repository::open(git)? else {
        return Ok(None);
    };
    let search = Search::new(&repository, folder, scanner)?;
    let settings = settings.answer()?.ok_or("git config failed")?;
    let sources: Vec<&[u8]> = scanner.sources.iter().map(|text| text.as_bytes()).collect();
    let (staged, changed) = (lines(staged)?, lines(changed)?);
    let look = Look {
        attributes: Attributes::of(&[&staged[..], &changed].concat(), &repository, attributes)?,
        repository: &repository,
        search: &search,
        memory,
        context: hash_all(&[
            &memory.owner,
            &repository.git.identity()?,
            &hash_all(&sources),
            format!("{:?}", search.ignored).as_bytes(),
            &settings,
        ]),
        known_bytes: AtomicUsize::new(0),
    };
    let secrets = thread::scope(|scope| {
        let staged = scope.spawn(|| look.staged(&staged));
        let unknown = scope.spawn(|| look.unknown(unknown));
        let changed = look.changed(changed, named);
        let done = |thread: thread::ScopedJoinHandle<'_, _>| thread.join().expect("no panic");
        let (staged, unknown) = (done(staged), done(unknown));
        Ok::<_, Error>([staged?, changed?, unknown?].concat())
    })?;
    let known = look.known_bytes.into_inner();
    let is_little = staged.is_empty() && is_little(&search, known);
    let secrets = search.end(secrets)?;
    memory.end(is_little);
    Ok(Some(secrets))
}

/// Where little is new, git makes all of the patches in less time than it takes
/// to ask it twice.
const LITTLE_FILES: usize = 16;
const LITTLE_BYTES: usize = 32 * 1024;

fn is_little(search: &Search<'_>, known_bytes: usize) -> bool {
    let (files, bytes) = (&search.files, &search.bytes);
    files.load(Ordering::Relaxed) <= LITTLE_FILES
        && bytes.load(Ordering::Relaxed) + known_bytes <= LITTLE_BYTES
}

// The look without a memory.
fn in_everything(
    git: Git,
    folder: &Path,
    scanner: &Scanner,
    memory: &Memory,
) -> Result<Option<Vec<Secret>>, Error> {
    let all = [OsString::from(WHOLE)];
    let asked = super::Asked {
        staged: Some(git.staged()?),
        changed: Some(git.changed(&all)?),
        unknown: Some(git.unknown(&all, false)?),
        ..super::Asked::default()
    };
    let Some(repository) = Repository::open(git)? else {
        return Ok(None);
    };
    let search = Search::new(&repository, folder, scanner)?;
    let secrets = look_at(&repository, asked, &search)?;
    let is_little = is_little(&search, 0);
    let secrets = search.end(secrets)?;
    memory.end(is_little);
    Ok(Some(secrets))
}

struct Look<'a> {
    repository: &'a Repository,
    search: &'a Search<'a>,
    memory: &'a Memory,
    attributes: Attributes,
    /// All that the answer for a file depends on besides the file.
    context: Hash,
    /// How long the changed files are.
    known_bytes: AtomicUsize,
}

/// A line of the list of git, and whether its file held nothing.
type Line = (Vec<u8>, bool);

impl Look<'_> {
    // Both sides are objects, so the line says all of the content.
    fn staged(&self, listed: &[Vec<u8>]) -> Result<Vec<Secret>, Error> {
        let git = &self.repository.git;
        if !self.repository.merged.is_empty() {
            let mut secrets = Vec::new();
            self.repository.staged(git.staged()?, &mut |file| {
                self.search.count(&file)?;
                secrets.extend(self.search.look(&file)?.secrets);
                Ok(())
            })?;
            return Ok(secrets);
        }
        let key = |line: &[u8]| {
            hash_all(&[
                &self.context,
                b"staged",
                line,
                &self.attributes.of_line(line),
            ])
        };
        if listed.iter().all(|line| self.memory.knows(&key(line))) {
            return Ok(Vec::new());
        }
        // A file that moved is compared with the one that is gone, so git gets
        // no names here.
        let (secrets, listed) = self.patch(git.list_with_patch(&["--cached".into()])?)?;
        for (line, _) in listed.iter().filter(|(_, is_clean)| *is_clean) {
            self.memory.keep(key(line));
        }
        Ok(secrets)
    }

    fn changed(
        &self,
        mut listed: Vec<Vec<u8>>,
        named: Option<Named>,
    ) -> Result<Vec<Secret>, Error> {
        let git = &self.repository.git;
        let all = [OsString::from("--"), OsString::from(WHOLE)];
        // Two versions in conflict are not one content, and with the list git shows
        // no patch of them.
        if !listed.iter().all(|line| b"MTAD".contains(&letter(line))) {
            return Ok(self.patch(git.changed(&all[1..])?)?.0);
        }
        listed.retain(|line| letter(line) != b'D');
        if listed.is_empty() {
            return Ok(Vec::new());
        }
        let (mut secrets, looked) = match named {
            Some(Named { files, asked }) => {
                // Git says no to a file that is not in this repository.
                let (secrets, lines) = self.patch(asked).unwrap_or_default();
                let file = |(line, is_clean): Line| {
                    let name = path_of(&line)?;
                    let path = self.repository.top.join(OsStr::from_bytes(name));
                    let state = files.get(&path)?.clone();
                    Some((line, (state, is_clean)))
                };
                (secrets, lines.into_iter().filter_map(file).collect())
            }
            None => (Vec::new(), HashMap::new()),
        };

        // Git was not asked for the patch yet, or it has ended with the named
        // ones: a file that is the same after it was the same before it.
        let states = self.states(&listed);
        let sizes = states.values().map(|(state, _)| state.size);
        (self.search.files).fetch_add(listed.len(), Ordering::Relaxed);
        (self.known_bytes).fetch_add(sizes.sum(), Ordering::Relaxed);
        let is_new = |line: &&Vec<u8>| {
            let Some((state, key)) = states.get(*line) else {
                return true;
            };
            match looked.get(*line) {
                Some((before, is_clean)) if before == state => {
                    if *is_clean {
                        self.memory.keep(*key);
                    }
                    false
                }
                _ => !self.memory.knows(key),
            }
        };
        let new: Vec<&Vec<u8>> = listed.iter().filter(is_new).collect();
        if new.is_empty() {
            return Ok(secrets);
        }
        let names: Option<Vec<OsString>> = new
            .iter()
            .map(|line| Some([b":(top,literal)", path_of(line)?].concat()))
            .map(|name| name.map(OsString::from_vec))
            .collect();
        let args = match names.filter(|names| names.len() <= MOST_NAMES) {
            Some(names) => [&all[..1], &names].concat(),
            None => all.to_vec(),
        };
        let (found, patched) = self.patch(git.list_with_patch(&args)?)?;
        secrets.extend(found);
        // As git shows the files when it is asked once.
        secrets.sort_by(|a, b| a.path.cmp(&b.path));
        for (line, _) in patched.iter().filter(|(_, is_clean)| *is_clean) {
            if let Some((state, key)) = states.get(line) {
                if self.state(line).as_ref() == Some(state) {
                    self.memory.keep(*key);
                }
            }
        }
        Ok(secrets)
    }

    fn unknown(&self, names: Asked) -> Result<Vec<Secret>, Error> {
        let mut files = Vec::new();
        let most = self.search.scanner.most_new_bytes;
        self.repository.unknown(names, most, &mut |file| {
            self.search.count(&file)?;
            files.push(file);
            Ok(())
        })?;
        let looked = share_out(&files, MOST_THREADS, |file| {
            let key = hash_all(&[&self.context, b"new", file.path.as_bytes(), &file.text]);
            if self.memory.knows(&key) {
                return Ok(Vec::new());
            }
            let looked = self.search.look(file)?;
            if looked.secrets.is_empty() && looked.is_whole {
                self.memory.keep(key);
            }
            Ok(looked.secrets)
        });
        let looked: Vec<Vec<Secret>> = looked.into_iter().collect::<Result<_, Error>>()?;
        Ok(looked.concat())
    }

    // The state of the file of each line, and what the memory calls it. A file is
    // left out where the line and the content do not tell all.
    fn states(&self, listed: &[Vec<u8>]) -> HashMap<Vec<u8>, (State, Hash)> {
        let state = |line: &Vec<u8>| {
            // The program that it names can give another text each time.
            let is_plain = !self.attributes.filtered.contains(path_of(line)?);
            let state = is_plain.then(|| self.state(line))??;
            let attributes = self.attributes.of_line(line);
            let key = hash_all(&[&self.context, b"changed", line, &attributes, &state.text]);
            Some((line.clone(), (state, key)))
        };
        let states = share_out(listed, MOST_THREADS, state);
        states.into_iter().flatten().collect()
    }

    fn state(&self, line: &[u8]) -> Option<State> {
        let path = self.repository.top.join(OsStr::from_bytes(path_of(line)?));
        State::of(&path)
    }

    // Searches in every file of a patch, and tells for each line of the list
    // before it whether its file held nothing.
    fn patch(&self, asked: Asked) -> Result<(Vec<Secret>, Vec<Line>), Error> {
        let mut files = Vec::new();
        let listed = asked.patch(&mut |file| {
            self.search.count(&file)?;
            files.push(file);
            Ok(())
        })?;
        let looked = share_out(&files, MOST_THREADS, |file| self.search.look(file));
        let mut secrets = Vec::new();
        let mut held: HashSet<&str> = HashSet::new();
        for (file, looked) in files.iter().zip(looked) {
            let looked = looked?;
            if !looked.secrets.is_empty() || !looked.is_whole {
                held.insert(&file.path);
            }
            secrets.extend(looked.secrets);
        }
        let is_clean = |line: &[u8]| {
            path_of(line).is_some_and(|name| !held.contains(&*String::from_utf8_lossy(name)))
        };
        let listed = listed.into_iter().map(|line| {
            let is_clean = is_clean(&line);
            (line, is_clean)
        });
        Ok((secrets, listed.collect()))
    }
}

/// What `.gitattributes` and its like say of files. It can change what a patch
/// shows of the same content.
#[derive(Default)]
struct Attributes {
    /// By the path from the top of the repository.
    files: HashMap<Vec<u8>, Vec<u8>>,
    /// Those that a program changes when git reads them.
    filtered: HashSet<Vec<u8>>,
}

impl Attributes {
    fn of(listed: &[Vec<u8>], repository: &Repository, asked: Asked) -> Result<Self, Error> {
        let mut attributes = Attributes::default();
        if listed.is_empty() {
            return Ok(attributes);
        }
        let absolute = |name| repository.top.join(OsStr::from_bytes(name));
        let paths = listed.iter().flat_map(|line| paths_of(line).map(absolute));
        let paths: Vec<u8> = paths
            .flat_map(|path| [path.as_os_str().as_bytes(), b"\0"].concat())
            .collect();
        let answer = asked.answer_to(&paths)?.ok_or("git check-attr failed")?;
        // `PATH<NUL>NAME<NUL>VALUE<NUL>`
        let fields: Vec<&[u8]> = answer.split(|b| *b == 0).collect();
        for field in fields.chunks_exact(3) {
            let path = Path::new(OsStr::from_bytes(field[0]));
            let path = path.strip_prefix(&repository.top);
            let path = path.map_err(|_| "git check-attr named another file")?;
            let path = path.as_os_str().as_bytes().to_vec();
            if field[1] == b"filter" && field[2] != b"unset" {
                attributes.filtered.insert(path.clone());
            }
            let of_file = attributes.files.entry(path).or_default();
            of_file.extend([field[1], b"\0", field[2], b"\0"].concat());
        }
        Ok(attributes)
    }

    fn of_line(&self, line: &[u8]) -> Vec<u8> {
        let of_file = |path| hash(self.files.get(path).map_or(b"", |of_file| &of_file[..]));
        paths_of(line).flat_map(of_file).collect()
    }
}

/// The patch of files that an edit named, for which git need not wait until all
/// that changed is known.
struct Named {
    /// As they were before git read them.
    files: HashMap<PathBuf, State>,
    asked: Asked,
}

impl Named {
    fn ask(git: &Git, folder: &Path, files: &[PathBuf]) -> Result<Option<Self>, Error> {
        let folder = folder.canonicalize().map_err(|e| e.to_string());
        let folder = match files.is_empty() {
            true => return Ok(None),
            false => folder?,
        };
        let top = top_of(&folder);
        let inside = files.iter().take(MOST_NAMES);
        let inside = inside.filter(|file| top.is_some_and(|top| file.starts_with(top)));
        let states = inside.filter_map(|file| Some((file.clone(), State::of(file)?)));
        let files: HashMap<PathBuf, State> = states.collect();
        if files.is_empty() {
            return Ok(None);
        }
        let name = |file: &PathBuf| {
            OsString::from_vec([b":(literal)", file.as_os_str().as_bytes()].concat())
        };
        let mut args = vec![OsString::from("--")];
        args.extend(files.keys().map(name));
        let asked = git.list_with_patch(&args)?;
        Ok(Some(Named { files, asked }))
    }
}

/// A file at one moment. The time of its last change goes on with every write,
/// also with one that brings the old content back.
#[derive(Clone, PartialEq)]
struct State {
    data: [i64; 7],
    size: usize,
    text: Hash,
}

impl State {
    fn of(path: &Path) -> Option<State> {
        let data = path.symlink_metadata().ok()?;
        let text = match data.file_type() {
            kind if kind.is_symlink() => fs::read_link(path).ok()?.into_os_string().into_vec(),
            kind if kind.is_file() => fs::read(path).ok()?,
            // Another repository in this one.
            _ => return None,
        };
        Some(State {
            data: [
                data.dev() as i64,
                data.ino() as i64,
                data.mode().into(),
                data.mtime(),
                data.mtime_nsec(),
                data.ctime(),
                data.ctime_nsec(),
            ],
            size: text.len(),
            text: hash(&text),
        })
    }
}

#[cfg(test)]
mod tests;

fn lines(listed: Asked) -> Result<Vec<Vec<u8>>, Error> {
    let answer = listed.answer()?.ok_or("git diff failed")?;
    let lines = answer.split(|b| *b == b'\n').filter(|l| !l.is_empty());
    Ok(lines.map(<[u8]>::to_vec).collect())
}

// `:100644 100644 ID ID M<TAB>PATH`. A letter may have a number behind it, and
// then the line has two paths, of which the last one is the new.
fn letter(line: &[u8]) -> u8 {
    let mut fields = line.split(|b| *b == b' ');
    let last = fields.nth(4).and_then(|field| field.first());
    last.copied().unwrap_or_default()
}

fn paths_of(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|b| *b == b'\t').skip(1)
}

// The path of the new file. None if git wrote a name in quotes.
fn path_of(line: &[u8]) -> Option<&[u8]> {
    let is_plain = paths_of(line).all(|path| !path.starts_with(b"\""));
    paths_of(line).last().filter(|_| is_plain)
}
