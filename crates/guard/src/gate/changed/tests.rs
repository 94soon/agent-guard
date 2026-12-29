use std::cell::RefCell;
use std::fs::{File, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, UNIX_EPOCH};

use super::*;
use crate::gate::tests::Repo;
use crate::repository::tests::PATH;

/// The checks after the calls of one session.
struct Session {
    repo: Repo,
    scanner: Scanner,
    folder: PathBuf,
    kept: RefCell<Vec<u8>>,
}

impl Session {
    // `r/much` has so much in it that the checks remember what they saw.
    fn new() -> Self {
        let repo = Repo::new();
        repo.write("r/much", &"a\n".repeat(LITTLE_BYTES));
        let session = Session {
            folder: repo.folder.path().join("r"),
            repo,
            scanner: Scanner::default(),
            kept: RefCell::default(),
        };
        assert_eq!(session.look(), [""; 0]);
        assert_eq!(session.look(), [""; 0]);
        session
    }

    fn look(&self) -> Vec<String> {
        self.look_with(PATH, &[])
    }

    // One check with what the one before it kept. It has to find what a check
    // without a memory finds.
    fn look_with(&self, programs: &[u8], named: &[PathBuf]) -> Vec<String> {
        let look = |memory: &Memory, programs: &[u8]| {
            let found = in_changes(&self.folder, programs, &self.scanner, memory, named);
            let found = found.unwrap().unwrap().into_iter();
            found.map(|found| found.to_string()).collect::<Vec<_>>()
        };
        let whole = look(&Memory::default(), PATH);
        let program = std::env::current_exe().unwrap();
        let memory = Memory::new(b"key", &program, &self.kept.borrow()).unwrap();
        let found = look(&memory, programs);
        assert_eq!(found, whole);
        if let Some(kept) = memory.to_keep() {
            self.kept.replace(kept);
        }
        found
    }

    // Whether git need not show any of the changes again, but for the new files.
    fn knows_all(&self) -> bool {
        let marks = self.repo.folder.path().join("asked");
        _ = fs::remove_file(&marks);
        let tools = self.tools("--unified=0", &format!("echo x > {}", marks.display()));
        self.look_with(&tools, &[]);
        !marks.exists()
    }

    // The `PATH` to a git that also runs `act` where one of its arguments begins
    // with `part`. `real` in it is what git was asked for.
    fn tools(&self, part: &str, act: &str) -> Vec<u8> {
        let git = crate::repository::program(PATH, "git").unwrap();
        let act = match act.contains("real") {
            true => act.to_owned(),
            false => format!("real \"$@\"; {act}"),
        };
        let script = format!(
            "#!/bin/sh\nreal() {{ {} \"$@\"; }}\n\
             case \" $* \" in *\" {part}\"*) {act} ;; *) real \"$@\" ;; esac\n",
            git.display()
        );
        let tools = self.repo.folder.path().join("tools");
        // A file that is written again is another program.
        if fs::read_to_string(tools.join("git")).ok().as_ref() != Some(&script) {
            self.repo.folder.write_program("tools/git", &script);
        }
        tools.into_os_string().into_vec()
    }

    fn write(&self, name: &str, text: &str) {
        self.repo.write(&format!("r/{name}"), text);
    }

    fn git(&self, args: &str) {
        self.repo.git("r", args);
    }
}

#[test]
fn a_secret_is_found_in_every_kind_of_change_and_each_time() {
    let session = Session::new();
    session.write("clean", "a\n");
    assert_eq!(session.look(), [""; 0]);
    for (acts, found) in [
        (&["write clean"][..], "clean:jwt:2"),
        (&["write new"], "new:jwt:2"),
        (&["write sub/a", "add sub/a", "reset sub/a"], "sub/a:jwt:2"),
        // Only the index still has it.
        (&["write clean", "add clean", "clear clean"], "clean:jwt:2"),
        (
            &["mv clean moved", "write moved", "add moved"],
            "moved:jwt:2",
        ),
        (&["mv clean moved", "write moved"], "moved:jwt:2"),
        (&["add -N new", "write new"], "new:jwt:2"),
    ] {
        for act in acts {
            match act.split_once(' ').unwrap() {
                ("write", name) => session.write(name, "a\nSECRET\n"),
                ("clear", name) => session.write(name, "a\n"),
                _ if act.starts_with("add -N") => {
                    session.write("new", "a\n");
                    session.git(act);
                }
                _ => session.git(act),
            }
        }
        for _ in 0..3 {
            assert_eq!(session.look(), [found], "{acts:?}");
        }
        session.git("reset -q --hard");
        session.git("clean -qfd");
        session.write("much", &"a\n".repeat(LITTLE_BYTES));
        assert_eq!(session.look(), [""; 0]);
        assert_eq!(session.look(), [""; 0]);
    }
}

#[test]
fn what_held_nothing_is_not_asked_for_again() {
    let session = Session::new();
    session.git("add much");
    session.write("clean", "b\n");
    assert!(!session.knows_all());
    assert!(session.knows_all());
    // The same content at another time.
    session.write("clean", "b\n");
    assert!(session.knows_all());
    session.write("clean", "c\n");
    assert!(!session.knows_all());
    session.git("add clean");
    assert!(!session.knows_all());
    assert!(session.knows_all());
    // A file with a secret is asked for each time.
    session.write("clean", "SECRET\n");
    assert!(!session.knows_all());
    assert!(!session.knows_all());
}

#[test]
fn little_new_text_needs_no_memory() {
    let session = Session::new();
    assert!(!session.kept.borrow().is_empty());
    session.write("much", "a\n");
    assert_eq!(session.look(), [""; 0]);
    assert!(session.kept.borrow().is_empty());
    for at in 0..=LITTLE_FILES {
        session.write(&format!("new{at}"), "a\n");
    }
    assert_eq!(session.look(), [""; 0]);
    assert!(!session.kept.borrow().is_empty());
    assert_eq!(session.look(), [""; 0]);
    assert!(!session.kept.borrow().is_empty());
}

#[test]
fn a_file_of_the_same_size_and_time_is_read_again() {
    let session = Session::new();
    let secret = session.repo.secret.len();
    for name in ["clean", "new"] {
        let file = session.folder.join(name);
        session.write(name, &format!("a\n{}\n", "x".repeat(secret)));
        assert_eq!(session.look(), [""; 0]);
        let time = file.metadata().unwrap().modified().unwrap();
        session.write(name, "a\nSECRET\n");
        let changed = File::options().append(true).open(&file).unwrap();
        changed.set_modified(time).unwrap();
        assert_eq!(session.look(), [format!("{name}:jwt:2")]);
        session.write(name, "a\n");
        assert_eq!(session.look(), [""; 0]);
    }
}

#[test]
fn a_secret_that_git_brings_back_is_found() {
    let session = Session::new();
    // `much` is a new file, which git leaves alone.
    session.git("checkout -q -b other");
    session.write("clean", "a\nSECRET\n");
    session.git("commit -qm other clean");
    session.git("checkout -q main");
    assert_eq!(session.look(), [""; 0]);
    session.git("checkout -q other -- clean");
    assert_eq!(session.look(), ["clean:jwt:2"]);
    session.git("stash -q");
    assert_eq!(session.look(), [""; 0]);
    session.git("stash pop -q");
    assert_eq!(session.look(), ["clean:jwt:2"]);
    session.git("reset -q --hard");
    assert_eq!(session.look(), [""; 0]);
    session.git("merge -q --no-ff --no-commit other");
    // Both parents together have all of it.
    assert_eq!(session.look(), [""; 0]);
    session.write("sub/a", "SECRET\n");
    session.git("add sub/a");
    assert_eq!(session.look(), ["sub/a:jwt:1"]);
    session.git("merge --abort");
    assert_eq!(session.look(), [""; 0]);
    // A commit away, what was committed is a change again.
    session.git("checkout -q other");
    assert_eq!(session.look(), [""; 0]);
    session.git("reset -q --soft main");
    assert_eq!(session.look(), ["clean:jwt:2"]);
}

#[test]
fn a_file_that_looks_as_it_was_staged_does_not_stand_for_what_is_staged() {
    let mut session = Session::new();
    session.git("worktree add -q ../tree");
    for name in ["r", "tree"] {
        session.folder = session.repo.folder.path().join(name);
        let file = session.folder.join("sub/a");
        let old = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let put = |text: &str| {
            session.repo.write(&format!("{name}/sub/a"), text);
            let file = File::options().write(true).open(&file).unwrap();
            file.set_modified(old).unwrap();
        };
        session
            .repo
            .write(&format!("{name}/much"), &"a\n".repeat(LITTLE_BYTES));
        assert_eq!(session.look(), [""; 0]);
        assert_eq!(session.look(), [""; 0]);
        put("SECRET\n");
        session.repo.git(name, "add sub/a");
        put(&("w".repeat(session.repo.secret.len()) + "\n"));
        // Without a memory git still shows the wrong text here.
        let program = std::env::current_exe().unwrap();
        let memory = Memory::new(b"key", &program, &session.kept.borrow()).unwrap();
        let found = in_changes(&session.folder, PATH, &session.scanner, &memory, &[]);
        assert_eq!(found.unwrap().unwrap().len(), 1, "{name}");
        if let Some(kept) = memory.to_keep() {
            session.kept.replace(kept);
        }
        session.repo.write(&format!("{name}/sub/a"), "other\n");
        assert_eq!(session.look(), ["sub/a:jwt:1"]);
    }
}

#[test]
fn a_file_counts_with_its_name_and_with_what_it_is_compared_to() {
    let session = Session::new();
    // The same new file under another name.
    session.write(".gitleaksignore", "one:jwt:1\n");
    session.write("one", "SECRET\n");
    assert_eq!(session.look(), [""; 0]);
    session.write("two", "SECRET\n");
    assert_eq!(session.look(), ["two:jwt:1"]);
    session.write("two", "a\n");
    // Another text in the index, below the same file.
    session.write("clean", "a\n");
    session.git("add clean");
    assert_eq!(session.look(), [""; 0]);
    session.write("clean", "SECRET\n");
    session.git("add clean");
    session.write("clean", "a\n");
    assert_eq!(session.look(), ["clean:jwt:1"]);
    // The same file above another text in the index.
    session.write("clean", "SECRET\n");
    session.git("add clean");
    session.git("commit -qm secret");
    session.write("clean", "SECRET\nb\n");
    assert_eq!(session.look(), [""; 0]);
    session.git("reset -q HEAD~1 -- clean");
    assert_eq!(session.look(), ["clean:jwt:1"]);
}

#[test]
fn a_file_in_conflict_is_looked_at_each_time() {
    let session = Session::new();
    session.git("checkout -q -b other");
    session.write("clean", "b\n");
    session.git("commit -qm other clean");
    session.git("checkout -q main");
    session.write("clean", "c\n");
    session.git("stash -q");
    session.git("merge -q other");
    let mut pop = std::process::Command::new("/usr/bin/git");
    let pop = pop
        .args(["stash", "pop", "-q"])
        .current_dir(&session.folder);
    assert!(!pop.output().unwrap().status.success());
    assert_eq!(session.look(), [""; 0]);
    session.write("clean", "SECRET\n");
    assert_eq!(session.look(), ["clean:jwt:1"]);
    session.write("clean", "b\n");
    assert_eq!(session.look(), [""; 0]);
    session.write("sub/a", "SECRET\n");
    assert_eq!(session.look(), ["sub/a:jwt:1"]);
}

#[test]
fn a_worktree_and_a_submodule_have_files_of_their_own() {
    let mut session = Session::new();
    session.git("worktree add -q ../tree");
    let up = session.repo.folder.path().join("up");
    let sub = "-c protocol.file.allow=always submodule --quiet add -b main";
    session.git(&format!("{sub} {} module", up.display()));
    assert_eq!(session.look(), [""; 0]);
    for name in ["tree", "r/module"] {
        // The memory is that of the other folder.
        session.folder = session.repo.folder.path().join(name);
        let much = "a\n".repeat(LITTLE_BYTES);
        session.repo.write(&format!("{name}/much"), &much);
        assert_eq!(session.look(), [""; 0]);
        for file in ["clean", "new"] {
            session.repo.write(&format!("{name}/{file}"), "a\nSECRET\n");
            assert_eq!(session.look(), [format!("{file}:jwt:2")]);
            session.repo.write(&format!("{name}/{file}"), "a\n");
            assert_eq!(session.look(), [""; 0]);
        }
    }
}

#[test]
fn a_change_of_what_the_answer_depends_on_is_a_new_look() {
    let mut session = Session::new();
    session.write("clean", "a\nSECRET\n");
    session.write("new", "a\nSECRET\n");
    session.write(".gitleaksignore", "clean:jwt:2\nnew:jwt:2\n");
    assert_eq!(session.look(), [""; 0]);
    assert_eq!(session.look(), [""; 0]);
    session.write(".gitleaksignore", "new:jwt:2\n");
    assert_eq!(session.look(), ["clean:jwt:2"]);
    session.write(".gitleaksignore", "clean:jwt:2\n");
    assert_eq!(session.look(), ["new:jwt:2"]);
    session.write("new", "a\n");
    session.write("clean", "b\n");
    session.git("add clean");
    session.write("clean", "b\nc\n");
    assert!(!session.knows_all());
    assert!(session.knows_all());

    session.git("config a.b c");
    assert!(!session.knows_all());
    assert!(session.knows_all());
    // Git need not show another patch then, but it could.
    session.write(".git/info/attributes", "clean diff=python\n");
    assert!(!session.knows_all());
    assert!(session.knows_all());
    assert_eq!(session.look(), [""; 0]);
    let rules = "version = 1\nrules = [{ id = 'own', regex = 'b' }]";
    (session.scanner)
        .add_rules("own".to_owned(), rules)
        .unwrap();
    assert_eq!(session.look(), ["clean:own:1"]);
}

#[test]
fn a_file_that_a_program_changes_for_git_is_looked_at_each_time() {
    let session = Session::new();
    session.repo.write("filtered", "a\n");
    session.git("config filter.own.clean ../clean");
    let clean = session.repo.folder.path().join("clean");
    session
        .repo
        .write("clean", "#!/bin/sh\ncat > /dev/null; cat ../filtered\n");
    fs::set_permissions(clean, Permissions::from_mode(0o700)).unwrap();
    session.write(".gitattributes", "clean filter=own\n");
    session.write("clean", "changed\n");
    assert_eq!(session.look(), [""; 0]);
    assert_eq!(session.look(), [""; 0]);
    session.repo.write("filtered", "SECRET\n");
    assert_eq!(session.look(), ["clean:jwt:1"]);
}

#[test]
fn a_memory_of_another_program_or_user_and_a_damaged_one_know_nothing() {
    let session = Session::new();
    session.write("clean", "b\n");
    assert_eq!(session.look(), [""; 0]);
    let kept = session.kept.borrow().clone();
    let program = std::env::current_exe().unwrap();
    let asked = session.repo.folder.path().join("asked");
    let tools = session.tools("--unified=0", &format!("echo x > {}", asked.display()));
    let knows = |key: &[u8], program: &Path, kept: &[u8]| {
        _ = fs::remove_file(&asked);
        let memory = Memory::new(key, program, kept).unwrap();
        let folder = &session.folder;
        let found = in_changes(folder, &tools, &session.scanner, &memory, &[]);
        assert_eq!(found, Ok(Some(Vec::new())));
        !asked.exists()
    };
    // The stand-in for git is another program, too.
    assert!(!knows(b"key", &program, &kept));
    let memory = Memory::new(b"key", &program, &kept).unwrap();
    in_changes(&session.folder, &tools, &session.scanner, &memory, &[]).unwrap();
    let kept = memory.to_keep().unwrap();
    assert!(knows(b"key", &program, &kept));
    assert!(!knows(b"other", &program, &kept));
    assert!(!knows(b"key", &asked.with_file_name("tools/git"), &kept));
    let damaged: Vec<u8> = kept.iter().map(|b| b ^ 1).collect();
    assert!(!knows(b"key", &program, &damaged));
    assert!(!knows(b"key", &program, &kept[1..]));
    assert!(!knows(b"key", &program, &kept[..32]));
}

#[test]
fn a_file_that_changes_during_a_look_is_not_remembered() {
    let session = Session::new();
    let clean = session.folder.join("clean");
    let file = clean.display();
    session.repo.write("secret", "SECRET\n");
    let secret = session.repo.folder.path().join("secret");
    let change = |to: &str| format!("cat {to} > {file}; real \"$@\"");
    session.repo.write("text", "b\n");
    let text = session.repo.folder.path().join("text");

    // The look reads the secret, and git another text.
    session.write("clean", "SECRET\n");
    let tools = session.tools(":(top,literal)", &change(&text.display().to_string()));
    let program = std::env::current_exe().unwrap();
    let look = |named: &[PathBuf], tools: &[u8], kept: &[u8]| {
        let memory = Memory::new(b"key", &program, kept).unwrap();
        let found = in_changes(&session.folder, tools, &session.scanner, &memory, named);
        (found.unwrap().unwrap().len(), memory.to_keep())
    };
    let (found, kept) = look(&[], &tools, &[1; 32]);
    assert_eq!(found, 0);
    session.write("clean", "SECRET\n");
    // It may not run again and take the secret away.
    fs::write(&text, fs::read(&secret).unwrap()).unwrap();
    assert_eq!(look(&[], &tools, &kept.unwrap()).0, 1);

    // The file that an edit named gets the secret after git read it.
    session.write("clean", "b\n");
    let act = format!("real \"$@\"; cat {} > {file}", secret.display());
    let tools = session.tools(":(literal)", &act);
    assert_eq!(look(&[clean.clone()], &tools, &[1; 32]).0, 1);
}

#[test]
fn an_edit_is_seen_at_once_and_names_change_no_answer() {
    let session = Session::new();
    session.git("add much");
    let asked = session.repo.folder.path().join("asked");
    let mark = format!("echo x > {}", asked.display());
    let clean = session.folder.join("clean");
    let look = |tools: &[u8], named: &[PathBuf]| {
        _ = fs::remove_file(&asked);
        session.look_with(tools, named);
        asked.exists()
    };
    session.write("clean", "b\n");
    assert!(look(&session.tools(":(top,literal)", &mark), &[]));
    session.write("clean", "c\n");
    let tools = session.tools(":(top,literal)", &mark);
    assert!(!look(&tools, &[clean.clone()]));
    session.write("clean", "d\n");
    assert_eq!(session.look_with(PATH, &[clean.clone()]), [""; 0]);
    let outside = session.repo.folder.path().join("home/x");
    let named = [
        clean,
        outside,
        session.folder.join("none"),
        session.folder.join("much"),
    ];
    session.write("sub/a", "SECRET\n");
    assert_eq!(session.look_with(PATH, &named), ["sub/a:jwt:1"]);
    session.write("clean", "SECRET\n");
    let both = ["clean:jwt:1", "sub/a:jwt:1"];
    assert_eq!(session.look_with(PATH, &named[1..]), both);
}

#[test]
fn a_git_that_fails_for_a_moment_hides_no_secret() {
    let session = Session::new();
    session.write("clean", "SECRET\n");
    let marks = session.repo.folder.path().join("marks");
    let marks = marks.display();
    // The first two answers are errors, as if there were no repository.
    let act = format!(
        "[ -e {marks}.2 ] && real \"$@\" && exit; \
         [ -e {marks}.1 ] && : > {marks}.2; : > {marks}.1; exit 128"
    );
    let tools = session.tools("rev-parse", &act);
    assert_eq!(session.look_with(&tools, &[]), ["clean:jwt:1"]);
    let look = |folder: &Path, tools: &[u8]| {
        in_changes(folder, tools, &session.scanner, &Memory::default(), &[])
    };
    assert_eq!(look(Path::new("/"), PATH), Ok(None));
    // One that never finds the repository is no clean answer.
    let tools = session.tools("rev-parse", "[ real ] && exit 128");
    let why = look(&session.folder.join("sub"), &tools).unwrap_err();
    assert!(why.contains("git finds no repository in"), "{why}");
    // Without its top, the names of the new files lead nowhere.
    session.write("sub/new", "SECRET\n");
    let tools = session.tools("rev-parse --show-toplevel", "[ real ] && exit 128");
    let why = look(&session.folder.join("sub"), &tools).unwrap_err();
    assert!(why.contains("does not tell where"), "{why}");
    assert_eq!(look(Path::new("/"), &tools), Ok(None));
}

#[test]
fn a_name_that_git_quotes_is_looked_at_each_time() {
    let session = Session::new();
    for name in ["a\tb", "a\nb", "\"q\"", "a\\b", "한글", " x "] {
        session.write(name, "a\n");
        session.git("add -A");
        session.git("commit -qm more");
        session.write("much", &"b\n".repeat(LITTLE_BYTES));
        session.write(name, "b\n");
        assert_eq!(session.look(), [""; 0]);
        session.write(name, "a\nSECRET\n");
        assert_eq!(session.look().len(), 1, "{name:?}");
        assert_eq!(session.look().len(), 1, "{name:?}");
        session.git("add -A");
        assert_eq!(session.look().len(), 1, "{name:?}");
        session.git("reset -q --hard");
        session.write("much", &"c\n".repeat(LITTLE_BYTES));
    }
}

#[test]
fn what_is_kept_tells_nothing() {
    let session = Session::new();
    session.write("clean", "b\n");
    session.look();
    let kept = session.kept.borrow();
    // The mark, the new file and the changed one.
    assert_eq!(kept.len(), 3 * 32);
    let kept = String::from_utf8_lossy(&kept).into_owned();
    assert!(!kept.contains("clean") && !kept.contains("much"));
    // Another key gives other hashes of the same files.
    let name = |key: &[u8]| Memory::name(key, &session.folder);
    assert_ne!(name(b"one"), name(b"two"));
    assert!(name(b"one").bytes().all(|b| b.is_ascii_hexdigit()));
}
