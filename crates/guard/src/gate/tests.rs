use std::fs;
use std::process::{Command, Stdio};

use secret_filter_fake::{fake, seed};

use super::*;
use crate::lists::Lists;
use crate::memory::Memory;
use crate::repository::tests::PATH;
use crate::tests::Folder;

/// A repository in the folder `r`, with a remote `up` in a folder of its own.
pub struct Repo {
    pub folder: Folder,
    pub secret: String,
}

impl Repo {
    pub fn new() -> Self {
        let folder = Folder::new("gate");
        for name in ["r/sub/a", "r/clean", "home/x"] {
            folder.write(name);
        }
        let repo = Repo {
            folder,
            secret: fake("jwt", seed()).value().to_owned(),
        };
        repo.git(".", "init -q --bare up");
        repo.git("r", "init -q -b main .");
        repo.git("r", "add .");
        repo.git("r", "commit -qm one");
        repo.git("r", "remote add origin ../up");
        repo.git("r", "push -qu origin main");
        repo
    }

    pub fn git(&self, folder: &str, args: &str) {
        let mut git = Command::new(crate::repository::program(PATH, "git").unwrap());
        git.current_dir(self.folder.path().join(folder))
            .args(args.split(' '))
            .env("HOME", self.folder.path().join("home"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdout(Stdio::null());
        for role in ["AUTHOR", "COMMITTER"] {
            git.env(format!("GIT_{role}_NAME"), "test");
            git.env(format!("GIT_{role}_EMAIL"), "test@example.invalid");
        }
        assert!(git.status().unwrap().success(), "git {args}");
    }

    // Puts `text` into a file, with the secret for `SECRET`.
    pub fn write(&self, name: &str, text: &str) {
        let text = text.replace("SECRET", &self.secret);
        fs::write(self.folder.path().join(name), text).unwrap();
    }

    // Commits what is staged with exactly this message.
    fn commit(&self, message: &str) {
        self.write("message", message);
        let args = "commit -q --allow-empty --allow-empty-message --cleanup=verbatim -F ../message";
        self.git("r", args);
    }

    fn check(&self, command: &str) -> Result<(), Stop> {
        self.check_with(&Scanner::default(), command)
    }

    fn check_with(&self, scanner: &Scanner, command: &str) -> Result<(), Stop> {
        self.judge(scanner, PATH, command)
    }

    // With the programs of the folder `path`.
    fn check_in(&self, path: &[u8], command: &str) -> Result<(), Stop> {
        self.judge(&Scanner::default(), path, command)
    }

    fn judge(&self, scanner: &Scanner, path: &[u8], command: &str) -> Result<(), Stop> {
        let home = self.folder.path().join("home");
        let cwd = self.folder.path().join("r");
        let world = World {
            home: home.as_os_str().as_bytes(),
            cwd: cwd.as_os_str().as_bytes(),
            path,
            variable: &|_| None,
        };
        let lists = Lists::default();
        let reading = Reading::new(command.as_bytes(), &world, &lists);
        check(&reading, scanner)
    }

    fn stops_at(&self, command: &str, path: &str, line: usize) {
        match self.check(command) {
            Err(Stop::Secret(found)) => {
                assert_eq!((&*found.path, found.line), (path, line), "{command}");
            }
            other => panic!("{command}: {other:?}"),
        }
    }

    fn passes(&self, command: &str) {
        assert_eq!(self.check(command), Ok(()), "{command}");
    }
}

// Every look at the changes is also made with a memory, which may change no answer.
fn in_changes(
    folder: &Path,
    programs: &[u8],
    scanner: &Scanner,
) -> Result<Option<Vec<Secret>>, Error> {
    let look = |memory: &Memory| changed::in_changes(folder, programs, scanner, memory, &[]);
    let program = std::env::current_exe().unwrap();
    let found = look(&Memory::default());
    let knows_another = Memory::new(b"key", &program, &[1; 32]).unwrap();
    assert_eq!(look(&knows_another), found);
    found
}

#[test]
fn a_commit_is_judged_by_what_is_staged() {
    let repo = Repo::new();
    repo.passes("git commit -m x");
    repo.write("r/sub/a", "one\ntwo\ntoken = SECRET\n");
    // The change is not staged.
    repo.passes("git commit -m x");
    repo.git("r", "add sub/a");
    let top = repo.folder.path().join("r");
    let top = top.display();
    for command in [
        "git commit -m x",
        "cd sub && git commit -m x",
        "git -C sub commit",
        &format!("cd / && git -C {top} commit -m x"),
        &format!("cd / && git -C {top} -C sub -c a.b=c commit -m x"),
        &format!("cd / && git -c a.b=c -C {top} commit -m x"),
        &format!("cd / && git -C {top} commit --fixup HEAD"),
        &format!("cd {top}/sub; git commit -m x"),
        "git -C ../r commit -m x",
        "git -C sub/.. commit -m x",
        "cd ../home; git -C ../r add clean && git -C ../r commit -m x",
        "cd \"$(git rev-parse --show-toplevel)\" && git commit -m x",
        "cd sub && cd \"$(git rev-parse --show-toplevel)\" && git commit -m x",
        "T=$(git rev-parse --show-toplevel); cd $T && git commit -m x",
        "env A=1 git commit",
        "sh -c 'git commit -m x'",
        "f() { cat; }; sudo git commit -m x",
        "f() { cat; }; f; sh -c 'git commit -m x'",
        "/usr/bin/git commit -m x",
        "$GIT commit -m x",
        "git $VERB",
        "git commit -m \"$(cat <<'EOF'\nsay it\nEOF\n)\"",
        "git add clean && git commit -m x && git push",
        "true; git --no-pager commit --amend --no-edit",
    ] {
        repo.stops_at(command, "sub/a", 3);
    }
    for command in [
        "git status",
        "git add sub/a",
        "git push",
        "echo 'git commit -m x'",
        "git log --grep commit",
        "git stash push",
        "ssh host 'git commit -m x'",
        "git -C /nonexistent commit -m x",
        "cd ../home && git add -A && git commit -m x && git push origin HEAD > out",
        "cd ../home && git status > out && git add -A && git commit -m x",
    ] {
        repo.passes(command);
    }
}

#[test]
fn a_commit_is_judged_by_what_the_command_stages() {
    let repo = Repo::new();
    repo.write("r/.gitignore", "ignored\n");
    repo.git("r", "add .gitignore");
    repo.write("r/clean", "SECRET\n");
    repo.write("r/new", "\nSECRET\n");
    repo.write("r/ignored", "SECRET\n");
    for (command, path, line) in [
        ("git commit -am x", "clean", 1),
        ("git commit -m x clean", "clean", 1),
        ("git commit -m x -- \"$FILE\"", "clean", 1),
        ("git add clean && git commit -m x", "clean", 1),
        ("git add -u; git commit -m x", "clean", 1),
        ("git add new; git commit -m x", "new", 2),
        ("git add ne*; git commit -m x", "new", 2),
        ("cd sub && git add ../new && git commit -m x", "new", 2),
        ("git add -f ignored; git commit -m x", "ignored", 1),
        ("ls | xargs git add; git commit -m x", "clean", 1),
        ("cd sub && git add -A && git commit -m x", "clean", 1),
        ("git add --interactive; git commit -m x", "clean", 1),
        ("git add -i; git commit -m x", "clean", 1),
        ("git add -p; git commit -m x", "clean", 1),
        ("git add -e && git commit -m x", "clean", 1),
        ("eval 'git add -A && git commit -m x'", "clean", 1),
        ("eval git add -u \\; git commit -m x", "clean", 1),
        ("eval git add -A \\&\\& git commit -m x", "clean", 1),
        ("eval 'git add -A;' git commit -m x", "clean", 1),
    ] {
        repo.stops_at(command, path, line);
    }
    for command in [
        "git add sub && git commit -m x",
        "git add ignored; git commit -m x",
        "cd sub && git add . && git commit -m x",
        "git add clean",
    ] {
        repo.passes(command);
    }
}

#[test]
fn a_check_does_not_write_the_index_of_the_user() {
    let repo = Repo::new();
    let top = repo.folder.path().join("r");
    // A file of another time and the same content.
    let old = std::time::SystemTime::now() - Duration::from_secs(1000);
    let file = fs::File::options().append(true).open(top.join("clean"));
    file.unwrap().set_modified(old).unwrap();
    let index = || fs::read(top.join(".git/index")).unwrap();
    let before = index();
    repo.passes("git add -A && git commit -m x");
    repo.passes("git commit -am x");
    assert_eq!(
        in_changes(&top, PATH, &Scanner::default()),
        Ok(Some(vec![]))
    );
    assert!(index() == before);
}

#[test]
fn a_push_is_judged_by_every_commit_the_remote_does_not_have() {
    let repo = Repo::new();
    repo.passes("git push");
    repo.write("r/clean", "a\nSECRET\n");
    repo.git("r", "commit -qam two");
    repo.write("r/clean", "a\n");
    repo.git("r", "commit -qam three");
    repo.git("r", "branch other");
    repo.git("r", "reset -q --hard origin/main");
    // The secret is in a commit of the other branch, and in no file.
    for command in [
        "git push origin other",
        "git push origin other:main",
        "git push --all",
        "git push origin \"$BRANCH\"",
        "git checkout other && git push",
        "git switch other; git push -u origin HEAD",
        "git push https://example.invalid/x other",
        "git switch -q -c new other && git push",
        "git merge -q other && git push",
        "git rebase --onto main other && git push",
        "git branch -f main other; git push origin main",
        "git checkout \"$BRANCH\" && git push",
        "git pull . other && git push",
    ] {
        repo.stops_at(command, "clean", 2);
    }
    for command in [
        "git push",
        "git push origin main",
        "git push origin --delete other",
        "git push origin :other",
        "git push --tags",
        // What these add comes from the remote, or is in the branch already.
        "git fetch origin && git push",
        "git pull --rebase origin main && git push",
        "git checkout -b new && git push -u origin new",
        "git switch -c new origin/main && git push",
        "git merge main; git checkout -- clean; git push",
    ] {
        repo.passes(command);
    }
    // A name that is not there may be made before the push.
    repo.stops_at("make release; git push origin later", "clean", 2);
    // So the settings can make a push alone send every branch.
    for setting in ["push.default matching", "remote.origin.push refs/heads/*"] {
        let (name, value) = setting.split_once(' ').unwrap();
        repo.git("r", &format!("config {name} {value}"));
        repo.stops_at("git push", "clean", 2);
        repo.git("r", &format!("config --unset {name}"));
    }
    repo.git("r", "config push.default current");
    repo.passes("git push");
    // Another remote does not have what this one has.
    repo.git(".", "init -q --bare fork");
    repo.git("r", "remote add fork ../fork");
    repo.git("r", "push -q fork main");
    repo.git("r", "push -q origin other");
    repo.passes("git push origin other");
    repo.stops_at("git push fork other", "clean", 2);
    repo.git("r", "config branch.other.pushRemote fork");
    repo.git("r", "checkout -q other");
    repo.stops_at("git push", "clean", 2);
    repo.git("r", "checkout -q main");
    // A message is sent too.
    repo.git("r", &format!("commit -q --allow-empty -m {}", repo.secret));
    repo.stops_at("git push", "", 1);
    // The last one and the next one of those that are read together.
    for later in 1..=100 {
        repo.git("r", &format!("commit -q --allow-empty -m {later}"));
        if [49, 50, 99, 100].contains(&later) {
            repo.stops_at("git push", "", 1);
        }
    }
}

#[test]
fn every_message_of_a_push_is_read_to_its_end() {
    for ends in [["\n", "\n"], ["", ""], ["", "\n"], ["\n", ""]] {
        let repo = Repo::new();
        repo.commit(&format!("two\n\nSECRET{}", ends[0]));
        for later in 0..6 {
            repo.stops_at("git push", "", 3);
            repo.write("r/clean", &format!("{later}\n"));
            repo.git("r", "add clean");
            repo.commit(&format!("later{}", ends[later % 2]));
        }
        // The lines that a commit takes away are no part of its message.
        let repo = Repo::new();
        repo.write("r/clean", "SECRET\n");
        repo.git("r", "commit -qam two");
        repo.git("r", "push -q");
        repo.write("r/clean", "a\n");
        repo.git("r", "add clean");
        repo.commit(&format!("three{}", ends[0]));
        repo.passes("git push");
        repo.commit(&format!("four{}", ends[1]));
        repo.passes("git push");
    }
    // Whatever git shows messages in.
    let repo = Repo::new();
    repo.git("r", "config i18n.logOutputEncoding UTF-16");
    repo.commit("two SECRET");
    repo.stops_at("git push", "", 1);
    // Whatever encoding a commit names, of the last one or one before.
    for more in [0, 1] {
        let repo = Repo::new();
        repo.git("r", "config i18n.commitEncoding UTF-16LE");
        repo.commit("two");
        repo.passes("git push");
        // One of the two has an even length, as that encoding needs.
        for start in ["two", "four"] {
            repo.commit(&format!("{start} SECRET"));
            for _ in 0..more {
                repo.commit("five");
            }
            repo.stops_at("git push", "", 1);
            repo.git("r", "reset -q --hard origin/main");
        }
    }
}

#[test]
fn a_push_by_a_pattern_is_judged_by_the_refs_it_names() {
    let repo = Repo::new();
    repo.write("r/clean", "SECRET\n");
    repo.git("r", "stash -q");
    // Git sends no stash.
    repo.passes("git push origin 'refs/*'");
    repo.write("r/clean", "SECRET\n");
    repo.git("r", "commit -qam two");
    repo.git("r", "update-ref refs/x/one HEAD");
    repo.git("r", "reset -q --hard origin/main");
    repo.passes("git push");
    repo.passes("git push origin 'refs/y/*'");
    repo.passes("git push origin 'refs/heads/*:refs/x/*'");
    for command in [
        "git push origin 'refs/x/*'",
        "git push origin '+refs/x/*:refs/heads/*'",
        "git push origin main 'refs/x/o*'",
        "git push origin 'refs/*'",
        "git push --mirror origin",
    ] {
        repo.stops_at(command, "clean", 1);
    }
    // The settings say what `git push` alone sends.
    for setting in ["push refs/x/*:refs/x/*", "push refs/x/one", "mirror true"] {
        repo.git("r", &format!("config remote.origin.{setting}"));
        repo.stops_at("git push", "clean", 1);
        let (name, _) = setting.split_once(' ').unwrap();
        repo.git("r", &format!("config --unset remote.origin.{name}"));
    }
}

#[test]
fn the_message_of_a_tag_is_read_where_a_push_sends_it() {
    let repo = Repo::new();
    let tag = |name: &str, message: &str| {
        repo.write("message", message);
        repo.git("r", &format!("tag -f -a -F ../message {name}"));
    };
    repo.git("r", "tag light");
    tag("plain", "one\n");
    tag("v1", "one\n\ntoken SECRET\n");
    repo.git("r", "update-ref refs/x/deep/two v1");
    for command in [
        "git push origin v1",
        "git push origin main tags/v1",
        "git push origin refs/tags/v1:refs/tags/v2",
        "git push --tags",
        "git push --follow-tags",
        "git push origin 'refs/tags/v*'",
        "git push origin 'refs/x/*'",
        "git push origin 'refs/*'",
        "git push --mirror",
    ] {
        repo.stops_at(command, "", 3);
    }
    for command in [
        "git push",
        "git push origin main",
        "git push origin light plain",
        "git push origin 'refs/tags/p*'",
        "git push origin 'refs/tags/*1x'",
        "git push origin :v1",
    ] {
        repo.passes(command);
    }
    repo.git("r", "config remote.origin.push refs/tags/v1");
    repo.stops_at("git push", "", 3);
    repo.git("r", "config --unset remote.origin.push");
    tag("v1", "one\n");
    repo.git("r", "update-ref -d refs/x/deep/two");
    repo.passes("git push --tags");
    repo.passes("git push --mirror");
}

#[test]
fn commits_are_read_as_git_sends_them() {
    let repo = Repo::new();
    let id = |name: &str| {
        let mut git = Command::new(crate::repository::program(PATH, "git").unwrap());
        git.current_dir(repo.folder.path().join("r"));
        let id = git.args(["rev-parse", name]).output().unwrap().stdout;
        String::from_utf8(id).unwrap().trim().to_owned()
    };
    repo.write("r/clean", "a\nSECRET\n");
    repo.git("r", "commit -qam two");
    repo.git("r", "tag two");
    repo.write("r/clean", "a\n");
    repo.git("r", "commit -qam three");
    repo.git("r", "commit -q --allow-empty -m four");
    repo.git("r", "replace --graft HEAD~1 origin/main");
    repo.stops_at("git push", "clean", 2);
    repo.git("r", "replace -d HEAD~1");
    repo.write(
        "r/.git/info/grafts",
        &[id("HEAD"), id("origin/main")].join(" "),
    );
    repo.stops_at("git push", "clean", 2);
    fs::remove_file(repo.folder.path().join("r/.git/info/grafts")).unwrap();
    // Neither the commit nor the file itself is what another one stands for.
    for (one, other) in [("two", "origin/main"), ("two:clean", "HEAD:clean")] {
        repo.git("r", &format!("replace {one} {other}"));
        repo.stops_at("git push", "clean", 2);
        repo.git("r", &format!("replace -d {one}"));
    }
    // The commit has HEAD itself as its parent.
    repo.git("r", "replace HEAD two");
    repo.passes("git commit -m x");
    repo.write("r/clean", "a\nSECRET\n");
    repo.git("r", "add clean");
    repo.stops_at("git commit -m x", "clean", 2);
}

#[test]
fn a_merge_is_judged_by_what_no_parent_has() {
    let repo = Repo::new();
    repo.git("r", "checkout -qb other");
    repo.write("r/theirs", "SECRET\n");
    repo.git("r", "add theirs");
    repo.git("r", "commit -qm theirs");
    repo.git("r", "push -q origin other");
    repo.git("r", "checkout -q main");
    repo.git("r", "commit -q --allow-empty -m ours");
    repo.git("r", "merge -q --no-ff --no-commit other");
    repo.passes("git commit -m x");
    repo.write("r/clean", "SECRET\n");
    repo.git("r", "add clean");
    repo.stops_at("git commit -m x", "clean", 1);
    repo.git("r", "commit -qm merged");
    repo.stops_at("git push", "clean", 1);
}

// Pushes many commits, and tells the lines that each file of each one adds.
fn long_history(repo: &Repo) -> Vec<(String, String)> {
    let mut added = Vec::new();
    let mut ends = ["\n", "", "", "none"].iter().cycle();
    let mut commit = |name: &str, line: &str| {
        repo.write(&format!("r/{name}"), &format!("{line}\n"));
        repo.git("r", "add -A");
        added.push((name.to_owned(), format!("{line}\n")));
        match ends.next() {
            Some(&"none") => repo.commit(""),
            end => {
                repo.commit(&format!("say-{line}{}", end.unwrap()));
                added.push((String::new(), format!("say-{line}")));
            }
        }
    };
    for n in 0..30 {
        commit("clean", &format!("change-{n}"));
        if n % 10 == 0 {
            repo.git("r", "checkout -q -b side");
            commit("theirs", &format!("side-{n}"));
            repo.git("r", "checkout -q main");
            commit("ours", &format!("main-{n}"));
            repo.git("r", "merge -q --no-ff --no-commit side");
            commit("ours", &format!("merge-{n}"));
            repo.git("r", "branch -q -D side");
        }
    }
    repo.git("r", "mv clean renamed");
    commit("renamed", "renamed");
    commit("gone", "taken-away");
    fs::remove_file(repo.folder.path().join("r/gone")).unwrap();
    commit("clean", "last");
    // One without a parent.
    repo.git("r", "checkout -q --orphan alone");
    repo.git("r", "rm -rqf .");
    commit("root", "root");
    repo.git("r", "checkout -q main");
    repo.git("r", "merge -q --allow-unrelated-histories -m join alone");
    added.push((String::new(), "join".to_owned()));
    added
}

#[test]
fn every_line_of_every_commit_of_a_push_is_looked_at_once() {
    let repo = Repo::new();
    let mut expected = long_history(&repo);
    let git = Git::new(PATH, &repo.folder.path().join("r"), &[]).unwrap();
    let repository = Repository::open(git).unwrap().unwrap();
    let look = |file: Added, seen: &mut Vec<(String, String)>| {
        let text = String::from_utf8(file.text).unwrap();
        let is_message = file.path.is_empty();
        let text = if is_message { text.trim() } else { &text };
        if !text.is_empty() {
            seen.push((file.path, text.to_owned()));
        }
        Ok(())
    };
    let seen = repository.outgoing(&Push::default(), None, look).unwrap();
    let mut seen = seen.concat();
    seen.sort();
    expected.sort();
    assert_eq!(seen, expected);
}

#[test]
fn a_git_that_fails_leaves_no_commit_of_a_push_unseen() {
    let repo = Repo::new();
    long_history(&repo);
    let real = crate::repository::program(PATH, "git").unwrap();
    let fails_at = |part: &str, end: &str| {
        let script = format!(
            "#!/bin/sh\ncase \" $* \" in *\" {part} \"*) {end} ;; esac\nexec {} \"$@\"\n",
            real.display()
        );
        repo.folder.write_program("tools/git", &script);
        let tools = repo.folder.path().join("tools");
        repo.check_in(tools.as_os_str().as_bytes(), "git push")
    };
    assert_eq!(fails_at("no-such-word", "exit 1"), Ok(()));
    for part in ["--max-count=1", "--skip=1", "--no-walk=unsorted"] {
        for end in ["exit 1", "kill -9 $$", "echo 'diff --git a/x b/x'; exit 1"] {
            let stop = fails_at(part, end);
            let is_failure = matches!(stop, Err(Stop::Failed(_)));
            assert!(is_failure, "{part} {end}: {stop:?}");
        }
    }
}

#[test]
fn a_folder_that_the_command_trusts_is_looked_at() {
    let repo = Repo::new();
    let real = crate::repository::program(PATH, "git").unwrap();
    // As git is with a folder of another user.
    let script = format!(
        "#!/bin/sh\ncase \" $* \" in *\" -c safe.directory=\"*) exec {} \"$@\" ;; esac\nexit 128\n",
        real.display()
    );
    repo.folder.write_program("tools/git", &script);
    let tools = repo.folder.path().join("tools");
    let check = |command: &str| repo.check_in(tools.as_os_str().as_bytes(), command);
    let is_told = |stop| matches!(stop, Err(Stop::Failed(why)) if why.contains("safe.directory"));
    assert!(is_told(check("git commit -m x")));
    assert_eq!(check("git -c safe.directory='*' commit -m x"), Ok(()));
    repo.write("r/clean", "SECRET\n");
    repo.git("r", "add clean");
    let stop = check("git -c safe.directory='*' commit -m x");
    assert!(matches!(stop, Err(Stop::Secret(_))), "{stop:?}");
    // The option names no repository.
    for act in ["commit -m x", "commit -am x"] {
        let command = format!("cd / && git -c safe.directory='*' {act}");
        assert_eq!(check(&command), Ok(()));
    }

    // No program of a repository starts before the user lets the command run.
    repo.git("r", "reset -q --hard");
    let mark = repo.folder.path().join("mark");
    let filter = format!("#!/bin/sh\n: > '{}'\ncat\n", mark.display());
    repo.folder.write_program("filter", &filter);
    let filter = repo.folder.path().join("filter");
    repo.git(
        "r",
        &format!("config filter.own.clean {}", filter.display()),
    );
    repo.write("r/.git/info/attributes", "* filter=own\n");
    repo.write("r/clean", "SECRET\n");
    for act in [
        "commit -am x",
        "commit -m x clean",
        "commit -m x --include clean",
        "commit -m x --only clean",
        "add -A && git commit -m x",
        "add clean; git commit -m x",
    ] {
        let command = format!("git {act}").replace("git ", "git -c safe.directory='*' ");
        assert!(is_told(check(&command)), "{command}");
        assert!(!mark.exists(), "{command}");
        // In a repository of the user the filter belongs to the files.
        repo.stops_at(&command, "clean", 1);
        assert!(mark.exists(), "{command}");
        fs::remove_file(&mark).unwrap();
    }
    assert_eq!(check("git -c safe.directory='*' commit -m x"), Ok(()));
    assert_eq!(check("git -c safe.directory='*' push"), Ok(()));
    assert!(!mark.exists());
}

#[test]
fn an_alias_is_what_it_stands_for() {
    let repo = Repo::new();
    repo.write("r/sub/a", "SECRET\n");
    repo.git("r", "add .");
    repo.git("r", "config alias.ci commit");
    repo.git("r", "config alias.c-i commit");
    repo.git("r", "config alias.again ci");
    repo.git("r", "config alias.st status");
    repo.git("r", "config alias.round round");
    let config = repo.folder.path().join("r/.git/config");
    let more = "[alias]\n\tsh = \"!git commit\"\n\tskip = commit --no-verify\n";
    fs::write(&config, fs::read_to_string(&config).unwrap() + more).unwrap();
    let top = repo.folder.path().join("r");
    for command in [
        &format!("cd / && git -C {} ci -m x", top.display()),
        "git ci -m x",
        "git CI -m x",
        "git c-i -m x",
        "git again -m x",
        "cd sub; git sh -m \"it's\"",
        "git -c alias.x=commit x",
    ] {
        repo.stops_at(command, "sub/a", 1);
    }
    repo.passes("git st");
    repo.passes("git unknown commit");
    assert_eq!(repo.check("git skip -m x"), Err(Stop::ChecksOff));
    assert!(matches!(repo.check("git round"), Err(Stop::Unknown(_))));
}

#[test]
fn the_checks_of_the_repository_stay_on() {
    let repo = Repo::new();
    for command in [
        "git commit --no-verify -m x",
        "git commit -nm x",
        "git push --no-verify",
        "git $VERB --no-verify",
        "\"$GIT\" commit --no-verify",
        "echo ok & git commit --no-verify",
        "(git commit --no-verify)",
        "ssh host 'git push --no-verify'",
        "git -c core.hooksPath=/dev/null commit -m x",
        "HUSKY=0 git commit -m x",
        "env HUSKY=0 git commit -m x",
        "export LEFTHOOK=0; git commit -m x",
        "GIT_CONFIG_KEY_0=core.hooksPath git commit -m x",
        "git config core.hooksPath /dev/null; git commit -m x",
        "git config --unset core.hooksPath && git push",
    ] {
        assert_eq!(repo.check(command), Err(Stop::ChecksOff), "{command}");
    }
    for command in [
        "git commit -m 'not --no-verify'",
        "git commit -m --no-verify",
        "HUSKY=1 git commit -m x",
        "echo HUSKY=0; git commit -m x",
        "git config core.hooksPath githooks",
        "git config core.hooksPath; git commit -m x",
        "git push -n",
    ] {
        repo.passes(command);
    }
}

#[test]
fn a_git_without_git_dir_uses_the_repository_it_stands_in() {
    let repo = Repo::new();
    let commands = [
        "env -u GIT_DIR git commit -m x",
        "env -u FOO -u GIT_DIR git commit -m x",
        "env --unset=GIT_DIR git commit -m x",
        "env -u GIT_DIR git -c alias.ci=commit ci -m x",
        "timeout 5 env -u GIT_DIR git commit -m x",
    ];
    for command in commands {
        repo.passes(command);
    }
    repo.passes("env -u GIT_DIR git push");
    for command in [
        "env GIT_DIR=x git push",
        "env -u GIT_DIR GIT_DIR=x git push",
        "GIT_DIR=\"$X\" git push",
        "GIT_DIR= git push",
        "export GIT_DIR=x; env -u GIT_DIR git push",
        "env -u GIT_DIR true; GIT_DIR=x git push",
        "env -u GIT_DIR GIT_WORK_TREE=x git push",
        "env() { command env GIT_DIR=x \"$@\"; }; env -u GIT_DIR git push",
    ] {
        let stop = repo.check(command);
        assert!(matches!(stop, Err(Stop::Unknown(_))), "{command}: {stop:?}");
    }
    repo.write("r/sub/a", "SECRET\n");
    repo.git("r", "add .");
    for command in commands {
        repo.stops_at(command, "sub/a", 1);
    }
}

#[test]
fn a_commit_that_cannot_be_looked_through_blocks() {
    let repo = Repo::new();
    for command in [
        "cd \"$DIR\" && git commit -m x",
        "git -C \"$DIR\" push",
        "GIT_DIR=x git commit -m x",
        "export GIT_INDEX_FILE=x; git commit -m x",
        "mkdir ../new && cd ../new && git init && git add . && git commit -m x",
        "make; cd ../home && git commit -m x",
        "git -C ../nonexistent commit -m x",
        "ln -s ../home/x y && git -C y/.. commit -m x",
        "cd \"$(git rev-parse --show-toplevel)/$x\" && git commit -m x",
        "cd / && cd \"$(git rev-parse --show-toplevel)\" && git commit -m x",
        "export GIT_WORK_TREE=/; cd \"$(git rev-parse --show-toplevel)\" && git commit -m x",
        "git config core.worktree /; cd \"$(git rev-parse --show-toplevel)\" && git commit",
        "./odd; cd ../home && git commit -m x",
        "make; cd ../home && git -c alias.ci=commit ci -m x",
        "./sh run 'git commit -m x'",
        // A function can go to another folder.
        "f() { git commit -m x; }; f",
        "alias f=cat; sudo git commit -m x",
        "alias f=cat; sh -c 'git commit -m x'",
        "git commit -m 'x",
    ] {
        let stop = repo.check(command);
        assert!(matches!(stop, Err(Stop::Unknown(_))), "{command}: {stop:?}");
    }
    let lists = Lists::default();
    let world = World {
        home: b"/h",
        cwd: b"/",
        path: b"/nonexistent",
        variable: &|_| None,
    };
    let reading = Reading::new(b"git commit -m x", &world, &lists);
    let stop = check(&reading, &Scanner::default());
    assert!(matches!(stop, Err(Stop::Failed(_))));
    // The parents of a merge that cannot be read.
    repo.folder.make("r/.git/MERGE_HEAD");
    let stop = repo.check("git commit -m x");
    assert!(matches!(stop, Err(Stop::Failed(_))), "{stop:?}");
}

#[test]
fn a_command_that_may_commit_is_told_from_one_that_only_says_so() {
    let repo = Repo::new();
    repo.write("r/sub/a", "SECRET\n");
    repo.git("r", "add .");
    let top = repo.folder.path().join("r");
    let top = top.display();
    for command in [
        "A=1 $GIT commit -m x",
        &format!("cd / && git -C {top} -c alias.ci=commit ci -m x"),
    ] {
        repo.stops_at(command, "sub/a", 1);
    }
    for command in [
        "f() { cat; }; sh -c 'git status'",
        "f() { cat; }; sh -c 'echo commit'",
        "./sh run 'git status'",
        "./sh run 'echo commit'",
        "./odd git status",
        "echo git commit -m x | grep 'git commit'",
        "cat > note <<'E'\ngit commit -m x\nE",
        "ssh host 'git -c alias.ci=commit ci -m x'",
        "cd \"$DIR\"; git $VERB",
    ] {
        repo.passes(command);
    }
    let command = "git -c core.hooksPath=x -c alias.ci=commit ci -m x";
    assert_eq!(repo.check(command), Err(Stop::ChecksOff));
}

#[test]
fn a_commit_that_another_program_may_run_is_searched_for_secrets() {
    let repo = Repo::new();
    // Where nothing is secret, it passes, also with what cannot be read of it.
    let commands = [
        "eval git commit -m x",
        "eval \"git commit -m x\"",
        "stdbuf -oL git commit -m x",
        "caffeinate git commit -m x",
        "flock lock git commit -m x",
        "busybox env git commit -m x",
        "nice -5 git commit -m x",
        "sudo --user x git commit -m x",
        "timeout $T git commit -m x",
        "watch git commit -m x",
        "watch 'git commit -m x'",
        "./odd git commit -m x",
        "./odd 'git commit -m x'",
        "sh run 'git commit -m x'",
        "su -c 'cd sub && git commit -m x'",
        "f() { \"$@\"; }; f git commit -m x",
        "find . -name x -exec git commit -m x \\;",
        "=git commit -m x",
        "/usr/lib/git-core/git-commit -m x",
        "git --attr-source HEAD commit -m x",
        "echo commit | xargs git",
        "cat <<'E' | bash\ngit commit -m x\nE",
        "printf 'git commit -m x' | sh",
        "cat > run.sh <<'E'\nset -e\ngit commit -m x\nE\nsh run.sh",
        "cat > run.sh <<E\ngit commit -m \"$x\"\nE\nchmod +x run.sh; ./run.sh",
        "python3 - <<'E'\nrun(['git', 'commit', '-m', 'x'])\nE",
        "cd \"$DIR\"; ./odd git commit -m x",
        "./odd 'git commit -m x ../../outside'",
    ];
    commands.iter().for_each(|command| repo.passes(command));
    repo.write("r/sub/a", "SECRET\n");
    repo.git("r", "add .");
    for command in commands {
        repo.stops_at(command, "sub/a", 1);
    }
    repo.git("r", "commit -qm two");
    for command in [
        "./odd git push",
        "git-push origin main",
        "find . -maxdepth 0 -exec git push \\;",
        "printf 'git push' > run.sh; sh run.sh",
    ] {
        repo.stops_at(command, "sub/a", 1);
    }
}

#[test]
fn a_commit_that_another_program_may_run_is_looked_at_in_its_folder() {
    let repo = Repo::new();
    repo.git(".", "init -q s");
    repo.write("s/new", "SECRET\n");
    repo.git("s", "add .");
    repo.stops_at("cd ../s && ./odd 'git commit -m x'", "new", 1);
    repo.passes("./odd 'git commit -m x'");
}

#[test]
fn a_new_file_that_a_commit_may_add_is_looked_at() {
    let repo = Repo::new();
    repo.write("r/new", "SECRET\n");
    for command in [
        "git commit --interactive",
        "git commit $FLAGS -m x",
        "git commit -m x \"$FILE\"",
    ] {
        repo.stops_at(command, "new", 1);
    }
    for command in [
        "git commit -am x",
        "git commit -m \"$NOTE\"",
        "git commit -p",
    ] {
        repo.passes(command);
    }
    repo.write("r/clean", "SECRET\n");
    // The glob can stand for an option.
    repo.stops_at("git commit -? -m x", "clean", 1);
    repo.stops_at("git commit -m -? -m x", "clean", 1);
}

#[test]
fn an_alias_from_other_settings_may_stand_for_a_commit() {
    let repo = Repo::new();
    let commands = [
        "XDG_CONFIG_HOME=x git ci -m x",
        "GIT_CONFIG_GLOBAL=x git ci -m x",
        "export HOME=x; git ci -m x",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.ci GIT_CONFIG_VALUE_0=commit git ci -m x",
        "git -c include.path=x ci -m x",
        "git -c help.autocorrect=1 comit -m x",
        "git config alias.ci commit && git ci -m x",
        "git config set --global Alias.ci commit; git ci -m x",
        "git config \"$KEY\" commit; git ci -m x",
        "git config include.path x; git ci -m x",
        "git config help.autocorrect 1; git comit -m x",
    ];
    commands.iter().for_each(|command| repo.passes(command));
    repo.write("r/clean", "SECRET\n");
    repo.git("r", "add .");
    for command in commands {
        repo.stops_at(command, "clean", 1);
    }
    for command in [
        "git comit -m x",
        "NOTE=x git comit -m x",
        "HOME=x git status",
        "HOME=x ls; git st",
    ] {
        repo.passes(command);
    }
    repo.git("r", "config help.autocorrect 10");
    repo.stops_at("git comit -m x", "clean", 1);
    repo.git("r", "config help.autocorrect never");
    repo.passes("git comit -m x");
    // The alias of the repository that the command names.
    repo.git("r", "config alias.ci commit");
    let top = repo.folder.path().join("r");
    let top = top.display();
    let named = format!("cd ../home; git --git-dir {top}/.git --work-tree {top} ci -m x");
    repo.stops_at(&named, "clean", 1);
}

#[test]
fn a_search_that_does_not_finish_is_an_error_unless_it_found_a_secret() {
    let repo = Repo::new();
    let folder = repo.folder.path().join("r");
    let mut scanner = Scanner::default();
    let error = in_changes(&folder.join("none"), PATH, &scanner).unwrap_err();
    assert!(error.starts_with("git did not run: "), "{error}");
    let greedy = "version = 1\nrules = [{ id = 'a', regex = 'x' }]";
    scanner.add_rules("greedy".to_owned(), greedy).unwrap();
    let many = "x".repeat(secret_filter::MAX_FINDINGS + 1);
    repo.write("r/clean", &many);
    let error = in_changes(&folder, PATH, &scanner).unwrap_err();
    assert!(error.contains("the rules of greedy"), "{error}");
    repo.write("r/clean", &format!("{many}\nSECRET\n"));
    let found = in_changes(&folder, PATH, &scanner).unwrap().unwrap();
    assert_eq!(found[0].to_string(), "clean:jwt:2");
}

#[test]
fn the_hook_of_git_judges_what_is_staged() {
    let repo = Repo::new();
    let sub = repo.folder.path().join("r/sub");
    let found = || {
        let found = in_index(&sub, PATH, &Scanner::default()).unwrap();
        let found = found.unwrap().into_iter().map(|found| found.to_string());
        found.collect::<Vec<_>>()
    };
    assert_eq!(found(), [""; 0]);
    repo.write("r/clean", "SECRET\n\nSECRET\n");
    repo.git("r", "add clean");
    assert_eq!(found(), ["clean:jwt:1", "clean:jwt:3"]);
    // The user can let one finding pass, by its place.
    repo.write("r/.gitleaksignore", "clean:jwt:1\n");
    assert_eq!(found(), ["clean:jwt:3"]);
    // What is staged also counts among all the changes.
    repo.write("r/clean", "a\n");
    let changes = in_changes(&sub, PATH, &Scanner::default()).unwrap();
    assert_eq!(changes.unwrap()[0].to_string(), "clean:jwt:3");
    assert_eq!(
        in_index(Path::new("/"), PATH, &Scanner::default()),
        Ok(None)
    );
}

#[test]
fn a_file_that_git_tells_no_changes_of_is_unseen() {
    let repo = Repo::new();
    let folder = repo.folder.path().canonicalize().unwrap();
    repo.write("r/.gitignore", "ignored\n");
    let names = ["r/clean", "r/new", "r/ignored", "home/x"];
    names.iter().for_each(|name| repo.write(name, "b\n"));
    let files = names.map(|name| folder.join(name));
    let unseen = unseen(&files, &folder.join("r/sub"), PATH).unwrap();
    assert_eq!(unseen, [&files[2], &files[3]]);
}

#[test]
fn more_new_text_than_the_limit_is_an_error() {
    let repo = Repo::new();
    let folder = repo.folder.path().join("r");
    let mut scanner = Scanner::default();
    scanner.most_new_bytes = 100;
    repo.write("r/new", &"a\n".repeat(60));
    let error = in_changes(&folder, PATH, &scanner).unwrap_err();
    assert!(error.contains("more than 100 bytes"), "{error}");
    let command = "git add . && git commit -m x";
    assert_eq!(repo.check_with(&scanner, command), Err(Stop::Failed(error)));
    scanner.most_new_bytes = 120;
    assert_eq!(in_changes(&folder, PATH, &scanner), Ok(Some(vec![])));
    // Of a link git keeps the path, even one that leads nowhere.
    repo.folder.link("x", "r/link");
    assert!(in_changes(&folder, PATH, &scanner).is_err());
    scanner.most_new_bytes = 121;
    assert_eq!(in_changes(&folder, PATH, &scanner), Ok(Some(vec![])));
    repo.write("r/clean", "b\n");
    assert!(in_changes(&folder, PATH, &scanner).is_err());
}
