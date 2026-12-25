use super::*;
use crate::tests::fresh_dir;
use std::fs;

struct Repo(PathBuf);

impl Repo {
    fn new(files: &[&str]) -> Repo {
        let repo = Repo(fresh_dir("folders").canonicalize().unwrap());
        for file in files {
            let path = repo.0.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "x\n").unwrap();
        }
        repo
    }

    fn plan(&self, text: &str) -> Answer {
        let world = World {
            home: b"/h",
            cwd: &self.0,
            path: b"/usr/bin:/bin",
            path_is_absolute: true,
            is_set: &|_| false,
        };
        plan(text.as_bytes(), &world, true)
    }

    fn rewritten(&self, text: &str) -> String {
        match self.plan(text) {
            Answer::Rewritten(new) => String::from_utf8(new.text).unwrap(),
            other => panic!("{text}: {other:?}"),
        }
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_exclusions_stand_at_the_end_of_the_search() {
    let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let repo = Repo::new(&["a.ts", ".env", "src/b.ts", "deep/A b.PEM", "deep/env.ts"]);
    let grep = " --exclude='.env' --exclude='A?b.PEM'";
    for (text, before, after) in [
        ("grep -rn x .", "grep -rn x .", ""),
        ("grep -rn x", "grep -rn x", ""),
        ("egrep -R 'x' . | head", "egrep -R 'x' .", " | head"),
        ("grep -r x . 2>/dev/null", "grep -r x .", " 2>/dev/null"),
        (
            "grep -r --include='*' -- x .",
            "grep -r --include='*'",
            " -- x .",
        ),
        (
            "n=$(grep -rc x .); echo $n",
            "n=$(grep -rc x .",
            "); echo $n",
        ),
        ("sudo grep -d recurse x .", "sudo grep -d recurse x .", ""),
        (
            "if true; then grep -r x ./; fi",
            "if true; then grep -r x ./",
            "; fi",
        ),
    ] {
        assert_eq!(repo.rewritten(text), format!("{before}{grep}{after}"));
    }
    for (text, new) in [
        ("rg x", "rg x --iglob='!.env' --iglob='!A?b.PEM'"),
        ("rg x deep", "rg x deep --iglob='!A?b.PEM'"),
        ("cd deep && rg x", "cd deep && rg x --iglob='!A?b.PEM'"),
        ("ag x deep", "ag x deep --ignore='A?b.PEM'"),
        ("rg -g '*.pem' x", "rg -g '*.pem' x --iglob='!A?b.PEM'"),
        (
            "git grep --no-index x -- deep/",
            "git grep --no-index x -- deep/ ':(exclude,icase,glob)**/.env' ':(exclude,icase,glob)**/A?b.PEM'",
        ),
        (
            "grep -r x \"$1\" deep",
            // The folder is not known, nor whether `$1` ends the options.
            "",
        ),
    ] {
        let got = repo.rewritten(text);
        if new.is_empty() {
            let list = "--exclude='[pP][iI][pP].[cC][oO][nN][fF]'";
            assert_eq!(got.matches(list).count(), 2, "{got}");
        } else {
            assert_eq!(got, new);
            // The same command again needs nothing.
            assert_eq!(repo.plan(new), Answer::Unchanged, "{new}");
        }
    }
    for text in [
        "grep x a.ts",
        "grep -r x src",
        "grep -rn --include='*.ts' x .",
        "grep -rn --include=*.{ts,tsx} x .",
        "rg -g '*.md' x",
        "rg x src a.ts",
        "cat a.ts | rg x",
        "rg --files",
        "find . -name '*.ts' | xargs grep x",
        "find . -type f ! -name '.env*' ! -name '*.PEM' | xargs grep x",
        "ssh host 'grep -r x .'",
        "echo 'grep -r x .'",
        "find . -type f | xargs wc -l",
    ] {
        assert_eq!(repo.plan(text), Answer::Unchanged, "{text}");
    }
}

#[test]
fn a_file_given_by_name_is_no_folder() {
    let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let repo = Repo::new(&[
        ".env.example",
        "env.py",
        "src/env.ts",
        "src/env.d.ts",
        ".env",
    ]);
    std::os::unix::fs::symlink(".env", repo.0.join("notes.md")).unwrap();
    for file in [".env.example", "env.py", "src/env.ts", "src/env.d.ts"] {
        for search in [
            "rg KEY F",
            "rg -n -uu KEY F",
            "grep -rn KEY F",
            "grep -rn KEY src F",
        ] {
            let text = search.replace('F', file);
            assert_eq!(repo.plan(&text), Answer::Unchanged, "{text}");
        }
    }
    assert_eq!(repo.plan("rg KEY notes.md"), Answer::Blocked(None));
    // Nor is the file of an option what the command searches.
    for text in ["rg -f a.txt", "rg --ignore-file a.txt x"] {
        let new = format!("{text} --iglob='!.env' --iglob='!notes.md'");
        assert_eq!(repo.rewritten(text), new);
    }
    for text in ["grep -r -f a.txt", "grep -r --exclude-from a.txt x"] {
        let new = format!("{text} --exclude='.env' --exclude='notes.md'");
        assert_eq!(repo.rewritten(text), new);
    }
}

#[test]
fn options_from_a_file_of_the_program_come_before_the_exclusions() {
    let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let repo = Repo::new(&["a.ts", "src/b.ts", ".env"]);
    let elsewhere = Repo::new(&["a.key"]);
    std::os::unix::fs::symlink(&elsewhere.0, repo.0.join("src/link")).unwrap();
    let plan = |text: &str| {
        let world = World {
            home: b"/h",
            cwd: &repo.0,
            path: b"/usr/bin:/bin",
            path_is_absolute: true,
            is_set: &|name| name == b"RIPGREP_CONFIG_PATH",
        };
        match plan(text.as_bytes(), &world, true) {
            Answer::Rewritten(new) => String::from_utf8(new.text).unwrap(),
            other => panic!("{text}: {other:?}"),
        }
    };
    // The file can say `--follow`, and take more names than the words do.
    for text in ["rg x", "rg -g '*.ts' x"] {
        let new = format!("{text} --iglob='!.env' --iglob='!a.key'");
        assert_eq!(plan(text), new);
    }
    let set = "RIPGREP_CONFIG_PATH=a rg x src";
    assert_eq!(repo.rewritten(set), format!("{set} --iglob='!a.key'"));
}

#[test]
fn git_leaves_out_what_is_in_a_protected_folder() {
    let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let repo = Repo::new(&["a.ts", "src/certs.pem/a.txt"]);
    let below = "':(exclude,icase,glob)**/certs.pem/**'";
    for text in [
        "git grep --untracked x",
        "git grep --threads 2 --no-index x",
    ] {
        assert_eq!(repo.rewritten(text), format!("{text} {below}"));
    }
    let all = every_name(Tool::Git, false);
    for name in ["*.pem", "*.pem/**"] {
        let word = format!("':(exclude,icase,glob)**/{name}'");
        assert!(all.contains(&word), "{word}");
    }
}

#[test]
fn a_search_without_a_sure_place_blocks_where_a_protected_file_is() {
    let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let with = Repo::new(&["a.ts", "src/b.ts", "src/server.key"]);
    let without = Repo::new(&["a.ts", "src/b.ts", ".env.example"]);
    for text in [
        "find . -type f | xargs grep x",
        "find src -name '*.k*' | xargs -n1 rg x",
        "find . -type f | grep -v a.ts | xargs grep x",
        "find . -type f -exec grep x {} +",
        "find . -type f -exec sh -c 'grep x \"$1\"' _ {} \\;",
        "find . -name '*.ts' -o -type f | xargs grep x",
        "find . ! \\( -name a.ts \\) | xargs grep x",
        "sh -c 'grep -r x .'",
        "sh <<'EOF'\ngrep -r x .\nEOF",
        "eval 'rg x'",
        "grep -r --no-such-option x .",
        "rg --pre ./tool x",
        "rg x src/*",
        "grep() { cat; }; grep -r x .",
        "echo `grep -r x .`",
        "cd src; grep -r 'x .",
    ] {
        assert!(matches!(with.plan(text), Answer::Blocked(_)), "{text}");
        assert_eq!(without.plan(text), Answer::Unchanged, "{text}");
    }
    let listed = "git ls-files | xargs grep x";
    // git lists nothing here: there is no repository.
    assert_ne!(with.plan(listed), Answer::Blocked(None));
    let rewritten = with.rewritten("rg --files | xargs rg x");
    assert_eq!(rewritten, "rg --files --iglob='!server.key' | xargs rg x");
}

#[test]
fn what_git_keeps_as_it_is_may_be_read() {
    let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let repo = Repo::new(&["a.pem", "b.pem", "conf/.aws/config"]);
    let git = |args: &[&str]| {
        let status = std::process::Command::new("/usr/bin/git")
            .current_dir(&repo.0)
            .env("HOME", &repo.0)
            .args([
                "-c",
                "user.email=53788601+JeongJaeSoon@users.noreply.github.com",
                "-c",
                "user.name=Test",
            ])
            .args(args)
            .status();
        assert!(status.unwrap().success());
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "fixture"]);
    fs::write(repo.0.join("b.pem"), "changed\n").unwrap();
    fs::write(repo.0.join(".env"), "x\n").unwrap();
    // `.aws/config` has an entry with its folder: git does not vouch for it.
    assert_eq!(
        repo.rewritten("grep -r x ."),
        "grep -r x . --exclude='.env' --exclude='b.pem' --exclude='config'"
    );
    // git grep reads no file git does not have.
    let new = "git grep x ':(exclude,icase,glob)**/b.pem' ':(exclude,icase,glob)**/config'";
    assert_eq!(repo.rewritten("git grep x"), new);
    // A repository inside another vouches for its own files.
    let outer = repo.0.join("a.pem");
    fs::remove_file(repo.0.join("b.pem")).unwrap();
    fs::remove_file(repo.0.join(".env")).unwrap();
    fs::remove_dir_all(repo.0.join("conf")).unwrap();
    assert!(outer.exists());
    assert_eq!(repo.plan("rg x"), Answer::Unchanged);
}

#[test]
fn links_and_protected_folders_are_seen() {
    let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let repo = Repo::new(&["in/a.ts", "in/env.d/x", "out/server.key"]);
    let link = |to: &str, name: &str| {
        std::os::unix::fs::symlink(repo.0.join(to), repo.0.join(name)).unwrap();
    };
    link("out/server.key", "in/plain");
    link("out", "in/linked");
    link("in", "in/loop");
    assert_eq!(
        repo.rewritten("grep -r x in"),
        "grep -r x in --exclude-dir='env.d' --exclude='plain'"
    );
    assert_eq!(
        repo.rewritten("rg -L x in"),
        "rg -L x in --iglob='!env.d' --iglob='!plain' --iglob='!server.key'"
    );
}

#[test]
fn a_folder_not_looked_through_to_its_end_leaves_out_every_name() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let repo = Repo::new(&["a.ts", "b.pem", "shut/c.key", "deep/d.key"]);
    let at = |name: &str| repo.0.join(name);
    // Links that lead nowhere, and a folder this user may not read.
    symlink("nothing", at("gone.key")).unwrap();
    symlink("round.key", at("round.key")).unwrap();
    symlink("a.ts/x", at("through.key")).unwrap();
    fs::set_permissions(at("shut"), fs::Permissions::from_mode(0o000)).unwrap();
    let reads_all = fs::read_dir(at("shut")).is_ok();
    let search = "grep -r x . --exclude-dir=deep";
    let found = repo.rewritten(search);
    fs::set_permissions(at("shut"), fs::Permissions::from_mode(0o700)).unwrap();
    if !reads_all {
        let names = " --exclude='b.pem' --exclude='d.key'";
        assert_eq!(found, format!("{search}{names}"));
    }
    // Deeper than a path may be long: a search that goes down a folder at a
    // time still reads the file there.
    for _ in 0..25 {
        fs::create_dir(at("next")).unwrap();
        fs::rename(at("deep"), at("next").join("x".repeat(200))).unwrap();
        fs::rename(at("next"), at("deep")).unwrap();
    }
    let all = repo.rewritten("grep -r x .");
    assert!(all.contains(" --exclude='*.[pP][eE][mM]'"), "{all}");
    assert!(all.contains(" --exclude='*.[kK][eE][yY]'"), "{all}");
    assert_eq!(
        repo.plan("find deep -type f | xargs grep x"),
        Answer::Blocked(None)
    );
}
