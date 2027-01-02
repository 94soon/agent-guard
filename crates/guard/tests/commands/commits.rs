use std::fs;

use secret_filter_fake::{fake, seed};

use super::*;

/// A repository with a remote, and a secret to put into its files.
struct Repo {
    place: Place,
    secret: String,
}

impl Repo {
    fn new() -> Self {
        let place = Place::new("commits");
        for name in ["w/sub/a", "w/clean"] {
            place.0.write(name);
        }
        place.git(".", "init -q --bare up");
        place.git("w", "add .");
        place.git("w", "commit -qm one");
        place.git("w", "remote add origin ../up");
        place.git("w", "push -qu origin main");
        let secret = fake("jwt", seed()).value().to_owned();
        Repo { place, secret }
    }

    fn git(&self, args: &str) {
        self.place.git("w", args);
    }

    /// Puts `text` into a file, with the secret for `SECRET`.
    fn write(&self, name: &str, text: &str) {
        self.place.0.write(name);
        let path = self.place.0.path().join(name);
        fs::write(path, text.replace("SECRET", &self.secret)).unwrap();
    }

    /// Every command has to block and to name the secret at `place`.
    fn stop_at<T: AsRef<str>>(&self, place: &str, commands: &[T]) {
        for command in commands.iter().map(AsRef::as_ref) {
            let answer = self.place.ask(&Guard::new(Host::Claude), command, "");
            let block = answer.expect_err(command).to_string();
            assert!(block.contains("reason=secret_value"), "{command}: {block}");
            assert!(block.contains(place), "{command}: {block}");
            assert!(!block.contains(&self.secret), "{command}");
        }
    }

    fn pass(&self, commands: &[&str]) {
        self.place.all("pass", commands);
    }
}

#[test]
fn a_commit_or_a_push_is_found_wherever_it_can_run() {
    let repo = Repo::new();
    repo.write("w/clean", "SECRET\n");
    repo.git("commit -qam two");
    repo.write("w/sub/a", "SECRET\n");
    repo.git("add .");
    let forms = [
        "GIT",
        "ls; GIT",
        "ls\nGIT",
        "true &&\nGIT",
        "ls || GIT",
        "ls | GIT",
        "ls & GIT",
        "GIT >out 2>&1",
        "(GIT)",
        "{ ls; GIT; }",
        "! GIT",
        "if GIT; then :; fi",
        "for i in 1 2; do GIT; done",
        "while ! GIT; do sleep 1; done",
        "echo \"$(GIT)\"",
        "echo `GIT`",
        "cat <<EOF\n$(GIT)\nEOF",
        "cat <<EOF\ncat <<E\n`GIT`\nE\nEOF",
        "cat <(GIT)",
        "sh -c 'GIT'",
        "bash -c \"cat <<EOF\n$(GIT)\nEOF\"",
        "eval 'GIT'",
        "env -S 'GIT'",
        "env -S'GIT' >out",
        "env --split-string='GIT'",
        "env '-S GIT'",
        "X=1 GIT",
        "sudo -u me GIT",
        "doas GIT",
        "nohup GIT",
        "command GIT",
        "builtin command GIT",
        "exec GIT",
        "time GIT",
        "setsid GIT",
        "nice -n 5 GIT",
        "noglob GIT",
        "timeout 60 GIT",
        "ls | xargs -n1 GIT",
        "sh <<< 'GIT'",
        "sh <<E\nGIT\nE",
    ];
    for (git, place) in [
        ("git commit -m x", "sub/a, line 1"),
        ("git push origin main", "clean, line 1"),
    ] {
        repo.stop_at(place, &forms.map(|form| form.replace("GIT", git)));
    }
    let spelled = ["g\"i\"t comm\\it", "{git,commit}", "{git,commit,-m,x}; ls"];
    repo.stop_at("sub/a, line 1", &spelled);
    repo.pass(&[
        "cat <<'EOF'\n$(git commit -m x)\nEOF",
        "echo '$(git push origin main)'",
        "echo \"\\$(git push origin main)\"",
        "ls # git commit -m x",
        "printf '%s\\n' git commit",
    ]);
}

#[test]
fn the_first_commit_of_a_repository_is_judged() {
    let repo = Repo::new();
    repo.place.0.make("new");
    repo.place.git("new", "init -q -b main .");
    repo.pass(&["git -C ../new commit -m x", "git -C ../new push"]);
    repo.write("new/a", "one\nSECRET\n");
    repo.stop_at("a, line 2", &["cd ../new && git add . && git commit -m x"]);
    repo.pass(&["git -C ../new commit -am x"]);
    repo.place.git("new", "add a");
    repo.stop_at(
        "a, line 2",
        &["git -C ../new commit -m x", "git -C ../new commit -am x"],
    );
}

#[test]
fn a_commit_is_judged_in_the_folder_where_the_shell_goes() {
    let repo = Repo::new();
    for folder in ["h", "~"] {
        repo.place.0.make(folder);
    }
    repo.place.git("h", "init -q .");
    repo.write("h/sub/dotfile", "SECRET\n");
    repo.place.git("h", "add .");
    let home = "sub/dotfile, line 1";
    repo.stop_at(
        home,
        &[
            "cd ~ && git commit -m x",
            "cd && git commit -m x",
            "cd ~/sub && git commit -m x",
            "cd \"$HOME\" && git commit -m x",
            "git -C ~ commit -m x",
            "git -C ~/sub commit -m x",
            // Both repositories get a commit.
            "git commit -m x; git -C ~ commit -m x",
            "git commit -m x && cd ~ && git commit -m x",
            "(cd ~ && git commit -m x); git commit -m x",
        ],
    );
    repo.pass(&["(cd ~ && git status); git commit -m x"]);
    repo.place.0.link("../h/sub", "w/link");
    repo.stop_at(
        home,
        &["cd link && git commit -m x", "git -C link commit -m x"],
    );
    // For `cd`, what is above a link is the folder that holds the link. For git
    // it is the one above the folder that the link leads to.
    repo.pass(&["cd link/.. && git commit -m x"]);
    let above = [
        "cd -P link/.. && git commit -m x",
        "git -C link/.. commit -m x",
    ];
    repo.place.all("unreadable", &above);
}

#[test]
fn a_pattern_for_every_folder_also_names_the_files_of_its_own() {
    let repo = Repo::new();
    let remove = |name: &str| fs::remove_file(repo.place.0.path().join(name)).unwrap();
    repo.write("w/a.md", "SECRET\n");
    let of_top = [
        "git add **/*.md; git commit -m x",
        "git add **/*.md && git commit -m x",
        "git add -A **/*.md; git commit -m x",
        "git add -- **/*.md; git commit -m x",
        "git add ./**/*.md; git commit -m x",
        "git add **/*; git commit -m x",
        "git add sub/a **/*.ts **/*.md; git commit -m x",
        "git add {,sub/}**/*.md; git commit -m x",
        "git stage **/a.md; git commit -m x",
        "git -C . add **/*.md; git commit -m x",
        "git -C sub add ../**/*.md; git commit -m x",
        "git -c alias.put=add put **/*.md; git commit -m x",
        "zsh -c 'git add **/*.md; git commit -m x'",
    ];
    repo.stop_at("a.md, line 1", &of_top);
    repo.pass(&[
        "git add '**/*.md'; git commit -m x",
        "git add sub/**/*.md; git commit -m x",
        "git add **/*.ts; git commit -m x",
        "git add **/.md; git commit -m x",
        "git add **/; git commit -m x",
    ]);
    remove("w/a.md");
    repo.pass(&of_top);

    repo.write("w/sub/b.ts", "SECRET\n");
    repo.stop_at(
        "sub/b.ts, line 1",
        &[
            "git add sub/**/*.ts; git commit -m x",
            "git add **/sub/**/*.ts; git commit -m x",
            "git add **/*.ts; git commit -m x",
            "git add **/; git commit -m x",
            "git add **/sub; git commit -m x",
            "git add ./**/sub/; git commit -m x",
        ],
    );
    repo.pass(&[
        "git add **/su/**/*.ts; git commit -m x",
        "git add sub/**/ts; git commit -m x",
        "git add sub/**/; git commit -m x",
        "git add **/b.ts/; git commit -m x",
    ]);
    remove("w/sub/b.ts");

    repo.write("w/clean", "SECRET\n");
    repo.stop_at(
        "clean, line 1",
        &[
            "git add -u **/clean; git commit -m x",
            "git commit -m x **/clean",
        ],
    );
    repo.git("commit -qam two");
    // A push names no files.
    repo.stop_at("clean, line 1", &["git push **/up", "git push origin"]);
}

#[test]
fn a_pattern_that_names_a_folder_names_all_that_is_in_it() {
    let repo = Repo::new();
    repo.write("w/p[1]/b/src/u", "SECRET\n");
    repo.stop_at(
        "src/u, line 1",
        &[
            "git add */; git commit -m x",
            "git add ?*; git commit -m x",
            "git add p*/*/src; git commit -m x",
            "git add 'p[1]'/?; git commit -m x",
            r"git add p\[1\]/[a-c]/src; git commit -m x",
            "git add sub/../p*/b; git commit -m x",
            "cd sub && git add ../p*/b && git commit -m x",
            "git -C sub add ../p*/b; git commit -m x",
            "for d in */; do git add \"$d\"; done; git commit -m x",
            "git -c alias.put=add put p*/b; git commit -m x",
            // Some shells also give git the folder above.
            "git add sub/.*; git commit -m x",
            // The shells read these in more than one way.
            "git add ^a; git commit -m x",
            "git add p*~a; git commit -m x",
            "git add [[:alpha:]]*; git commit -m x",
            "git -c alias.put=add put ^a; git commit -m x",
        ],
    );
    repo.pass(&[
        "git add s*/; git commit -m x",
        "git add */src; git commit -m x",
        "git add */b/u; git commit -m x",
        "git add 'p*'/b; git commit -m x",
        "git add .*; git commit -m x",
        "git add sub/^a; git commit -m x",
        "git add '^a' \"a~b\"; git commit -m x",
        "git add sub/a; git commit -m p?",
        "git add sub/a; git commit -m fix#1",
    ]);

    repo.write("w/나.md", "SECRET\n");
    repo.stop_at(
        "나.md, line 1",
        &[
            "git add ?.md; git commit -m x",
            "git add [가-힣].md; git commit -m x",
            "git add [!a].md; git commit -m x",
        ],
    );
    repo.pass(&[
        "git add [ab].md; git commit -m x",
        "git add '?.md'; git commit -m x",
        "git add ?.txt; git commit -m x",
    ]);
}

#[test]
fn behind_a_command_that_may_write_all_that_is_new_is_looked_through() {
    let repo = Repo::new();
    repo.write("w/new.md", "SECRET\n");
    let moves = [
        "mv new.md b.md && git add b.md && git commit -m x",
        "mkdir -p docs && mv new.md docs/ && git add docs/ && git commit -m x",
        "cat new.md >> clean; git add clean; git commit -m x",
        "(cp new.md b.md); git -C . add b.md; git commit -m x",
        "sed s/a/b/ new.md > b.md; git add -f b.md; git commit -m x",
        "mv new.md clean; git add -u; git commit -m x",
        "cd sub && mv ../new.md . && git add new.md && git commit -m x",
        "git -c alias.put='!mv new.md b.md; git add b.md' put; git commit -m x",
        "make && git add clean && git commit -m x",
    ];
    repo.stop_at("new.md, line 1", &moves);
    repo.pass(&[
        "git status && git add clean && git commit -m x",
        "cat clean | head -2; git diff; git add clean; git commit -m x",
        "git add sub/a && git add clean && git commit -m x && make",
        "make; git commit -m x",
        "mv new.md b.md",
    ]);
    repo.stop_at(
        "new.md, line 1",
        &[
            // Of several looks, only one finds it.
            "make; cd sub; git add a; git add a; cd ..; git add a; git add new.md; git commit -m x",
            "git add sub/a; git add sub/a; git add new.md; git commit -m x",
            "git -C sub add a; git add clean; make; git add clean; git commit -m x",
        ],
    );
    fs::remove_file(repo.place.0.path().join("w/new.md")).unwrap();
    repo.pass(&moves);
    repo.pass(&[
        "make; git add clean; git add clean; git commit -m x; git add clean; git commit -m x",
    ]);

    repo.write("w/clean", "SECRET\n");
    repo.stop_at(
        "clean, line 1",
        &[
            "git mv clean b && git add b && git commit -m x",
            "git mv clean b && git commit -m x b",
        ],
    );
}

#[test]
fn a_commit_is_judged_by_the_files_its_options_name() {
    let repo = Repo::new();
    for name in ["w/a.conf", "w/sub/b.conf", "w/>", "w/2"] {
        repo.place.0.write(name);
    }
    repo.git("add .");
    repo.git("commit -qm two");
    repo.write("w/sub/b.conf", "SECRET\n");
    repo.write("list", "sub/b.conf\n");
    repo.write("clean-list", "a.conf\n");
    repo.stop_at(
        "sub/b.conf, line 1",
        &[
            "git commit -m x sub/*.conf",
            "git commit -m x 'sub/*.conf'",
            "git commit -m x '*.conf'",
            "git commit -i sub/b.conf -m x",
            "git commit --include -m x sub/b.conf",
            "git commit -o sub/b.conf -m x",
            "git commit --only -m x sub/b.conf",
            "git commit --all -m x",
            "git commit -a>/dev/null -m x",
            "git commit -am x 2>&1",
            "git commit -m x --pathspec-from-file=../list",
            "git commit -m x --pathspec-from-file ../list",
            "ls sub/*.conf | git commit -m x --pathspec-from-file=-",
            "echo \"$(git add sub/b.conf)\"; git commit -m x",
        ],
    );
    repo.pass(&[
        "git commit -m x a.conf",
        "git commit -m x 'a*.conf'",
        "git commit -o a.conf -m x",
        "git commit -m x 2>&1 >sub/b.conf",
    ]);
    repo.write("w/sub/b.conf", "");
    repo.write("w/>", "SECRET\n");
    repo.stop_at(">, line 1", &["git commit -m x '>'", "git commit -m x \\>"]);
    repo.pass(&["git commit -m x >out", "git commit -m x 2>&1"]);
}

#[test]
fn a_merge_is_judged_against_each_of_its_parents() {
    let repo = Repo::new();
    for name in ["one", "two"] {
        repo.git(&format!("checkout -qb {name} main"));
        repo.write(&format!("w/{name}"), "SECRET\n");
        repo.git(&format!("add {name}"));
        repo.git(&format!("commit -qm {name}"));
    }
    repo.git("checkout -q main");
    repo.git("merge -q --no-ff --no-commit one two");
    // What the branches hold is in their commits already.
    repo.pass(&["git commit -m x"]);
    repo.write("w/clean", "SECRET\n");
    repo.git("add clean");
    repo.stop_at("clean, line 1", &["git commit -m x"]);
    repo.git("reset -q --hard");
    // One commit with all of a branch keeps no other parent.
    repo.git("merge -q --squash one");
    repo.stop_at("one, line 1", &["git commit -m x"]);
    // No commit has this name.
    repo.write("w/.git/MERGE_HEAD", "nothing\n");
    repo.place.all("check_failed", &["git commit -m x"]);
}

#[test]
fn a_linked_worktree_has_an_index_of_its_own() {
    let repo = Repo::new();
    repo.git("worktree add -q ../tree");
    repo.write("tree/sub/a", "SECRET\n");
    repo.place.git("tree", "add .");
    repo.stop_at(
        "sub/a, line 1",
        &[
            "git -C ../tree commit -m x",
            "cd ../tree/sub && git commit -m x",
        ],
    );
    repo.pass(&["git commit -m x"]);
}

#[test]
fn no_setting_of_a_repository_hides_a_change() {
    let repo = Repo::new();
    let settings = [
        ("clean -diff\n", ""),
        ("clean binary\n", ""),
        ("clean diff=words\n", "diff.words.textconv true"),
        ("clean diff=words\n", "diff.words.command true"),
        ("", "color.ui always"),
        ("", "diff.noprefix true"),
        ("", "diff.external true"),
        ("", "diff.relative true"),
        ("", "core.pager true"),
    ];
    for (attributes, setting) in settings {
        repo.write("w/clean", "one\nSECRET\n");
        repo.write("w/.gitattributes", attributes);
        repo.git("add .");
        if !setting.is_empty() {
            repo.git(&format!("config {setting}"));
        }
        repo.stop_at(
            "clean, line 2",
            &["git commit -m x", "cd sub && git commit -m x"],
        );
        // The same for a commit that is sent.
        repo.git("commit -qm two");
        repo.stop_at("clean, line 2", &["git push"]);
        repo.git("reset -q --hard origin/main");
    }
}
