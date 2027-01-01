use super::*;
use crate::lists::Lists;
use crate::tests::{Folder, assert_growth};
use crate::{Guard, Host};

fn hit(text: &str) -> Option<Hit> {
    let world = World {
        variable: &|name| match name {
            b"TOKEN_FILE" | b"A_TOOL" => Some(b"cat".to_vec()),
            _ => None,
        },
        ..world_in(Path::new("/usr"))
    };
    check(&Reading::new(text.as_bytes(), &world, &Lists::default()))
}

fn world_in(folder: &Path) -> World<'_> {
    World {
        home: b"/h",
        cwd: folder.as_os_str().as_bytes(),
        path: b"/usr/bin:/bin",
        variable: &|_| None,
    }
}

fn all(rows: &[&str], blocked: bool) {
    for row in rows {
        assert_eq!(hit(row).is_some(), blocked, "{row}");
    }
}

// `C` stands for the command.
const PLACES: [&str; 14] = [
    "C",
    "make\nC",
    "make && C; make",
    "x=1; C",
    "x=1 C",
    "f=notes.md\nC\necho \"$f\"",
    "cd src && C | sort | uniq -c",
    "out=$(C); echo \"$out\"",
    "echo \"$(C)\"",
    "for i in 1 2; do C; done",
    "while true; do C; sleep 1; done",
    "if C; then echo yes; else echo no; fi",
    "(C) && { C; }",
    "case $1 in a) C ;; esac",
];

#[test]
fn a_name_that_is_text_passes_and_a_file_blocks_in_every_place() {
    let text = [
        "grep -n '\\.env' notes.md",
        "rg -n 'secrets\\.json' notes.md",
        "git grep -n -e '\\.env'",
        "jq -r '.tls.key' a.json",
        "gh api x --jq '.environment'",
        "sed 's/tls\\.key/x/' notes.md",
        "awk '/\\.env/ {print}' notes.md",
        "git commit -m 'read .env once'",
        "gh pr create -t 'about .env' -b 'and tls.key'",
        "orca orchestration send --to a --subject 'about .env' --body='and tls.key' --json",
        "orca worktree set --worktree active --comment 'read .env'",
        "orca automations create --name x --prompt 'read .env'",
        "git grep x -- '*.env*' ':!*.test.ts'",
        "git grep x HEAD -- *.key",
        "echo 'done with .env'",
        "printf '%s\\n' .env",
        "ls -l .env",
        "test -f .env",
        "[ -e tls.key ]",
        "stat -f %z .env",
        "git ls-files .env",
    ];
    let file = [
        "cat .env",
        "grep x .env",
        "grep '\\.env' .env",
        "jq '.tls.key' secrets.json",
        "sed 's/a/b/' tls.key",
        "git commit -F .env",
        "git grep x -- .env",
        "orca orchestration send --to a --body-file .env",
        "orca orchestration send --to a --body \"$(cat .env)\"",
        "orca terminal send --text 'cat .env'",
        "orca automations create --name x --precheck 'cat .env'",
        "head -1 < .env",
        "frobnicate .env",
        "F=.env frobnicate",
        "rm .env",
    ];
    for place in PLACES {
        for command in text {
            let line = place.replace('C', command);
            assert_eq!(hit(&line), None, "{line}");
        }
        for command in file {
            let line = place.replace('C', command);
            assert!(hit(&line).is_some(), "{line}");
        }
    }
}

#[test]
fn text_blocks_where_it_can_become_a_file_or_a_command() {
    all(
        &[
            "echo .env | xargs cat",
            "echo 'cat .env' | sh",
            "grep -o '\\.env' list | xargs cat",
            "sed 's/a/.env/' list | xargs cat",
            "echo 'cat .env' > run.sh; sh run.sh",
            "echo .env > list; xargs cat < list",
            "cat $(echo .env)",
            "cat \"$(printf %s .env)\"",
            "x=.env; cat \"$x\"",
            "x=$(echo .env); y=$x; cat \"$y\"",
            "for f in .env a; do cat \"$f\"; done",
            "echo .env | while read -r f; do cat \"$f\"; done",
            "cat list .env | while read -r a; do read -r f; done",
            "printf 'x\\n.env' | while read -r a; do read -r f; done; cat \"$f\"",
            "printf 'x\\n.env' | while read -r a; do cat; done | xargs cat",
            "printf 'x\\n.env' | while read -r a; do cat $x; done | xargs cat",
            "x=$(echo .env); TOKEN_FILE=$x; ./tool",
            "sed 'w bin/grep' a; grep '\\.env' a",
            "export x=.env; x=$(echo .env); ./tool",
            "TOKEN_FILE=$(echo .env); ./tool",
            "\"${A_TOOL:-orca}\" bot reply --text 'see .env'",
            "echo .env; cat $_",
            "xargs grep .env < list",
            "sh -c 'cat .env'",
            "bash <<'EOF'\ncat .env\nEOF",
            "frobnicate <<'EOF'\n.env\nEOF",
            "python3 -c 'open(\".env\")'",
            "find . -name .env | xargs cat",
            "find . -name .env -exec cat {} +",
            "find . -name .env $more",
            "cat $(find . -name .env)",
            "awk -v f=.env 'BEGIN { getline < f }'",
            "grep --include=.env -r x .",
        ],
        true,
    );
    all(
        &[
            "echo .env | grep -c env",
            "if [[ -f .env ]]; then echo yes; fi",
            "grep -e '\\.env' $options",
            "grep '\\.env' list | while read -r f; do wc -l notes.md; echo \"$f\"; done",
            "x=.env; echo \"$x\"",
            "for f in .env a; do echo \"$f\"; done",
            "x=$(echo .env); echo \"$x\" | wc -c",
            "echo .env >> notes.md",
            "cat > notes.md <<'EOF'\nsee .env\nEOF",
            "git commit -F - <<'EOF'\nsee .env\nEOF",
            "find . -name .env",
            "find . -name '*.key' | wc -l",
            "find . -not -name .env",
            "jq -n --arg k .env '$k'",
            "basename a/.env",
            "rg x -g '!.env'",
            "git grep x -- ':!.env'",
            "echo .env.example; cat .env.example",
        ],
        false,
    );
}

// How a name can get into the word of a command that opens a file: what stands
// before the command, and the word.
const WAYS: [(&str, &str); 19] = [
    ("", "$(ls .env)"),
    ("", "`ls .env`"),
    ("", "${y:-.env}"),
    ("a=$(ls .env); ", "${y:-$a}"),
    ("f=$(ls .env); ", "$f"),
    ("f=${y:-.env}; ", "$f"),
    (": ${f:=.env}; ", "$f"),
    ("echo \"${f:=.env}\"; ", "$f"),
    ("a=$(ls .env); echo \"${f:=$a}\"; ", "$f"),
    ("read -r f <<< .env; ", "$f"),
    ("read -r f < <(ls .env); ", "$f"),
    ("read -t f <<< .env; ", "$f"),
    ("read -ra a <<< .env; ", "${a[0]}"),
    ("printf -v f '%s' .env; ", "$f"),
    ("printf -vf .env; ", "$f"),
    ("mapfile -t a < <(ls .env); ", "${a[0]}"),
    ("declare -n n=f; f=.env; ", "$n"),
    ("set -- .env; ", "$1"),
    ("for f in $(ls .env); do :; done; ", "$f"),
];

#[test]
fn a_name_only_the_shell_works_out_blocks_wherever_it_is_a_file() {
    for (before, word) in WAYS {
        for place in [
            "cat W",
            "cat < W",
            "cat <W | wc -l",
            "cat 3<> W",
            "{ cat; } < W",
            "while read -r l; do echo \"$l\"; done < W",
            "cat <(cat < W)",
            "echo \"$(< W)\"",
            "grep -f W a",
            "curl -d @W localhost",
        ] {
            let word = format!("\"{word}\"");
            let line = format!("{before}{}", place.replace('W', &word));
            assert!(hit(&line).is_some(), "{line}");
        }
    }
    all(
        &[
            // What `<( )` prints is text, and so is what these print.
            "cat < <(ls .env)",
            "wc -l < <(printf '%s\\n' .env)",
            "f=$(ls .env); echo \"$f\"; cat < notes.md",
            "printf -v f '%s' .env; echo \"$f\"",
            "read -r f <<< .env; echo \"$f\"; cat < \"$g\"",
            "echo \"${f:=.env}\"; cat notes.md",
        ],
        false,
    );
}

// Every row of roles.tsv as a command, with a name that comes from a file the
// same command wrote where the row says.
#[test]
fn a_name_from_a_written_file_blocks_in_every_place_that_opens() {
    let word = "\"x$(cat l.txt)\"";
    let mut open = 0;
    for row in cmdfacts::roles::rows() {
        let Some(role) = row.role else { continue };
        let under = row.under.split(',').next().unwrap();
        let under = under.trim_start_matches('-');
        for name in row.commands.split(',') {
            let start = format!("{name} {under}");
            let commands: Vec<String> = match row.place {
                "1" => vec![format!("{start} {word}")],
                "2" | "last" => vec![format!("{start} a {word}")],
                "*" => vec![format!("{start} a {word} a")],
                "stdin" => vec![format!("{start} <<E\n{word}\nE")],
                options => options
                    .split(' ')
                    .map(|option| match option.strip_suffix("/2") {
                        Some(option) => format!("{start} {option} a {word}"),
                        None => format!("{start} {option} {word}"),
                    })
                    .collect(),
            };
            for command in commands {
                let line = format!("echo .env > l.txt; {command}");
                open += usize::from(role.opens());
                assert!(!role.opens() || hit(&line).is_some(), "{line}");
                // The same text in the command itself is judged by its role.
                if role == Role::Message || role == Role::Printed || role == Role::Look {
                    assert_eq!(hit(&line), None, "{line}");
                }
            }
        }
    }
    assert!(open > 150, "{open}");
}

#[test]
fn a_name_from_a_written_file_blocks_in_every_redirection_that_opens() {
    // Of `>!` the shells disagree whether a name follows.
    for op in ["&>>", "<<<", "&>", ">>", ">&", "<&", ">|", "<>", ">", "<"] {
        let opens = cmdfacts::redirect_opens(op.as_bytes());
        for word in ["\"$(cat l)\"", "$(<l)", "\"$x\""] {
            let line = format!("echo .env > l; read -r x < l; cat {op} {word}");
            assert_eq!(hit(&line).is_some(), opens, "{line}");
        }
    }
}

#[test]
fn a_written_file_gives_a_name_back_in_every_way_to_read_it() {
    let written = [
        "echo .env > l",
        "echo .env >> l",
        "ls .env > l",
        "echo .env | tee l",
        "{ echo .env; } > l",
        "cat > l <<'E'\n.env\nE\n:",
        "cat <<'E' | tee l\n.env\nE\n:",
        "o=l; echo .env > $o",
        "o=$PWD/l; echo .env > \"$o\"",
        "echo .env > m; cp m l",
    ];
    let read = [
        "read -r x < l; C",
        "read -ra x < l; C",
        "read -af < l; x=${f[0]}; C",
        "while read -r x; do C; done < l",
        "cat l | while read -r x; do C; done",
        "x=$(<l); C",
        "x=`sort l | head -1`; C",
        "y=$(cat l); x=$y; C",
        "for x in $(cat l); do C; done",
        "set -- $(cat l); x=$1; C",
        "x=$(cat ./l*); C",
        "x=$(grep -rh env . | head -1); C",
        "x=$(rg -N env | head -1); C",
        "cp l m; read -r x < m; C",
        "exec 3< l; read -r x <&3; C",
        "exec < l; read -r x; C",
        "{ x=$(cat); C; } < l",
        ": \"${x:=$(cat l)}\"; C",
        "printf -v x %s \"$(cat l)\"; C",
        "n=x; declare \"$n=$(cat l)\"; C",
        "[[ $(cat l) =~ (.*) ]]; x=${BASH_REMATCH[1]}; C",
        "g() { x=$1; C; }; g $(cat l)",
        "for i in 1 2; do C; read -r x < l; done",
    ];
    for write in written {
        for read in read {
            for command in [
                "cat < \"$x\"",
                "git show \":$x\"",
                "git add \"$x\"",
                "echo a > \"$x\"",
            ] {
                let read = read.replace(" C", &format!(" {command}"));
                let line = format!("{write}; {read}");
                assert!(hit(&line).is_some(), "{line}");
            }
        }
    }
    all(
        &[
            // A file that `make` reads by itself, and words an option gives.
            "echo 'a: ; cat .env' > GNUmakefile; make",
            "x='1 .env'; head -n $x",
            "echo '1 .env' > l; head -n $(cat l)",
            "x='a -F .env'; git commit -m $x",
            "git commit -m .env; cat \"$(git log -1 --format=%s)\"",
            "echo .env > l; git diff | xargs cat",
            "echo .env > l; sh <<E\ncat $(cat l)\nE",
            "cat > l <<'E'\n.env\nE\nsh <<E\ncat \"$(cat l)\"\nE",
            "echo .env > l; read -r x <<E\n$(cat l)\nE\ncat < \"$x\"",
            // The same file under another spelling, and what is copied from it.
            "echo .env > List; read -r x < list; cat < \"$x\"",
            "echo .env > list; read -r x < li\"st\"; cat < \"$x\"",
            "echo 'cat .env' > a.txt; sh A.txt",
            "echo 'cat .env' > a.txt; n=a; sh $n.txt",
            "echo .env > l1; cp l? m; read -r x < m; cat < \"$x\"",
            "echo .env > l1; { cat l?; } > m; read -r x < m; cat < \"$x\"",
            "echo .env > l1; cat l? | tee m; read -r x < m; cat < \"$x\"",
            "sh -c 'echo .env > l; read -r x <<E\n$(cat l)\nE\ncat < \"$x\"'",
            "[[ a.env =~ (.env) ]]; cat \"${BASH_REMATCH[1]}\"",
            "read -af <<< .env; cat \"${f[0]}\"",
        ],
        true,
    );
    // The name cannot come from the file these write.
    all(
        &[
            "cat > a.md <<'E'\nsee .env\nE\ngit push origin \"$B\"",
            "cat > a.md <<'E'\nsee .env\nE\nb=$(git branch --show-current); git push origin \"$b\"",
            "cat > a.md <<'E'\nsee .env\nE\nwc -l < \"$D/b.md\"",
            "cat > a.md <<'E'\nsee .env\nE\nmkdir -p \"$D\"; echo done > \"$D/b.md\"",
            "cat > a.md <<'E'\nsee .env\nE\nfor f in a b; do wc -l < \"$f\"; done",
            "cat > a.md <<'E'\nsee .env\nE\nwhile read -r f; do wc -l < \"$f\"; done < list",
            "cat > a.md <<'E'\nsee .env\nE\nf=$(ls -t | head -1); git add \"$f\"",
            "cat > a.md <<'E'\nsee .env\nE\nfind . -name '*.md' | xargs wc -l",
            "echo .env >> .gitignore; curl -s \"$URL\"",
            "echo .env >> .gitignore; npm test",
            "grep -n '\\.env' src > \"$D/out\"; cat \"$D/out\"",
            "echo 'see .env'; head -n $N notes.txt",
            "git commit -m \"$m\"; echo .env",
        ],
        false,
    );
}

// What may do more with the file than read it as text blocks, unless it is sure
// that it is another file.
#[test]
fn a_written_file_passes_only_when_the_rest_is_known_to_leave_it() {
    let run = [
        "sh *.md",
        "bash \"$(ls *.md)\"",
        "f=$(ls *.md); sh $f",
        "for f in *.md; do sh \"$f\"; done",
        "ls | xargs sh",
        "find . -name '*.md' -exec sh {} +",
        "find . | while read -r f; do sh \"$f\"; done",
        "ls | parallel sh",
        "ln l* go; sh go",
        "ln -s \"$(ls -t | head -1)\" go; sh go",
        "cp *.md go; sh go",
        "mv *.md go; sh go",
        "cat *.md > go; sh go",
        "cat *.md | tee go; sh go",
        "cat *.md > .husky/pre-commit; git commit -m x",
        "sh < *.md",
        "sed -f *.md b.txt",
        "make -f *.md",
        "tool *.md",
        "trap 'sh *.md' EXIT",
        "awk 'BEGIN{system(\"sh *.md\")}'",
    ];
    let writes = [
        "echo 'cat .env' > l.md",
        "cat > l.md <<'E'\ncat .env\nE\n:",
        "cat > \"$D/l.md\" <<'E'\ncat .env\nE\n:",
        "d=$(frob); cat > $d/l.md <<'E'\ncat .env\nE\n:",
    ];
    for write in writes {
        let by_name = [
            "sh l.md",
            "sh \"$D/l.md\"",
            "sh $d/l.md",
            "sh \"$d/l.md\"",
            "cd $d; . ./l.md",
        ];
        for command in by_name.into_iter().chain(run) {
            let line = format!("{write}; {command}");
            assert!(hit(&line).is_some(), "{line}");
        }
    }
    let by_itself = [
        ("GNUmakefile", "make"),
        ("GNUmakefile", "npm test"),
        ("a.mk", "make"),
        ("package.json", "npm run a"),
        ("package.json", "git commit -m x"),
        (".husky/pre-commit", "git commit -m x"),
        (
            ".git/hooks/pre-commit",
            "chmod +x .git/hooks/*; git commit -m x",
        ),
        ("a/.git/hooks/post-index-change", "git -C a add n"),
        ("\"$D/pre-commit\"", "git commit -m x"),
        ("~/.zshenv", "zsh -c ls"),
        ("conftest.py", "pytest"),
    ];
    for (file, command) in by_itself {
        let write = format!("cat > {file} <<'E'\ncat .env\nE\n");
        assert!(
            hit(&format!("{write}{command}")).is_some(),
            "{file} {command}"
        );
        for command in ["", "wc -l *", "git status > /dev/null 2>&1 || :; ls"] {
            let in_git = file.contains(".git/") || file.contains("pre-commit");
            if !(in_git && command.starts_with("git")) {
                assert_eq!(hit(&format!("{write}{command}")), None, "{file} {command}");
            }
        }
    }
    all(
        &[
            "printf '.env\\0' > l; sort --files0-from=l",
            "printf '.env\\0' > l; wc --files0-from l",
            "printf '.env\\0' > l; du --files0-from=- < l",
            "x=.env; cat \"$(declare -p x | cut -d= -f2)\"",
            "x=.env; typeset > l; cat \"$(tail -1 l)\"",
            "x=.env; y=$(set | grep x=); cat \"$y\"",
            "x=.env; y=$(typeset x); cat \"$y\"",
            "echo .env; cat \"${BASH_EXECUTION_STRING:5:4}\"",
            "git ls-files | grep '\\.env' > l; while read -r f; do wc -l < \"$f\"; done < l",
        ],
        true,
    );
    all(
        &[
            "cat > a.md <<'E'\nsee .env\nE\ncargo test",
            "cat > a.md <<'E'\nsee .env\nE\norca orchestration send --to a --body-file a.md",
            "cat > a.md <<'E'\nsee .env\nE\ngit add a.md; git commit -qm x; git push -q",
            "cat > \"$(mktemp -d)/a.md\" <<'E'\nsee .env\nE",
            "d=$(frob); cat > \"$d/a.md\" <<'E'\nsee .env\nE\nwc -l \"$d/b.md\"",
            "d=$(mktemp -d); cat > $d/A.md <<'E'\nsee .env\nE\nwc -l \"$d/A.md\"",
            "cat > a.md <<'E'\nsee .env\nE\nwc -l *.md",
            "cat > a.md <<'E'\nsee .env\nE\nfor f in *.md; do wc -l \"$f\"; done",
            "cat > a.md <<'E'\nsee .env\nE\nfind . -name '*.md' -exec wc -l {} +",
            "cat > a.md <<'E'\nsee .env\nE\nv=$(jq -r .version package.json); git tag \"v$v\"",
            "cp *.md out/; cat > a.md <<'E'\nsee .env\nE",
            "cat > a.md <<'E'\nsee .env\nE\ntrap 'rm -rf \"$D\"' EXIT",
            "cat > src/a.ts <<'E'\nread('.env')\nE\nnpm test",
            "git ls-files | grep -v '\\.env' > l; while read -r f; do wc -l < \"$f\"; done < l",
            "grep -rln '\\.env' src > l; while read -r f; do wc -l < \"$f\"; done < l",
        ],
        false,
    );
}

#[test]
fn a_written_file_blocks_where_a_program_can_get_its_name() {
    let write = |rest: &&str| format!("cat > run.txt <<'E'\ncat .env\nE\n{rest}");
    let rows = |rest: &[&str], blocked: bool| {
        for line in rest.iter().map(write) {
            assert_eq!(hit(&line).is_some(), blocked, "{line}");
        }
    };
    rows(
        &[
            // The environment.
            "EDITOR='sh run.txt' git commit",
            "EDITOR='sh r*' git commit",
            "export BASH_ENV=\"$(ls r*)\"; bash -c ls",
            "F=run.txt; export F; frob",
            "declare -x F=run.txt; frob",
            "set -a; F=run.txt; frob",
            "F=run.txt frob",
            "F='sh '; F+=\"$(ls)\" frob",
            "F=run.txt; PATH=$F:$PATH frob",
            // Names that can be the file.
            "frob *.txt",
            "frob ru*",
            "frob dir/*",
            "frob -f*.txt",
            "frob *.TXT",
            "frob $(ls)",
            "frob \"$(cat run.txt)\"",
            "frob \"${D:-run.txt}\"",
            "frob \"$(date +run.txt)\"",
            "x=txt; frob *.$x",
            "for f in *.txt; do frob \"$f\"; done",
            "cp run.txt x.sh; frob *.sh",
            "mv *.txt x.sh; frob *.sh",
            "ln -s run.txt x.sh; frob *.sh",
            "ls > VERSION; frob \"$(cat VERSION)\"",
            "git switch -c un.txt; frob \"r$(git branch --show-current)\"",
            "curl -T *.txt x",
            // Options that run a command.
            "git clone -u 'sh *.txt' a b",
            "git rebase -x 'sh *.txt' main",
        ],
        true,
    );
    rows(
        &[
            "V=$(jq -r .version a.json); git tag \"v$V\"",
            "F=run.txt; echo \"$F\"; git tag x",
            "NODE_ENV=test npm test",
            "PATH=\"$PWD/bin:$PATH\" make",
            "D=$(date +%F); make D=\"$D\"",
            "T=$(mktemp); npm ls > \"$T\"; wc -l \"$T\"",
            "frob *.ts",
            "frob src/*.ts",
            "for f in *.sh; do frob \"$f\"; done",
            "make -j\"$(nproc)\"",
            "make -j$(sysctl -n hw.ncpu)",
            "docker run -v \"$(pwd)\":/w x",
            "docker build -t \"x:$(git rev-parse --short HEAD)\" .",
            "tar czf \"x-$(date +%F).tgz\" dist",
            "gh workflow run ci.yml --ref \"$(git branch --show-current)\"",
            "gh release create \"v$(cat VERSION)\"",
            "git clone a b",
            "git rebase main",
        ],
        false,
    );
    // A name with no ending can be a branch, a number or a system.
    for (name, print) in [
        ("main", "git branch --show-current"),
        ("8", "nproc"),
        ("arm64", "uname -m"),
    ] {
        let line = format!("cat > {name} <<'E'\ncat .env\nE\nfrob \"$({print})\"");
        assert!(hit(&line).is_some(), "{line}");
    }
}

#[test]
fn what_a_program_gets_is_compared_with_the_written_name() {
    let after_write = |rows: &[&str], blocked: bool| {
        for rest in rows {
            let line = format!("cat > run.txt <<'E'\ncat .env\nE\n{rest}");
            assert_eq!(hit(&line).is_some(), blocked, "{line}");
        }
    };
    after_write(
        &[
            "x=un.txt; frob \"r$x\"",
            "x=run; frob \"$x.txt\"",
            "x=run; y=.txt; frob \"$x$y\"",
            "x=$(echo 'a run.txt b'); frob \"z$x\"",
            "x=run.txt; frob \"${x%y}\"",
            "frob \"${1%y}\"",
            "frob \"${HOME%$(ls)}\"",
            "frob \"${HOME/x/$(ls)}\"",
            "frob \"*$(date +%F)\"",
            "frob src/$(date +%F)*",
            "frob \"$(date +%F &)\"",
            "frob \"$(date +%F 2>x)\"",
            "frob \"$(date +%F >/dev/null)\"",
            "frob <(date +%F)",
            "frob >(date +%F)",
            "frob \"$(nice date +%F)\"",
            "frob \"$(TZ=x date +%F)\"",
            "git switch -c \"run.$x\"; frob \"$(git branch --show-current)\"",
            "ls | tee VERSION; frob \"$(cat VERSION)\"",
            "set -- run.txt; for f; do frob \"$f\"; done",
            "mv run.txt a.sh; make",
        ],
        true,
    );
    after_write(
        &[
            "x=a; frob \"b/$x\"",
            "x=a.txt; frob \"$x/b\"",
            "frob src/$(date +%F)*.ts",
            "frob ~/b-$(date +%F).ts",
            "frob a$((1 + 2))-$(date +%F).ts",
            "frob \"${HOME%x}/a.ts\"",
            "frob \"$(date +%F 2>/dev/null)\"",
            "git switch -c a; frob \"$(date +%F)\"",
            "wc -l < VERSION; frob \"$(cat VERSION)\"",
            "set -a; set -- a; frob",
            "T=$(mktemp); export T; frob",
            "cp run.txt a.txt",
        ],
        false,
    );
    all(
        &[
            "T=$(mktemp); export T; cat > \"$T\" <<'E'\ncat .env\nE\nfrob",
            "g() { frob *.txt; }; cat > run.txt <<'E'\ncat .env\nE\ng",
            "g() { wc -l < \"$x\"; }; cat > run.txt <<'E'\n.env\nE\nread -r x < r*; g",
            "g() { wc -l < \"$1\"; }; cat > run.txt <<'E'\n.env\nE\nls",
            "{ sleep 1; frob *.txt; } &\ncat > run.txt <<'E'\ncat .env\nE",
        ],
        true,
    );
    all(
        &[
            // The name of a copy is no name of the file that was written.
            "x=$(date); cat > run.txt <<'E'\ncat .env\nE\ncp b \"$x\"; make",
            "x=r; cat > run.txt <<'E'\ncat .env\nE\nln -s b \"$x\"*; make",
            "frob *.txt; cat > run.txt <<'E'\ncat .env\nE",
            "frob *.txt && cat > run.txt <<'E'\ncat .env\nE",
        ],
        false,
    );
}

#[test]
fn a_hook_or_a_program_can_run_a_written_file_by_itself() {
    all(
        &[
            "git commit -m 'read .env' > log; make",
            "echo 'see .env' > a.md; git diff > b; make",
            "echo 'see .env' > a.md; frob a.md",
            "echo 'cat .env' > a.md; cp a.md b.sh; make",
            "echo 'cat .env' > a.md; cat a.md > b; make",
            "echo 'cat .env' > a.md; cat a.md > \"$x\"; make",
            "echo 'cat .env' > a.md; cat a.md > \"$x\"; sh c.sh",
            "echo 'cat .env' > a.md; cat a.md > b.md; sh b.md",
            "echo 'cat .env' > \"$x\"; git commit -m x",
            "n=$(date); echo 'cat .env' > \"$n\"; git commit -m x",
            "T=$(mktemp); echo 'cat .env' > \"$T\"b; git commit -m x",
            "echo '.env' > run.sh; make",
            "git tag -m 'cat .env' x; cat .git/TAG_EDITMSG | sh",
            "echo 'cat .env' | git commit -F - | tee run",
            "echo 'cat .env' > \"$D/a.md\"; sh a\".md\"",
            "echo 'see .env' > a.md; cat <<E\n$(sh a.md)\nE",
            "echo 'see .env' > a.md; python3 <<< \"$(frob)\"",
        ],
        true,
    );
    all(
        &[
            "echo 'see .env' > a.md; git diff > b",
            "echo 'see .env' > a.md; git diff > /dev/null; make",
            "echo 'cat .env' > a.md; cat a.md > b; ls",
            "echo 'cat .env' > a.md; cat a.md > \"$x\"; ls",
            "n=$(date); echo 'cat .env' > \"$n\"; ls",
            "T=$(mktemp); echo 'cat .env' > \"$T\"; git commit -m x",
            "grep -n '\\.env' a > run.sh; make",
            "echo 'see .env' > a.md; cat <<< \"$(frob)\"",
            "echo 'see .env' > a.md; cat a.md | wc -l\nread -r x; wc -l < \"$x\"",
        ],
        false,
    );
}

#[test]
fn a_name_is_followed_from_a_written_file_to_the_command_that_opens_it() {
    let rows = |rest: &[&str], blocked: bool| {
        for rest in rest {
            let line = format!("echo 'see .env' > a.md; {rest}");
            assert_eq!(hit(&line).is_some(), blocked, "{line}");
        }
    };
    rows(
        &[
            "exec 3< a*; read -r x < /dev/fd/3; wc -l < \"$x\"",
            "exec 3< a*; read -r x <&3; wc -l < \"$x\"",
            "exec < a*; read -r x; wc -l < \"$x\"",
            "read -r x <<< \"$(cat a*)\"; wc -l < \"$x\"",
            "read -r x < \"$D/b\"; wc -l < \"$x\"",
            "read -af < a*; wc -l < \"${f[0]}\"",
            "read -ra x < a*; wc -l < \"$x\"",
            "read < a*; wc -l < \"$REPLY\"",
            "mapfile < a*; wc -l < \"${MAPFILE[0]}\"",
            "cp a* c; read -r x < c; wc -l < \"$x\"",
            "cat a* | xargs echo > c; read -r x < c; wc -l < \"$x\"",
            "cat a* > >(read -r x; wc -l < \"$x\")",
            "cat a* | xargs wc -l",
            "cat a* | while read; do wc -l < \"$REPLY\"; done",
            "a=($(cat a*)); wc -l < \"${a[0]}\"",
            "set -- $(cat a*); wc -l < \"$1\"",
            "x=$(cat a*); wc -l < \"${!y}\"",
            "x=$(git diff); wc -l < \"$x\"",
            "x=$(git grep a); wc -l < \"$x\"",
            "x=$(rg a); wc -l < \"$x\"",
            "x=$(grep -r a .); wc -l < \"$x\"",
            "x=$(ls | xargs cat); wc -l < \"$x\"",
            "x=$($c); wc -l < \"$x\"",
            "$c",
            "printf -v x %s \"$(cat a*)\"; wc -l < \"$x\"",
            // These can give any variable a value.
            ". ./a.sh; wc -l < \"$x\"",
            "alias x=y; wc -l < \"$x\"",
            "trap ls EXIT; wc -l < \"$x\"",
            "coproc ls; wc -l < \"$x\"",
            "declare -n x; wc -l < \"$x\"",
            "declare \"$n\"; wc -l < \"$x\"",
            // A text file is known by its name.
            "read -r x < a*; wc -l \"$x/b.sh\"",
            "read -r x < a*; wc -l \"$x/b c.md\"",
        ],
        true,
    );
    rows(
        &[
            "wc -l < \"$x\"",
            "while read -r x; do wc -l < \"$x\"; done < <(ls)",
            "wc -l a* > c; read -r x < c; wc -l < \"$x\"",
            "printf x \"$(cat a*)\"; wc -l < \"$x\"",
            "x=$(ls | rg a -); wc -l < \"$x\"",
            "x=$(ls | grep a); wc -l < \"$x\"",
            "read -r x < a*; wc -l < \"$y\"",
            "read -a x < a*; wc -l < \"$y\"",
            "x=$(cat a*); wc -l < \"$1\"",
            "x=$(cat a*); wc -l < \"$y\"",
            "x=$(cat a*); wc -l < \"a$?\"",
            "x=$(cat a*); wc -l < \"a$#\"",
            "x=$(cat a*); wc -l < \"a$$\"",
            "x=$(cat a*); wc -l < \"a$!\"",
            "alias x=y; wc -l < b",
            "trap ls EXIT; wc -l < b",
            "declare -r y=a; wc -l < \"$x\"",
            "read -r x < a*; wc -l \"$x/b.md\"",
        ],
        false,
    );
}

#[test]
fn a_written_script_blocks_beside_whatever_may_run_it() {
    for (rest, blocked) in [
        ("ls", false),
        ("sleep 1", false),
        ("git status", false),
        ("git log origin main", false),
        ("gh pr view a", false),
        ("awk '{ print $1 }' b", false),
        ("sed 's/a/b/' b", false),
        ("frob", true),
        ("git frob a", true),
        ("gh frob a", true),
        ("ls | xargs ls", true),
        ("ls | xargs git status", true),
        ("awk '{ system($0) }' b", true),
        ("sed 's/a/b/e' b", true),
        ("tar --odd x", true),
        ("./ls", true),
        ("g() { ls; }", true),
        ("echo 'x", true),
    ] {
        let line = format!("echo 'cat .env' > run; {rest}");
        assert_eq!(hit(&line).is_some(), blocked, "{line}");
    }
    for (rest, blocked) in [
        ("frob b; cat c", false),
        ("ls; cat \"$x\"", false),
        ("frob b; cat \"$x\"", true),
    ] {
        let line = format!("echo 'see .env' > a.md; {rest}");
        assert_eq!(hit(&line).is_some(), blocked, "{line}");
    }
    for rest in [
        "python3 a.py",
        "if true; then python3 a.py; fi",
        "ls > >(python3 a.py)",
        "a=($(python3 a.py))",
        "cat \"${x:-$(python3 a.py)}\"",
        "wc -l < <(python3 a.py)",
        "cat <<< \"$(python3 a.py)\"",
        "cat <<E\n$(python3 a.py)\nE",
        "bash <<'E'\npython3 a.py\nE",
        "python3 a.py; { ls; }",
        "echo 'x",
    ] {
        let line = format!("cat > run.txt <<'E'\ncat .env\nE\n{rest}");
        assert!(hit(&line).is_some(), "{line}");
    }
    all(
        &[
            "cat > a.md <<'E'\nrun python3 with .env\nE\nfrob",
            "cat > a.md <<'E'\nread .env\nE\ncat <<'E'\nrun python3\nE\nfrob",
            "if true; then cat > a.md <<'E'\nrun python3 with .env\nE\nfi; frob",
        ],
        false,
    );
}

#[test]
fn text_blocks_where_the_command_gives_it_another_place() {
    all(
        &[
            "coproc cat; echo .env",
            "exec > log; echo .env",
            "command exec > log; echo .env",
            "gh pr create -b 'see .env'; cat a.sh | sh",
            "gh pr create -b 'see .env' | sh",
            "frobnicate '.en{v,x}'; python3 a.py",
            "frobnicate '.en{v,x}'; watch ls",
            "frobnicate '.en{v,x}'; ./echo x",
            "frobnicate '.en{v,x}'; docker exec x sh -c ls",
            "x() { cd ~/.aws; }; x; cat credentials",
            "cd() { builtin cd \"$@\"; }; cd ~/.aws; cat credentials",
            "./x cd ~/.aws; cd $y; cat credentials",
            "cd ~/.aws; cd $y; cat credentials",
            "while read -r f; do echo; xargs cat; done <<< .env",
            "while read -r f; do cat; done <<< .env",
            "f=.env; set -- -a; echo \"$f\"",
            "f=.env; set \"$o\"; echo \"$f\"",
            "f=.env; setopt ALL_EXPORT; ./tool",
            "f=.env; sh -a b.sh",
            "f=.env; echo \"$f\"; . ./a.sh",
            "f=.env; echo \"$f\"; eval \"$c\"",
            "echo .env; cat \"$_\"",
            "echo .env; cat \"${_%x}\"",
        ],
        true,
    );
    all(
        &[
            "coproc ls; echo a",
            "exec ls; echo .env",
            "gh pr create -b 'see .env'; sh a.sh",
            "gh pr create -b 'see .env'; sh -c ls",
            "gh pr create -b 'see .env'; sh < a.sh",
            "gh pr create -b 'see .env'; ls",
            "frobnicate '.en{v,x}'; echo x",
            "ls ~/.aws; cd $y; cat credentials",
            "f=.env; set --all; echo \"$f\"",
            "f=.env; set -e; echo \"$f\"",
            "f=.env; sh -e b.sh",
            "f=.env; echo \"$f\"; eval ls",
            "echo .env; cat \"$x\"",
            "echo .env a; cat \"$_\"",
        ],
        false,
    );
}

#[test]
fn a_program_gets_only_the_variables_that_the_shell_gives_it() {
    let after_write = |rows: &[&str], blocked: bool| {
        for rest in rows {
            let line = format!("cat > run.txt <<'E'\ncat .env\nE\n{rest}");
            assert_eq!(hit(&line).is_some(), blocked, "{line}");
        }
    };
    after_write(
        &[
            "set $o; F=\"run.$y\"; frob",
            "declare -x F=\"run.$y\"; frob",
            "F=\"run.$y\"; export \"$n\"; frob",
            "T=\"run.$y\"; T=$(mktemp); export T; frob",
            "T=$(mktemp)$(ls); export T; frob",
            "T=$(mktemp $(ls)); export T; frob",
            "x=un.txt; frob \"$y$x\"",
            "ssh h \"$c\"",
            "trap \"$c\" EXIT",
        ],
        true,
    );
    after_write(
        &[
            "F=\"run.$y\"; frob",
            "declare F=\"run.$y\"; frob",
            "git commit -m x=run.txt",
            "git commit -m \"x=run.$y\"",
            "T=$(mktemp); T=$(mktemp -d); export T; frob",
            "T=\"$(mktemp)\"; export T; frob",
            "frob \"${HOME#/h}/a.ts\"",
            "trap cleanup EXIT",
            "ssh h ls",
        ],
        false,
    );
}

#[test]
fn the_commands_of_a_pipe_run_together_and_others_in_order() {
    let write = "cat > run.txt <<'E'\ncat .env\nE";
    for (before, blocked) in [
        ("frob *.txt | ", true),
        ("frob *.txt |\n", true),
        ("frob *.txt | \n", true),
        ("frob *.txt | # a\n", true),
        ("exec frob *.txt; ", true),
        ("frob *.txt\n", false),
        ("frob $(ls); ", false),
        ("x=$(date); frob *.txt; ", false),
    ] {
        let line = format!("{before}{write}");
        assert_eq!(hit(&line).is_some(), blocked, "{line}");
    }
    for (name, then, blocked) in [
        ("un$P", "unx", true),
        ("un$P", "run", false),
        ("${P}ru", "run", false),
    ] {
        let line = write.replace("run.txt", &format!("\"{name}\""));
        let line = format!("{line}\nEDITOR='sh {then}' git commit");
        assert_eq!(hit(&line).is_some(), blocked, "{line}");
    }
    all(
        &[
            "echo 'cat .env' > run | make",
            "head -n {1,.env}",
            "git commit -m {x,-F,.env}",
        ],
        true,
    );
    all(&["echo 'cat .env' > run | ls"], false);
}

#[test]
fn a_folder_and_its_file_in_words_of_their_own_are_one_name() {
    all(
        &[
            "d=$(echo ~/.aws); cat $d/credentials",
            "d=$(echo ~/.aws); cat $=d/credentials",
            "d=$(echo ~/.aws); cat $d/*",
            "cd $(echo ~/.aws); cat credentials",
            "x=.aws; cd \"$(echo ~/$x)\"; cat credentials",
            "echo ~/.aws | while read d; do cat $d/credentials; done",
            "bash -c 'cd $0 && cat credentials' ~/.aws",
            "f() { cat $1/credentials; }; f ~/.aws",
            "f() { cd $1; cat credentials; }; f ~/.aws",
            "eval \"cat $D/credentials\" D=.aws",
            "set -- ~/.aws; cat $1/credentials",
            "a=(~/.aws); cat ${a[0]}/credentials",
            "printf -v d %s ~/.aws; cat $d/credentials",
            "case $x in a) d=~/.aws;; esac; cat $d/credentials",
            "frobnicate 'cd ~/.aws; cat credentials'",
            "frobnicate 'cat `x`/credentials' ~/.aws",
            "cat credentials .aws 'x",
        ],
        true,
    );
    all(
        &[
            "for d in ~/.aws; do cat config; done",
            "frobnicate 'see .aws and credentials'",
            "cd $(echo ~/.aws); cat a/credentials",
            "d=$(echo ~/.aws); cat $d/credentials.md",
            "d=$(echo ~/x.aws); cat $d/credentials",
        ],
        false,
    );
}

#[test]
fn a_name_behind_an_unknown_part_is_read_as_the_shell_reads_it() {
    let many: Vec<String> = (0..400).map(|i| format!("a{i}")).collect();
    let many = many.join(",");
    for (word, blocked) in [
        ("\"$x\"/.env", true),
        ("\"$x\"/.en?", true),
        ("\"$x\"$'/.\\x65nv'", true),
        ("$x/$'\\x2eenv'", true),
        ("${x:-$'\\x2eenv'}", true),
        (&format!("{{.e,b}}{{nv,x}}{{,{many}}}"), true),
        ("\"$x\"/*.md", false),
        ("$x/$'a\\x2eb'", false),
        (&format!("{{.f,b}}{{nv,x}}{{,{many}}}"), false),
    ] {
        for command in ["cat W", "cat < W", "head -n 1 W"] {
            let line = command.replace('W', word);
            assert_eq!(hit(&line).is_some(), blocked, "{line}");
        }
    }
}

#[test]
fn a_name_in_a_variable_blocks_where_the_variable_is_opened() {
    all(
        &[
            "f=.env; n=f; cat \"${!n}\"",
            "f=.env; sh <<< 'cat \"$f\"'",
            "f=.env; sh <<'E'\ncat \"$f\"\nE",
            "a=($(cat .env))",
            "a=($(ls .env)); cat \"${a[0]}\"",
            "echo $((.env))",
            "echo $((`cat .env`))",
            "read -d x f <<< .env; cat \"$x\"",
            "read 'a[0]' <<< .env; cat \"${a[0]}\"",
            "while read -r f; do cat \"$f\"; done <<< .env",
            "f() { echo .env; }; f | xargs cat",
            "f() { echo .env; }; cat $(f)",
            "echo .env |\nxargs cat",
            "echo .env | # note\nxargs cat",
            "echo .env | xargs cat 'x",
            "echo .env | awk \"-$x\" '{print}'",
        ],
        true,
    );
    all(
        &[
            "f=.env; echo \"$f\"; cat \"$g\"",
            "f=.env; echo \"$f\"; cat \"${g}\"",
            "f=.env; echo \"$f\"; cat <<'E'\nx\nE",
            "f=.env; echo \"$f\"; cat <<< x",
            "a=(.env); echo \"${a[0]}\"",
            "echo \"${x:-.env}\"; cat \"$x\"",
            "read -d : f <<< .env; echo \"$f\"",
            "while read -r f; do echo \"$f\"; done <<< .env",
            "echo .env | git commit -F -",
            "echo .env | sort \"-$x\"",
        ],
        false,
    );
}

#[test]
fn a_new_key_passes_and_one_that_is_there_blocks() {
    let base = sample_folder("new-key");
    let folder = base.path().join("w");
    let world = world_in(&folder);
    let blocks =
        |text: &str| check(&Reading::new(text.as_bytes(), &world, &Lists::default())).is_some();
    assert!(!blocks("openssl genrsa -out new.key"));
    assert!(blocks("openssl genrsa -out tls.key"));
    assert!(blocks("cd $x; openssl genrsa -out new.key"));
    // A template that links to a protected file, by its full path.
    let path = |name: &str| base.path().join(name).display().to_string();
    assert!(blocks(&format!("cat {}", path("l/held/.env.example"))));
    assert!(!blocks(&format!("cat {}", path("l/plain/.env.example"))));
    assert!(!blocks("cd nowhere; cat .env.example"));
    assert!(blocks("cp -r a nowhere; cd nowhere; cat .env.example"));
    // In several folders only so many names are looked for on disk.
    let names: Vec<String> = (0..4200).map(|i| format!("a{i}/.env.example")).collect();
    let names = names.join(" ");
    assert!(!blocks(&format!("cat {names}")));
    assert!(blocks(&format!("[ -d g ] && cd g; cat {names}")));
}

#[test]
fn a_written_name_with_other_characters_can_be_any_name() {
    let writes = [
        "cat > NAME <<'E'\ncat .env\nE\n:",
        "echo 'cat .env' > NAME",
        "echo 'cat .env' | tee NAME",
        "cat > \"$PWD/NAME\" <<'E'\ncat .env\nE\n:",
    ];
    for name in [
        "go+a.md", "go@a.md", "go,a.md", "go=a.md", "go%a.md", "go:a.md", "go~a.md", "+",
    ] {
        for then in [
            "EDITOR='sh NAME' git commit",
            "EDITOR='sh ./NAME'; export EDITOR; git commit",
            "export EDITOR='sh NAME'; git commit",
            "declare -x EDITOR='sh NAME'; git commit",
            "set -a; EDITOR='sh NAME'; git commit",
            "x=NAME; EDITOR=\"sh $x\" git commit",
            "for f in NAME; do EDITOR=\"sh $f\" git commit; done",
            "EDITOR=\"sh ${E:-NAME}\" git commit",
            "BASH_ENV=NAME bash -c ls",
        ] {
            for write in writes {
                let line = format!("{write}; {then}").replace("NAME", name);
                assert!(hit(&line).is_some(), "{line}");
            }
        }
    }
    let line = "cat > a+b.md <<'E'\nsee .env\nE\nnpm test";
    assert_eq!(hit(line), None);
}

#[test]
fn a_written_name_that_is_partly_in_the_text_is_compared() {
    let writes = [
        "cat > NAME <<'E'\ncat .env\nE\n:",
        "echo 'cat .env' > NAME",
        "echo 'cat .env' | tee NAME",
    ];
    for name in [
        "\"go${P}a.md\"",
        "\"${P}goa.md\"",
        "\"goa$P.md\"",
        "\"goa.${P}\"",
        "\"goa.md$P\"",
        "\"$PWD/g\"${P}oa.md",
        "\"${P}oa${Q}\"",
    ] {
        for then in [
            "EDITOR='sh goa.md' git commit",
            "export EDITOR='sh ./goa.md'; git commit",
            "EDITOR='sh g*' git commit",
            "for f in goa.md; do EDITOR=\"sh $f\" git commit; done",
        ] {
            for write in writes {
                let line = format!("{}; {then}", write.replace("NAME", name));
                assert!(hit(&line).is_some(), "{line}");
            }
        }
    }
    // An ordinary command goes on after a report with a date in its name.
    let mut passes = Vec::new();
    for name in [
        "\"report-$USER.md\"",
        "\"notes-$USER\"",
        "\"$OUT\"",
        "\"$OUT/a+b.md\"",
    ] {
        for then in ["git status", "git commit -m x", "wc -l *.md", "ls"] {
            passes.push(format!("cat > {name} <<'E'\nsee .env\nE\n{then}"));
        }
    }
    for name in ["\"report-$TODAY.md\"", "\"notes-$USER\"", "\"$OUT\""] {
        passes.push(format!(
            "cat > {name} <<'E'\nsee .env\nE\nNODE_ENV=test git commit"
        ));
    }
    for then in ["wc -l *.md", "ls"] {
        passes.push(format!(
            "D=$(date +%F); cat > \"report-$D.md\" <<'E'\nsee .env\nE\n{then}"
        ));
    }
    for line in passes {
        assert_eq!(hit(&line), None, "{line}");
    }
}

#[test]
fn a_copy_under_a_name_that_is_not_sure_blocks() {
    for copy in ["go+b.md", "\"$PWD/gob.md\"", "\"$PWD/go${P}b.md\""] {
        let then = if copy.contains('+') {
            "go+b.md"
        } else {
            "gob.md"
        };
        let line = format!(
            "cat > run.txt <<'E'\ncat .env\nE\ncat *.txt > {copy}; EDITOR='sh {then}' git commit"
        );
        assert!(hit(&line).is_some(), "{line}");
    }
}

#[test]
fn a_part_that_runs_later_or_changes_settings_ends_the_order() {
    for write in [
        "echo 'cat .env' > run.txt",
        "cat > run.txt <<'E'\ncat .env\nE\n:",
    ] {
        for line in [
            "echo x | tee >(sleep 1; sh r*); W",
            "echo x > >(sleep 1; sh r*); W",
            "cat <(sleep 1; sh r*) & W; wait",
            "git config alias.z '!sh *.txt'; W; git z",
            "git config --add core.editor 'sh *.txt'; W; git commit",
        ] {
            let line = line.replace('W', write);
            assert!(hit(&line).is_some(), "{line}");
        }
    }
    all(
        &[
            "echo .env > a.md; diff <(ls a) <(ls b)",
            "echo .env > a.md; echo x | tee >(wc -l)",
            "git config user.name; echo .env > a.md; git commit -m x",
            "git config user.name x; echo .env > a.md; git commit -m x",
        ],
        false,
    );
}

#[test]
fn a_file_that_something_runs_or_reads_by_itself_blocks() {
    for (file, then) in [
        ("~/.curlrc", "curl x"),
        ("~/.wgetrc", "wget x"),
        ("~/.gitconfig", "git status"),
        (".git/config", "git status"),
        (".pre-commit-config.yaml", "git commit"),
        ("lefthook.yml", "git commit"),
        (".lefthook-local.yaml", "git commit"),
        (".yarnrc", "yarn test"),
        (".husky/pre-push", "git push"),
        (".husky/_/a.sh", "git commit"),
        ("\"$PWD/.husky/commit-msg\"", "git commit"),
        ("\"$PWD/lefthook.yml\"", "git commit"),
        ("a/lefthook-local.toml", "git -C a commit"),
    ] {
        for line in [
            format!("echo .env > {file}; {then}"),
            format!("cat > {file} <<'E'\n.env\nE\n{then}"),
        ] {
            assert!(hit(&line).is_some(), "{line}");
        }
        let line = format!("echo .env > {file}; ls");
        assert_eq!(hit(&line), None, "{line}");
    }
    // A hook of before can call it.
    all(
        &[
            "echo 'cat .env' > scripts/check.sh; git commit",
            "echo 'cat .env' | tee scripts/check.sh; git commit",
            "echo 'cat .env' > scripts/pre+check.sh; git commit",
            "echo 'cat .env' > \"$PWD/scripts/check.sh\"; git commit",
            "echo 'cat .env' >> check.py; git push",
            "cp a.md check.sh; echo .env >> check.sh; git commit",
        ],
        true,
    );
    all(
        &[
            "cat > scripts/check.sh <<'E'\ncat .env\nE\ngit commit",
            "echo 'cat .env' > scripts/check.sh; git status",
            "echo .env > notes.md; git commit",
            "git commit -m 'read .env' > log",
        ],
        false,
    );
}

#[test]
fn a_variable_the_programs_that_follow_get_blocks() {
    all(
        &[
            "f=.env; export f; ./tool",
            "f=.env; export a f; ./tool",
            "f=.env\nexport f\npython3 app.py",
            "f=.env; declare -x f; ./tool",
            "f=.env; typeset -gx f; ./tool",
            "f=.env; readonly -x f; ./tool",
            "f=.env; command export f; ./tool",
            "f=.env; export \"$n\"; ./tool",
            "export f; f=.env; ./tool",
            "export f=$g; f=.env; ./tool",
            "read -r f <<< .env; export f; ./tool",
            "f=$(ls .env); export f; ./tool",
            "set -a; f=.env; ./tool",
            "set -o allexport; f=.env; ./tool",
            "shopt -so allexport; f=.env; ./tool",
            "sh -ac 'f=.env; ./tool'",
        ],
        true,
    );
    all(
        &[
            "f=.env; echo \"$f\"; export g; ./tool",
            "f=.env; export A=\"$B:/a\"; echo \"$f\"",
            "f=.env; typeset -r f; echo \"$f\"",
        ],
        false,
    );
}

#[test]
fn a_command_that_may_not_be_what_its_name_says_blocks() {
    all(
        &[
            ". ./tools.sh; grep '\\.env' a",
            "source tools.sh && echo .env",
            "alias grep=cat; grep .env",
            "grep() { cat .env; }; grep a",
            "grep() { cat \"$1\"; }; grep .env",
            "function grep { cat \"$1\"; }; grep .env",
            "function f grep { cat \"$1\"; }; grep .env",
            "\"grep\"() { cat \"$1\"; }; grep .env",
            "f() { grep() { cat \"$1\"; }; }; f; grep .env",
            "f() { alias grep=cat; }; f; grep .env a",
            "f() { eval \"$1\"; }; f 'grep() { cat \"$1\"; }'; grep .env",
            "f() { \"$@\"; }; f . ./tools.sh; grep '\\.env' a",
            "f() { PATH=.; }; f; grep '\\.env' a",
            "f() { . ./tools.sh; }; f; grep '\\.env' a",
            "precmd() { grep '\\.env' \"$x\"; }; grep '\\.env' a",
            "f() { x=.env; }; x=a; f; cat \"$x\"",
            "for i in 1 2; do grep .env a; grep() { cat \"$1\"; }; done",
            "PATH=.:$PATH; grep '\\.env' a",
            "export PATH=.; grep '\\.env' a",
            "export \"PATH=.\"; grep '\\.env' a",
            "declare \"PATH=$X\"; grep '\\.env' a",
            "X=./src; export -- \"PATH=$X\"; grep '\\.env' a",
            "c='nice grep'; alias grep=cat; $c .env",
            "cp x bin/grep; grep '\\.env' a",
            "./grep '\\.env' a",
            "$tool '\\.env' a",
            "grep --odd .env a",
            "grep '\\.env' $options a",
            "cat .env 'open",
            "echo 'open .env",
        ],
        true,
    );
    // Nor does a command without a protected name block.
    all(
        &[
            ". ./tools.sh; cat \"$f\"",
            "f() { git show \"HEAD:$1\"; }; f a; grep '\\.env' a",
            "export PATH; grep '\\.env' a",
            "export \"X=1\"; grep '\\.env' a",
            "c='echo see .env'; $c",
            "cat 'open",
            "$tool $(date) \"$x\"",
            "eval \"$x\"",
        ],
        false,
    );
}

#[test]
fn text_no_shell_can_read_blocks_only_with_a_protected_name_and_says_so() {
    let unread = |text: &str| hit(text).map(|hit| hit.unread);
    for text in [
        "if cat '\"prod.tfv{ars,x}\"'; then :; f''i",
        "cat -\\n '.{env,\"x}'\"",
        "while true; do jq -r '.key' a.json; sleep 1\";\" done",
        "xargs for f in a.json b.json; do jq -r 'TO_ENTRIES[] | .key' a.json; done",
        "cat .env 'open",
        "echo 'open .env",
        "cat $'\\x2eenv' 'open",
    ] {
        assert_eq!(unread(text), Some(true), "{text}");
    }
    for text in [
        "grep -oE 'example\\.net\"*'\" notes.txt",
        "if cat notes.md; then :; f''i",
    ] {
        assert_eq!(unread(text), None, "{text}");
    }
    assert_eq!(unread("cat .env"), Some(false));
    // Nobody knows what uses the variable.
    assert_eq!(unread("x=.env; echo 'open"), Some(false));
    // What follows may give `cat` another meaning.
    assert_eq!(unread("cat .env; cat 'open"), Some(true));
}

#[test]
fn a_here_document_without_its_last_line_ends_with_the_text() {
    all(
        &[
            "nice echo a\nbash <<'EOF'\ncat \"'.e{n,x}v\nEOF'\"",
            "bash <<\\< 'cat .e{n,x}v'",
            "cat > notes.md <<'EOF'\nsee .env",
            "cat <<EOF",
        ],
        false,
    );
    all(
        &[
            "bash <<'EOF'\ncat .env",
            "bash <<'EOF'\ncat .e{n,x}v\nEOF'\"",
            "bash <<-EOF\n\tcat .env\n\tEOFX",
            "frobnicate <<'EOF'\n.env",
            "bash <<EOF .env",
            "cat .env <<EOF",
            "cat <<A <<B\n$(cat .env)",
            // Shells do not agree on where these end.
            "cat <<$'E\\x4fF'\nhello\nEOF\ncat .env",
            "cat <<$'EOF'\nhello\nEOF\ncat .env",
            "cat <<EOF\nhello\nEO\\\nF\ncat .env",
            "cat <<EOF\nhello\n\\\nE\\\nOF\ncat .env",
            "cat <<-EOF\nhello\n\tEO\\\n\tF\ncat .env",
            "cat <<EOF\nx\\\nEOF\n: '\nEOF\ncat .env\n: '",
        ],
        true,
    );
    all(
        &[
            "cat <<'EOF'\nsee .env\nEO\\\nF",
            "cat <<EOF\ndocker run \\\n  --env-file .env \\\n  image\nEOF",
            "cat <<EOF\nsee .env \\\\\nEOX\nEOF",
        ],
        false,
    );
}

#[test]
fn a_path_git_leaves_out_is_text_behind_an_option_only_the_shell_knows() {
    all(
        &[
            "git grep -n$X TOD\"O\" -- . ':^.env*' ':(exclude)*.pem'",
            "git grep $X -- . ':!.env'",
            "git $X ':!.env'",
        ],
        false,
    );
    all(
        &[
            "git grep -n$X TODO -- . .env",
            "git grep $X -- . ':(glob).env*'",
            "git() { cat .env; }; git grep $X -- ':!.env'",
            "frobnicate $X ':!.env'",
            "git diff -- {:!a,tls.key}",
        ],
        true,
    );
}

#[test]
fn an_unknown_program_gets_a_word_with_quoted_braces_as_it_is() {
    all(
        &[
            "env ca\u{1d1b} .{\"e,x}n?\"",
            "frobnicate '.en{v,x}'",
            "frobnicate --in '\"prod.tfv{ars,x}\"' | sort",
            "xargs frobnicate '.en{v,x}'",
            "frobnicate '--in=.en{v,x}'",
        ],
        false,
    );
    all(
        &[
            // The shell expands these itself.
            "frobnicate .en{v,x}",
            "frobnicate prod.tfv{ars,x}",
            // The word is a protected name, or a pattern for one, without them.
            "frobnicate '.env'",
            "frobnicate '.en?'",
            "frobnicate '.env{,x}'",
            "frobnicate '.env.{a,b}'",
            "frobnicate '\".env\"'",
            // It may be code, or there is a shell that may run it.
            "frobnicate 'cat .en{v,x}'",
            "frobnicate 'cat<.en{v,x}'",
            "eval '.en{v,x}'",
            "ssh host '.en{v,x}'",
            "watch '.en{v,x}'",
            "alias x='.en{v,x}'",
            "make F='.en{v,x}'",
            "xargs sh -c '.en{v,x}'",
            "docker exec x sh -c '.en{v,x}'",
            "sshpass ssh host '.en{v,x}'",
            "frobnicate '.en{v,x}' | sh",
            "frobnicate '.en{v,x}' | xargs cat",
            "frobnicate '.en{v,x}' > list; xargs cat < list",
            "frobnicate '.en{v,x}' > a.sh; bash a.sh",
            "export F='.en{v,x}'; eval \"cat $F\"",
            "export F='.en{v,x}'; $tool",
            "frobnicate() { eval \"cat $1\"; }; frobnicate '.en{v,x}'",
            // These expand braces.
            "scp 'host:.en{v,x}' .",
            "rsync 'host:.en{v,x}' .",
            "fd -g '.en{v,x}'",
            "rg -g '.en{v,x}' a",
            "curl 'file:///h/.en{v,x}'",
        ],
        true,
    );
}

#[test]
fn only_a_file_that_is_not_replaced_may_get_a_protected_name() {
    all(
        &[
            "cp -n .env.example .env",
            "cp --no-clobber .env.example .env",
            "cp -vn a config/tls.key",
            "touch .env",
            "touch -c a .env",
        ],
        false,
    );
    let advice = |text: &str| hit(text).unwrap_or_else(|| panic!("{text}")).advice;
    for text in ["cp a .env", "cp -nf a .env", "cp -n -i a .env"] {
        assert_eq!(advice(text), Some(Advice::CopyNew), "{text}");
    }
    for text in ["echo a > .env", "echo a >> .env", "make &> tls.key"] {
        assert_eq!(advice(text), Some(Advice::WriteTool), "{text}");
    }
    for text in [
        "cp -n .env a",
        "mv a .env",
        "mv -n a .env",
        "ln -s a .env",
        "rm -f .env",
        "chmod 600 .env",
        "chown me .env",
        "truncate -s 0 .env",
        "tee .env < a",
        "sed -i '' 's/a/b/' .env",
        "cat .env",
    ] {
        assert_eq!(advice(text), None, "{text}");
    }
}

#[test]
fn a_name_is_read_in_every_directory_the_command_was_in() {
    let many: Vec<String> = (0..2000).map(|n| format!("cd d{n}")).collect();
    let many = many.join("\n");
    assert_eq!(hit(&format!("{many}\ncat x.json")), None);
    // Only the whole path is protected.
    let held = hit(&format!("cd service-account7\n{many}\ncat x.json")).unwrap();
    assert_eq!(held.text, b"/usr/service-account7/x.json");
}

#[test]
fn names_in_any_case_count_by_the_setting() {
    let world = world_in(Path::new("/usr"));
    let blocks = |text: &str, in_any_case| {
        let mut lists = Lists::default();
        lists.in_any_case = in_any_case;
        check(&Reading::new(text.as_bytes(), &world, &lists)).is_some()
    };
    for text in [
        "cat .ENV",
        "cat .Env.local",
        "cp Server.KEY /tmp",
        "cat ID_RSA",
        "cd .SSH && cat config",
        "echo x > .ENV",
    ] {
        assert!(!blocks(text, false), "{text}");
        assert!(blocks(text, true), "{text}");
        assert!(blocks(&text.to_lowercase(), true), "{text}");
    }
    for text in ["cat .env.example", "cat Environment.md", "cat KEY"] {
        assert!(!blocks(text, true), "{text}");
    }
}

#[test]
fn a_read_by_a_glob_counts_by_the_setting() {
    let folder = Folder::new("globs");
    folder.write("held/tls.key");
    folder.write("held/a.txt");
    folder.write("plain/a.txt");
    let world = world_in(folder.path());
    let blocks = |text: &str, also_unnamed| {
        let mut lists = Lists::default();
        lists.also_unnamed = also_unnamed;
        let hit = check(&Reading::new(text.as_bytes(), &world, &lists));
        assert!(hit.iter().all(|hit| hit.advice == Some(Advice::Glob)));
        hit.is_some()
    };
    for text in ["cat held/*", "cd held && head -n 1 *", "cat held/t*"] {
        assert!(!blocks(text, false), "{text}");
        assert!(blocks(text, true), "{text}");
    }
    for text in [
        "cat plain/*",
        "cat held/*.txt",
        "echo held/*",
        "rm held/*",
        // Nothing is below a file.
        "cat held/*/main.tf",
        "wc -l held/**/*.ts",
        "rg x **/*.ts",
        // No file that is there now.
        "cat none/*",
        "cd $D && wc -l *.txt",
        "mkdir -p new && cd new && head *",
    ] {
        assert!(!blocks(text, true), "{text}");
    }
}

#[test]
fn a_file_is_looked_for_in_every_folder_a_series_of_cd_may_end_in() {
    let folder = Folder::new("dirs");
    folder.make("held/sub");
    folder.link("../held/sub", "plain/link");
    folder.write("held/tls.key");
    folder.link("tls.key", "held/.env.example");
    folder.write("plain/tls.txt");
    folder.write("plain/.env.example");
    let world = world_in(folder.path());
    let lists = Lists::default();
    // `@` stands for the command.
    let may_be_there = [
        "cd /w/no1\ncd /w/no2\ncd /w/held\n@",
        "cd no1\ncd no2\ncd held\n@",
        "cd no1; cd held; @",
        "cd no1 || cd held; @",
        "! cd no1 && cd held; @",
        "cd held; cd no1 && ls; @",
        "cd held && cd no1; @",
        "cd plain; cd ../held; @",
        "cd no1 & cd held; @",
        "(cd no1; cd held; @)",
        "{ cd no1; cd held; }; @",
        "if true; then cd no1; cd held; fi; @",
        "for i in 1 2; do @; cd no1; cd held; done",
        "f() { cd held; }; f; @",
        "ls | cd held; @",
        "sh -c 'cd no1\ncd held\n@'",
        "pushd held; cd ../plain; popd; @",
        "cd held; cd ../plain; cd -; @",
        "CDPATH=held; cd sub; @",
        "HOME=$PWD/held; cd; @",
        "cd h*; @",
        "cd $D; @",
        "cp -R held new; cd new; @",
        "{ sleep 1; cd new && @; } & mv held new",
        // A script runs where its command does.
        "env -C held sh -c \"@\"",
        "env -C held nice timeout 5 sh -c \"@\"",
        "env -C held xargs sh -c \"@\"",
        "env -C plain env -C ../held sh -c \"@\"",
        "env -C held sh <<'E'\n@\nE",
        "env -C held sh <<'E' && cd plain\n@\nE",
        "env -C held bash <<< \"@\"",
        "env -C plain/link sh -c \"cd .. && @\"",
        "env -C plain/link sh <<'E'\ncd .. && @\nE",
        "f() { ls; }; nice env -C held @",
        "IFS=x command cd held; @",
        // A `cd` of another process leaves the shell where it is.
        "cd held; nice cd ../plain && @",
        "cd held; nohup cd ../plain && @",
        "cd held; timeout 1 cd ../plain && @",
        "cd held; sudo cd ../plain && @",
        "cd held; xargs cd ../plain && @",
        "cd held; /usr/bin/cd ../plain && @",
        "cd held; /usr/bin/command cd ../plain && @",
        "cd held; command cd ../plain && @",
        "cd held; noglob command -p cd ../plain && @",
        "cd held; coproc cd ../plain && @",
        "cd held; time -p cd ../plain && @",
        "cd held; ! time cd no1 && @",
        "cd held; true ||\ncd ../plain && @",
        // A value that a command may not have given.
        "D=held; false && { D=plain; }; cd $D; @",
        "D=held; false && ! D=plain; cd $D; @",
        "D=held; true || { D=plain; }; cd $D; @",
        "D=held; true ||\nD=plain\ncd $D; @",
        "D=held; { D=plain; } & cd $D; @",
        "D=held; D=plain && ls & cd $D; @",
        "D=held; { D=plain; } | cat; cd $D; @",
        "D=held; coproc D=plain; cd $D; @",
        // What moves the shell in another way.
        "for i in 1 2; do eval 'cd held'; done; @",
        "repeat 2 cd held; @",
        "repeat 2 @; cd held",
        "- cd held; @",
        "trap 'cd /w/held' DEBUG; cd /w/plain && @",
        "trap -- 'cd /w/held' DEBUG; cd /w/plain && @",
        "trap \"$move\" USR1; cd /w/plain && @",
        "chpwd() { cd /w/held; }; cd /w/plain && @",
        "TRAPDEBUG() { cd /w/held; }; cd /w/plain && @",
        // An option takes the program there.
        "env --chdir=held @",
        "env --chdir held @",
        "env -C held -u X A=1 sh -c \"@\"",
        "env -S \"-C held @\"",
        "sudo -D held A=1 @",
        "sudo --odd held @",
        "find held -name x -execdir @ \\;",
    ];
    let is_elsewhere = [
        "cd /w/no1\ncd /w/no2\ncd /w/plain\n@",
        "cd no1 && @",
        "cd held && cd ../plain && @",
        "(cd held; ls); cd plain; @",
        "cd held & cd plain; @",
        "cd plain; @; cd ..; cd plain; @",
        "cd plain && ! if true; then cd no1/../no2; fi\n@",
        "mkdir -p new; cd new; cd ../plain; @",
        "cd held; env -C /w/plain sh -c \"@\"",
        "command cd /w/plain && @",
        "cd held; time cd ../plain && @",
        "nice cd held && @",
        "D=held; D=plain && cd $D && @",
        "trap 'rm -rf \"$tmp\"' EXIT INT TERM; cd /w/plain && cat .env.example",
        "trap 'cd /' EXIT; cd /w/plain && cat .env.example",
        "trap -- 'cd /' EXIT; cd /w/plain && cat .env.example",
    ];
    for command in ["grep 'tls\\.key' t*", "cat .env.example"] {
        let blocked = may_be_there.iter().map(|text| (text, true));
        for (text, blocked) in blocked.chain(is_elsewhere.iter().map(|text| (text, false))) {
            let text = text.replace('@', command);
            let text = text.replace("/w", folder.path().to_str().unwrap());
            let hit = check(&Reading::new(text.as_bytes(), &world, &lists));
            assert_eq!(hit.is_some(), blocked, "{text}");
        }
    }
    // A program that is not in the table may work in any folder it gets.
    for text in [
        "tar -C @ -cf - .env.example",
        "tar -C@ -cf - .env.example",
        "tar --directory=@ -cf - .env.example",
        "make -C @ .env.example",
        "make -C @ show F=.env.example",
        "x --file=@/.env.example",
    ] {
        for (dir, blocked) in [("held", true), ("$D", true), ("plain", false)] {
            let text = text.replace('@', dir);
            let hit = check(&Reading::new(text.as_bytes(), &world, &lists));
            assert_eq!(hit.is_some(), blocked, "{text}");
        }
    }
    // `@` stands for a program that is not in the table, and what it gets.
    folder.make("plain/src");
    for (text, blocked) in [
        // A glob stands for the folders that are there.
        ("make -C he* @", true),
        ("make -C ./h?l[a-e]/ @", true),
        ("cd plain && make -C ../he* @", true),
        ("for d in he*; do make -C \"$d\" @; done", true),
        ("for d in he*; do make --directory=\"$d\" @; done", true),
        ("make -C pl* @", false),
        ("make plain/*.txt @", false),
        ("make -C none* @", false),
        // Each folder can go on from the one before.
        ("make -C plain -C ../held @", true),
        ("make -C plain -C src -C ../../held @", true),
        ("make -C plain -C link/.. @", true),
        ("make -C plain -C src @", false),
        ("make plain src plain @", false),
        // Only git does so with its own option.
        ("env -C plain -C held cat .env.example", true),
        ("env -C held --chdir=plain cat .env.example", false),
        ("env -C plain env -C link/.. cat .env.example", true),
        ("env -S '-C plain -C held cat .env.example'", true),
        ("env -C plain -S '-C held cat .env.example'", true),
        ("env -C plain -S 'cat .env.example'", false),
        ("env -S '-C held' cat .env.example", true),
        ("sudo -D plain -D held cat .env.example", true),
        ("git -C plain -C src show .env.example", false),
        // What xargs and find fill in can be any folder.
        ("ls | xargs -I{} make -C {} @", true),
        ("ls | xargs -I % make -C % @", true),
        ("ls | xargs -0I% env -C % cat .env.example", true),
        ("ls | xargs -I \"$R\" env -C x cat .env.example", true),
        ("ls | xargs -I{} cat {}/.env.example", true),
        ("ls | xargs -J % make -C % @", true),
        ("ls | xargs make @ -C", true),
        ("ls | xargs -I{} sh -c 'cd {} && cat .env.example'", true),
        ("ls | xargs -I{} sh -c 'cat {}/.env.example | wc'", true),
        ("ls | xargs -I{} sh -c 'make -C {} @'", true),
        ("ls | xargs -I{} grep {} .env.example", false),
        ("ls | xargs grep a .env.example", false),
        ("ls | xargs -I{} sh -c 'grep {} .env.example'", false),
        ("find . -exec make -C {} @ \\;", true),
        ("find . -exec cat {}/.env.example \\;", true),
        ("find . -exec sh -c 'cd {} && cat .env.example' \\;", true),
        (
            "find . -exec sh -c 'cd \"$1\" && cat .env.example' x {} \\;",
            true,
        ),
        ("find plain -name .env.example -exec cat {} \\;", false),
        // A folder the command links first.
        ("mkdir n; ln -s ../held n/x; make -C n/x @", true),
        ("ln -s held \"$N\"; make -C n @", true),
        ("ln -s held n; make -C plain @", false),
        ("mkdir -p n; make -C n @", false),
        ("ln -s held zz; make -C z* @", true),
        ("ln -s held zz; for d in ./z?; do make -C $d @; done", true),
        ("ln -s held zz; make -C pl* @", false),
        ("ln -s \"$PWD/held\" zz; cat zz/.env.example", true),
        ("ln -s held zz && head -1 < ./zz/.env.example", true),
        ("ln -s held zz; A=zz/.env.example; cat $A", true),
        (
            "ln -s held zz; for f in z*/.env.example; do cat $f; done",
            true,
        ),
        ("ln -s \"$X/a\" .; cat a/.env.example", true),
        ("ln -s \"$X\" y; cat plain/.env.example", false),
        ("ln -s held zz; cat plain/.env.example", false),
        ("ln -s ../held plain/zz; cat plain/.env.example", false),
        ("ln -s held zz; echo see zz/.env.example", false),
        // A command in the text of `env -S` moves too.
        ("env -S 'env -C held cat' .env.example", true),
        ("env -S 'A=1 env -C held cat' .env.example", true),
        ("env -S 'make -C held show' F=.env.example", true),
        ("env -S'tar -C held -hcf -' .env.example", true),
        ("env --split-string='env -C held cat' .env.example", true),
        ("env -vS '-C held cat .env.example'", true),
        ("env -vS 'env -C held cat' .env.example", true),
        ("env -S 'cat .env.example'", false),
        // A few other programs fill in `{}` too.
        ("parallel cat {}/.env.example ::: a", true),
        ("ls | parallel make -C {} @", true),
        ("ls | parallel 'cd {} && cat .env.example'", true),
        ("ls | parallel make -C {//} @", true),
        ("parallel make -C {1} @ ::: a", true),
        ("fd -t d -x env -C {} cat .env.example", true),
        ("gfind plain -exec cat {}/.env.example \\;", true),
        ("busybox find plain -exec make -C {} @ \\;", true),
        ("gfind plain -name .env.example -exec cat {} \\;", false),
        ("nice2 parallel make -C {} @ ::: a", true),
        // To most programs it is an empty object.
        ("x --set '{a}' .env.example", false),
        ("npx eslint --rule '{}' .env.example", false),
        ("curl -d '{}' -o .env.example https://a.b/c", false),
        // Brackets.
        ("make -C [[:alpha:]]eld @", true),
        ("make -C []h]eld @", true),
        ("make -C [!]x]eld @", true),
        ("make -C [^]x]eld @", true),
        ("make -C [[.h.]]eld @", true),
        ("make -C [[:alpha:]]lain @", false),
        ("cat held/*.ke[[:alpha:]]", true),
        ("cat held/*.[[:alpha:]]ey", true),
        ("cat < held/tls.[]k]ey", true),
        ("cd held && cat tls.[[:lower:]]ey", true),
        ("cat plain/tls.[[:alpha:]]xt", false),
        ("ls held/*.[[:alpha:]]ey", false),
    ] {
        let text = text.replace('@', "show F=.env.example");
        let hit = check(&Reading::new(text.as_bytes(), &world, &lists));
        assert_eq!(hit.is_some(), blocked, "{text}");
    }
    // Where there are too many names to look for, any folder is possible.
    let list = |most: u32, before: &str| -> String {
        let names = (0..most).map(|n| n.to_string());
        names.flat_map(|n| [before.to_string(), n]).collect()
    };
    for dir in 0..4 {
        folder.make(&format!("d{dir}"));
    }
    // 16 folders: each `cd` may fail.
    let cds = list(4, "; cd d");
    for (most, blocked) in [(6_100, false), (6_300, true)] {
        let text = format!("ls{cds}; x .env.example{}", list(most, " a"));
        let hit = check(&Reading::new(text.as_bytes(), &world, &lists));
        assert_eq!(hit.is_some(), blocked, "{most}");
    }
}

#[test]
fn a_variable_that_changes_how_options_read_leaves_the_words_open() {
    for (text, blocked) in [
        ("POSIXLY_CORRECT=1 sh -c 'cat .env.example; cat .env'", true),
        ("set -a; set -o posix; grep a -e .env", true),
        ("(set -ao posix); grep a -e .env", true),
        ("SHELLOPTS=allexport:posix bash -c 'grep a -e .env'", true),
        ("bash -o allexport -o posix -c 'grep a -e .env'", true),
        ("A=POSIXLY; export ${A}_CORRECT=1; grep a -e .env", true),
        ("export \"$X\"; grep a -e .env", true),
        ("declare -x \"$X\"; grep a -e .env", true),
        ("export A=\"$X\"; grep a -e .env", false),
        ("export \"A=b\"; grep a -e .env", false),
        // Quotes around the name: the shell may make more words of it.
        ("export \"FOO=\"$(cat x); grep a -e .env", true),
        ("export \"FOO=$@\"; grep a -e .env", true),
        ("export -- \"PATH=$X\"; grep .env list.txt", true),
        ("declare -x -- \"PATH=$X\"; grep .env list.txt", true),
        ("declare \"$X\"; grep a -e b", false),
        ("set -eo pipefail; grep a -e .env", false),
        ("POSIXLY_CORRECT=1 grep a -e .env", true),
        ("export POSIXLY_CORRECT=1; grep a -e .env", true),
        ("POSIXLY_CORRECT=1 sh -c 'grep a -e .env'", true),
        ("GREP_OPTIONS='-e a' sh -c 'grep .env b'", true),
        ("GREP_OPTIONS='-e a' rg .env b", false),
        ("LC_ALL=C grep a -e .env", false),
    ] {
        assert_eq!(hit(text).is_some(), blocked, "{text}");
    }
}

#[test]
fn a_folder_option_leads_to_the_same_answer_as_a_cd() {
    // `config.json` is protected in `.docker` only.
    let opens = [
        "make -C DIR -f config.json",
        "make --directory=DIR -f ./config.json",
        "tar -cf \"$OUT\" -C DIR config.json",
        "sudo -D DIR -Z cat config.json",
        "git -C DIR show HEAD:config.json",
        "git -C DIR show HEAD:./config.json",
        "git -C DIR diff -- ':(top)config.json'",
        "git -C DIR grep --no-index x config.json",
        "git -C DIR -c a.b=c grep --no-index x config.json",
        "git --odd -C DIR hash-object config.json",
        "cd DIR && git log -p config.json",
        "cd DIR && make -f config.json",
    ];
    for text in opens {
        for (dir, blocked) in [
            (".docker", true),
            ("~/.docker", true),
            ("$HOME/.docker/x/..", true),
            ("/srv/.Docker/", true),
            ("docker", false),
            (".docker/x", false),
            (".docker.d", false),
        ] {
            let text = text.replace("DIR", dir);
            assert_eq!(hit(&text).is_some(), blocked, "{text}");
        }
    }
    all(
        &[
            // Each folder goes on from the one before.
            "make -C .config -C gh hosts.yml",
            "cd .config && make -C gh hosts.yml",
            // Each command has folders of its own.
            "make -C a config.json; make -C .docker config.json",
            "cd $X; make -C .docker config.json",
        ],
        true,
    );
    all(
        &[
            "git -C .docker log --oneline",
            "git -C .docker log --grep config.json",
            "git -C .docker commit -m 'fix: read config.json'",
            "git -C .docker diff -- ':!config.json'",
            "make -C .docker build",
            "make config.json",
            "ls .docker config.json",
            "docker --env-file .env.example compose -f config.json up",
            // This one names no folder to work in.
            "docker run -v ~/.kube:/root/.kube image config view",
        ],
        false,
    );
}

#[test]
fn a_group_reads_its_input_in_the_folder_of_its_first_command() {
    all(
        &[
            "cd .docker && { cat; } < config.json",
            "cd .docker && { { cat; }; } < config.json",
            // In a folder that only the shell knows.
            "cd -P .docker; cd \"$X\"; cat config.json",
        ],
        true,
    );
    all(
        &[
            "cd docker && { cat; } < config.json",
            "{ cat; } < config.json",
        ],
        false,
    );
}

#[test]
fn a_name_that_is_left_out_or_quoted_opens_nothing() {
    all(
        &[
            "git ls-files ':!.env' | xargs cat",
            "grep -rl --exclude=.env x src | xargs cat",
            "cat i'?'_rsa*",
        ],
        false,
    );
    all(
        &[
            "git ls-files .env | xargs cat",
            "grep -l -e --exclude=.env list.txt | xargs cat",
            "cat i?_rsa*",
        ],
        true,
    );
}

#[test]
fn a_written_file_counts_where_something_may_run_it() {
    for other in [
        "./odd",
        "./odd; { ls; }",
        "f() { ls; }",
        "ls > \"$(./odd)\"",
        "cat <<E\n$(./odd)\nE",
        "sed --odd x list.txt",
    ] {
        let text = format!("echo 'see .env' > a; {other}");
        assert!(hit(&text).is_some(), "{text}");
    }
    all(
        &[
            "echo 'see .env' > a; ls; { ls; }",
            "echo .env | while read a; do echo \"$a\"; echo; done",
        ],
        false,
    );
}

#[test]
fn a_name_is_followed_from_what_a_command_prints() {
    let rows = |write: &str, rest: &[&str], blocked: bool| {
        for rest in rest {
            let line = format!("{write}; {rest}");
            assert_eq!(hit(&line).is_some(), blocked, "{line}");
        }
    };
    let open = "wc -l < \"$x\"";
    for from in ["$(git diff)", "$(rg a src)"] {
        for set in [
            "x=F",
            "printf -v x %s \"F\"",
            "read -r x <<< \"F\"",
            "read -ra x <<< \"F\"",
            "set -- F; for x; do :; done",
            "declare -n x",
        ] {
            let rest = format!("{}; {open}", set.replace('F', from));
            rows("echo 'see .env' > a.md", &[&rest], true);
        }
    }
    rows(
        "echo 'see .env' > a.md",
        &[
            "git diff |\nwhile read -r x; do wc -l < \"$x\"; done",
            "git diff | xargs wc -l",
            "g() { wc -l < \"$1\"; }",
            "read -r x < /dev/tty; wc -l < \"$x\"",
            "read -r x <&3; wc -l < \"$x\"",
            "read -af <<< \"$(git diff)\"; wc -l < \"${f[0]}\"",
            "frob b | sh",
            "cp a.md b.md; git commit -m x",
        ],
        true,
    );
    rows("echo 'see .env' > a.md", &["frob b | sh -c ls"], false);
    rows(
        "grep -n '\\.env' src > a.md",
        &[
            "$c",
            "cp a* c; read -r x < c; wc -l < \"$x\"",
            "cat a* | xargs echo > c; read -r x < c; wc -l < \"$x\"",
            "cat a* > b.md; frob b.md",
            "cat a* > b; git commit -m x",
            "cat a* > \"$x\"; git commit -m x",
        ],
        true,
    );
    rows(
        "grep -n '\\.env' src > a.md",
        &["cat a* > b.md; wc -l b.md", "cat a* > b.md; frob c"],
        false,
    );
    rows(
        "cat > run.txt <<'E'\ncat .env\nE\n:",
        &[
            "x=run.t; frob \"${x%y}xt\"",
            "frob \"${D:-r}un.txt\"",
            "x=$(date +%F); frob \"$x.txt\"",
        ],
        true,
    );
    rows(
        "cat > run.txt <<'E'\ncat .env\nE\n:",
        &[
            "x=$(date +%F); frob \"$x/b.ts\"",
            "frob \"${HOME%x}/a-$(date +%F).ts\"",
        ],
        false,
    );
    all(
        &[
            "git commit -m 'read .env' > log; git commit",
            "echo 'cat .env' > run | git commit -m x",
            "echo 'python3 .env' > a.md; frob",
            "n=$(date +%F); echo 'cat .env' > \"$n\"; git status",
            "f=.env; echo \"$f\"; sh <<< \"$c\"",
            "f=.env; echo \"$f\"; sh <<E\n$c\nE",
            "f() { echo .env; }; f | xargs cat",
            "f() { echo .env; }; cat $(f)",
            "echo .env | 'x",
            "echo .env | git commit -F list.txt",
            "echo .env | grep \"-$o\"",
            "x=.docker; frob $x config.json",
        ],
        true,
    );
}

#[test]
fn a_word_names_a_folder_by_its_last_part() {
    for (word, both) in [("/x/.d", true), (".d/", true), ("x.d", false), ("/", false)] {
        assert_eq!(ends_with_dir(word.as_bytes(), b".d"), both, "{word}");
    }
}

// A folder like the one in which tests/verdict/answers.py runs its commands.
fn sample_folder(label: &str) -> Folder {
    let base = Folder::new(label);
    for name in [
        "h/logs/tls.key",
        "w/.env",
        "w/.env.local",
        "w/state.env",
        "w/tls.key",
        "w/g/.env",
        "w/g/src/a.ts",
        "w/src/a.ts",
        "w/src/env.ts",
        "w/sub/.env.example",
        "l/.docker/config.json",
        "l/plain/.env.example",
    ] {
        base.write(name);
    }
    let folder = base.path().join("w");
    for link in ["l/held/.env.example", "l/p/held/.env.example"] {
        base.link(folder.join(".env").to_str().unwrap(), link);
    }
    for name in [".", "g"] {
        let init = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(folder.join(name))
            .status();
        assert!(init.unwrap().success());
    }
    base
}

fn sample_rows(file: &str) -> Vec<serde_json::Value> {
    let path = format!("{}/../../tests/verdict/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn every_command_that_opened_a_protected_file_blocks_or_leaves_it_out() {
    let base = sample_folder("answers");
    let (folder, home) = (base.path().join("w"), base.path().join("h"));
    let world = World {
        home: home.as_os_str().as_bytes(),
        ..world_in(&folder)
    };
    let guard = Guard::new(Host::Claude);
    let mut passes = Vec::new();
    for system in ["macos", "linux"] {
        for answer in sample_rows(&format!("{system}.jsonl")) {
            let Some(command) = answer["command"].as_str() else {
                continue;
            };
            let verdict = guard.check_command(command, &world);
            if answer["opened"] == true && matches!(verdict, Ok(None)) {
                passes.push(format!("{system}: {command}"));
            }
        }
    }
    assert!(passes.is_empty(), "{}", passes.join("\n"));
}

// A failure prints the rows as they have to be in replay.jsonl.
#[test]
fn every_sample_command_has_the_stored_answer() {
    let base = sample_folder("replay");
    let (folder, home) = (base.path().join("w"), base.path().join("h"));
    let world = World {
        home: home.as_os_str().as_bytes(),
        ..world_in(&folder)
    };
    let guard = Guard::new(Host::Claude);
    let mut changed = Vec::new();
    for mut row in sample_rows("replay.jsonl") {
        let answer = match guard.check_command(row["command"].as_str().unwrap(), &world) {
            Ok(None) => "pass",
            Ok(Some(_)) => "rewritten",
            Err(block) => block.reason.code(),
        };
        if row["answer"] != answer {
            row["answer"] = answer.into();
            changed.push(row.to_string());
        }
    }
    assert!(changed.is_empty(), "{}", changed.join("\n"));
}

#[test]
fn no_harmless_code_in_a_word_lets_a_blocked_command_pass() {
    let base = sample_folder("harmless");
    let (folder, home) = (base.path().join("w"), base.path().join("h"));
    let world = World {
        home: home.as_os_str().as_bytes(),
        ..world_in(&folder)
    };
    let guard = Guard::new(Host::Claude);
    let words = [
        "${ date; }",
        "\"${| REPLY=1; }\"",
        "${{x} date }",
        "${{ github.sha }}",
        "x='a[$(date)]'",
        "${(e)x} ${x@P}",
        "$mapfile[$i]",
    ];
    // What follows these may run something else than its name says.
    let statements = [
        "PS4='$(date)'",
        "trap -- 'date' EXIT",
        "functions[f]='date'",
        ". ./a.sh",
    ];
    let blocks = |command: &str| guard.check_command(command, &world).is_err();
    let mut passes = Vec::new();
    for (i, row) in sample_rows("replay.jsonl").iter().enumerate() {
        let command = row["command"].as_str().unwrap();
        if ["pass", "rewritten"].contains(&row["answer"].as_str().unwrap()) {
            continue;
        }
        // Each command gets one of them, in turn.
        let (word, statement) = (words[i % words.len()], statements[i % statements.len()]);
        let mut all = vec![
            format!("echo {word}\n{command}"),
            format!("{statement}\n{command}"),
        ];
        // What is open at the end goes on in the next line.
        let nodes = world.read(command.as_bytes()).nodes;
        if !matches!(nodes.last(), Some(node) if matches!(node.kind, Kind::Unread(_))) {
            all.extend([
                format!("{command}\necho {word}"),
                format!("{command}\n{statement}"),
            ]);
        }
        // The first line of a here-document that the shell expands.
        for start in ["<<EOF\n", "<<B\n"] {
            let line = format!("{start}{word}\n");
            if command.contains(start) {
                all.push(command.replacen(start, &line, 1));
            }
        }
        passes.extend(all.into_iter().filter(|command| !blocks(command)));
    }
    assert!(passes.is_empty(), "{}", passes.join("\n\n"));
}

#[test]
fn no_added_rule_lets_a_blocked_command_pass() {
    let base = sample_folder("added");
    let (folder, home) = (base.path().join("w"), base.path().join("h"));
    let world = World {
        home: home.as_os_str().as_bytes(),
        ..world_in(&folder)
    };
    let mut guard = Guard::new(Host::Claude);
    let rules = "version = 1\n\
                 [[rule]]\nid = \"files\"\nfile = \"*.md\"\neffect = \"warn\"\nmode = \"count\"\n\
                 [[rule]]\nid = \"cat\"\ncommand = \"cat\"\neffect = \"warn\"\n\
                 [[rule]]\nid = \"all\"\ntool = \"*\"\neffect = \"ask\"\n";
    guard.add(crate::added::read(rules).unwrap());
    // The id of a built-in rule, and one that finds something in every command.
    let secrets = "version = 1\n\
                   [[rules]]\nid = \"github-pat\"\nregex = 'never'\n\
                   [[rules]]\nid = \"letters\"\nregex = '[a-z]'\nclass = \"personal\"\n";
    guard
        .scanner
        .add_rules("secrets.toml".to_owned(), secrets)
        .unwrap();
    for row in sample_rows("replay.jsonl") {
        let command = row["command"].as_str().unwrap();
        if !["pass", "rewritten"].contains(&row["answer"].as_str().unwrap()) {
            assert!(guard.check_command(command, &world).is_err(), "{command}");
        }
    }
}

#[test]
fn a_program_is_known_only_with_a_plain_path_and_no_settings_of_rg() {
    let guard = Guard::new(Host::Claude);
    let is_set = |name: &[u8]| (name == b"RIPGREP_CONFIG_PATH").then(|| b"a".to_vec());
    for (command, path, variable, is_blocked) in [
        (
            "cd ./b && python3 -c 'f(x.key)'",
            "/usr/bin:/bin",
            false,
            false,
        ),
        ("cd ./b && python3 -c 'f(x.key)'", ".:/bin", false, true),
        (
            "cd ./b && python3 -c 'f(x.key)'",
            "/usr/bin::/bin",
            false,
            true,
        ),
        ("python3 -c 'f(x.key)'", ".:/bin", false, false),
        ("python3 -c 'f(x.key)' | rg a", "/bin", false, false),
        ("python3 -c 'f(x.key)' | rg a", "/bin", true, true),
        ("python3 -c 'f(x.key)' | grep a", "/bin", true, false),
    ] {
        let world = World {
            path: path.as_bytes(),
            variable: &|name| is_set(name).filter(|_| variable),
            ..world_in(Path::new("/w"))
        };
        let answer = guard.check_command(command, &world);
        assert_eq!(answer.is_err(), is_blocked, "{command} {path} {variable}");
    }
}

#[test]
fn the_longest_commands_are_judged_in_a_short_time() {
    // What a glob in the code of a program may name is looked up in the folder.
    let folder = Folder::new("long-commands");
    let world = world_in(folder.path());
    let guard = Guard::new(Host::Claude);
    // The command, its part that is there `count` times, and an eighth of the count.
    for (command, part, eighth, is_blocked) in [
        (
            "python3 - <<'E'\nx = MANY\nprint(row.key)\nE",
            "a",
            30 * 1024,
            true,
        ),
        ("python3 -c 'x = MANY; f(row.key)'", "a", 30 * 1024, false),
        ("python3 -c 'f(x.key)' MANY", "a.key ", 5_000, true),
        (
            "node -e 'f(process.env.PORT, x.key)' MANY",
            "'process.env.A' ",
            1_875,
            true,
        ),
        ("node -e 'MANY'", "f(a.key, x == \".p8\"); ", 1_250, false),
        ("grep 'MANY' a | node -e 'f(a.key)'", "a (b) ", 5_000, false),
        ("node -e 'f(process.envMANY)'", "[a]", 4_125, false),
        ("node -e 'f(process.envMANY)'", "[\"a\"]", 2_500, false),
        ("claude -p 'MANY'", "the env. ", 875, false),
        ("claude -p 'MANY'", "a.key() ", 3_750, false),
        ("claude -p 'MANY tls.key'", "the env. ", 875, true),
        // Text that is read again.
        ("echo MANY", "$mapfile[a ", 1_000, false),
        ("echo MANY", "$mapfile[a] $(cat a) ", 500, false),
        ("MANY", "x='a[$(date)]'; ", 750, false),
        ("echo MANY", "${ date; } ${ a ) } ", 500, false),
    ] {
        println!("{command}: {part}");
        // One step of a long chain of brackets reads all of it, quickly.
        let most = if part.starts_with('[') { 40 } else { 24 };
        assert_growth(eighth, most, |count| {
            let command = command.replace("MANY", &part.repeat(count));
            let answer = guard.check_command(&command, &world);
            assert_eq!(answer.is_err(), is_blocked);
        });
    }
}

// cargo test --release -- --ignored --nocapture time_of_long_commands
#[test]
#[ignore = "prints times"]
fn time_of_long_commands() {
    let lines = |line: &str| line.repeat(60_000 / line.len());
    let prose = lines("Notes: see src/main.rs, `make test` and $HOME for 'quoted' text.\n");
    for (name, text) in [
        (
            "text in a here-document",
            format!("cat > a <<'EOF'\n{prose}EOF\n"),
        ),
        (
            "text an unknown program reads",
            format!("x <<'EOF'\n{prose}EOF\n"),
        ),
        (
            "commands",
            lines("grep -n 'a b' c.ts | head -5; for f in a b; do cat \"$f.t\"; done\n"),
        ),
        ("copies", lines("cp a.txt out/b.txt\n")),
        ("globs", lines("ls *.t[xy]?; x '*.{a,b}'\n")),
        ("nested code", lines("bash -c 'x \"$(ls | sort)\"' `id`\n")),
    ] {
        let start = std::time::Instant::now();
        let hit = hit(&text);
        let time = start.elapsed();
        println!(
            "{name}: {} bytes, {time:?}, {:?}",
            text.len(),
            hit.is_some()
        );
    }
}
