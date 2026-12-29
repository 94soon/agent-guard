//! Whether nothing in a command may read a file of code that it writes as
//! anything but that code. `cat tls.key` in `a.js` opens nothing for `node a.js`
//! and `git add a.js`, but it does for `sh a.js`. So each command has to be one
//! that is known here, in its plain form: the interpreter of that language, or
//! one that only shows, stores or checks files. Any other one is unknown.

use std::collections::HashSet;

use cmdfacts::text::{basename, find, is_one_of};
use cmdfacts::{
    Body, Command, Fact, Item, Kind, Node, Role, Script, Word, assigns, literal, output, visit,
    words_of,
};

use super::code_text::{Codes, is_code_file, runs_file_of};

/// These show, move or compare what they are given, or do not read files.
const SHOWS: &str = "cat head tail wc nl ls stat file diff cmp sort uniq cut tr grep egrep fgrep rg \
    cp mv rm mkdir rmdir touch chmod tee echo printf cd pwd date sleep true false : test [ [[ set \
    exit return shift local basename dirname realpath readlink which seq shasum sha256sum md5 md5sum";

const GIT: &str = "add commit status diff show log push fetch pull restore rm mv checkout switch \
    branch stash rev-parse blame ls-files";

/// The options with a long name that leave these programs what they are.
const LONG: &str = "--all --amend --no-edit --no-verify --cached --staged --stat --name-only \
    --name-status --short --porcelain --oneline --quiet --verbose --color --no-color --help \
    --version --message --lines --bytes --count --include --exclude --type --line-number \
    --ignore-case --recursive --unified --brief --patch --abbrev-ref --show-current --parents \
    --force --no-pager --";

/// These read code to check, test, format or build it.
const CHECKS: &str = "eslint prettier biome tsc jest vitest mocha ava standard oxlint pytest ruff \
    black mypy pyright pylint flake8 isort py_compile unittest compileall rubocop rspec luacheck";

const PACKAGES: &str = "npm pnpm yarn";

/// What starts another program that a package brings.
const STARTS: &str = "npx bunx pnpx uvx";

const WRAPPERS: &str = "timeout time nice nohup env command";

/// The options of an interpreter that change nothing about what it reads.
const QUIET: &str = "-u -B -q -A --allow-all --quiet --no-warnings run";

const VARIABLES: &str = "NODE_ENV CI PYTHONPATH PYTHONDONTWRITEBYTECODE FORCE_COLOR NO_COLOR";

/// `written` holds the last parts of the paths that the command writes, in
/// lower case.
pub(crate) fn only_read_code(
    script: &Script,
    text: &[u8],
    codes: &Codes,
    written: &HashSet<Vec<u8>>,
) -> bool {
    let mut is_known = true;
    visit(script, text, &mut |item, text| {
        let Item::Nodes(nodes) = item else { return };
        is_known = is_known
            && nodes
                .iter()
                .all(|node| is_quiet(node, text, codes, written));
    });
    is_known
}

fn is_quiet(node: &Node, text: &[u8], codes: &Codes, written: &HashSet<Vec<u8>>) -> bool {
    match &node.kind {
        Kind::Command(command) => is_plain(command, text, written),
        // One program may hand on the file of another: `open("a.js")`.
        Kind::Body(Body { text: word, .. }) | Kind::Word(word) => {
            codes.get(word).is_none() || !names_another(&text[word.span.clone()], written)
        }
        Kind::Keyword => &text[node.span.clone()] != b"coproc",
        Kind::Unread(_) => false,
        _ => true,
    }
}

// What the redirections read.
fn inputs<'a>(command: &'a Command, text: &[u8]) -> Vec<&'a Word> {
    let input = |node: &'a Node| match &node.kind {
        Kind::Redirect(r) if text[r.op.clone()].starts_with(b"<") => Some(&r.target),
        _ => None,
    };
    command.nodes.iter().filter_map(input).collect()
}

fn is_plain(command: &Command, text: &[u8], written: &HashSet<Vec<u8>>) -> bool {
    let Fact::Known(name) = &command.name else {
        return false;
    };
    if name.is_empty() {
        return true;
    }
    let sets_known = |w: &Word| {
        let raw = &text[w.span.clone()];
        let end = raw.iter().position(|b| *b == b'=').unwrap_or(0);
        is_one_of(&raw[..end], VARIABLES)
    };
    let args: Vec<&Word> = output::after_name(command).collect();
    let before = words_of(command).count() - args.len();
    let mut before = words_of(command).take(before);
    // `./cat` is another program.
    let is_named = words_of(command).any(|w| w.role == Role::Name && literal(w) == Some(name));
    let wrappers = command.wrappers.iter();
    let mut others = wrappers.filter(|w| !is_one_of(w, WRAPPERS) && !is_one_of(w, STARTS));
    command.trusted
        && is_named
        && others.next().is_none()
        && before.all(|w| !assigns(w, text) || sets_known(w))
        && is_plain_call(name, &args, &inputs(command, text), written)
}

fn is_plain_call(
    name: &[u8],
    args: &[&Word],
    inputs: &[&Word],
    written: &HashSet<Vec<u8>>,
) -> bool {
    let first = args.first().and_then(|w| literal(w));
    if is_one_of(name, SHOWS) {
        return args.iter().all(|w| has_plain_name(w));
    }
    if is_one_of(name, CHECKS) {
        // `tsc @a.ts` reads its options from there.
        return !args
            .iter()
            .any(|w| literal(w).is_some_and(|w| w.starts_with(b"@")));
    }
    if name == b"git" {
        return first.is_some_and(|word| is_one_of(word, GIT))
            && args.iter().all(|w| has_plain_name(w));
    }
    if name == b"sed" {
        return prints_lines(args);
    }
    if is_one_of(name, PACKAGES) {
        return first.is_some_and(|word| is_one_of(word, "test run install ci"));
    }
    if is_one_of(name, STARTS) {
        let at = args
            .iter()
            .position(|w| literal(w).is_none_or(|w| !is_one_of(w, "-y --yes")));
        let Some((program, args)) = at.and_then(|at| args[at..].split_first()) else {
            return false;
        };
        return literal(program).is_some_and(|name| {
            !is_one_of(name, STARTS) && is_plain_call(name, args, inputs, written)
        });
    }
    runs_a_file(name, args, inputs, written)
}

// `node a.js`, `python3 -m pytest a.py`
fn runs_a_file(name: &[u8], args: &[&Word], inputs: &[&Word], written: &HashSet<Vec<u8>>) -> bool {
    let is_quiet = |w: &&&Word| literal(w).is_some_and(|w| is_one_of(w, QUIET));
    let args = &args[args.iter().take_while(is_quiet).count()..];
    let Some((file, behind)) = args.split_first() else {
        return false;
    };
    let Some(file) = literal(file) else {
        return false;
    };
    let is_other =
        |w: &Word| literal(w).is_some_and(|w| !written.contains(&basename(w).to_ascii_lowercase()));
    match file {
        b"-m" => {
            let module = behind.first().and_then(|w| literal(w));
            runs_file_of(name, b"a.py") && module.is_some_and(|m| is_one_of(m, CHECKS))
        }
        b"--check" | b"--test" => runs_file_of(name, b"a.js"),
        [b'-', ..] => false,
        _ if is_one_of(name, "deno bun") && is_one_of(file, "test fmt lint check") => true,
        // What it is given besides may be read as anything.
        _ => {
            runs_file_of(name, basename(file))
                && behind.iter().all(|w| is_other(w))
                && inputs.iter().all(|w| is_other(w))
        }
    }
}

// Whether this is no option that makes the program read names or run another
// one: `--files0-from=a.js`, `--pre sh`.
fn has_plain_name(word: &Word) -> bool {
    let Some(word) = literal(word) else {
        // What the shell puts there is followed by itself.
        return true;
    };
    let name = word.split(|b| *b == b'=').next().unwrap_or(word);
    !word.starts_with(b"--") || is_one_of(name, LONG)
}

// `sed -n '1,20p' a.js`: other commands of sed can run a text.
fn prints_lines(args: &[&Word]) -> bool {
    let (Some(b"-n"), Some(code)) = (
        args.first().and_then(|w| literal(w)),
        args.get(1).and_then(|w| literal(w)),
    ) else {
        return false;
    };
    let is_line = |b: &u8| b.is_ascii_digit() || b",$p".contains(b);
    code.iter().all(is_line)
        && args[2..]
            .iter()
            .all(|w| literal(w).is_some_and(|w| !w.starts_with(b"-")))
}

// Whether code names a written file of code as a text, and not to import it.
fn names_another(code: &[u8], written: &HashSet<Vec<u8>>) -> bool {
    let code = code.to_ascii_lowercase();
    written
        .iter()
        .filter(|name| is_code_file(name))
        .any(|name| {
            let mut from = 0;
            while let Some(at) = find(&code[from..], name) {
                let (start, end) = (from + at, from + at + name.len());
                from = end;
                let Some(quote) = code.get(end).filter(|b| b"'\"`".contains(b)) else {
                    continue;
                };
                let open = code[..start].iter().rposition(|b| b == quote);
                let before = code[..open.unwrap_or(0)].trim_ascii_end();
                let imports: [&[u8]; 4] = [b"from", b"import", b"require(", b"import("];
                if !imports.iter().any(|word| before.ends_with(word)) {
                    return true;
                }
            }
            false
        })
}
