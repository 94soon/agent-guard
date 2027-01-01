//! Commands that print, capture or send a secret without naming a protected
//! file: a listing of the environment, a read from a store of credentials, a
//! password on a command line. A command counts where it runs, and text that
//! names one counts where a shell may run the text.

mod calls;
mod jq;
mod parts;
mod spread;

use std::cell::{Cell, LazyCell, RefCell};
use std::collections::HashMap;

use cmdfacts::{Command, Fact, Item, Kind, Node, Part, Role, Word, assigns, output, visit};
use cmdfacts::{literal, quote, text, words_of};

use crate::names::{Names, Seen};
use crate::reading::Reading;
use crate::rules::code_text::{Language, names_interpreter};
use crate::rules::protected_file::judge;
use crate::rules::shell_text::{runs_words, scripts_of, without_option};

pub use spread::names_secret;

/// Programs that print a stored secret, and the words that make them do so. `|`
/// separates words, and a `*` at the end stands for any ending.
const STORES: [(&str, &[&str]); 20] = [
    (
        "security",
        &["find-generic-password|find-internet-password|dump-keychain"],
    ),
    ("secret-tool", &["lookup|search"]),
    ("keyctl", &["pipe|print|read"]),
    ("op", &["read"]),
    ("op", &["item", "get"]),
    ("vault", &["read"]),
    ("vault", &["kv", "get"]),
    ("aws", &["secretsmanager", "get-secret-value"]),
    ("aws", &["ssm", "get-parameter*"]),
    ("aws", &["configure", "export-credentials"]),
    ("gcloud", &["secrets", "versions", "access"]),
    (
        "gcloud",
        &[
            "auth",
            "print-access-token|print-identity-token|print-refresh-token",
        ],
    ),
    ("az", &["account", "get-access-token"]),
    ("doppler", &["secrets|run"]),
    ("gh", &["auth", "token"]),
    ("git", &["credential*", "fill|get"]),
    ("git-credential*", &["fill|get"]),
    ("pnpm", &["config", "list"]),
    ("bundle|bundler", &["config", "list|get"]),
    ("composer|composer.phar", &["config", "-l|--list"]),
];

/// The variable a lookup may print: Claude Code tells it to its hooks.
const PLAIN_VARIABLE: &[u8] = b"CLAUDE_JOB_DIR";

/// Why a command blocks, for the message.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Leak {
    /// It lists the environment, or prints a variable by a name worked out while
    /// it runs.
    Environment,
    /// It reads a secret from a program that keeps it.
    Store,
    /// A password stands on the command line.
    Password,
    /// The value of a variable with a secret's name goes to a file.
    ToFile,
    /// It goes to a server.
    ToServer,
}

/// The first leak of a command.
pub fn check(reading: &Reading<'_>) -> Option<Leak> {
    first(reading, &Unread::default())
}

/// The answers for the texts that the reader could not follow. Text in text
/// holds the same ones again and again.
#[derive(Default)]
struct Unread {
    known: RefCell<Known>,
    // How many scripts stand around the one that is read now.
    depth: Cell<usize>,
}

type Known = HashMap<(Sort, Vec<u8>), Option<Leak>>;

/// How many scripts may stand in one another, as in `ssh h ssh i x`.
const DEEPEST: usize = 8;

/// What a text is.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Sort {
    /// A shell reads it.
    Script,
    /// It is one command that other code starts.
    Words,
    /// It is a word or a file of a program that may start a shell: a message, a
    /// pattern and code of another language are such text too.
    Guess,
}

fn first(reading: &Reading<'_>, unread: &Unread) -> Option<Leak> {
    if let Some(leak) = runs(reading, Sort::Script, unread) {
        return Some(leak);
    }
    // Text that a shell may run. Most commands hold none that names a leak.
    let holds_a_leak = may_hold_a_leak(reading, unread);
    let mut spreads = spread::of(reading);
    if !holds_a_leak && spreads.is_empty() {
        return None;
    }
    let mut leak = None;
    let look = |seen: Seen<'_>, is_script: bool| {
        let sort = if is_script { Sort::Script } else { Sort::Guess };
        let found = match seen {
            Seen::Text(..) if !holds_a_leak => None,
            Seen::Text(text, language) => in_text(text, sort, reading, unread)
                .or_else(|| in_code(text, language?, reading, unread)),
            Seen::Words(words, text) => {
                let mut spreads = spreads.iter_mut();
                spreads.find_map(|s| s.is_in(words, text, sort).then_some(s.sink))
            }
        };
        leak = leak.or(found);
        found.is_some()
    };
    judge(reading, Names::of_text(reading.lists, look)).and(leak)
}

// One word alone names no leak: `set` and `env` are words of any text.
fn in_text(text: &[u8], sort: Sort, reading: &Reading<'_>, unread: &Unread) -> Option<Leak> {
    if !text.iter().any(u8::is_ascii_whitespace) {
        return None;
    }
    let in_part = |text: &[u8]| {
        let reading = Reading::new(text, reading.world, reading.lists);
        runs(&reading, sort, unread)
    };
    // A variable can hold a command: `x='gh auth token'`.
    let value = &text[start_of_value(text)..];
    in_part(text).or_else(|| (value.len() < text.len()).then(|| in_part(value))?)
}

// Also `scripts.x=gh auth token`, and `!` as in the value of a git alias.
fn start_of_value(text: &[u8]) -> usize {
    let is_name = |b: &u8| text::is_name_byte(*b) || *b == b'.';
    let name = text.iter().take_while(|b| is_name(b)).count();
    let start = match &text[name..] {
        [b'=', ..] if name > 0 => name + 1,
        [b'+', b'=', ..] if name > 0 => name + 2,
        _ => 0,
    };
    match &text[start..] {
        [b'!', b, ..] if !b.is_ascii_whitespace() => start + 1,
        _ => start,
    }
}

// The first leak among the commands that code of another language starts.
fn in_code(
    code: &[u8],
    language: Language,
    reading: &Reading<'_>,
    unread: &Unread,
) -> Option<Leak> {
    calls::of(code, language).iter().find_map(|command| {
        // No program has the name of a word that only a shell knows.
        let first = command.text.split(u8::is_ascii_whitespace).next()?;
        if !command.has_shell && text::is_one_of(first, "set export declare typeset local") {
            return None;
        }
        let sort = match command.is_sure {
            true if is_own_program(first, command) => Sort::Words,
            true => Sort::Script,
            false => Sort::Guess,
        };
        // `[SHELL, "-lc", x]`
        let text = match command.text.strip_prefix(calls::UNKNOWN) {
            Some(rest) if gives_script(rest) => [b"sh", rest].concat(),
            _ => command.text.clone(),
        };
        in_text(&[&text, &b"\n"[..]].concat(), sort, reading, unread)
    })
}

// Whether a program of the code's own gets the words: `./cli env` is one of its
// commands. A shell knows more programs that run what stands behind them.
fn is_own_program(first: &[u8], command: &calls::Started) -> bool {
    if !command.has_shell {
        return true;
    }
    let is_path = first.contains(&b'/') && !b"/~$".contains(&first[0]);
    let is_more = |b: &u8| b";|&<>()$`\n".contains(b);
    (first == calls::UNKNOWN || is_path) && !command.text.iter().any(is_more)
}

fn gives_script(rest: &[u8]) -> bool {
    let option = rest
        .trim_ascii_start()
        .split(u8::is_ascii_whitespace)
        .next();
    let letters = option.and_then(|option| option.strip_prefix(b"-"));
    letters.is_some_and(|all| all.ends_with(b"c") && all.iter().all(u8::is_ascii_alphabetic))
}

// The text that words make for a shell. What this shell fills in is no name of
// a variable there, whatever stands behind it: `$$HOME`.
fn together(words: &[&Word], text: &[u8]) -> Vec<u8> {
    let words: Vec<_> = words.iter().map(|w| filled(w, text, b"${_}")).collect();
    words.join(&b' ')
}

// Who reads a text is not known here, so each is read in every way: this may
// only say no where no reader could find a leak.
fn may_hold_a_leak(reading: &Reading<'_>, unread: &Unread) -> bool {
    const ALONE: [&[u8]; 5] = [b"env", b"set", b"export", b"declare", b"typeset"];
    let mut held = false;
    let mut look = |said: Vec<u8>, language: Option<Language>| {
        let is_long = said.iter().any(u8::is_ascii_whitespace);
        if held || !is_long && !ALONE.iter().any(|word| text::holds(&said, word)) {
            return;
        }
        // The end of a line makes one word a text of its own.
        let line = [&said, &b"\n"[..]].concat();
        held = in_text(&line, Sort::Script, reading, unread).is_some()
            || in_text(&said, Sort::Guess, reading, unread).is_some()
            || language.is_some_and(|known| in_code(&said, known, reading, unread).is_some());
    };
    let language = |word: &Word| reading.codes().get(word).map(|code| code.language);
    visit(&reading.script, reading.text, &mut |item, text| {
        let Item::Nodes(nodes) = item else { return };
        for node in nodes {
            match &node.kind {
                Kind::Command(command) => {
                    let printed = output::printed(command).into_iter();
                    printed.for_each(|line| look(line, None));
                }
                Kind::Redirect(redirect) => {
                    let word = &redirect.target;
                    look(outline(word, text), language(word));
                }
                Kind::Word(word) if word.script.is_none() => {
                    look(outline(word, text), language(word));
                }
                Kind::Body(body) if body.script.is_none() => {
                    look(outline(&body.text, text), language(&body.text));
                }
                _ => {}
            }
        }
    });
    held
}

// The first leak among the commands of a text.
fn runs(reading: &Reading<'_>, sort: Sort, unread: &Unread) -> Option<Leak> {
    let mut leak = None;
    let in_word = |word: &Word, text: &[u8]| {
        let code = reading.codes().get(word).filter(|code| code.is_run)?;
        in_code(&outline(word, text), code.language, reading, unread)
    };
    visit(&reading.script, reading.text, &mut |item, text| {
        leak = leak.or_else(|| match item {
            Item::Nodes(nodes) => {
                nodes
                    .iter()
                    .enumerate()
                    .find_map(|(at, node)| match &node.kind {
                        Kind::Command(command) => {
                            let after = &nodes[at + 1..];
                            // In a message `run python3 -c x` is a sentence.
                            let is_guess = sort == Sort::Guess
                                && (matches!(&command.name, Fact::Known(name) if names_interpreter(name))
                                    || starts_behind_a_label(command, text));
                            let mut words = words_of(command).filter(|_| is_guess);
                            of_command(command, sort, after, text)
                                .or_else(|| in_scripts(command, text, reading, unread))
                                .or_else(|| words.find_map(|word| in_word(word, text)))
                        }
                        Kind::Redirect(redirect)
                            if !text[redirect.op.clone()].starts_with(b"<<")
                                && reads_process_environment(&outline(&redirect.target, text)) =>
                        {
                            Some(Leak::Environment)
                        }
                        Kind::Redirect(redirect) if sort != Sort::Guess => {
                            in_word(&redirect.target, text)
                        }
                        Kind::Word(word) if sort != Sort::Guess => in_word(word, text),
                        Kind::Body(body) => in_word(&body.text, text),
                        Kind::Unread(_) => {
                            in_unread(&text[node.span.clone()], sort, reading, unread)
                        }
                        _ => None,
                    })
            }
            Item::Piece(piece) => match piece.part {
                Part::Param(None, _) if reads_any_variable(&text[piece.span.clone()]) => {
                    Some(Leak::Environment)
                }
                _ => None,
            },
        });
    });
    leak.or_else(|| spread::check(reading))
}

// `- run: python3 -c CODE` and `0 5 * * * python3 -c CODE`: a file of another
// form, whose lines start with a name or a time.
fn starts_behind_a_label(command: &Command, text: &[u8]) -> bool {
    let is_label = |word: &&[u8]| {
        let is_time = |b: &u8| b.is_ascii_digit() || b"*/,-".contains(b);
        word.ends_with(b":") || word.iter().all(is_time)
    };
    let mut words = words_of(command).map(|word| &text[word.span.clone()]);
    let first = words.find(|word| !is_label(word));
    first.is_some_and(|word| names_interpreter(text::basename(word)))
}

// The first leak in the words of a command that a shell reads, as far as the
// reader has not read them.
fn in_scripts(
    command: &Command,
    text: &[u8],
    reading: &Reading<'_>,
    unread: &Unread,
) -> Option<Leak> {
    let name: &[u8] = match &command.name {
        Fact::Known(name) => name,
        _ => b"",
    };
    let mut args = output::after_name(command).filter(|w| w.script.is_none() && !is_text(w.role));
    let more: Vec<&Word> = match name {
        // The shell runs the first word of `trap 'env' EXIT` later.
        b"trap" => args
            .skip_while(|w| literal(w).is_some_and(|w| w.len() > 1 && w.starts_with(b"-")))
            .take(1)
            .collect(),
        // `make` takes no text, and one word names no command.
        b"make" | b"gmake" | b"just" => Vec::new(),
        // A shell with words of its own, so its script is not read.
        _ if runs_words(name) || name == b"fish" => {
            let is_text = |w: &&Word| outline(w, text).iter().any(u8::is_ascii_whitespace);
            args.by_ref().filter(is_text).collect()
        }
        // `npx -c 'cd x; y'`, `cargo watch -s 'cd x; y'`
        _ => {
            const BEFORE: &str = "-c -s -x -C --exec --call foreach";
            const MOST: usize = 64;
            let mut words = vec![name.to_vec()];
            args.filter(|w| {
                let said = outline(w, text);
                let is_script = said.iter().any(u8::is_ascii_whitespace)
                    && words.last().is_some_and(|w| text::is_one_of(w, BEFORE))
                    && (words.len() > MOST || runs_its_words(&words));
                words.push(said);
                is_script
            })
            .collect()
        }
    };
    let groups = scripts_of(command, text).into_iter();
    let mut groups = groups.chain(more.into_iter().map(|word| vec![word]));
    groups.find_map(|words| {
        let said = together(&words, text);
        let said = without_option(&said);
        if said.trim_ascii().is_empty() {
            return None;
        }
        let key = (Sort::Script, said.to_vec());
        if let Some(known) = unread.known.borrow().get(&key) {
            return *known;
        }
        if unread.depth.get() == DEEPEST {
            // What cannot be followed may do anything.
            return Some(Leak::Environment);
        }
        unread.depth.set(unread.depth.get() + 1);
        let leak = first(&Reading::new(said, reading.world, reading.lists), unread);
        unread.depth.set(unread.depth.get() - 1);
        unread.known.borrow_mut().insert(key, leak);
        leak
    })
}

// The first leak in text that the reader could not follow. What it can read of
// it are the commands it may hold, one by one.
fn in_unread(raw: &[u8], sort: Sort, reading: &Reading<'_>, unread: &Unread) -> Option<Leak> {
    if reads_process_environment(raw) {
        return Some(Leak::Environment);
    }
    let key = (sort, raw.to_vec());
    if let Some(known) = unread.known.borrow().get(&key) {
        return *known;
    }
    unread.known.borrow_mut().insert(key.clone(), None);
    let read = |part: &[u8]| {
        let part = Reading::new(part, reading.world, reading.lists);
        let is_read = !matches!(
            part.script.nodes.last(),
            Some(Node {
                kind: Kind::Unread(_),
                ..
            })
        );
        is_read.then(|| match sort {
            Sort::Script | Sort::Words => first(&part, unread),
            // A guess in a guess is as far as it goes for text that is read.
            Sort::Guess => runs(&part, sort, unread),
        })
    };
    let leak = parts::of(raw, sort).iter().find_map(|part| {
        read(part).unwrap_or_else(|| {
            // Its words, without what broke it off.
            let part = quote::dequote(part);
            part.split(|b| *b == b'|').find_map(|part| {
                let end = part.iter().position(|b| b"<>".contains(b));
                read(&part[..end.unwrap_or(part.len())]).flatten()
            })
        })
    });
    unread.known.borrow_mut().insert(key, leak);
    leak
}

// `${!x...}` prints the variable whose name is in x. `${!x*}`, `${!x@}` and
// `${!x[@]}` print names only.
fn reads_any_variable(raw: &[u8]) -> bool {
    raw.strip_prefix(b"${!").is_some_and(|name| {
        let rest = &name[text::name_len(name)..];
        rest.len() < name.len() && !matches!(rest, b"*}" | b"@}" | b"[@]}" | b"[*]}")
    })
}

fn of_command(command: &Command, sort: Sort, after: &[Node], text: &[u8]) -> Option<Leak> {
    // `"$RUNNER" exec x env`
    let unknown = b"$".to_vec();
    let name = match &command.name {
        Fact::Known(name) => name,
        _ => &unknown,
    };
    let args: Vec<&Word> = output::after_name(command).collect();
    if lists_environment(name, &args, text)
        && !is_plain_lookup(name, &args, after, text)
        && !(command.trusted && lists_only_its_words(name, &args, text))
    {
        return Some(Leak::Environment);
    }
    if name == b"eval" && args.iter().any(|w| builds_a_name(w, text)) {
        return Some(Leak::Environment);
    }
    if jq::prints_environment(name, &args, text) {
        return Some(Leak::Environment);
    }
    // The words that are no text, and the program that a program which is not in
    // the table may run: `docker exec x vault read y`.
    let mut words: Vec<Vec<u8>> = vec![name.clone()];
    let mut starts = vec![0];
    for word in args {
        if is_text(word.role) {
            continue;
        }
        let outline = outline(word, text);
        if holds_password(&outline) {
            return Some(Leak::Password);
        }
        if reads_process_environment(&outline) {
            return Some(Leak::Environment);
        }
        let (option, value) = match outline.strip_prefix(b"--command=") {
            Some(value) => (Some(b"--command".to_vec()), value.to_vec()),
            None => (None, outline),
        };
        let is_command = option.is_some() || word.role == Role::Unknown;
        words.extend(option);
        if is_command {
            starts.push(words.len());
        }
        words.push(value);
    }
    let all: Vec<&[u8]> = words.iter().map(Vec::as_slice).collect();
    starts.into_iter().find_map(|at| {
        let name = match &words[at][..] {
            // `cp a build/env`: programs stand in a folder of their own.
            path if path.ends_with(b"/env") && !path.ends_with(b"bin/env") => path,
            path => text::basename(path),
        };
        let name = name.to_vec();
        let args = &all[at + 1..];
        // `env` is the name of a folder too: `docker exec x env`, `rm -r env`. A
        // message can say `now printenv HOME is blocked`.
        let is_run = || match sort {
            Sort::Script => name == b"printenv" || !takes_a_name(&words[..at]),
            Sort::Words if name == b"printenv" => true,
            Sort::Words | Sort::Guess => {
                runs_its_words(&words[..at]) && (name == b"printenv" || !takes_a_name(&words[..at]))
            }
        };
        let is_named = match &name[..] {
            _ if at == 0 => false,
            b"printenv" => is_run(),
            // The value of `git rebase -x` ends the command.
            b"env" if words[0] == b"git" && words[at - 1].starts_with(b"-") => is_run(),
            // A message can name the command.
            b"env" if args.is_empty() && starts_command_env(&words[..at]) => sort != Sort::Guess,
            b"env" => args.is_empty() && is_run(),
            _ => false,
        };
        if is_named {
            return Some(Leak::Environment);
        }
        if name == b"curl" && gives_password(args) {
            return Some(Leak::Password);
        }
        reads_store(&name, args).then_some(Leak::Store)
    })
}

// Whether `env` behind these words is the command of a program that prints the
// variables which the program sets or reads: `mise -q env`, `helm env`.
fn has_command_env(before: &[Vec<u8>]) -> bool {
    let options = &before[1..];
    match text::basename(&before[0]) {
        b"mise" => {
            let takes = |w: &[u8]| text::is_one_of(w, "-C --cd -E --env -j --jobs");
            (0..options.len())
                .all(|at| options[at].starts_with(b"-") || at > 0 && takes(&options[at - 1]))
        }
        b"helm" => options.is_empty(),
        _ => false,
    }
}

// The same behind `npx -y` or `npm exec --`, which start the program.
fn starts_command_env(before: &[Vec<u8>]) -> bool {
    let from = match text::basename(&before[0]) {
        b"npx" | b"bunx" | b"pnpx" => 1,
        b"npm" if before.get(1).is_some_and(|w| w == b"exec" || w == b"x") => 2,
        b"pnpm" | b"yarn" if before.get(1).is_some_and(|w| w == b"dlx") => 2,
        b"bun" if before.get(1).is_some_and(|w| w == b"x") => 2,
        _ => return has_command_env(before),
    };
    (from..before.len()).any(|at| has_command_env(&before[at..]))
}

// Whether the word behind these is a name for sure, and no program that one of
// them starts. A program that is missing here blocks a word `env` too often, and
// lets none pass.
fn takes_a_name(words: &[Vec<u8>]) -> bool {
    // The name behind `make`, `npm run` and `just` is one that the project gave.
    const TOOLS: &str = "sh bash dash zsh ksh ruby perl php make gmake just task rake cargo go node python python3 pytest jest \
        vitest mocha rspec tsc eslint prettier ruff tox nox npm pnpm yarn bun mise git gh docker \
        podman nerdctl kubectl oc docker-compose podman-compose helm terraform conda mamba \
        micromamba uv poetry pipenv pdm rye hatch bundle virtualenv brew apt apt-get systemctl \
        rustup pre-commit which type command man open code vi vim nvim emacs fd fdfind heroku aws \
        ssh-add set unset";
    // These start programs of the project, or those of a package.
    const STARTERS: &str = "npx bunx pnpx npm pnpm yarn bun uv poetry pipenv pdm rye hatch bundle";
    let is_tool = |word: &[u8]| text::is_one_of(text::basename(word), TOOLS);
    let program = &words[0];
    if !runs_its_words(words) {
        // In a text that was cut at a quote a message can stand here.
        let is_message = text::basename(program).iter().any(u8::is_ascii_whitespace);
        return is_tool(program) || is_message;
    }
    // `npx jest env`, but not `npx -p jest env`.
    match words {
        [first, .., before, last] => {
            text::is_one_of(text::basename(first), STARTERS)
                && is_tool(last)
                && (!before.starts_with(b"-") || before == b"--")
        }
        [first, last] => text::is_one_of(text::basename(first), STARTERS) && is_tool(last),
        _ => false,
    }
}

// Whether it is sure that a program which is not in the table runs the word
// behind these.
fn runs_its_words(words: &[Vec<u8>]) -> bool {
    const ALWAYS: &str = "watch entr parallel caffeinate unbuffer chroot flock script su runuser tmux \
        screen ssh npx bunx pnpx dotenv dotenvx systemd-run unshare orb busybox toybox strace ltrace \
        doas nsenter faketime xvfb-run stdbuf arch sandbox-exec wsl";
    const ANY_PROGRAM: &str = "exec dlx foreach ssh rsh shell develop --command --run --preview";
    const BEHIND_RUN: &str = "docker podman nerdctl kubectl oc docker-compose podman-compose uv \
        poetry pipenv pdm rye hatch op infisical doppler conda mamba micromamba heroku railway \
        devbox orbctl yarn rustup";
    // Those that also start what stands behind one of their options or words.
    const BEHIND_ONE: [(&str, &str); 6] = [
        ("kubectl oc nox tox heroku", "--"),
        ("heroku", "ps:exec local:run run:detached"),
        ("cargo", "watch"),
        ("just", "-c"),
        ("fd fdfind", "-x -X --exec --exec-batch"),
        ("brew", "sh"),
    ];
    let Some((program, words)) = words.split_first() else {
        return false;
    };
    let program = text::basename(program);
    let has = |word: &[u8]| words.iter().any(|w| w == word);
    text::is_one_of(program, ALWAYS)
        || words.iter().any(|word| text::is_one_of(word, ANY_PROGRAM))
        || has(b"run") && text::is_one_of(program, BEHIND_RUN)
        || has(b"x") && text::is_one_of(program, "npm bun mise")
        || BEHIND_ONE.iter().any(|(programs, starts)| {
            text::is_one_of(program, programs) && words.iter().any(|w| text::is_one_of(w, starts))
        })
        || program == b"git" && starts_a_program(words)
        // npm has a script of this name, which lists the environment, and bun
        // starts the program.
        || text::is_one_of(program, "npm bun") && {
            let at = words.iter().position(|w| text::is_one_of(w, "run run-script"));
            let mut behind = at.map_or(&[][..], |at| &words[at + 1..]).iter();
            at.is_some() && loop {
                match behind.next() {
                    Some(w) if text::is_one_of(w, "-w --workspace --prefix") => {
                        behind.next();
                    }
                    Some(w) if w.starts_with(b"-") => {}
                    last => break last.is_none(),
                }
            }
        }
        || words.is_empty() && program == b"yarn"
        || words.len() == 1 && program == b"repeat"
}

// `git bisect run`, `git rebase -x`, `git filter-branch --tree-filter`.
fn starts_a_program(words: &[Vec<u8>]) -> bool {
    let has = |word: &[u8]| words.iter().any(|w| w == word);
    let last = words.last().map_or(&b""[..], Vec::as_slice);
    has(b"bisect")
        || has(b"rebase") && matches!(last, b"-x" | b"--exec")
        || has(b"filter-branch") && last.starts_with(b"--") && last.ends_with(b"-filter")
}

pub(crate) fn is_text(role: Role) -> bool {
    matches!(role, Role::Pattern | Role::Message | Role::Printed)
}

/// What a word says, with `$` for what only the running shell knows.
pub(crate) fn outline(word: &Word, text: &[u8]) -> Vec<u8> {
    filled(word, text, b"$")
}

fn filled(word: &Word, text: &[u8], unknown: &[u8]) -> Vec<u8> {
    if let Fact::Known(values) = &word.value {
        let values: Vec<&[u8]> = values.iter().map(|v| v.bytes.as_slice()).collect();
        return values.join(&b' ');
    }
    let mut out = Vec::new();
    for piece in &word.pieces {
        match &piece.part {
            Part::Mark => {}
            Part::Text | Part::Glob | Part::Brace | Part::Tilde => {
                out.extend(&text[piece.span.clone()])
            }
            _ => out.extend(unknown),
        }
    }
    out
}

// Whether a command prints the variables of the shell or its environment, or
// makes one name stand for another variable.
fn lists_environment(name: &[u8], args: &[&Word], text: &[u8]) -> bool {
    let words: Option<Vec<&[u8]>> = args.iter().map(|w| literal(w)).collect();
    let has = |letter: u8| {
        args.iter().filter_map(|w| literal(w)).any(|w| match w {
            [b'-', letters @ ..] if !letters.starts_with(b"-") => letters.contains(&letter),
            _ => false,
        })
    };
    let only_options = || {
        words
            .as_ref()
            .is_some_and(|words| words.iter().all(|w| w.starts_with(b"-")))
    };
    let asks_help = || {
        words
            .as_ref()
            .is_some_and(|words| matches!(words[..], [b"--help" | b"--version"]))
    };
    match name {
        b"printenv" => !asks_help(),
        // It is behind no other program here, so it prints.
        b"env" => {
            let is_value = |at: usize| {
                let before = at.checked_sub(1).and_then(|at| literal(args[at]));
                before.is_some_and(|w| text::is_one_of(w, "-u --unset -C --chdir -P"))
            };
            // The roles are open behind an alias or text that was not read.
            let is_program = |(at, w): (usize, &&Word)| match literal(w) {
                _ if w.script.is_some() => true,
                _ if assigns(w, text) => false,
                Some(said) => w.role == Role::Unknown && !said.starts_with(b"-") && !is_value(at),
                None => true,
            };
            !asks_help() && !args.iter().enumerate().any(is_program)
        }
        b"set" => args.is_empty(),
        b"export" => only_options() || has(b'p'),
        b"declare" | b"typeset" => {
            has(b'n') || has(b'p') || only_options() && !has(b'f') && !has(b'F')
        }
        b"local" => has(b'n'),
        _ => false,
    }
}

// `env -i A=b`: it empties the environment, and prints the plain text behind that.
fn lists_only_its_words(name: &[u8], args: &[&Word], text: &[u8]) -> bool {
    let empties =
        |w: &Word| literal(w).is_some_and(|w| text::is_one_of(w, "-i --ignore-environment"));
    let is_plain = |w: &&Word| {
        let mut pieces = w.pieces.iter();
        assigns(w, text) && pieces.all(|piece| matches!(piece.part, Part::Mark | Part::Text))
    };
    name == b"env"
        && args
            .split_first()
            .is_some_and(|(first, rest)| empties(first) && rest.iter().all(is_plain))
}

// `printenv CLAUDE_JOB_DIR`, or `env | grep '^CLAUDE_JOB_DIR='`.
fn is_plain_lookup(name: &[u8], args: &[&Word], after: &[Node], text: &[u8]) -> bool {
    if name == b"printenv" {
        return !args.is_empty() && args.iter().all(|w| literal(w) == Some(PLAIN_VARIABLE));
    }
    if name != b"env" || !args.is_empty() {
        return false;
    }
    let mut after = after.iter().filter(|n| n.kind != Kind::Blank);
    let (Some(bar), Some(Kind::Command(grep))) = (after.next(), after.next().map(|n| &n.kind))
    else {
        return false;
    };
    let line = [b"^", PLAIN_VARIABLE, b"="].concat();
    let is_plain = |w: &Word| match w.role {
        Role::Pattern => literal(w) == Some(&line),
        Role::Option => {
            literal(w).is_some_and(|w| w[1..].iter().all(|b| b"iEoncqwsxF".contains(b)))
        }
        _ => false,
    };
    let args: Vec<&Word> = output::after_name(grep).collect();
    bar.kind == Kind::Operator
        && &text[bar.span.clone()] == b"|"
        && matches!(&grep.name, Fact::Known(name) if name == b"grep" || name == b"egrep")
        && args.iter().any(|w| w.role == Role::Pattern)
        && args.into_iter().all(is_plain)
}

// Whether the text that `eval` gets makes the name of a variable or a command
// only when it runs: `\$$n`, `\${$n}`, `\$A$n`. `x=\$v` and `x=\$(cmd)` do not.
fn builds_a_name(word: &Word, text: &[u8]) -> bool {
    if literal(word).is_some() {
        return false;
    }
    // The text eval reads: a `$` that is quoted here stays one there, and a NUL
    // stands for what this shell fills in.
    let mut said = Vec::new();
    for piece in &word.pieces {
        match &piece.part {
            Part::Mark => {}
            Part::Param(..) | Part::Code(_) | Part::Arithmetic(_) | Part::Unsure => said.push(0),
            _ => said.extend(&text[piece.span.clone()]),
        }
    }
    (0..said.len()).filter(|at| said[*at] == b'$').any(|at| {
        let rest = &said[at + 1..];
        let (inner, end) = match rest.strip_prefix(b"{") {
            Some(inner) => (inner, &b"}"[..]),
            None => (rest, &b""[..]),
        };
        let name = text::name_len(inner);
        let is_value = at > 0 && said[at - 1] == b'=' && name > 0;
        let ends = inner[name..].strip_prefix(end).is_some_and(|rest| {
            rest.first()
                .is_none_or(|b| b.is_ascii_whitespace() || b";|&)".contains(b))
        });
        let is_code = rest.starts_with(b"(") && !rest.starts_with(b"((");
        !(is_code || is_value && ends)
    })
}

// `scheme://user:password@host`
fn holds_password(said: &[u8]) -> bool {
    let mut from = 0;
    while let Some(at) = text::find(&said[from..], b"://").map(|at| from + at) {
        from = at + 3;
        let is_scheme = |b: &u8| b.is_ascii_alphanumeric() || b"+.-".contains(b);
        let has_scheme = at > 0 && is_scheme(&said[at - 1]);
        let ends = |b: &u8| b.is_ascii_whitespace() || b"/?#\"<>".contains(b);
        let host = &said[from..];
        let host = &host[..host.iter().position(ends).unwrap_or(host.len())];
        let Some(user) = host.iter().position(|b| *b == b'@') else {
            continue;
        };
        // An image with a tag and a digest: `docker://alpine:3@sha256:...`.
        let is_image = host[user + 1..].starts_with(b"sha256:");
        let colon = host[..user].iter().position(|b| *b == b':');
        if has_scheme && !is_image && colon.is_some_and(|colon| colon + 1 < user) {
            return true;
        }
    }
    false
}

// `/proc/$$/environ`: the protected names hold it only with a known process.
fn reads_process_environment(said: &[u8]) -> bool {
    text::find(said, b"/proc/").is_some_and(|at| {
        let mut rest = said[at + 6..].splitn(2, |b| *b == b'/');
        let process = rest.next().unwrap_or_default();
        !process.is_empty() && rest.next().is_some_and(|rest| rest.starts_with(b"environ"))
    })
}

// `curl -u user:password`, also as `-su...`, `--user ...` and `--user=...`.
fn gives_password(args: &[&[u8]]) -> bool {
    let is_pair = |value: &[u8]| {
        let colon = value.iter().position(|b| *b == b':');
        colon.is_some_and(|colon| colon + 1 < value.len())
    };
    args.iter().enumerate().any(|(at, arg)| {
        let next = || args.get(at + 1).copied().unwrap_or_default();
        let value = match arg {
            _ if *arg == b"--user" => next(),
            [b'-', b'-', rest @ ..] => rest.strip_prefix(b"user=").unwrap_or_default(),
            [b'-', letters @ ..] => match letters.iter().position(|b| *b == b'u') {
                Some(u) if letters[..u].iter().all(u8::is_ascii_alphabetic) => {
                    match &letters[u + 1..] {
                        [] => next(),
                        value => value,
                    }
                }
                _ => return false,
            },
            _ => return false,
        };
        is_pair(value)
    })
}

fn is_word(pattern: &str, word: &[u8]) -> bool {
    pattern.split('|').any(|one| match one.strip_suffix('*') {
        Some(start) => word.starts_with(start.as_bytes()),
        None => one.as_bytes() == word,
    })
}

// Whether `args` start with `path`. Options may stand between its words, each
// with a value or without one.
fn follows(args: &[&[u8]], path: &[&str]) -> bool {
    let mut at: Vec<usize> = vec![0];
    for step in path {
        let mut next = Vec::new();
        let mut i = 0;
        while let Some(&place) = at.get(i) {
            i += 1;
            let Some(arg) = args.get(place) else { continue };
            if is_word(step, arg) {
                next.push(place + 1);
            }
            if arg.starts_with(b"-") {
                for skipped in [place + 1, place + 2] {
                    if !at.contains(&skipped) {
                        at.push(skipped);
                    }
                }
            }
        }
        at = next;
    }
    !at.is_empty()
}

fn reads_store(name: &[u8], args: &[&[u8]]) -> bool {
    if STORES
        .iter()
        .any(|(program, path)| is_word(program, name) && follows(args, path))
    {
        return true;
    }
    // Few names need them, and any word of a text may be one.
    let operands = LazyCell::new(|| {
        let operands = args.iter().copied().filter(|arg| !arg.starts_with(b"-"));
        operands.collect::<Vec<&[u8]>>()
    });
    let any = |parts: &[&str]| {
        args.iter()
            .any(|arg| parts.iter().any(|part| text::holds(arg, part.as_bytes())))
    };
    let is_config = |get: &str| follows(args, &["config", get]);
    match name {
        // The value of a protected key, which only `npm config list` hides.
        b"npm" | b"pnpm" => {
            (is_config("get") || follows(args, &["c", "get"]) || follows(args, &["get"]))
                && any(&["_auth", "authToken", "AuthToken", "_password"])
        }
        b"yarn" => {
            let keys = [
                "authToken",
                "AuthToken",
                "authIdent",
                "AuthIdent",
                "npmRegistries",
                "npmScopes",
            ];
            is_config("get") && any(&keys)
        }
        // `bundle config KEY` prints one, and `bundle config` all of them.
        b"bundle" | b"bundler" => match operands[..] {
            [b"config"] => true,
            [b"config", key] => key.contains(&b'.'),
            _ => false,
        },
        b"composer" | b"composer.phar" => {
            let keys = [
                "github-oauth",
                "gitlab-token",
                "gitlab-oauth",
                "http-basic",
                "bearer",
            ];
            let is_key = |arg: &&[u8]| {
                keys.iter().any(|key| {
                    let rest = arg.strip_prefix(key.as_bytes());
                    matches!(rest, Some([] | [b'.', ..]))
                })
            };
            let config = operands
                .iter()
                .skip_while(|arg| **arg == b"global")
                .take(2)
                .collect::<Vec<_>>();
            matches!(config[..], [&b"config", key] if is_key(key))
                || config.first() == Some(&&&b"config"[..])
                    && args.iter().any(|arg| is_word("-l|--list", arg))
        }
        b"mvn" | b"mvnw" => {
            let shows = |arg: &&[u8]| {
                text::find(arg, b"showPasswords")
                    .is_some_and(|at| !arg[at + 13..].starts_with(b"=f"))
            };
            any(&["effective-settings"]) && args.iter().any(shows)
        }
        b"kubectl" => {
            let kinds = |arg: &&[u8]| {
                arg.split(|b| *b == b',').any(|kind| {
                    let kind = kind.split(|b| *b == b'/').next().unwrap_or(kind);
                    is_word("secret|secrets", kind)
                })
            };
            operands.contains(&&b"get"[..]) && operands.iter().any(kinds) && prints_whole(args)
        }
        _ if name.starts_with(b"pip") => {
            let version = |b: &u8| b.is_ascii_digit() || *b == b'.';
            let config = operands.iter().skip_while(|arg| **arg != b"config");
            name[3..].iter().all(version)
                && config.skip(1).any(|arg| is_word("list|get|debug", arg))
        }
        _ => false,
    }
}

// Whether kubectl gets an output that holds the values: `-o yaml`, `-ojson`,
// `--output=jsonpath=...`.
fn prints_whole(args: &[&[u8]]) -> bool {
    let formats = "yaml*|json*|go-template*";
    args.iter().enumerate().any(|(at, arg)| {
        let next = || args.get(at + 1).copied().unwrap_or_default();
        let value = arg
            .strip_prefix(b"--output")
            .or_else(|| arg.strip_prefix(b"-o"));
        value.is_some_and(|value| match value {
            [] => is_word(formats, next()),
            [b'=', value @ ..] | value => is_word(formats, value),
        })
    })
}

#[cfg(test)]
mod tests;
