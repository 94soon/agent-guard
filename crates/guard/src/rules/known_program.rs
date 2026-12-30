//! What stands in the program of `python3 -c CODE` or `node -e CODE` that may
//! still name a file. That is less than its text only in a line whose other
//! commands are known: those before it change nothing, and those that read its
//! output only filter text.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::LazyLock;

use cmdfacts::text::{basename, holds, is_name_byte, is_one_of, name_len};
use cmdfacts::{
    Command, Item, Kind, Node, Part, Script, Shape, Word, assigns, is_inert, literal, visit,
    words_of,
};
use regex::bytes::Regex;

use crate::lists::{Lists, is_exempt, normalize};
use crate::rules::code_text::Language;
use crate::rules::program_text::{Files, what_may_name_a_file, without_globs};
use crate::world::World;

/// The names of variables that a shell, or a program that it starts, reads as
/// settings.
static SETTING: LazyLock<Regex> = LazyLock::new(|| {
    let names = [
        "reply|mapfile|opt(?:arg|ind|err)|coproc.*|bash.*|m(?:atch|begin|end)|lineno|s?random",
        "seconds|epoch.*|e?[ug]id|ppid|groups|host(?:name|type)|ostype|machtype|shlvl|histcmd",
        "funcname|pipestatus|columns|lines|arg[vc]|status|errno|psvar|ifs|zsh.*|try_block_.*",
        "ttyidle|signals|comp_.*|readline_.*|histfile|ps[0-4]|oldpwd|pwd|command_mode",
        "globignore|execignore|prompt_command|zdotdir|inputrc|commands|functions|aliases",
        "builtins|parameters|nameddirs|userdirs|(?:ld|dyld|lc|git|gh|xdg|jq|glibc)_.*",
        "(?:lang|grep|ripgrep|malloc|gconv|less|term|tz|tmp|temp|_).*|.*env",
        ".*(?:path|home|pager|options|opts|editor|visual|browser|shell|posix).*",
    ];
    regex(&format!("(?i)^(?:{})$", names.join("|")))
});

/// `1,50p`, a script of `sed` that only prints lines.
static LINES: LazyLock<Regex> =
    LazyLock::new(|| regex(r"^(?:[0-9]+|\$)(?:,(?:[0-9]+|\$|[+~][0-9]+))?[pd]$"));

/// The options of `git diff` that neither write a file nor run a program.
static DIFF: LazyLock<Regex> = LazyLock::new(|| {
    let options = "--stat|--numstat|--shortstat|--name-only|--name-status|--cached|--staged\
        |--no-color|--no-ext-diff|--no-textconv|--no-renames|-M|-w|-b|--ignore-all-space\
        |--ignore-space-change|-U[0-9]+|--unified=[0-9]+|--diff-filter=[A-Za-z]+";
    regex(&format!("^(?:{options})$"))
});

fn regex(text: &str) -> Regex {
    Regex::new(text).expect("the pattern can be read")
}

/// The text of `word` that may still name a file, or None where all of it may.
pub(crate) fn left(
    word: &Word,
    script: &Script,
    text: &[u8],
    world: &World<'_>,
    lists: &Lists,
) -> Option<Vec<u8>> {
    let code = literal(word).filter(|_| !text.contains(&b'\n'))?;
    let known = language_of(word, script, text).and_then(|language| {
        let folders = folders(word, script, text, world)?;
        let files = Known {
            folders,
            world,
            lists,
        };
        (!files.has(code)).then(|| what_may_name_a_file(code, language, &files))
    });
    let known = known.filter(|left| left != code);
    let raw = &text[word.span.clone()];
    let is_single = raw.len() == code.len() + 2 && raw[0] == b'\'';
    let (before, after) = (&text[..word.span.start], &text[word.span.end..]);
    let Some(known) = known else {
        return is_single
            .then(|| without_globs(code, before, after))
            .flatten();
    };
    // Written again in single quotes, a program ends for `without_globs` at the
    // first quote that it holds itself.
    let quote = known.iter().position(|b| *b == b'\'');
    let (first, rest) = known.split_at(quote.unwrap_or(known.len()));
    let behind = match rest {
        [] => after.to_vec(),
        [_, rest @ ..] => {
            let parts: Vec<&[u8]> = rest.split(|b| *b == b'\'').collect();
            [b"\\''", &parts.join(&br"'\''"[..])[..], b"'", after].concat()
        }
    };
    match without_globs(first, before, &behind) {
        Some(plain) => Some([&plain, rest].concat()),
        None => Some(known),
    }
}

/// The folders where a relative name may be a file.
struct Known<'a> {
    folders: Vec<Vec<u8>>,
    world: &'a World<'a>,
    lists: &'a Lists,
}

impl Known<'_> {
    fn has(&self, name: &[u8]) -> bool {
        let mut folders = self.folders.iter().map(|dir| path(dir));
        folders.any(|dir| dir.join(path(name)).symlink_metadata().is_ok())
    }
}

impl Files for Known<'_> {
    fn is_only_ending(&self, name: &[u8]) -> bool {
        self.lists.is_only_ending(name) && !self.has(name)
    }

    fn is_harmless(&self, name: &[u8]) -> bool {
        let name = normalize(name, self.world.home);
        let mut folders = self.folders.iter().map(|dir| path(dir));
        is_exempt(&name) && folders.all(|dir| self.lists.is_safe(&name, dir))
    }
}

fn path(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
}

/// A command of the line, or None for a compound one.
struct Stage<'a> {
    command: Option<&'a Command>,
    /// Whether a `|` stands behind it.
    is_piped: bool,
    /// Whether a `&` stands before or behind it.
    is_apart: bool,
}

// The language of the program, if the line shows all that happens to it.
fn language_of(word: &Word, script: &Script, text: &[u8]) -> Option<Language> {
    // Only the first program has nothing but known commands before it.
    let is_program = |command: &&Command| {
        let name = words_of(command).next().and_then(literal);
        name.is_some_and(|name| name.starts_with(b"python") || name.starts_with(b"node"))
    };
    let mut commands = script.nodes.iter().filter_map(|node| match &node.kind {
        Kind::Command(command) => Some(command),
        _ => None,
    });
    let first = commands.find(is_program)?;
    if !words_of(first).any(|w| std::ptr::eq(w, word)) {
        return None;
    }
    // Also in quotes, where a shell that a later command starts may read them.
    let mut substitutions = ["$(", "<<", "<(", ">("].iter();
    if substitutions.any(|sign| holds(text, sign.as_bytes())) {
        return None;
    }
    let stages = stages(&script.nodes, text)?;
    for (at, stage) in stages.iter().enumerate() {
        let command = stage.command.filter(|_| !stage.is_apart)?;
        if words_of(command).any(|w| std::ptr::eq(w, word)) {
            let is_shown = is_only_filtered(&stages[at..], text);
            return program(command, word, text).filter(|_| is_shown);
        }
        if !changes_nothing(command, stage.is_piped, text) {
            return None;
        }
    }
    None
}

fn stages<'a>(nodes: &'a [Node], text: &[u8]) -> Option<Vec<Stage<'a>>> {
    let mut stages: Vec<Stage<'a>> = Vec::new();
    let mut is_apart = false;
    for node in nodes {
        let command = match &node.kind {
            Kind::Command(command) => Some(command),
            Kind::Compound(Shape::If | Shape::Loop | Shape::Test, _) | Kind::Keyword => None,
            Kind::Blank => continue,
            Kind::Operator => {
                let sign = &text[node.span.clone()];
                is_apart = is_one_of(sign, "& |&");
                if let Some(last) = stages.last_mut() {
                    last.is_piped = sign.starts_with(b"|") && sign != b"||";
                    last.is_apart |= sign == b"&";
                }
                continue;
            }
            _ => return None,
        };
        stages.push(Stage {
            command,
            is_piped: false,
            is_apart,
        });
    }
    Some(stages)
}

// Whether a letter means only itself in every shell without quotes.
fn is_safe(b: &u8) -> bool {
    is_name_byte(*b) || b"./:@%+,=-".contains(b)
}

// The value of a word in which nothing expands, and nothing without quotes means
// more than itself.
fn plain<'a>(word: &'a Word, text: &[u8]) -> Option<&'a [u8]> {
    let raw = &text[word.span.clone()];
    let mut quote = None;
    let mut at = 0;
    let mut is_plain = !raw.starts_with(b"=");
    while let Some(c) = raw.get(at) {
        let next = raw.get(at + 1);
        at += 1;
        match (quote, c) {
            (Some(open), c) if *c == open => quote = None,
            (Some(b'\''), _) => {}
            (Some(_), b'\\') => at += usize::from(next.is_some_and(|b| b"$`\"\\".contains(b))),
            (Some(_), b'$') => is_plain &= next.is_none_or(|b| b"\" ".contains(b)),
            (None, b'\'' | b'"') => quote = Some(*c),
            (None, b'\\') => at += 1,
            (None, c) => is_plain &= is_safe(c),
            _ => {}
        }
    }
    literal(word).filter(|_| is_plain)
}

fn plain_words<'a>(words: impl Iterator<Item = &'a Word>, text: &[u8]) -> Option<Vec<&'a [u8]>> {
    words.map(|word| plain(word, text)).collect()
}

fn redirects<'a>(command: &'a Command, text: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    let redirects = command.nodes.iter();
    let redirects = redirects.filter(|node| matches!(node.kind, Kind::Redirect(_)));
    redirects.map(|node| &text[node.span.clone()])
}

// Whether a command sends its output to no file.
fn is_quiet(command: &Command, text: &[u8]) -> bool {
    let quiet = "2>&1 >/dev/null 1>/dev/null 2>/dev/null";
    redirects(command, text).all(|redirect| is_one_of(redirect, quiet))
}

fn program(command: &Command, code: &Word, text: &[u8]) -> Option<Language> {
    let words = plain_words(words_of(command), text)?;
    let at = words_of(command).position(|w| std::ptr::eq(w, code))?;
    let first = matches!(&command.nodes.first()?.kind, Kind::Word(_)).then(|| words_of(command));
    // As it is written, without quotes.
    let name = &text[first?.next()?.span.clone()];
    if !is_quiet(command, text) {
        return None;
    }
    if is_one_of(name, "node nodejs") {
        let is_option = is_one_of(words[1], "-e --eval -p --print -pe");
        return (at == 2 && is_option).then_some(Language::Js);
    }
    let version = name.strip_prefix(b"python")?;
    let minor = version.strip_prefix(b"3.");
    let is_version = is_one_of(version, "3")
        || version.is_empty()
        || minor.is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit));
    let is_option = |word: &[u8]| {
        word.len() > 1 && word[0] == b'-' && word[1..].iter().all(|b| b"bBdEIOqsSuvx".contains(b))
    };
    let (last, options) = words.get(1..at)?.split_last()?;
    let last = last.strip_suffix(b"c")?;
    (is_version && (last == b"-" || is_option(last)) && options.iter().all(|w| is_option(w)))
        .then_some(Language::Python)
}

// Whether what the first of these prints only goes through programs that filter
// text and neither run nor open what they read.
fn is_only_filtered(stages: &[Stage<'_>], text: &[u8]) -> bool {
    let piped = stages.iter().take_while(|stage| stage.is_piped).count();
    let is_filter = |stage: &Stage<'_>| {
        let is_alone = |c: &&Command| !stage.is_apart && redirects(c, text).next().is_none();
        let words = stage.command.filter(is_alone);
        let words = words.and_then(|command| plain_words(words_of(command), text));
        let Some((name, args)) = words.as_deref().and_then(<[_]>::split_first) else {
            return false;
        };
        let is_known = match *name {
            b"sed" => prints_lines(args) || replaces(args),
            b"awk" => filters_lines(args),
            b"rg" => reads_its_input(args) && !holds(text, b"RIPGREP_CONFIG_PATH"),
            b"sort" => !args.iter().any(|arg| has_letter(arg, b"o")),
            b"uniq" => operands_of_uniq(args) < 2,
            name => is_one_of(
                name,
                "wc head tail tr cut nl grep egrep fgrep column cat jq",
            ),
        };
        is_known && !args.iter().any(|arg| arg.starts_with(b"--"))
    };
    stages.len() > piped && stages[1..=piped].iter().all(is_filter)
}

// Whether an option in one word has one of these letters: `sort -uo a`.
fn has_letter(arg: &[u8], letters: &[u8]) -> bool {
    let given = arg.strip_prefix(b"-").unwrap_or_default();
    let mut given = given.iter().take_while(|b| b.is_ascii_alphabetic());
    given.any(|b| letters.contains(b))
}

// `uniq` writes to its second operand.
fn operands_of_uniq(args: &[&[u8]]) -> usize {
    let mut args = args.iter();
    let mut found = 0;
    while let Some(arg) = args.next() {
        let Some(letters) = arg.strip_prefix(b"-").filter(|w| !w.is_empty()) else {
            found += 1;
            continue;
        };
        let is_plain = letters.iter().all(u8::is_ascii_alphabetic);
        if is_plain && letters.last().is_some_and(|b| b"fsw".contains(b)) {
            args.next();
        }
    }
    found
}

// The operands of `sed` with nothing but plain options.
fn sed_operands<'a>(args: &'a [&'a [u8]]) -> impl Iterator<Item = &'a [u8]> {
    let is_flag = |arg: &&[u8]| {
        arg.len() > 1 && arg[0] == b'-' && arg[1..].iter().all(|b| b"nErsuz".contains(b))
    };
    args.iter().copied().filter(move |arg| !is_flag(arg))
}

fn prints_lines(args: &[&[u8]]) -> bool {
    let mut args = sed_operands(args).peekable();
    args.next_if_eq(&&b"-e"[..]);
    args.next().is_some_and(|script| LINES.is_match(script))
        && args.all(|arg| !arg.starts_with(b"-"))
}

// `sed 's/a/b/g'`, without a flag that writes a file or runs a text.
fn replaces(args: &[&[u8]]) -> bool {
    let is_one = |script: &[u8]| {
        let [b's', sign, rest @ ..] = script else {
            return false;
        };
        // A `sed` may read such a byte and the next one as one letter.
        let is_unclear = |two: &[u8]| {
            !(b' '..=b'~').contains(&two[0]) && two[0] != b'\t' && (b'@'..=b'~').contains(&two[1])
        };
        let mut rest = rest.iter();
        let mut parts = 0;
        while let Some(b) = rest.next() {
            if *b == b'\\' {
                rest.next();
            } else if b == sign {
                parts += 1;
                if parts == 2 {
                    break;
                }
            }
        }
        parts == 2
            && b"/|#,:@!%".contains(sign)
            && !script.windows(2).any(is_unclear)
            && rest.all(|b| b"gpIiMm0123456789".contains(b))
    };
    let mut args = sed_operands(args);
    args.next().is_some_and(is_one) && args.all(|arg| !arg.starts_with(b"-"))
}

// `awk -F: '{print $1}'` without a word that opens, runs or writes.
fn filters_lines(args: &[&[u8]]) -> bool {
    const OPENS: [&str; 9] = [
        "getline", "system", "|", "@", "`", "ARGV", "ARGC", "SYMTAB", "FUNCTAB",
    ];
    let mut args = args.iter();
    let script = loop {
        match args.next() {
            Some(&(b"-F" | b"-v")) => _ = args.next(),
            Some([b'-', b'F', ..]) => {}
            Some([b'-', b'v', set @ ..]) if set[name_len(set)..].starts_with(b"=") => {}
            Some([b'-', ..]) | None => return false,
            Some(script) => break script,
        }
    };
    let opens = script.contains(&b'>') && holds(script, b"print")
        || OPENS.iter().any(|word| holds(script, word.as_bytes()));
    !opens && args.all(|arg| !arg.starts_with(b"-"))
}

// `rg -n PATTERN` with options that name no file of patterns and no program.
fn reads_its_input(args: &[&[u8]]) -> bool {
    let mut args = args.iter();
    let (mut has_pattern, mut has_operand) = (false, false);
    while let Some(arg) = args.next() {
        let Some(letters) = arg.strip_prefix(b"-").filter(|w| !w.is_empty()) else {
            has_operand = true;
            continue;
        };
        let without = letters
            .iter()
            .take_while(|b| b"iISsnNlcovwxFUuHLPazqbp0".contains(b));
        let [letter, value @ ..] = &letters[without.count()..] else {
            continue;
        };
        let value = Some(value).filter(|value| !value.is_empty());
        let Some(value) = value.or_else(|| args.next().copied()) else {
            return false;
        };
        has_pattern |= *letter == b'e';
        let is_read = match letter {
            b'e' => !has_operand,
            b'A' | b'B' | b'C' | b'm' | b'j' | b'M' | b'd' => value.iter().all(u8::is_ascii_digit),
            letter => b"gtTEr".contains(letter),
        };
        if !is_read {
            return false;
        }
    }
    has_pattern || has_operand
}

// Whether a command before the program neither writes a file nor changes what a
// name runs.
fn changes_nothing(command: &Command, is_piped: bool, text: &[u8]) -> bool {
    let words: Vec<&Word> = words_of(command).collect();
    let (sets, words) = words.split_at(words.iter().take_while(|w| assigns(w, text)).count());
    // The name, and the value after `=`.
    let set = |word: &&Word| {
        let raw = &text[word.span.clone()];
        let (name, value) = raw.split_at(name_len(raw));
        (name.to_vec(), value.strip_prefix(b"=").map(<[u8]>::to_vec))
    };
    if !is_quiet(command, text) {
        return false;
    }
    let has_no_redirect = redirects(command, text).next().is_none();
    let Some((name, args)) = words.split_first() else {
        return sets.iter().all(|word| {
            let (name, value) = set(word);
            let is_home = |value: Vec<u8>| {
                let below = value.strip_prefix(b"~").filter(|_| name.len() < 3);
                below
                    .is_some_and(|v| v.iter().all(is_safe) && (v.is_empty() || v.starts_with(b"/")))
            };
            has_no_redirect
                && !SETTING.is_match(&name)
                && value.is_some_and(|value| plain(word, text).is_some() || is_home(value))
        });
    };
    let is_locale = |word: &&Word| {
        let (name, value) = set(word);
        let is_safe = |b: &u8| b.is_ascii_alphanumeric() || b"_.@:+-".contains(b);
        let is_part = name
            .strip_prefix(b"LC_")
            .is_some_and(|part| !part.is_empty() && part.iter().all(u8::is_ascii_uppercase));
        (is_part || is_one_of(&name, "LANG LANGUAGE TZ"))
            && value.is_some_and(|value| value.iter().all(is_safe))
    };
    if !sets.iter().all(is_locale) {
        return false;
    }
    let is_bare = sets.is_empty();
    match plain(name, text) {
        Some(b"cd") => has_no_redirect && args.len() == 1,
        Some(name) if is_inert(name) => true,
        Some(b"stat") => !args
            .iter()
            .any(|w| has_letter(literal(w).unwrap_or(&text[w.span.clone()]), b"AH")),
        Some(b"git") if is_bare => {
            let words = args.iter().map(|w| revision(w, text));
            let words: Option<Vec<&[u8]>> = words.collect();
            words.is_some_and(|words| match words.split_first() {
                Some((&b"ls-files", _)) => plain_words(args.iter().copied(), text).is_some(),
                Some((&b"diff", args)) => {
                    let mut options = args.iter().take_while(|arg| **arg != b"--");
                    is_piped && options.all(|arg| !arg.starts_with(b"-") || DIFF.is_match(arg))
                }
                _ => false,
            })
        }
        Some(name) => plain_words(args.iter().copied(), text).is_some_and(|args| match name {
            b"sed" => has_no_redirect && (prints_lines(&args) || replaces(&args)),
            b"sort" => !args
                .iter()
                .any(|w| w.starts_with(b"--") || has_letter(w, b"o")),
            b"uniq" => args
                .iter()
                .all(|w| w.starts_with(b"-") && !w.starts_with(b"--")),
            b"gh" => is_bare && queries(&args),
            b"curl" => is_bare && has_no_redirect && is_piped && prints_a_page(&args),
            _ => false,
        }),
        None => false,
    }
}

// The value of a plain word, or of one such as `HEAD~1` and `main^`: no shell
// makes an option of these.
fn revision<'a>(word: &'a Word, text: &[u8]) -> Option<&'a [u8]> {
    let raw = &text[word.span.clone()];
    let is_part = |b: &u8| is_name_byte(*b) || b"./@~^-".contains(b);
    let is_whole = is_name_byte(raw[0]) && raw.iter().all(is_part);
    plain(word, text).or_else(|| literal(word).filter(|_| is_whole))
}

// The commands of `gh` that write no file.
fn queries(args: &[&[u8]]) -> bool {
    match args {
        [b"api", ..] => true,
        [b"run", kind, ..] => is_one_of(kind, "view list watch"),
        [b"pr", kind, ..] => is_one_of(kind, "view list checks diff status"),
        [b"issue", kind, ..] => is_one_of(kind, "view list status"),
        _ => false,
    }
}

// `curl -sL https://example.com/a`, which neither writes nor sends a file.
fn prints_a_page(args: &[&[u8]]) -> bool {
    let mut args = args.iter();
    let mut pages = 0;
    while let Some(arg) = args.next() {
        let arg = match *arg {
            b"--compressed" => continue,
            b"--max-time" | b"-A" | b"-H" => match args.next() {
                Some(value) if !value.contains(&b'@') => continue,
                _ => return false,
            },
            arg => arg,
        };
        let page = arg.strip_prefix(b"https://").unwrap_or_default();
        let is_page = !page.is_empty() && !page.iter().any(|b| b" @".contains(b));
        let letters = arg.strip_prefix(b"-").filter(|w| !w.is_empty());
        if !is_page && !letters.is_some_and(|w| w.iter().all(|b| b"sSLf".contains(b))) {
            return false;
        }
        pages += usize::from(is_page);
    }
    pages == 1
}

// The folders that the line works in: the one it starts in, and the one that it
// goes to. None if there are more, or if a word says something only when it runs.
fn folders(code: &Word, script: &Script, text: &[u8], world: &World<'_>) -> Option<Vec<Vec<u8>>> {
    let to = moves(script, text, code)?;
    let is_static = |to: &Vec<u8>| {
        !to.is_empty() && !b"-+=~".contains(&to[0]) && !to.iter().any(|b| b"*?[{<>".contains(b))
    };
    let all = [world.cwd.to_vec()].into_iter();
    let below = |dir: &Vec<u8>| match dir.starts_with(b"/") {
        true => dir.clone(),
        false => [world.cwd, b"/", dir].concat(),
    };
    (to.len() < 2 && to.iter().all(is_static)).then(|| all.chain(to.iter().map(below)).collect())
}

// Where the commands of a script go to, or None if that is not clear.
fn moves(script: &Script, text: &[u8], code: &Word) -> Option<Vec<Vec<u8>>> {
    words_in(&text[..code.span.start]).and_then(|_| words_in(&text[code.span.end..]))?;
    let mut to = Vec::new();
    let mut is_clear = true;
    visit(script, text, &mut |item, text| {
        let nodes = match item {
            Item::Nodes(nodes) => nodes,
            Item::Piece(piece) => {
                is_clear &= !matches!(piece.part, Part::Arithmetic(_) | Part::Array(_));
                return;
            }
        };
        for node in nodes {
            is_clear &= match &node.kind {
                Kind::Command(command) => {
                    let words = words_of(command).filter(|w| !std::ptr::eq(code, *w));
                    // `{a,b}` is several words, or a name that starts with a brace.
                    let is_group = |w: &Word| b"{}".contains(&text[w.span.start]);
                    goes_to(words.collect(), &mut to) && !words_of(command).any(is_group)
                }
                Kind::Compound(shape, _) => {
                    matches!(shape, Shape::If | Shape::Loop | Shape::Test)
                }
                Kind::Unread(_) => false,
                _ => true,
            };
        }
    });
    is_clear.then_some(to)
}

// Adds where a command goes to. False if that is not clear, also from a text in
// quotes that a program may run.
fn goes_to(words: Vec<&Word>, to: &mut Vec<Vec<u8>>) -> bool {
    let mut names = words.iter().filter_map(|w| literal(w));
    if names
        .find(|name| !starts_a_command(name))
        .is_some_and(|name| is_one_of(name, ". source"))
    {
        return false;
    }
    let mut letter = 0;
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        let Some(said) = literal(word) else { continue };
        if holds_blank(said) && !stays(said) {
            return false;
        }
        let value = |option: &[u8]| said.strip_prefix(option).filter(|value| !value.is_empty());
        let option = [b'-', letter];
        let of_letter = value(&option);
        let is_next = is_one_of(said, "--chdir --directory") || said == option;
        let is_cd = is_one_of(basename(said), "cd pushd");
        if is_cd || is_next {
            let Some(target) = words.next().and_then(literal) else {
                return false;
            };
            // `CDPATH` can send `cd a` to another folder.
            let is_rooted = target.starts_with(b"/") || target.starts_with(b"./");
            if is_cd && (!is_rooted || target.split(|b| *b == b'/').any(|part| part == b"..")) {
                return false;
            }
            to.push(target.to_vec());
        } else if let Some(value) = of_letter.or(value(b"--chdir=")).or(value(b"--directory=")) {
            to.push(value.to_vec());
        } else if may_leave(said, &mut letter) {
            return false;
        }
    }
    true
}

fn holds_blank(word: &[u8]) -> bool {
    word.iter().any(|b| b" \t".contains(b))
}

// Whether the word behind this one can still be the name of a command.
fn starts_a_command(word: &[u8]) -> bool {
    let is_name = |b: &u8| b.is_ascii_alphabetic() || *b == b'_';
    word.first().is_some_and(is_name) && word.contains(&b'=')
        || is_one_of(word, "builtin command eval time !")
}

// Whether a word stands for a change of the folder. `letter` is the option that
// gives a folder to the command before it, as `C` for `git`.
fn may_leave(word: &[u8], letter: &mut u8) -> bool {
    let name = basename(word);
    *letter = match name {
        b"sudo" => b'D',
        b"find" => 0,
        _ if is_one_of(name, "env tar git make ninja cmake") => b'C',
        _ => {
            let is_option = |word: &[u8]| {
                let option = word.split(|b| *b == b'=').next().unwrap_or_default();
                is_one_of(option, "-execdir --chdir --directory")
                    || word.starts_with(&[b'-', *letter])
            };
            return is_one_of(name, "cd pushd popd chroot") || is_option(word) || is_option(name);
        }
    };
    false
}

// Whether a text in quotes would change no folder if a program ran it.
fn stays(text: &[u8]) -> bool {
    let stays = |words: Vec<Vec<u8>>| {
        let (mut letter, mut is_start) = (0, true);
        words.iter().all(|word| {
            let leaves = is_start && is_one_of(word, ". source")
                || may_leave(word, &mut letter)
                || holds_blank(word) && word != text && !stays(word);
            is_start &= starts_a_command(word);
            !leaves
        })
    };
    words_in(text).is_some_and(|commands| commands.into_iter().all(stays))
}

// The words between the signs of a text, or None if one of them says something
// only when it runs. The text may be no command at all, as the program of `jq`.
fn words_in(text: &[u8]) -> Option<Vec<Vec<Vec<u8>>>> {
    let mut commands = vec![Vec::new()];
    let mut word: Option<Vec<u8>> = None;
    let mut at = 0;
    loop {
        let c = text.get(at).copied();
        let next = text.get(at + 1).copied();
        at += 1;
        let is_end = c.is_none_or(|c| b" \t;|&(){}".contains(&c));
        if is_end {
            commands.last_mut()?.extend(word.take());
        }
        let is_first = word.is_none();
        let mut add = |bytes: &[u8]| word.get_or_insert_default().extend(bytes);
        match c {
            None => return Some(commands),
            Some(b' ' | b'\t') => {}
            Some(_) if is_end => commands.push(Vec::new()),
            Some(b'#') if is_first && (at == 1 || b" \t;&|(".contains(&text[at - 2])) => {
                return Some(commands);
            }
            Some(b'\'') => {
                let len = memchr::memchr(b'\'', &text[at..])?;
                add(&text[at..at + len]);
                at += len + 1;
            }
            Some(b'"') => {
                add(b"");
                loop {
                    let next = text.get(at + 1);
                    match text.get(at) {
                        None | Some(b'`') => return None,
                        Some(b'"') => break,
                        Some(b'$') if !next.is_some_and(|b| b"\" \t".contains(b)) => return None,
                        Some(b'\\') if next.is_some_and(|b| b"\"\\$`".contains(b)) => at += 1,
                        _ => {}
                    }
                    add(&text[at..=at]);
                    at += 1;
                }
                at += 1;
            }
            Some(b'\\') => {
                add(&[next?]);
                at += 1;
            }
            Some(b'$') if next.is_some_and(|b| !b" \t;|&)".contains(&b)) => return None,
            Some(b'`') => return None,
            Some(c) => add(&[c]),
        }
    }
}
