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
use crate::rules::code_place::{has_such, names_in_strings};
use crate::rules::code_text::Language;
use crate::rules::program_text::{Files, Held, unexpanded, what_may_name_a_file};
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

/// What the programs of one command may still name, worked out once for all its
/// words.
#[derive(Default)]
pub(crate) struct Line {
    /// Whether the folders are known and there, also if a shell read the programs
    /// too, and no file in them has the name of a variable that stands in a string.
    has_place: bool,
    /// Where the first program starts, and what is left of it.
    first: Option<(usize, Vec<u8>)>,
    /// The programs in single quotes that hold no pattern of file names, by the
    /// place where each starts.
    unexpanded: Vec<(usize, Held)>,
}

impl Line {
    /// `with_plain_names` gives a program with other names for the variables that
    /// it reads.
    pub(crate) fn of(
        script: &Script,
        text: &[u8],
        world: &World<'_>,
        lists: &Lists,
        with_plain_names: impl Fn(&Word, &[u8]) -> Vec<u8>,
    ) -> Self {
        if text.contains(&b'\n') {
            return Self::default();
        }
        let is_free =
            |dir: &Vec<u8>| path(dir).is_dir() && !(names_in_strings(text) && has_such(path(dir)));
        let has_place = holds(text, b".env")
            && folders(None, script, text, world).is_some_and(|dirs| dirs.iter().all(is_free));
        let known = first_program(script, text, world).and_then(|(word, language)| {
            let code = literal(word)?;
            let files = Known {
                folders: folders(Some(word), script, text, world)?,
                world,
                lists,
            };
            if files.has(code) {
                return None;
            }
            let read = match has_place {
                true => with_plain_names(word, code),
                false => code.to_vec(),
            };
            let left = what_may_name_a_file(&read, language, &files);
            (left != read).then_some((word.span.clone(), left))
        });
        let Some((span, mut left)) = known else {
            return Self {
                has_place,
                first: None,
                unexpanded: unexpanded(text),
            };
        };
        // Written again in single quotes, the program ends for `unexpanded` at the
        // first quote that it holds itself.
        let parts: Vec<&[u8]> = left.split(|b| *b == b'\'').collect();
        let shown = [b"'", &parts.join(&br"'\''"[..])[..], b"'"].concat();
        let line = [&text[..span.start], &shown, &text[span.end..]].concat();
        let mut found = unexpanded(&line);
        if let Ok(at) = found.binary_search_by_key(&span.start, |(at, _)| *at) {
            let end = left.iter().position(|b| *b == b'\'');
            let end = end.unwrap_or(left.len());
            let first = found[at].1.taken_from(&left[..end]);
            left.splice(..end, first);
        }
        for (start, _) in found.iter_mut().filter(|(at, _)| *at > span.start) {
            *start = *start + span.len() - shown.len();
        }
        Self {
            has_place,
            first: Some((span.start, left)),
            unexpanded: found,
        }
    }

    /// The text of `word` that may still name a file, or None where all of it may.
    pub(crate) fn left(
        &self,
        word: &Word,
        text: &[u8],
        with_plain_names: impl Fn(&Word, &[u8]) -> Vec<u8>,
    ) -> Option<Vec<u8>> {
        let start = word.span.start;
        if let Some((_, left)) = self.first.as_ref().filter(|(first, _)| *first == start) {
            return Some(left.clone());
        }
        let code = literal(word)?;
        let mut left = match self.has_place {
            true => with_plain_names(word, code),
            false => code.to_vec(),
        };
        if let Ok(at) = self.unexpanded.binary_search_by_key(&start, |(at, _)| *at) {
            // Only to the end of the first quotes.
            let end = memchr::memchr(b'\'', &text[start + 1..word.span.end])?;
            let first = self.unexpanded[at].1.taken_from(&left[..end]);
            left.splice(..end, first);
        }
        (left != code).then_some(left)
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
        // Any other name that is safe reads like no protected one, so the disk
        // need not be asked.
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
    /// Whether a `&` stands behind it, or a `|&` before it.
    is_apart: bool,
}

// The first program and its language, if the line shows all that happens to it.
fn first_program<'a>(
    script: &'a Script,
    text: &[u8],
    world: &World<'_>,
) -> Option<(&'a Word, Language)> {
    // Also in quotes, where a shell that a later command starts may read them.
    let mut substitutions = ["$(", "<<", "<(", ">("].iter();
    if substitutions.any(|sign| holds(text, sign.as_bytes())) || holds_a_group(script, text) {
        return None;
    }
    let stages = stages(&script.nodes, text)?;
    for (at, stage) in stages.iter().enumerate() {
        let command = stage.command.filter(|_| !stage.is_apart)?;
        let name = words_of(command).next().and_then(literal);
        if name.is_some_and(|name| name.starts_with(b"python") || name.starts_with(b"node")) {
            let is_shown = is_only_filtered(&stages[at..], text, world);
            return program(command, text).filter(|_| is_shown);
        }
        if !changes_nothing(command, stage.is_piped, text, world) {
            return None;
        }
    }
    None
}

// Whether brackets or braces of the shell stand anywhere in the line, or a `case`.
fn holds_a_group(script: &Script, text: &[u8]) -> bool {
    let mut holds = false;
    visit(script, text, &mut |item, text| match item {
        Item::Piece(piece) => {
            holds |= matches!(piece.part, Part::Arithmetic(_) | Part::Array(_));
        }
        Item::Nodes(nodes) => {
            holds |= nodes.iter().any(|node| match &node.kind {
                Kind::Compound(shape, _) => !matches!(shape, Shape::If | Shape::Loop | Shape::Test),
                // `{a,b}` is several words, or a name that starts with a brace.
                Kind::Command(command) => {
                    words_of(command).any(|w| b"{}".contains(&text[w.span.start]))
                }
                _ => false,
            });
        }
    });
    holds
}

fn stages<'a>(nodes: &'a [Node], text: &[u8]) -> Option<Vec<Stage<'a>>> {
    let mut stages: Vec<Stage<'a>> = Vec::new();
    let mut is_apart = false;
    for node in nodes {
        let command = match &node.kind {
            Kind::Command(command) => Some(command),
            Kind::Compound(..) | Kind::Keyword => None,
            Kind::Blank => continue,
            Kind::Operator => {
                let sign = &text[node.span.clone()];
                is_apart = sign == b"|&";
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

// The word with the program of a command, and its language.
fn program<'a>(command: &'a Command, text: &[u8]) -> Option<(&'a Word, Language)> {
    let words = plain_words(words_of(command), text)?;
    let first = matches!(&command.nodes.first()?.kind, Kind::Word(_)).then(|| words_of(command));
    // As it is written, without quotes.
    let name = &text[first?.next()?.span.clone()];
    if !is_quiet(command, text) {
        return None;
    }
    if is_one_of(name, "node nodejs") {
        let is_option = is_one_of(words.get(1)?, "-e --eval -p --print -pe");
        let code = words_of(command).nth(2).filter(|_| is_option);
        return Some((code?, Language::Js));
    }
    let version = name.strip_prefix(b"python")?;
    let minor = version.strip_prefix(b"3.");
    let is_version = is_one_of(version, "3")
        || version.is_empty()
        || minor.is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit));
    let is_option = |word: &[u8]| {
        word.len() > 1 && word[0] == b'-' && word[1..].iter().all(|b| b"bBdEIOqsSuvx".contains(b))
    };
    let options = words[1..].iter().take_while(|w| is_option(w)).count();
    let last = words.get(1 + options)?.strip_suffix(b"c")?;
    let code = words_of(command).nth(2 + options);
    let is_code = is_version && (last == b"-" || is_option(last));
    Some((code.filter(|_| is_code)?, Language::Python))
}

// Whether what the first of these prints only goes through programs that filter
// text and neither run nor open what they read.
fn is_only_filtered(stages: &[Stage<'_>], text: &[u8], world: &World<'_>) -> bool {
    const SETTINGS: &[u8] = b"RIPGREP_CONFIG_PATH";
    let has_settings = holds(text, SETTINGS) || world.is_set(SETTINGS);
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
            b"rg" => reads_its_input(args) && !has_settings,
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
fn changes_nothing(command: &Command, is_piped: bool, text: &[u8], world: &World<'_>) -> bool {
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
        Some(b"cd") => {
            // From `.` in the PATH the next command would come from that folder.
            let mut dirs = world.path.split(|b| *b == b':');
            has_no_redirect && args.len() == 1 && dirs.all(|dir| dir.starts_with(b"/"))
        }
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
// goes to. None if there are more, or if a word other than `code` says something
// only when it runs.
fn folders(
    code: Option<&Word>,
    script: &Script,
    text: &[u8],
    world: &World<'_>,
) -> Option<Vec<Vec<u8>>> {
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
fn moves(script: &Script, text: &[u8], code: Option<&Word>) -> Option<Vec<Vec<u8>>> {
    let code_span = code.map_or(text.len()..text.len(), |code| code.span.clone());
    words_in(&text[..code_span.start]).and_then(|_| words_in(&text[code_span.end..]))?;
    let mut to = Vec::new();
    let mut is_clear = true;
    visit(script, text, &mut |item, _| {
        let Item::Nodes(nodes) = item else { return };
        for node in nodes {
            if let Kind::Command(command) = &node.kind {
                let is_code = |w: &Word| code.is_some_and(|code| std::ptr::eq(code, w));
                let words = words_of(command).filter(|w| !is_code(w));
                is_clear &= goes_to(words.collect(), code.is_some(), &mut to);
            }
        }
    });
    is_clear.then_some(to)
}

// Adds where a command goes to. False if that is not clear, also from a text in
// quotes that a program may run. `knows_home` is for `cd ~` alone.
fn goes_to(words: Vec<&Word>, knows_home: bool, to: &mut Vec<Vec<u8>>) -> bool {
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
            let is_home = |w: &&Word| w.pieces.iter().any(|p| p.part == Part::Tilde);
            let target = words.next().filter(|w| is_cd && knows_home || !is_home(w));
            let Some(target) = target.and_then(literal) else {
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
                add(next.as_slice());
                at += 1;
            }
            Some(b'$') if next.is_some_and(|b| !b" \t;|&)".contains(&b)) => return None,
            Some(b'`') => return None,
            Some(c) => add(&[c]),
        }
    }
}
