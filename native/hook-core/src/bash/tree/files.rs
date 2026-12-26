//! Whether text that a command writes to a file can come back as the name of a
//! file another part of it opens: `ls > list; read x < list; cat < "$x"`.

use std::collections::{HashMap, HashSet};

use super::facts::{self, words_of};
use super::roles::{self, Role};
use super::*;
use crate::bash::text::{find, is_one_of};

/// Where text may come from.
#[derive(Clone, Copy, Debug, Default, PartialEq, PartialOrd)]
pub(super) enum Source {
    /// No file: the command itself, the environment, names of files.
    #[default]
    None,
    /// Files that the command names in its text.
    Named,
    /// Any file: a glob, a folder or the shell gives the name.
    Any,
}

use Source::{Any, Named};

/// Of the names of the files the whole command opens, and of the names a glob,
/// a substitution or a variable it sets gives to what it reads.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Files {
    pub names: Source,
    /// A file is read under a name that is worked out while the command runs.
    pub unnamed: bool,
    // What the variables the command sets may hold. `@` stands for `$1` and
    // the like.
    given: HashMap<Vec<u8>, Source>,
    // What it may have put into a variable of any name.
    any_variable: Source,
    // What the command puts into files, which it can name again.
    copied: Source,
    // The values of the words in lower case, each with its place.
    values: HashSet<(Vec<u8>, usize, usize)>,
    bodies: HashMap<usize, Source>,
    // The standard input, and what `exec` may have made of it.
    input: Source,
    moved: Source,
}

// How often the commands are followed before the answer is taken for unknown.
const ROUNDS: usize = 8;

fn most(sources: impl Iterator<Item = Source>) -> Source {
    sources.fold(Source::None, raise)
}

fn raise(a: Source, b: Source) -> Source {
    if a < b {
        b
    } else {
        a
    }
}

impl Files {
    pub(super) fn of(nodes: &[Node], text: &[u8]) -> Self {
        let mut files = Files::default();
        // A loop can use a variable before the command that sets it.
        for _ in 0..ROUNDS {
            let before = files.clone();
            files.nodes(nodes, text, Source::None);
            if files == before {
                return files;
            }
        }
        Files {
            names: Any,
            unnamed: true,
            ..files
        }
    }

    /// How many words name `name`, in lower case, once the shell has put them
    /// together: `li"st"`, or `$n` with a known value. The disk may not tell
    /// `List` from `list`.
    pub(super) fn mentions(&self, name: &[u8]) -> usize {
        let holds = |(value, ..): &&(Vec<u8>, usize, usize)| find(value, name).is_some();
        self.values.iter().filter(holds).count()
    }

    fn note(&mut self, word: &Word, text: &[u8]) {
        if let (Fact::Known(values), None) = (&word.value, &word.script) {
            let place = (text.as_ptr() as usize, word.span.start);
            let lower = |v: &facts::Value| (v.bytes.to_ascii_lowercase(), place.0, place.1);
            self.values.extend(values.iter().map(lower));
        }
    }

    // What goes into the files that these nodes write.
    fn copies(&mut self, nodes: &[Node], text: &[u8], from: Source) {
        let writes = |n: &Node| match &n.kind {
            Kind::Redirect(r) => text[r.op.clone()].contains(&b'>') && &text[r.op.clone()] != b">&",
            Kind::Word(word) => word.role == Role::Write,
            _ => false,
        };
        if nodes.iter().any(writes) {
            self.copied = raise(self.copied, from);
        }
    }

    // What these nodes print, with `input` as their standard input.
    fn nodes(&mut self, nodes: &[Node], text: &[u8], input: Source) -> Source {
        let mut printed = Source::None;
        let (mut last, mut piped, mut stdin) = (Source::None, false, input);
        for node in nodes {
            match &node.kind {
                Kind::Operator => match &text[node.span.clone()] {
                    b"|" | b"|&" => (piped, stdin) = (true, last),
                    b"\n" if piped => {}
                    _ => (piped, stdin) = (false, input),
                },
                Kind::Keyword => {
                    (piped, stdin) = (false, input);
                    if &text[node.span.clone()] == b"coproc" {
                        self.moved = Any;
                    }
                }
                Kind::Command(command) => {
                    piped = false;
                    last = self.command(command, text, stdin);
                    printed = raise(printed, last);
                }
                Kind::Compound(shape, inner) => {
                    piped = false;
                    let stdin = self.redirects(inner, text, stdin);
                    self.compound(*shape, inner, text);
                    last = self.nodes(inner, text, stdin);
                    self.copies(inner, text, last);
                    printed = raise(printed, last);
                }
                Kind::Word(word) => {
                    self.note(word, text);
                    self.word(word, text);
                }
                Kind::Body(body) => {
                    let from = self.word(&body.text, text);
                    // A script inside another counts its own from the start: two
                    // of one number share what is worse.
                    let body_from = self.bodies.entry(body.id).or_default();
                    *body_from = raise(*body_from, from);
                    self.runs(&body.text, from);
                    self.script(body.script.as_ref(), text, Source::None);
                }
                Kind::Unread(_) => {
                    self.names = Any;
                    self.any_variable = Any;
                    printed = Any;
                }
                Kind::Redirect(_) | Kind::Blank | Kind::Comment => {}
            }
        }
        printed
    }

    fn compound(&mut self, shape: Shape, nodes: &[Node], text: &[u8]) {
        match shape {
            Shape::Function => self.give(b"@", Any),
            Shape::Loop => {
                let mut words = nodes.iter().filter_map(|n| match &n.kind {
                    Kind::Word(word) => Some(word),
                    _ => None,
                });
                if let Some(name) = words.next() {
                    let mut from = most(words.map(|w| self.word(w, text)));
                    let is_in =
                        |n: &Node| n.kind == Kind::Keyword && &text[n.span.clone()] == b"in";
                    if !nodes.iter().any(is_in) {
                        from = self.value_of(b"@");
                    }
                    self.give(&text[name.span.clone()], from);
                }
            }
            Shape::Test | Shape::Case => {
                let words = nodes.iter().filter_map(|n| match &n.kind {
                    Kind::Word(word) => Some(word),
                    _ => None,
                });
                let from = most(words.map(|w| self.word(w, text)));
                for name in super::judge::MATCHED {
                    self.give(name, from);
                }
            }
            _ => {}
        }
    }

    fn script(&mut self, script: Option<&Script>, around: &[u8], input: Source) -> Source {
        script.map_or(Source::None, |script| {
            let text = script.text.as_deref().unwrap_or(around);
            self.nodes(&script.nodes, text, input)
        })
    }

    fn give(&mut self, name: &[u8], from: Source) {
        let given = self.given.entry(name.to_vec()).or_default();
        *given = raise(*given, from);
    }

    fn value_of(&self, name: &[u8]) -> Source {
        let given = self.given.get(name).copied().unwrap_or_default();
        raise(given, self.any_variable)
    }

    // The one place that says a file is opened by a name that is not in the
    // text. `from` is where the name comes from.
    fn opens(&mut self, word: &Word, from: Source) {
        if may_open(word) {
            self.names = raise(self.names, from);
        }
    }

    // A here-document or here-string opens nothing, unless its reader runs it.
    fn runs(&mut self, word: &Word, from: Source) {
        if matches!(word.role, Role::Program(_)) {
            self.opens(word, from);
        }
    }

    // What reading the file of this name gives.
    fn reads(&mut self, word: &Word, text: &[u8]) -> Source {
        let from = self.word(word, text);
        match &word.value {
            Fact::Known(values) if values.iter().all(|v| v.globs.is_empty()) => {
                let device = |v: &facts::Value| v.bytes.get(word.from..) != Some(b"/dev/null");
                let of = |v: &facts::Value| match v.bytes.get(word.from..) {
                    Some(b"-") => self.input,
                    Some(path) if path.starts_with(b"/dev/") => Any,
                    _ => raise(Named, self.copied),
                };
                most(values.iter().filter(|v| device(v)).map(of))
            }
            // The file of `<(...)` holds what the commands print.
            _ if is_process(word, text) => from,
            _ => {
                self.unnamed |= self.is_worked_out(word, text);
                Any
            }
        }
    }

    // Whether the command itself works the name out: it is not only made of
    // variables that were there before.
    fn is_worked_out(&self, word: &Word, text: &[u8]) -> bool {
        word.pieces.iter().any(|p| match &p.part {
            Part::Param(Some(name), _) => self.given.contains_key(name),
            Part::Param(None, _) => {
                let raw = text[p.span.clone()].strip_prefix(b"${").unwrap_or_default();
                let len = name_len(raw);
                len == 0 || self.given.contains_key(&raw[..len])
            }
            part => !matches!(part, Part::Mark | Part::Text | Part::Tilde),
        })
    }

    // The standard input that these redirections leave.
    fn redirects(&mut self, nodes: &[Node], text: &[u8], input: Source) -> Source {
        let mut stdin = raise(input, self.moved);
        for node in nodes {
            let Kind::Redirect(redirect) = &node.kind else {
                continue;
            };
            let word = &redirect.target;
            let op = &text[redirect.op.clone()];
            self.note(word, text);
            let from = self.word(word, text);
            self.script(word.script.as_ref(), text, Source::None);
            if roles::redirect_opens(op) && !is_process(word, text) {
                self.names = raise(self.names, from);
            }
            stdin = match op {
                b"<<<" => {
                    self.runs(word, from);
                    from
                }
                b"<<" | b"<<-" => {
                    let body = redirect.body.and_then(|id| self.bodies.get(&id));
                    body.copied().unwrap_or_default()
                }
                // A descriptor that another command opened.
                b"<&" => Any,
                b"<" | b"<>" => self.reads(word, text),
                _ => stdin,
            };
        }
        stdin
    }

    fn command(&mut self, command: &Command, text: &[u8], input: Source) -> Source {
        let outer = self.input;
        self.input = raise(input, self.moved);
        let stdin = self.redirects(&command.nodes, text, input);
        let printed = self.prints(command, text, stdin);
        let mut content = raise(printed, stdin);
        // `cp`, which prints nothing.
        if words_of(command).any(|w| w.role == Role::Write) {
            for word in words_of(command).filter(|w| w.role == Role::Read) {
                content = raise(content, self.reads(word, text));
            }
        }
        self.copies(&command.nodes, text, content);
        self.input = outer;
        printed
    }

    // Follows the words of a command, and says what it may print.
    fn prints(&mut self, command: &Command, text: &[u8], stdin: Source) -> Source {
        let is_wrapped = |name: &[u8]| command.wrappers.iter().any(|w| w == name);
        let name: &[u8] = match &command.name {
            Fact::Known(name) => name,
            _ => b"$",
        };
        // These take names, but open no file.
        let quiet = command.trusted
            && is_one_of(
                name,
                "read export declare typeset local readonly integer unset set shift return exit \
                 wait kill seq which type realpath readlink true false : let getopts mapfile \
                 readarray printf",
            );
        let mut words = Source::None;
        let mut runs = Source::None;
        for word in words_of(command) {
            self.note(word, text);
            let from = self.word(word, text);
            words = raise(words, from);
            if word.script.is_some() {
                runs = raise(runs, self.script(word.script.as_ref(), text, stdin));
            } else if !quiet {
                self.opens(word, from);
            }
            if facts::assigns(word, text) {
                let raw = &text[word.span.clone()];
                self.give(&raw[..name_len(raw)], from);
            }
        }
        self.give(b"_", words);
        if (is_wrapped(b"exec") || name == b"exec") && words_of(command).count() == 1 {
            self.moved = raise(self.moved, stdin);
        }
        let has_script = words_of(command).any(|w| w.script.is_some());
        let is_shell = is_one_of(name, "sh bash dash zsh ksh ash");
        // Names, or commands, from the standard input.
        if is_wrapped(b"xargs") || is_shell && !has_script {
            self.names = raise(self.names, stdin);
        }
        match name {
            b"$" => {
                self.names = Any;
                self.any_variable = Any;
                return Any;
            }
            b"source" | b"." | b"alias" | b"trap" => self.any_variable = Any,
            b"eval" if !has_script => self.any_variable = Any,
            _ => {}
        }
        if !command.trusted || is_wrapped(b"xargs") {
            return Any;
        }
        match name {
            b"read" | b"mapfile" | b"readarray" | b"getopts" => {
                let from = raise(stdin, raise(words, self.value_of(b"@")));
                self.sets(command, from);
                for name in [&b"REPLY"[..], b"MAPFILE", b"OPTARG"] {
                    self.give(name, from);
                }
                return Source::None;
            }
            b"printf" if words_of(command).any(is_v) => self.sets(command, words),
            b"set" => self.give(b"@", words),
            b"declare" | b"typeset" | b"local" | b"readonly" | b"integer" | b"export" => {
                // `declare -n x`, or a name only the shell knows.
                let is_open = |w: &Word| match facts::literal(w) {
                    Some([b'-', letters @ ..]) => letters.contains(&b'n'),
                    Some(_) => false,
                    None => !facts::assigns(w, text),
                };
                if words_of(command).any(is_open) {
                    self.any_variable = raise(self.any_variable, Any);
                }
            }
            _ => {}
        }
        if has_script {
            return runs;
        }
        self.output(name, command, text, stdin, words)
    }

    // What a known program may print. `words` is where its words come from.
    fn output(
        &mut self,
        name: &[u8],
        command: &Command,
        text: &[u8],
        stdin: Source,
        words: Source,
    ) -> Source {
        let has = |role: Role| words_of(command).any(|w| w.role == role);
        let option = |all: &str, letter: Option<u8>| {
            words_of(command)
                .filter(|w| w.role == Role::Option)
                .filter_map(facts::literal)
                .any(|w| {
                    is_one_of(w, all)
                        || letter.is_some_and(|l| !w.starts_with(b"--") && w.contains(&l))
                })
        };
        let names_only = is_one_of(
            name,
            "ls stat basename dirname realpath readlink which type mktemp date pwd cd pushd test \
             [ true false : uname whoami hostname id seq sleep echo printf touch mkdir rm cp mv \
             ln chmod chown du tree export declare typeset local readonly integer unset set shift \
             return exit wait kill let",
        ) && !(name == b"date" && option("--file", Some(b'f')))
            || name == b"find" && !has(Role::Unknown);
        // `$(< FILE)`
        if name.is_empty() {
            return raise(words, stdin);
        }
        if names_only {
            return words;
        }
        let is_search = is_one_of(name, "grep egrep fgrep rg ag");
        if name == b"git" {
            let mut args = words_of(command).skip_while(|w| facts::literal(w) != Some(b"git"));
            args.next();
            let mut sub = args.next();
            while sub.and_then(facts::literal) == Some(b"-C") {
                args.next();
                sub = args.next();
            }
            // With these the output holds messages.
            let tells = |w: &Word| {
                facts::literal(w).is_none_or(|w| {
                    [&b"-v"[..], b"-n", b"--v", b"--f"]
                        .iter()
                        .any(|o| w.starts_with(o))
                })
            };
            let is_known = |name: &[u8]| {
                let names = "ls-files status add branch tag rev-parse remote worktree";
                is_one_of(name, names) && !words_of(command).any(tells)
            };
            let lists = option(
                "--name-only --name-status --stat --numstat --shortstat",
                None,
            );
            return if sub.and_then(facts::literal).is_some_and(is_known) || lists {
                words
            } else {
                Any
            };
        }
        let filters = facts::is_inert(name)
            || is_search
            || is_one_of(
                name,
                "sort uniq sed gsed awk gawk mawk tee nl tac rev jq gojq",
            );
        let opens = |w: &Word| match w.role {
            Role::Program(language) => super::judge::opens_files(language, w),
            role => role == Role::Unknown,
        };
        if !filters || words_of(command).any(opens) {
            return Any;
        }
        let letter = Some(b'l').filter(|_| is_search);
        if letter.is_some() && option("--files --files-with-matches", letter) {
            return words;
        }
        let walks = matches!(name, b"rg" | b"ag") && !is_filter(command)
            || is_search && option("--recursive --dereference-recursive", Some(b'r'))
            || is_search && option("", Some(b'R'));
        let mut printed = raise(words, stdin);
        for word in words_of(command).filter(|w| w.role == Role::Read) {
            printed = raise(printed, self.reads(word, text));
        }
        if walks {
            printed = Any;
        }
        printed
    }

    // The variables that `read` and the like name.
    fn sets(&mut self, command: &Command, from: Source) {
        for word in words_of(command).skip(1) {
            match facts::literal(word) {
                // `-af` and `-vf` hold the name f.
                Some([b'-', letters @ ..])
                    if letters.iter().any(|b| b"avA".contains(b)) && letters.len() > 1 =>
                {
                    self.any_variable = raise(self.any_variable, from);
                }
                Some([b'-', ..]) => {}
                Some(name) => {
                    let len = name_len(name);
                    if len > 0 {
                        self.give(&name[..len], from);
                    }
                }
                None => self.any_variable = raise(self.any_variable, from),
            }
        }
    }

    // Where the text of a word comes from.
    fn word(&mut self, word: &Word, text: &[u8]) -> Source {
        match &word.value {
            Fact::Known(_) => Source::None,
            Fact::Unread => {
                self.pieces(&word.pieces, text);
                Any
            }
            Fact::Runtime => self.pieces(&word.pieces, text),
        }
    }

    fn pieces(&mut self, pieces: &[Piece], text: &[u8]) -> Source {
        let mut from = Source::None;
        for piece in pieces {
            let raw = &text[piece.span.clone()];
            let more = match &piece.part {
                Part::Code(script) if raw.starts_with(b">") => {
                    self.script(Some(script), text, Any);
                    Source::None
                }
                Part::Code(script) => {
                    let input = self.input;
                    self.script(Some(script), text, input)
                }
                Part::Param(_, inner) => {
                    let inner = self.pieces(inner, text);
                    if let Some(name) = super::judge::sets_variable(raw) {
                        self.give(name, inner);
                    }
                    raise(inner, self.parameter(raw))
                }
                // It gives a number.
                Part::Arithmetic(inner) => {
                    self.pieces(inner, text);
                    Source::None
                }
                Part::Array(nodes) => {
                    let words = nodes.iter().filter_map(|n| match &n.kind {
                        Kind::Word(word) => Some(word),
                        _ => None,
                    });
                    most(words.map(|word| self.word(word, text)))
                }
                Part::Tilde => self.value_of(b"HOME"),
                Part::Unsure => Any,
                Part::Mark | Part::Text | Part::Glob | Part::Brace => Source::None,
            };
            from = raise(from, more);
        }
        from
    }

    // Where `$x`, `${x...}` or `$1` gets its text.
    fn parameter(&self, raw: &[u8]) -> Source {
        let name = raw.strip_prefix(b"$").unwrap_or(raw);
        let name = name.strip_prefix(b"{").unwrap_or(name);
        let len = name_len(name);
        match name.first() {
            _ if len > 0 => self.value_of(&name[..len]),
            Some(b'0'..=b'9' | b'@' | b'*') => self.value_of(b"@"),
            // A number.
            Some(b'?' | b'$' | b'#' | b'-') => Source::None,
            Some(b'!') if name.len() == 1 => Source::None,
            // `${!x}` and `${(P)x}`.
            _ => most(self.given.values().copied().chain([self.any_variable])),
        }
    }
}

fn is_v(word: &Word) -> bool {
    facts::literal(word).is_some_and(|w| w.starts_with(b"-v"))
}

// `... | rg x` reads its input.
fn is_filter(command: &Command) -> bool {
    words_of(command).any(|w| w.role == Role::Read && facts::literal(w) == Some(b"-"))
}

// `<(...)` alone.
fn is_process(word: &Word, text: &[u8]) -> bool {
    matches!(&word.pieces[..], [piece] if matches!(piece.part, Part::Code(_)))
        && b"<>".contains(&text[word.span.start])
}

/// Whether a command may open a file that this word names, when the name is not
/// in the text. A word that becomes several can be more than its role says: of
/// `x='1 FILE'; head -n $x` the value of `-n` and an operand.
pub(super) fn may_open(word: &Word) -> bool {
    let one_kind = matches!(word.role, Role::Look | Role::Printed | Role::Name);
    word.role.opens() || !one_kind && splits(word)
}

fn splits(word: &Word) -> bool {
    match &word.value {
        Fact::Known(values) => values.len() != 1 || !values[0].globs.is_empty(),
        _ => word.pieces.iter().any(|p| {
            matches!(
                p.part,
                Part::Param(..) | Part::Code(_) | Part::Glob | Part::Unsure
            ) && p.quote != Quote::Double
        }),
    }
}
