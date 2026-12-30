//! Which texts of a command are code of another language, and of which one. A
//! text is code where an interpreter reads it: as the value of an option
//! (`python3 -c CODE`), as its standard input, or in a file that names it by
//! its ending, its first line or the command that runs it. Any other text only
//! talks about code, whatever words it holds.

use std::collections::HashMap;
use std::sync::LazyLock;

use cmdfacts::text::{basename, holds, is_name_byte, is_one_of, name_len};
use cmdfacts::{
    Body, Command, Fact, Item, Kind, Node, Part, Piece, Role, Script, Shape, Word, assigns,
    literal, output, visit, words_of,
};
use regex::bytes::Regex;

use crate::names::unquoted;
use crate::rules::protected_file::{file_name, is_text_name, written};
use crate::rules::shell_text::scripts_of;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Language {
    Python,
    Js,
    Ruby,
    Perl,
    Php,
    Lua,
    Awk,
    Make,
    /// The commands in a package.json.
    Scripts,
    Other,
}

use Language::{Awk, Js, Lua, Make, Other, Perl, Php, Python, Ruby, Scripts};

/// The options of an interpreter.
struct Options {
    /// The letters whose value is code, and the same as words.
    code: &'static [u8],
    long: &'static str,
    /// The letters that take a value, in the same word or the next one.
    values: &'static [u8],
    others: &'static str,
}

impl Language {
    // A program by its name without the folder: `python3.12`, and `python:3`
    // for an image.
    fn of_program(name: &[u8]) -> Option<Self> {
        let name = name.split(|b| b".:".contains(b)).next().unwrap_or(name);
        let len = name.iter().rposition(|b| !b.is_ascii_digit())? + 1;
        Some(match &name[..len] {
            b"python" | b"ipython" | b"pypy" => Python,
            b"node" | b"nodejs" | b"deno" | b"bun" | b"tsx" | b"ts-node" => Js,
            b"ruby" | b"jruby" | b"irb" => Ruby,
            b"perl" => Perl,
            b"php" => Php,
            b"lua" | b"luajit" => Lua,
            b"awk" | b"gawk" | b"mawk" | b"nawk" => Awk,
            _ if is_one_of(name, "osascript tclsh Rscript swift java jshell") => Other,
            _ => return None,
        })
    }

    // The first program that a text names.
    fn named_in(text: &[u8]) -> Option<Self> {
        let mut words = text.split(|b| !(is_name_byte(*b) || b".-".contains(b)));
        words.find_map(Self::of_program)
    }

    // By the name of a file.
    fn of_file(name: &[u8]) -> Option<Self> {
        if is_one_of(name, "Makefile makefile GNUmakefile") {
            return Some(Make);
        }
        if name == b"package.json" {
            return Some(Scripts);
        }
        let ending = name.rsplit(|b| *b == b'.').next()?;
        Some(match ending {
            b"py" => Python,
            b"js" | b"mjs" | b"cjs" | b"ts" | b"mts" | b"cts" | b"jsx" | b"tsx" => Js,
            b"rb" => Ruby,
            b"pl" => Perl,
            b"php" => Php,
            b"lua" => Lua,
            b"mk" => Make,
            _ => return None,
        })
    }

    // By the first line of a script: `#!/usr/bin/env python3`.
    fn of_first_line(text: &[u8]) -> Option<Code> {
        let line = text.strip_prefix(b"#!")?;
        // The line of a `printf` ends with `\n` as it is written.
        let line = line.split(|b| b"\n\\'\"".contains(b)).next()?;
        let is_uv = || holds(line, b"uv run").then_some(Python);
        let language = Self::named_in(line).or_else(is_uv)?;
        let mut words = line
            .split(u8::is_ascii_whitespace)
            .map(basename)
            .filter(|word| !word.is_empty() && !is_one_of(word, "env -S"));
        Some(Code {
            is_known: words.next().is_some_and(is_interpreter),
            ..in_file(language)
        })
    }

    fn options(self) -> Options {
        let (code, long, values, others): (&[u8], _, &[u8], _) = match self {
            Python => (b"c", "", b"WX", "--check-hash-based-pycs"),
            Js => (
                b"ep",
                "--eval --print -pe",
                b"rC",
                "--require --import --loader --experimental-loader --conditions --preload --config",
            ),
            Ruby => (b"e", "", b"rICEFK", ""),
            Perl => (b"eE", "", b"MmIiFCDdx", ""),
            Php => (b"rBRE", "--run", b"dczSt", "--define"),
            Lua => (b"e", "", b"l", ""),
            Awk => (b"e", "--source", b"vF", "--assign --field-separator"),
            Make | Scripts => (b"", "", b"", ""),
            Other => (b"e", "", b"l", "-cp -classpath --class-path"),
        };
        Options {
            code,
            long,
            values,
            others,
        }
    }
}

// Whether a program of this name reads nothing but its language: `ipython` also
// takes lines for a shell.
fn is_interpreter(name: &[u8]) -> bool {
    Language::of_program(name).is_some() && !name.starts_with(b"ipython")
}

/// Whether a text names a program that could run a file for its name.
pub(crate) fn names_interpreter(text: &[u8]) -> bool {
    Language::named_in(text).is_some()
}

/// A text that is code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Code {
    pub language: Language,
    /// Whether the command gives it to the interpreter. Else it stands in a
    /// file, and something has to run that first.
    pub is_run: bool,
    /// Whether what reads it is that interpreter for sure. Else a word of the
    /// command only has its name, which users, hosts and folders have too, or
    /// it also takes lines for a shell, as `ipython` does.
    pub is_known: bool,
    /// Whether nothing else gets the text: it is a word of the interpreter or
    /// its standard input, or comes from a plain `cat`, `echo` or `printf`.
    pub is_direct: bool,
}

impl Code {
    fn indirect(self) -> Self {
        Code {
            is_direct: false,
            ..self
        }
    }
}

/// The texts of a command that are code, each by its word.
#[derive(Default)]
pub(crate) struct Codes {
    words: HashMap<*const Word, Code>,
    /// Whether the command may also run a file of code that it writes.
    pub runs_files: bool,
}

impl Codes {
    pub fn of(script: &Script, text: &[u8]) -> Self {
        // Most commands name nothing that reads code.
        static HOLDS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"(?i)python|pypy|node|deno|bun|tsx|ruby|irb|perl|php|lua|awk|osascript|tclsh|rscript|swift|java|jshell|\buv\b|#!|makefile|package\.json|\.(?:py|rb|pl|[cm]?[jt]sx?|mk)\b",
            )
            .expect("the pattern can be read")
        });
        if !HOLDS.is_match(text) {
            return Codes::default();
        }
        let mut finder = Finder::default();
        visit(script, text, &mut |item, text| {
            if let Item::Nodes(nodes) = item {
                finder.lists.push((nodes, text));
                for node in nodes {
                    if let Kind::Body(body) = &node.kind {
                        finder.bodies.insert((text.as_ptr(), body.id), body);
                    }
                }
            }
        });
        // A file or a variable can stand before the command that reads it.
        for _ in 0..MOST_ROUNDS {
            finder.grew = false;
            for (nodes, text) in finder.lists.clone() {
                finder.list(nodes, text, None);
            }
            if !finder.grew {
                break;
            }
        }
        Codes {
            words: finder.words,
            runs_files: finder.runs_files,
        }
    }

    pub fn get(&self, word: &Word) -> Option<Code> {
        self.words.get(&std::ptr::from_ref(word)).copied()
    }
}

/// How often one name may lead to another: `cp a b; cp b c; python3 c`.
const MOST_ROUNDS: usize = 32;

#[derive(Default)]
struct Finder<'a> {
    lists: Vec<(&'a [Node], &'a [u8])>,
    bodies: HashMap<(*const u8, usize), &'a Body>,
    words: HashMap<*const Word, Code>,
    /// The names of the files and the variables whose text is code.
    files: HashMap<Vec<u8>, Code>,
    variables: HashMap<Vec<u8>, Code>,
    /// An interpreter runs a file whose name only the shell knows.
    any_file: Option<Language>,
    /// Code that runs the text of files or of its input by itself.
    loads: Vec<(&'a [u8], Language)>,
    /// What reads the arguments of a function or of a script: `$1`.
    arguments: Option<Code>,
    /// What reads the output of the functions of the text.
    functions: Option<Code>,
    runs_files: bool,
    grew: bool,
}

/// What an interpreter is given.
struct Given<'a> {
    language: Language,
    is_known: bool,
    code: Vec<&'a Word>,
    file: Option<&'a Word>,
    reads_input: bool,
}

impl<'a> Finder<'a> {
    // The commands of a list, with what reads their output.
    fn list(&mut self, nodes: &'a [Node], text: &'a [u8], out: Option<Code>) {
        let words = nodes.iter().filter_map(|n| match &n.kind {
            Kind::Word(word) => Some(word),
            _ => None,
        });
        let words: Vec<&'a Word> = words.collect();
        // `A=(python3 -c CODE)`, or `A=(-c CODE); python3 "${A[@]}"`
        let first = words.first().filter(|w| w.role != Role::Name);
        let language = first.and_then(|w| match literal(w)? {
            [b'-', ..] => self.any_file,
            word => Language::of_program(basename(word)),
        });
        if let Some(language) = language {
            let code = Some(Code {
                language,
                is_run: true,
                is_known: false,
                is_direct: false,
            });
            let given = given(language, &words, text, false);
            given.code.iter().for_each(|w| self.mark(w, text, code));
        }
        let mut stages: Vec<&'a Node> = Vec::new();
        let mut is_piped = false;
        for node in nodes {
            match &node.kind {
                Kind::Command(_) | Kind::Compound(..) => {
                    if !std::mem::take(&mut is_piped) {
                        self.pipeline(&stages, text, out);
                        stages.clear();
                    }
                    stages.push(node);
                }
                Kind::Operator => match &text[node.span.clone()] {
                    b"|" | b"|&" => is_piped = true,
                    b"\n" => {}
                    _ => is_piped = false,
                },
                // The words of a loop and of an array.
                Kind::Word(word) => self.mark(word, text, out),
                Kind::Body(body) => {
                    let code = Language::of_first_line(&text[body.text.span.clone()]);
                    self.mark(&body.text, text, code);
                }
                _ => {}
            }
        }
        self.pipeline(&stages, text, out);
    }

    fn pipeline(&mut self, stages: &[&'a Node], text: &'a [u8], out: Option<Code>) {
        let mut out = out;
        for node in stages.iter().rev() {
            let own = match &node.kind {
                Kind::Command(command) => &command.nodes,
                Kind::Compound(_, inner) => inner,
                _ => continue,
            };
            out = self.written_to(own, text).or(out);
            // `write a.py`, where `write` is a function of the text.
            if let Kind::Command(command) = &node.kind {
                if !command.trusted {
                    let mut names = output::after_name(command);
                    let named = names.find_map(|w| self.language_of(&file_name(w, text)));
                    out = out.or(named);
                }
            }
            if !only_passes_on(node, text) {
                out = out.map(Code::indirect);
            }
            let is_run = matches!(&node.kind, Kind::Command(command)
                if self.interpreter(command, text).is_some());
            // Any other program may pass on what it reads.
            let input = self.reads(node, text).or(out.filter(|_| !is_run));
            match &node.kind {
                Kind::Command(command) => self.command(command, text, out),
                Kind::Compound(Shape::Function, inner) if self.functions.is_some() => {
                    self.list(inner, text, self.functions);
                }
                Kind::Compound(shape, inner) => {
                    if *shape == Shape::Loop {
                        self.loop_words(inner, text);
                    }
                    if *shape != Shape::Function && out.is_some() {
                        self.list(inner, text, out);
                    }
                }
                _ => {}
            }
            if input.is_some() {
                self.feed(own, text, input);
            }
            out = input;
        }
    }

    // Whether a command or one within it reads its input as code.
    fn reads(&mut self, node: &'a Node, text: &'a [u8]) -> Option<Code> {
        let command = match &node.kind {
            Kind::Command(command) => command,
            Kind::Compound(shape, inner) if *shape != Shape::Function => {
                // Another command in it may read the same.
                let code = inner.iter().find_map(|node| self.reads(node, text));
                return code.map(Code::indirect);
            }
            _ => return None,
        };
        if let Some(given) = self.interpreter(command, text) {
            // `python3 -c 'exec(input()); sh()'`: the code decides what reads it.
            let run = Code {
                is_direct: given.file.is_none() && given.code.is_empty(),
                ..given.run()
            };
            return given.reads_input.then_some(run);
        }
        // `ssh h 'cat > a.py; python3 a.py'`
        if let Some(code) = self.written_to(&command.nodes, text) {
            return Some(code);
        }
        if matches!(&command.name, Fact::Known(name) if is_one_of(name, "read mapfile readarray")) {
            let mut names = output::after_name(command).filter_map(literal);
            return names.find_map(|name| self.variables.get(name).copied());
        }
        // `ssh h 'cd x; python3 -'`
        let read = words_of(command).filter_map(|w| w.script.as_ref());
        for script in read {
            let around = script.text.as_deref().unwrap_or(text);
            if let Some(code) = script.nodes.iter().find_map(|n| self.reads(n, around)) {
                return Some(Code {
                    is_run: code.is_run || Language::named_in(around).is_some(),
                    ..code.indirect()
                });
            }
        }
        let scripts = scripts_of(command, text).into_iter().flatten();
        let mut named = scripts.filter_map(|w| Language::named_in(&text[w.span.clone()]));
        named.next().map(|language| Code {
            language,
            is_run: true,
            is_known: false,
            is_direct: false,
        })
    }

    fn command(&mut self, command: &'a Command, text: &'a [u8], out: Option<Code>) {
        // Any other program may run one, as `pytest` and `make` do.
        const RUN_NONE: &str = "cat tee echo printf cp mv ls cd mkdir chmod git";
        self.runs_files |= !matches!(&command.name, Fact::Known(name)
            if name.is_empty() || is_one_of(name, RUN_NONE));
        for word in words_of(command).filter(|w| assigns(w, text)) {
            let raw = &text[word.span.clone()];
            let code = self.variables.get(&raw[..name_len(raw)]).copied();
            self.mark(word, text, code);
        }
        let given = self.interpreter(command, text);
        let args = || output::after_name(command);
        if let Some(given) = given {
            let run = given.run();
            let code = Some(run);
            for word in given.code {
                self.mark(word, text, code);
                let said = &text[word.span.clone()];
                if loads(said) && !self.loads.contains(&(said, given.language)) {
                    self.loads.push((said, given.language));
                    self.grew = true;
                }
            }
            // `ls a | xargs python3`
            if given.file.is_none() && command.has_wrapper("xargs") {
                self.run_any(given.language);
            }
            if let Some(file) = given.file {
                let name = file_name(file, text);
                if text[file.span.clone()].starts_with(b"<(") {
                    self.inside(&file.pieces, text, code);
                    let script = file.script.as_ref();
                    self.script(script, text, code);
                } else if name.contains(&b'$') || name == b"{}" {
                    self.run_any(given.language);
                }
                self.file(name, run);
            }
            return;
        }
        let name: &[u8] = match &command.name {
            Fact::Known(name) => name,
            _ => b"",
        };
        // `alias p='python3 -c'; p CODE`
        if name == b"alias" {
            if let Some(language) = args().find_map(|w| Language::named_in(&text[w.span.clone()])) {
                self.passes_arguments(Code {
                    language,
                    is_run: true,
                    is_known: false,
                    is_direct: false,
                });
            }
        }
        if !command.trusted && self.arguments.is_some() {
            args().for_each(|word| self.mark(word, text, self.arguments));
        }
        let is_first_line = |w: &&Word| {
            let raw = &text[w.span.clone()];
            let raw = raw.strip_prefix(b"'").or(raw.strip_prefix(b"\""));
            Language::of_first_line(raw?)
        };
        let prints = matches!(name, b"echo" | b"printf");
        let named = || args().find_map(|w| is_first_line(&w));
        self.copies(command, name, text);
        let code = out.or_else(|| prints.then(named)?);
        if code.is_none() {
            return;
        }
        for word in args() {
            match word.role {
                Role::Printed => self.mark(word, text, code),
                _ if prints => self.mark(word, text, code),
                Role::Read => {
                    if let Some(code) = code {
                        self.file(file_name(word, text), code);
                    }
                }
                _ => {}
            }
        }
        // `write() { echo CODE; }; write | python3`
        if !command.trusted && self.functions.is_none() {
            self.functions = code.map(Code::indirect);
            self.grew |= code.is_some();
        }
    }

    // `cp a b.py`, `docker cp a c:/b.py`
    fn copies(&mut self, command: &'a Command, name: &[u8], text: &[u8]) {
        const COPIES: &str = "cp mv ln install rsync scp";
        let mut args = output::after_name(command).filter_map(literal);
        if !is_one_of(name, COPIES) && !args.next().is_some_and(|w| is_one_of(w, COPIES)) {
            return;
        }
        let names: Vec<_> = output::after_name(command)
            .filter(|w| !text[w.span.clone()].starts_with(b"-"))
            .map(|w| file_name(w, text))
            .collect();
        let Some((last, from)) = names.split_last() else {
            return;
        };
        if let Some(code) = self.language_of(last) {
            for name in from {
                self.file(name.clone(), code);
            }
        }
    }

    // `for c in CODE; do python3 -c "$c"; done`
    fn loop_words(&mut self, nodes: &'a [Node], text: &'a [u8]) {
        let mut words = nodes.iter().filter_map(|n| match &n.kind {
            Kind::Word(word) => Some(word),
            _ => None,
        });
        let name = words.next().map(|w| &text[w.span.clone()]);
        if let Some(code) = name.and_then(|name| self.variables.get(name).copied()) {
            words.for_each(|word| self.mark(word, text, Some(code)));
        }
    }

    // The language of the code in the files that these nodes write.
    fn written_to(&self, nodes: &[Node], text: &[u8]) -> Option<Code> {
        let words = nodes.iter().filter_map(|n| match &n.kind {
            Kind::Word(word) => Some(word),
            _ => None,
        });
        // `docker exec -i c tee /a.py`
        let is_tee = |w: &&Word| {
            w.role == Role::Unknown && literal(w).is_some_and(|w| basename(w) == b"tee")
        };
        let behind = words.skip_while(|w| !is_tee(w)).skip(1);
        let mut names = written(nodes, text).chain(behind);
        names.find_map(|w| self.language_of(&file_name(w, text)))
    }

    // What reads the file of this name.
    fn language_of(&self, name: &[u8]) -> Option<Code> {
        let guess = |language| Code {
            is_known: false,
            ..in_file(language)
        };
        let named = || {
            let given = self.files.get(name).copied();
            Language::of_file(name).map(in_file).or(given)
        };
        let is_loaded = |(code, _): &&(&[u8], Language)| {
            let quotes = [b"'", b"\""];
            !name.is_empty() && quotes.iter().any(|q| holds(code, &[name, &q[..]].concat()))
        };
        let loaded = || {
            self.loads
                .iter()
                .find(is_loaded)
                .map(|(_, language)| *language)
        };
        let any = || self.any_file.filter(|_| !is_text_name(name));
        named().or_else(|| loaded().or_else(any).map(guess))
    }

    fn passes_arguments(&mut self, code: Code) {
        self.grew |= self.arguments.is_none();
        self.arguments.get_or_insert(code.indirect());
    }

    fn run_any(&mut self, language: Language) {
        self.grew |= self.any_file.is_none();
        self.any_file.get_or_insert(language);
    }

    fn file(&mut self, name: Vec<u8>, code: Code) {
        // Its ending says more than the program: `python3 build.js`.
        if !name.is_empty() && !self.files.contains_key(&name) {
            let is_run = false;
            let code = Code {
                is_run,
                ..code.indirect()
            };
            self.files.insert(name, code);
            self.grew = true;
        }
    }

    // What the redirections among these nodes read is code.
    fn feed(&mut self, nodes: &'a [Node], text: &'a [u8], code: Option<Code>) {
        for node in nodes {
            let Kind::Redirect(redirect) = &node.kind else {
                continue;
            };
            // `node 3<<E`: the code decides what becomes of that text.
            let code = code.map(|code| Code {
                is_direct: code.is_direct && matches!(&text[redirect.fd.clone()], b"" | b"0"),
                ..code
            });
            if let Some(id) = redirect.body {
                if let Some(body) = self.bodies.get(&(text.as_ptr(), id)).copied() {
                    self.mark(&body.text, text, code);
                }
                continue;
            }
            match &text[redirect.op.clone()] {
                b"<<<" => self.mark(&redirect.target, text, code),
                b"<" => {
                    self.inside(&redirect.target.pieces, text, code);
                    if let Some(code) = code {
                        self.file(file_name(&redirect.target, text), code);
                    }
                }
                _ => {}
            }
        }
    }

    // A word whose text is code, with what the shell puts into it.
    fn mark(&mut self, word: &'a Word, text: &'a [u8], code: Option<Code>) {
        let Some(code) = code else { return };
        let key = std::ptr::from_ref(word);
        let old = self.words.get(&key).copied();
        let mut new = old.filter(|old| old.is_run || !code.is_run).unwrap_or(code);
        // Each program that reads it has to be known.
        new.is_known = code.is_known && old.is_none_or(|old| old.is_known);
        new.is_direct = code.is_direct && old.is_none_or(|old| old.is_direct);
        if old != Some(new) {
            self.words.insert(key, new);
            self.grew = true;
        }
        self.inside(&word.pieces, text, Some(code));
    }

    fn inside(&mut self, pieces: &'a [Piece], text: &'a [u8], code: Option<Code>) {
        let Some(known) = code else { return };
        for piece in pieces {
            match &piece.part {
                Part::Code(script) => self.script(Some(script), text, code),
                Part::Array(nodes) => self.list(nodes, text, code),
                Part::Param(name, inner) => {
                    let raw = &text[piece.span.clone()];
                    let is_argument = |b: &&u8| b.is_ascii_digit() || b"@*".contains(b);
                    if raw
                        .iter()
                        .find(|b| !b"${".contains(b))
                        .filter(is_argument)
                        .is_some()
                    {
                        self.passes_arguments(known);
                    }
                    let raw = raw.strip_prefix(b"${").unwrap_or(raw);
                    let short = &raw[..name_len(raw)];
                    let name = name.as_deref().unwrap_or(short);
                    if !name.is_empty() && !self.variables.contains_key(name) {
                        self.variables.insert(name.to_vec(), known.indirect());
                        self.grew = true;
                    }
                    self.inside(inner, text, code);
                }
                _ => {}
            }
        }
    }

    fn script(&mut self, script: Option<&'a Script>, text: &'a [u8], code: Option<Code>) {
        if let Some(script) = script {
            self.list(&script.nodes, script.text.as_deref().unwrap_or(text), code);
        }
    }

    // The interpreter that a command starts, also behind another program:
    // `docker exec c python3 -c CODE`.
    fn interpreter(&self, command: &'a Command, text: &'a [u8]) -> Option<Given<'a>> {
        let words: Vec<&Word> = output::after_name(command).collect();
        let from_xargs = command.has_wrapper("xargs");
        let mut unknown = None;
        if let Fact::Known(name) = &command.name {
            if let Some(language) = Language::of_program(name) {
                return Some(Given {
                    is_known: is_interpreter(name),
                    ..given(language, &words, text, from_xargs)
                });
            }
        } else {
            // `"$PYTHON" -c CODE`
            let at = words.iter().position(|w| !assigns(w, text))?;
            let raw = text[words[at].span.clone()].to_ascii_lowercase();
            if let Some(language) = Language::named_in(&raw) {
                return Some(given(language, &words[at + 1..], text, from_xargs));
            }
            unknown = Some(&words[at + 1..]);
        }
        let named = words.iter().enumerate().find_map(|(at, word)| {
            let may_start = !matches!(
                word.role,
                Role::Pattern | Role::Message | Role::Printed | Role::Read | Role::Write
            );
            let language = match literal(word) {
                _ if !may_start => None,
                Some(word) => Language::of_program(basename(word)),
                None => {
                    let raw = text[word.span.clone()].to_ascii_lowercase();
                    let is_one = !raw.iter().any(u8::is_ascii_whitespace) && !raw.contains(&b'=');
                    is_one.then(|| Language::named_in(&raw))?
                }
            };
            // `docker run python:3 python3 -c CODE`
            let is_sure = |at: usize| {
                let word = words.get(at).and_then(|w| literal(w));
                word.is_some_and(|word| is_interpreter(basename(word)))
                    && starts(command, &words[..at])
            };
            Some(Given {
                is_known: is_sure(at) || is_sure(at + 1),
                ..given(language?, &words[at + 1..], text, from_xargs)
            })
        });
        // `p=python3; $p -c CODE`
        named.or_else(|| by_uv(command, &words)).or_else(|| {
            let (words, (nodes, around)) = (unknown?, self.lists.first()?);
            Some(given(of_nodes(nodes, around)?, words, text, from_xargs))
        })
    }
}

// Whether a command starts the program behind these words of it for sure:
// `docker exec -i c python3`, `uv run python`. An option may take that word.
fn starts(command: &Command, words: &[&Word]) -> bool {
    let Fact::Known(name) = &command.name else {
        return false;
    };
    let words: Vec<_> = words.iter().map(|w| literal(w).unwrap_or(b"-")).collect();
    let is_value = words
        .last()
        .is_some_and(|w| w.starts_with(b"-") && !is_one_of(w, "-- -y --yes"));
    let has = |word: &[u8]| words.iter().any(|w| *w == word);
    !is_value
        && match &name[..] {
            b"docker" | b"podman" | b"nerdctl" | b"kubectl" | b"oc" => has(b"exec") || has(b"run"),
            b"uv" | b"poetry" | b"pipenv" | b"pdm" | b"rye" | b"hatch" => has(b"run"),
            b"npx" | b"bunx" | b"pnpx" => true,
            _ => false,
        }
}

// `uv run -` and `uv run --script FILE` start python, which no word names.
fn by_uv<'a>(command: &Command, words: &[&'a Word]) -> Option<Given<'a>> {
    const VALUES: &str = "-p --python --with --with-editable --with-requirements --extra --group \
        --only-group --no-group --index --default-index --index-url --extra-index-url --find-links \
        --env-file --directory --project --package --cache-dir --config-file";
    let from = match &command.name {
        Fact::Known(name) if name == b"uv" => 0,
        _ => words.iter().position(|w| literal(w) == Some(b"uv"))? + 1,
    };
    let mut words = words[from..].iter().copied();
    words.find(|w| literal(w) == Some(b"run"))?;
    let mut is_script = false;
    let first = loop {
        let word = words.next()?;
        match literal(word) {
            Some(option) if is_one_of(option, VALUES) => _ = words.next(),
            Some(option) if is_one_of(option, "-s --script") => is_script = true,
            Some([b'-', _, ..]) => {}
            _ => break word,
        }
    };
    let reads_input = matches!(literal(first), Some(b"-" | b"/dev/stdin"));
    (is_script || reads_input).then(|| Given {
        language: Python,
        is_known: true,
        code: Vec::new(),
        file: Some(first).filter(|_| !reads_input),
        reads_input,
    })
}

// Whether a command does nothing with its text but print it: `cat <<E | node`.
fn only_passes_on(node: &Node, text: &[u8]) -> bool {
    let Kind::Command(command) = &node.kind else {
        return false;
    };
    let mut args = output::after_name(command);
    command.trusted
        && written(&command.nodes, text).next().is_none()
        && match &command.name {
            Fact::Known(name) if name == b"cat" => args.all(|w| literal(w) == Some(b"-")),
            Fact::Known(name) => is_one_of(name, "echo printf"),
            _ => false,
        }
}

// Whether code may run the text of another file, or of its input.
fn loads(code: &[u8]) -> bool {
    let calls: [&[u8]; 4] = [b"exec(", b"eval(", b"run_path(", b"dofile("];
    calls.iter().any(|call| holds(code, call))
}

fn in_file(language: Language) -> Code {
    Code {
        language,
        is_run: false,
        is_known: true,
        is_direct: false,
    }
}

impl Given<'_> {
    fn run(&self) -> Code {
        Code {
            language: self.language,
            is_run: true,
            is_known: self.is_known,
            // `python3 manage.py shell`: that file decides.
            is_direct: self.file.is_none(),
        }
    }
}

// The first interpreter that the words of these commands name.
fn of_nodes(nodes: &[Node], text: &[u8]) -> Option<Language> {
    nodes.iter().find_map(|node| match &node.kind {
        Kind::Body(_) => None,
        _ => Language::named_in(&text[node.span.clone()]),
    })
}

// What an interpreter does with the words behind its name.
fn given<'a>(language: Language, words: &[&'a Word], text: &[u8], from_xargs: bool) -> Given<'a> {
    let options = language.options();
    let mut given = Given {
        language,
        is_known: false,
        code: Vec::new(),
        file: None,
        reads_input: false,
    };
    let said = |word: &Word| match literal(word) {
        Some(word) => word.to_vec(),
        None => unquoted(&text[word.span.clone()]),
    };
    let mut words = words.iter().copied().peekable();
    // Whether the next word is code, and whether there was code in a word.
    let mut is_next = false;
    let mut has_code = false;
    while let Some(word) = words.next() {
        let said = said(word);
        // `deno eval -p CODE`, `node -p -e CODE`
        let is_option = language == Js
            && said.len() > 1
            && said.starts_with(b"-")
            && !said.iter().any(u8::is_ascii_whitespace);
        if !is_option && std::mem::take(&mut is_next) {
            given.code.push(word);
            has_code = true;
            // `parallel python3 -c ::: CODE`
            if said.starts_with(b":::") {
                given.code.extend(words);
                return given;
            }
            // `xargs -I{} python3 -c {}`
            given.reads_input |= from_xargs && holds(&said, b"{}");
            continue;
        }
        match &said[..] {
            b"-" | b"/dev/stdin" if !has_code => {
                given.reads_input = true;
                return given;
            }
            [b'-', b'-', ..] => {
                let mut parts = said.splitn(2, |b| *b == b'=');
                let name = parts.next().unwrap_or_default();
                if is_one_of(name, options.long) {
                    if parts.next().is_some() {
                        given.code.push(word);
                        has_code = true;
                    } else {
                        is_next = true;
                    }
                } else if is_one_of(&said, options.others) {
                    words.next();
                }
            }
            _ if is_one_of(&said, options.others) => {
                words.next();
            }
            [b'-', letters @ ..] if !letters.is_empty() => {
                for (at, letter) in letters.iter().enumerate() {
                    let rest = &letters[at + 1..];
                    if language == Python && *letter == b'm' {
                        if words.next().and_then(literal) == Some(b"timeit") {
                            given.code.extend(words);
                        }
                        return given;
                    }
                    if options.code.contains(letter) {
                        // `-pe` takes the next word, and `-e'x()'` none.
                        is_next = rest.iter().all(u8::is_ascii_alphabetic);
                        if !rest.is_empty() {
                            given.code.push(word);
                        }
                        has_code |= !is_next;
                        break;
                    }
                    if matches!(language, Awk | Php) && *letter == b'f' {
                        given.file = if rest.is_empty() {
                            words.next()
                        } else {
                            Some(word)
                        };
                        given.reads_input = given.file.and_then(literal) == Some(b"-");
                        return given;
                    }
                    if options.values.contains(letter) {
                        if rest.is_empty() && language != Perl {
                            words.next();
                        }
                        break;
                    }
                }
            }
            _ if has_code => return given,
            b"eval" if language == Js => is_next = true,
            b"run" | b"x" | b"test" | b"exec" | b"watch" if language == Js => {}
            _ if language == Awk => {
                given.code.push(word);
                return given;
            }
            // An image of the same name: `docker run python python3 -c CODE`.
            word if Language::of_program(basename(word)).is_some() => {}
            _ => {
                given.file = Some(word);
                // `manage.py shell -c CODE`, `rails runner CODE`
                let mut rest = words.clone().take(2).filter_map(literal);
                if rest.any(|w| is_one_of(w, "shell console tinker runner repl")) {
                    given.code.extend(words);
                    given.reads_input = true;
                }
                return given;
            }
        }
    }
    given.reads_input |= match has_code {
        // The code can run what it reads.
        true => given.code.iter().any(|w| loads(&text[w.span.clone()])),
        false => language != Awk && (!is_next || from_xargs),
    };
    given
}
