//! Follows the value of a variable with a secret's name through the commands,
//! to a file they write or to curl and wget.

use std::collections::{HashMap, HashSet};

use cmdfacts::glob::meets;
use cmdfacts::text::{basename, holds, is_name_byte, is_one_of, name_len};
use cmdfacts::{
    Command, Fact, Kind, Node, Part, Piece, Redirect, Role, Script, Shape, Word, assigns, literal,
    output, words_of,
};

use super::Leak;
use crate::lists::Lists;
use crate::reading::Reading;
use crate::world::World;

/// Stands for the value in a text that another shell gets.
const VALUE: u8 = 1;

pub fn check(reading: &Reading<'_>) -> Option<Leak> {
    if !reading.text.contains(&b'$') {
        return None;
    }
    [Leak::ToFile, Leak::ToServer].into_iter().find(|sink| {
        let mut spread = Spread {
            world: reading.world,
            lists: reading.lists,
            sink: *sink,
            names: HashSet::new(),
            bodies: HashMap::new(),
            from_functions: false,
            has_client: false,
            found: false,
        };
        // A loop or a function can use a variable before the command that sets it.
        for _ in 0..2 {
            spread.script(&reading.script, reading.text, false);
        }
        spread.found
    })
}

/// Which outputs carry the value.
#[derive(Clone, Copy, Default)]
struct Printed {
    out: bool,
    err: bool,
}

impl Printed {
    fn add(&mut self, other: Printed) {
        self.out |= other.out;
        self.err |= other.err;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Goes {
    Out,
    Err,
    File,
    Nowhere,
}

struct Spread<'a> {
    world: &'a World<'a>,
    lists: &'a Lists,
    sink: Leak,
    // The variables that got the value.
    names: HashSet<Vec<u8>>,
    // Whether the here-documents of the script that is read now carry it.
    bodies: HashMap<usize, bool>,
    // Whether a function of the text prints it, and whether the text runs curl
    // or wget anywhere.
    from_functions: bool,
    has_client: bool,
    found: bool,
}

impl Spread<'_> {
    fn script(&mut self, script: &Script, around: &[u8], input: bool) -> Printed {
        let text = script.text.as_deref().unwrap_or(around);
        let outer = std::mem::take(&mut self.bodies);
        if script.text.is_none() {
            self.bodies.clone_from(&outer);
        }
        self.read_bodies(&script.nodes, text);
        let printed = self.nodes(&script.nodes, text, input);
        self.bodies = outer;
        printed
    }

    fn read_bodies(&mut self, nodes: &[Node], text: &[u8]) {
        for node in nodes {
            match &node.kind {
                Kind::Body(body) => {
                    let carries = !body.quoted && self.word(&body.text, text);
                    self.bodies.insert(body.id, carries);
                }
                Kind::Compound(_, inner) => self.read_bodies(inner, text),
                _ => {}
            }
        }
    }

    fn nodes(&mut self, nodes: &[Node], text: &[u8], input: bool) -> Printed {
        let mut all = Printed::default();
        let mut last = Printed::default();
        let (mut stdin, mut piped) = (input, false);
        for node in nodes {
            let raw = &text[node.span.clone()];
            let printed = match &node.kind {
                Kind::Command(command) => self.command(command, text, stdin),
                Kind::Compound(shape, inner) => self.compound(*shape, inner, text, stdin),
                Kind::Body(body) => match &body.script {
                    Some(script) => self.script(script, text, false),
                    None => continue,
                },
                Kind::Operator => {
                    match raw {
                        b"|" | b"|&" => {
                            stdin = last.out || raw == b"|&" && last.err;
                            all.out = false;
                            piped = true;
                        }
                        b"\n" if piped => {}
                        _ => (stdin, piped) = (input, false),
                    }
                    continue;
                }
                Kind::Unread(_) => {
                    self.found |= self.unread(raw);
                    continue;
                }
                _ => continue,
            };
            piped = false;
            last = printed;
            all.add(printed);
        }
        all
    }

    fn unread(&self, raw: &[u8]) -> bool {
        let mut names = raw.split(|b| *b == b'$').skip(1).map(|rest| {
            let rest = rest.strip_prefix(b"{").unwrap_or(rest);
            &rest[..name_len(rest)]
        });
        (raw.contains(&VALUE) || names.any(|name| self.is_secret(name)))
            && match self.sink {
                Leak::ToFile => raw.contains(&b'>') || holds(raw, b"tee"),
                _ => holds(raw, b"curl") || holds(raw, b"wget"),
            }
    }

    fn compound(&mut self, shape: Shape, nodes: &[Node], text: &[u8], input: bool) -> Printed {
        let stdin = self.stdin(nodes, text, input);
        if shape == Shape::Loop {
            let mut words = nodes.iter().filter_map(|n| match &n.kind {
                Kind::Word(word) => Some(word),
                _ => None,
            });
            if let Some(name) = words.next() {
                if words.any(|word| self.word(word, text)) {
                    self.names.insert(text[name.span.clone()].to_vec());
                }
            }
        }
        let printed = self.nodes(nodes, text, stdin);
        if shape == Shape::Function {
            self.from_functions |= printed.out || printed.err;
            return Printed::default();
        }
        self.sent(printed, nodes, text)
    }

    fn command(&mut self, command: &Command, text: &[u8], input: bool) -> Printed {
        let stdin = self.stdin(&command.nodes, text, input);
        let args: Vec<&Word> = output::after_name(command).collect();
        let before = words_of(command).count() - args.len();
        for word in words_of(command).take(before) {
            self.assign(word, text);
        }
        let name: &[u8] = match &command.name {
            Fact::Known(name) => name,
            _ => b"$",
        };
        let mut printed = Printed::default();
        let mut has_script = false;
        let mut given = false;
        // The words behind a curl that another program starts.
        let mut client = None;
        let mut said = Vec::new();
        for word in &args {
            if let Some(script) = &word.script {
                has_script = true;
                printed.add(self.script(script, text, stdin));
                continue;
            }
            let carries = self.word(word, text);
            given |= carries;
            client = client.map(|given| given || carries);
            if word.role == Role::Unknown && is_client(word) {
                client.get_or_insert(false);
            }
            if matches!(word.role, Role::Program("sh") | Role::Unknown) && literal(word).is_none() {
                said.push(self.said(word, text));
            } else if word.role == Role::Program("sh") {
                said.push(literal(word).unwrap_or_default().to_vec());
            }
        }
        // `eval` and `ssh` join their words.
        if !has_script && (name == b"eval" || name == b"ssh") {
            said = vec![said.join(&b' ')];
        }
        for said in said {
            if said.contains(&VALUE) && said.contains(&b' ') {
                let inner = Reading::new(&said, self.world, self.lists);
                printed.add(self.script(&inner.script, &said, stdin));
            }
        }
        // What it reads becomes words of the command.
        given |= stdin && command.has_wrapper("xargs");
        let is_device = |w: &Word| literal(w).is_some_and(|w| w.starts_with(b"/dev/"));
        match name {
            _ if has_script => {}
            b"curl" | b"wget" => {
                self.has_client = true;
                self.found |= self.sink == Leak::ToServer && (given || stdin);
                printed.out = given || stdin;
            }
            // Also a command of assignments alone.
            b"" | b"export" | b"declare" | b"typeset" | b"local" | b"readonly" => {
                for word in &args {
                    self.assign(word, text);
                }
            }
            b"read" | b"mapfile" | b"readarray" => {
                if stdin {
                    let names = args.iter().filter_map(|w| literal(w));
                    self.names.extend(names.map(<[u8]>::to_vec));
                    self.names.insert(b"REPLY".to_vec());
                }
            }
            b"echo" | b"printf" => printed.out = given,
            _ if is_one_of(name, "test [ [[ true false : unset set cd exit return") => {}
            _ => {
                printed.out |= given || stdin;
                if let Some(given) = client {
                    self.has_client = true;
                    self.found |= self.sink == Leak::ToServer && (given || stdin);
                }
                // Where the table does not tell what the words are: a name that
                // may be tee, or a tee behind a program that may run it.
                let is_known = command.trusted && name != b"$";
                let tee = match words_of(command).nth(before.saturating_sub(1)) {
                    Some(first) if !is_known && may_be_tee(first, text) => Some(0),
                    _ => {
                        let is_tee = |w: &&Word| {
                            let is_named = literal(w).is_some_and(|w| basename(w) == b"tee");
                            is_named && w.role == Role::Unknown
                        };
                        args.iter().position(is_tee).map(|at| at + 1)
                    }
                };
                let is_file =
                    |w: &&Word| !is_device(w) && !literal(w).is_some_and(|w| w.starts_with(b"-"));
                let writes = args.iter().any(|w| w.role == Role::Write && !is_device(w))
                    || tee.is_some_and(|at| args[at..].iter().any(is_file));
                self.found |= self.sink == Leak::ToFile && stdin && writes;
                // A function or an alias of the text.
                if !command.trusted {
                    printed.out |= self.from_functions;
                    self.found |= self.sink == Leak::ToServer && self.has_client && printed.out;
                }
            }
        }
        self.sent(printed, &command.nodes, text)
    }

    // The text another shell gets for a word that this one fills in.
    fn said(&mut self, word: &Word, text: &[u8]) -> Vec<u8> {
        let mut said = Vec::new();
        for piece in &word.pieces {
            match &piece.part {
                Part::Mark => {}
                Part::Param(..) | Part::Code(_) | Part::Arithmetic(_) | Part::Unsure => {
                    if self.pieces(std::slice::from_ref(piece), text) {
                        said.push(VALUE);
                    } else {
                        said.extend(b"${_}");
                    }
                }
                _ => said.extend(&text[piece.span.clone()]),
            }
        }
        said
    }

    fn assign(&mut self, word: &Word, text: &[u8]) {
        if assigns(word, text) && self.word(word, text) {
            let raw = &text[word.span.clone()];
            self.names.insert(raw[..name_len(raw)].to_vec());
        }
    }

    // Whether the standard input that the redirections leave carries the value.
    fn stdin(&mut self, nodes: &[Node], text: &[u8], input: bool) -> bool {
        let mut stdin = input;
        for redirect in redirects(nodes) {
            stdin = match &text[redirect.op.clone()] {
                b"<<" | b"<<-" => redirect
                    .body
                    .and_then(|id| self.bodies.get(&id).copied())
                    .unwrap_or(false),
                b"<" | b"<<<" => self.word(&redirect.target, text),
                _ => stdin,
            };
        }
        stdin
    }

    // Where the redirections send what a command prints.
    fn sent(&mut self, printed: Printed, nodes: &[Node], text: &[u8]) -> Printed {
        let mut to: HashMap<usize, Goes> = HashMap::from([(1, Goes::Out), (2, Goes::Err)]);
        for redirect in redirects(nodes) {
            let op = &text[redirect.op.clone()];
            if !op.contains(&b'>') {
                continue;
            }
            let number = |digits: &[u8]| std::str::from_utf8(digits).ok()?.parse::<usize>().ok();
            let from = number(&text[redirect.fd.clone()]);
            let target = literal(&redirect.target);
            let copied = target.and_then(number).filter(|_| op == b">&");
            let goes = match target {
                _ if copied.is_some() => to
                    .get(&copied.unwrap_or_default())
                    .copied()
                    .unwrap_or(Goes::Nowhere),
                Some(b"-") if op == b">&" => Goes::Nowhere,
                Some(b"/dev/stdout") => to[&1],
                Some(b"/dev/stderr") => to[&2],
                Some(path) if path.starts_with(b"/dev/") => Goes::Nowhere,
                _ => Goes::File,
            };
            to.insert(from.unwrap_or(1), goes);
            if op.starts_with(b"&") || op == b">&" && copied.is_none() && from.is_none() {
                to.insert(2, goes);
            }
        }
        let mut left = Printed::default();
        for (carries, goes) in [(printed.out, to[&1]), (printed.err, to[&2])] {
            match goes {
                Goes::Out => left.out |= carries,
                Goes::Err => left.err |= carries,
                Goes::File => self.found |= carries && self.sink == Leak::ToFile,
                Goes::Nowhere => {}
            }
        }
        left
    }

    // Whether a word holds the value once the shell has read it.
    fn word(&mut self, word: &Word, text: &[u8]) -> bool {
        self.pieces(&word.pieces, text)
    }

    fn pieces(&mut self, pieces: &[Piece], text: &[u8]) -> bool {
        let mut carries = false;
        for piece in pieces {
            carries |= match &piece.part {
                Part::Param(Some(name), _) => self.is_secret(name),
                Part::Param(None, inner) => {
                    let raw = text[piece.span.clone()].strip_prefix(b"${");
                    let raw = raw.unwrap_or_default();
                    let (name, rest) = raw.split_at(name_len(raw));
                    let rest = rest.strip_prefix(b":").unwrap_or(rest);
                    self.pieces(inner, text) || !rest.starts_with(b"+") && self.is_secret(name)
                }
                Part::Code(script) => self.script(script, text, false).out,
                Part::Array(nodes) => {
                    let words = nodes.iter().filter_map(|n| match &n.kind {
                        Kind::Word(word) => Some(word),
                        _ => None,
                    });
                    words.fold(false, |any, word| self.word(word, text) || any)
                }
                Part::Text => text[piece.span.clone()].contains(&VALUE),
                _ => false,
            };
        }
        carries
    }

    fn is_secret(&self, name: &[u8]) -> bool {
        self.names.contains(name)
            || match self.sink {
                Leak::ToFile => names_secret(name),
                _ => names_secret(name) || has_secret_word(name),
            }
    }
}

fn is_client(word: &Word) -> bool {
    literal(word).is_some_and(|word| is_one_of(basename(word), "curl wget"))
}

// Whether the shell may make the name of tee of this word.
fn may_be_tee(word: &Word, text: &[u8]) -> bool {
    match &word.value {
        Fact::Known(values) => values.iter().any(|v| meets(basename(&v.bytes), b"tee")),
        _ => holds(&text[word.span.clone()], b"tee"),
    }
}

fn redirects(nodes: &[Node]) -> impl Iterator<Item = &Redirect> {
    nodes.iter().filter_map(|n| match &n.kind {
        Kind::Redirect(redirect) => Some(redirect),
        _ => None,
    })
}

/// Whether the name of a variable ends in a word for a secret, or in one with
/// only qualifiers after it: `GITHUB_TOKEN`, `api_key_old`, but not `TOKEN_FILE`.
pub fn names_secret(name: &[u8]) -> bool {
    const SECRETS: &str = "password passwd passphrase dbpass db_pass secret secretkey secret_key \
        token sessionkey session_key apikey api_key accesskey access_key privatekey private_key \
        signingkey signing_key encryptionkey encryption_key credential bearer webhook _pat _pwd";
    const QUALIFIERS: &str = "id ids value val hash b64 base64 hex enc encrypted encoded raw str \
        string pem cert json prod production dev development staging stage test local old new \
        current primary secondary backup main default";
    if name.is_empty() || !name.iter().all(|b| is_name_byte(*b)) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let mut head = &lower[..];
    loop {
        if SECRETS
            .split(' ')
            .any(|word| head.ends_with(word.as_bytes()))
        {
            return true;
        }
        let Some(at) = head.iter().rposition(|b| *b == b'_') else {
            return false;
        };
        let last = &head[at + 1..];
        let is_number = !last.is_empty() && last.iter().all(u8::is_ascii_digit);
        if !is_number && !is_one_of(last, QUALIFIERS) {
            return false;
        }
        head = &head[..at];
    }
}

fn has_secret_word(name: &[u8]) -> bool {
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "APIKEY",
        "API_KEY",
        "ACCESSKEY",
        "ACCESS_KEY",
    ]
    .iter()
    .any(|word| holds(name, word.as_bytes()))
}
