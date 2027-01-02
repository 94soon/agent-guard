//! Text that a shell expands once more after it has read the command: the index
//! of an array, a prompt, and what `${x@P}`, `${(e)x}`, `print -P` and
//! `compgen -W` get. Quotes do not keep the commands in it from running. Also
//! the command as zsh alone reads it.

use cmdfacts::text::{commands_at, find, holds, is_name_byte, is_one_of, name_len};
use cmdfacts::{Command, Fact, Item, Kind, Node, Part, Span, assigns, quote, visit, words_of};

use crate::reading::Reading;
use crate::rules::secret_command::{is_text, outline};

/// Builtins that take the name of a variable, or a number.
const TAKE_INDEXES: &str = "[ test let declare typeset local export readonly integer float printf \
                            read unset mapfile readarray wait getopts";

const PROMPTS: &str = "PS0 PS1 PS2 PS3 PS4 PROMPT PROMPT2 PROMPT3 PROMPT4 \
                       RPS1 RPS2 RPROMPT RPROMPT2 SPROMPT";

/// Arrays of zsh: what one holds is run by the name in the index.
const CODE_BY_NAME: &str = "functions aliases galiases saliases";

/// Each such text with commands in it, to be judged as a script.
pub fn scripts(reading: &Reading<'_>) -> Vec<Vec<u8>> {
    let arrays: [&[u8]; 3] = [b"mapfile[", b"functions[", b"aliases["];
    if !holds_commands(reading.text) && !arrays.iter().any(|name| holds(reading.text, name)) {
        return Vec::new();
    }
    let mut texts = Texts::default();
    visit(
        &reading.script,
        reading.text,
        &mut |item, text| match item {
            Item::Nodes(nodes) => texts.nodes(nodes, text),
            Item::Piece(piece) if matches!(piece.part, Part::Param(..)) => {
                texts.variable(&piece.span, text);
            }
            Item::Piece(_) => {}
        },
    );
    if texts.expands {
        texts.sure.append(&mut texts.values);
    }
    texts.sure.sort_unstable();
    texts.sure.dedup();
    // To judge a script takes long however short it is, so those that end where
    // their text ends are judged as the lines of one.
    let ends = |text: &Vec<u8>| {
        let nodes = reading.world.read(text).nodes;
        !holds(text, b"<<")
            && !matches!(text.trim_ascii_end().last(), Some(b'\\' | b'|' | b'&'))
            && !matches!(nodes.last(), Some(node) if matches!(node.kind, Kind::Unread(_)))
    };
    let (lines, mut scripts): (Vec<_>, Vec<_>) = texts.sure.into_iter().partition(ends);
    if !lines.is_empty() {
        scripts.push(lines.join(&b'\n'));
    }
    texts
        .files
        .sort_unstable_by_key(|(text, span, _)| (text.as_ptr(), span.start));
    let files = texts.files.chunk_by(|a, b| std::ptr::eq(a.0, b.0));
    scripts.extend(files.map(with_files));
    scripts
}

/// The command as zsh reads `>! a` and `>&! a`, which are `>` and `>&` that write
/// over a file. Other shells write one whose name starts with the mark.
pub fn without_marks(text: &[u8]) -> Option<Vec<u8>> {
    let is_mark =
        |at: usize| text[at] == b'!' && matches!(text[..at], [.., b'>'] | [.., b'>', b'&']);
    let out: Vec<u8> = (0..text.len())
        .filter(|at| !is_mark(*at))
        .map(|at| text[at])
        .collect();
    (out.len() < text.len()).then_some(out)
}

#[derive(Default)]
struct Texts<'a> {
    sure: Vec<Vec<u8>>,
    // What runs only where the command expands a value again.
    values: Vec<Vec<u8>>,
    expands: bool,
    // The variables in a text that give the content of a file, and where the
    // name of the file starts.
    files: Vec<(&'a [u8], Span, usize)>,
}

impl<'a> Texts<'a> {
    fn nodes(&mut self, nodes: &[Node], text: &[u8]) {
        let first = nodes.first().map(|node| &text[node.span.clone()]);
        for node in nodes {
            match &node.kind {
                Kind::Command(command) => self.command(command, text),
                Kind::Word(word) if first == Some(b"[[") => {
                    let said = outline(word, text);
                    self.sure.extend(has_index(&said).then_some(said));
                }
                _ => {}
            }
        }
    }

    fn command(&mut self, command: &Command, text: &[u8]) {
        let name: &[u8] = match &command.name {
            Fact::Known(name) => name,
            _ => b"",
        };
        for word in words_of(command) {
            let said = outline(word, text);
            self.expands |= match name {
                b"print" => said.starts_with(b"-") && said.contains(&b'P'),
                b"compgen" => said.starts_with(b"-W"),
                _ => false,
            };
            if assigns(word, text) {
                self.sure.extend(code_by_name(&said).map(<[u8]>::to_vec));
            }
            if !holds_commands(&said) {
                continue;
            }
            let takes_index = is_one_of(name, TAKE_INDEXES) || assigns(word, text);
            let is_sure =
                takes_index && has_index(&said) || !is_text(word.role) && is_prompt(&said);
            let texts = if is_sure {
                &mut self.sure
            } else {
                &mut self.values
            };
            texts.push(said);
        }
    }

    // One `$x` or `${x...}`.
    fn variable(&mut self, span: &Span, text: &'a [u8]) {
        let raw = &text[span.clone()];
        // Commands that the reader of the whole text has not understood.
        let inner = raw.strip_prefix(b"${").unwrap_or_default();
        if let Some(at) = commands_at(inner) {
            self.sure.push(inner[at..inner.len() - 1].to_vec());
        }
        if raw.ends_with(b"@P}") || has_flag(raw) {
            self.expands = true;
            let said = quote::dequote(raw);
            self.values.extend(holds_commands(&said).then_some(said));
        }
        // A module of zsh gives the content of the file with the name in the index.
        let at = find(raw, b"mapfile").filter(|at| *at > 0 && !is_name_byte(raw[at - 1]));
        let at = at.map(|at| span.start + at);
        if let Some(at) = at.filter(|at| text[*at..].starts_with(b"mapfile[")) {
            self.files
                .push((text, span.clone(), at + b"mapfile[".len()));
        }
    }
}

// The text of these with `$(cat a)` for `${mapfile[a]}`.
fn with_files(found: &[(&[u8], Span, usize)]) -> Vec<u8> {
    let text = found[0].0;
    let mut out = Vec::new();
    let mut done = 0;
    for (_, span, index) in found {
        // One that stands in another is a part of it.
        if span.start < done {
            continue;
        }
        let Some(len) = text[*index..].iter().position(|b| *b == b']') else {
            break;
        };
        let end = index + len;
        out.extend(&text[done..span.start]);
        out.extend(b"$(cat ");
        out.extend(&text[*index..end]);
        out.extend(b")");
        done = span.end.max(end + 1);
    }
    out.extend(&text[done..]);
    out
}

fn holds_commands(text: &[u8]) -> bool {
    let opens = |at: usize| match &text[at..] {
        [b'`', ..] | [b'$', b'(', ..] => true,
        [b'$', b'{', inner @ ..] => commands_at(inner).is_some(),
        _ => false,
    };
    (0..text.len()).any(opens)
}

// `functions[f]='date'`
fn code_by_name(said: &[u8]) -> Option<&[u8]> {
    let (name, rest) = said.split_at(name_len(said));
    let is_named = rest.starts_with(b"[") && is_one_of(name, CODE_BY_NAME);
    let code = find(rest, b"]=").filter(|_| is_named)?;
    Some(&rest[code + 2..])
}

// `a[$(date)]`
fn has_index(said: &[u8]) -> bool {
    let first = (1..said.len()).find(|at| said[*at] == b'[' && is_name_byte(said[at - 1]));
    first.is_some_and(|at| holds_commands(&said[at + 1..]))
}

// `PS4=$(date)`
fn is_prompt(said: &[u8]) -> bool {
    let end = said.iter().position(|b| *b == b'=').unwrap_or(0);
    let name = said[..end].strip_suffix(b"+").unwrap_or(&said[..end]);
    is_one_of(name, PROMPTS)
}

// `${(e)x}`, `${(P)x}` and `${(%%)x}`
fn has_flag(raw: &[u8]) -> bool {
    raw.strip_prefix(b"${(").is_some_and(|flags| {
        let end = flags.iter().position(|b| *b == b')').unwrap_or(0);
        flags[..end].iter().any(|b| b"eP%".contains(b))
    })
}
