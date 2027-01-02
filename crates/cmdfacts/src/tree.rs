//! The syntax of a command. The nodes and pieces keep their place in the text and
//! together cover all of it. Where this reader cannot follow the text, or where
//! shells read it differently, the rest of the text is one `Unread` node.
//!
//! `facts` adds what the words mean.

use std::collections::HashSet;
use std::rc::Rc;

use crate::cwd::Cwd;
use crate::facts::Value;
use crate::roles::Role;
use crate::text::{commands_at, name_len};

pub type Span = std::ops::Range<usize>;

/// What is known of a value before the command runs.
#[derive(Clone, Debug, PartialEq)]
pub enum Fact<T> {
    Known(T),
    /// Only the running shell knows it.
    Runtime,
    /// This reader does not follow it.
    Unread,
}

/// Why the rest of a text is not read.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Why {
    /// A quote, bracket, here-document or compound command that does not end.
    Open,
    Syntax,
    /// Shells disagree on where it ends.
    Shells,
    Depth,
    Size,
}

/// Commands and what stands between them, over the text around them or, where
/// the shell first removes quoting, over `text`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Script {
    pub text: Option<Vec<u8>>,
    pub nodes: Vec<Node>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub span: Span,
    pub kind: Kind,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Blank,
    Comment,
    Operator,
    Keyword,
    Word(Word),
    Redirect(Redirect),
    Body(Body),
    Command(Command),
    Compound(Shape, Vec<Node>),
    Unread(Why),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Shape {
    Subshell,
    Group,
    If,
    Loop,
    Case,
    Function,
    Test,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Command {
    pub nodes: Vec<Node>,
    /// The program behind the wrappers, without its directory. Empty for
    /// assignments alone.
    pub name: Fact<Vec<u8>>,
    pub wrappers: Vec<Vec<u8>>,
    /// Nothing before this command can have changed what the name runs.
    pub trusted: bool,
    /// Only a file that the shell read before can have: `. venv/bin/activate`.
    pub sourced: bool,
    pub cwd: Rc<Cwd>,
}

impl Command {
    /// Whether the command runs behind `name`, as in `xargs cat`.
    pub fn has_wrapper(&self, name: &str) -> bool {
        self.wrappers.iter().any(|w| w == name.as_bytes())
    }
}

/// `fd`, `op` and `target` in this order, blanks between the last two. The
/// target of a here-document is its delimiter.
#[derive(Clone, Debug, PartialEq)]
pub struct Redirect {
    pub fd: Span,
    pub op: Span,
    pub target: Word,
    /// The `Body` this here-document reads.
    pub body: Option<usize>,
}

/// The lines of a here-document, then the line that ends it.
#[derive(Clone, Debug, PartialEq)]
pub struct Body {
    pub id: usize,
    pub quoted: bool,
    pub strip: bool,
    pub text: Word,
    pub end: Span,
    /// The commands, where a shell reads this body.
    pub script: Option<Script>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Word {
    pub span: Span,
    pub pieces: Vec<Piece>,
    pub value: Fact<Vec<Value>>,
    pub role: Role,
    /// Where in the value the role starts: past `--file=` or `-f`.
    pub from: usize,
    /// A name in it can stand for another file once the command runs.
    pub hidden: bool,
    /// The commands, where a shell runs this word.
    pub script: Option<Script>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Quote {
    None,
    Backslash,
    Single,
    Double,
    Ansi,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Piece {
    pub span: Span,
    pub quote: Quote,
    pub part: Part,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Part {
    /// Quoting the shell removes.
    Mark,
    Text,
    /// `$x` and `${x}` have a name. `${x...}` and `$1` have none, and what
    /// stands in the braces is read for the commands it holds.
    Param(Option<Vec<u8>>, Vec<Piece>),
    /// `$(...)`, backquotes, `<(...)` and `>(...)`.
    Code(Script),
    Arithmetic(Vec<Piece>),
    /// One live `*`, `?`, `[` or `]`.
    Glob,
    /// One live `{`, `,` or `}` of a brace expansion.
    Brace,
    Tilde,
    /// `(...)` after `name=`.
    Array(Vec<Node>),
    /// Shells disagree on what it gives.
    Unsure,
}

pub(crate) const MAX_DEPTH: usize = 40;
pub(crate) const MAX_NODES: usize = 100_000;

type Read<T> = Result<T, Why>;

/// The operators of a redirection, each before those it starts with.
/// `roles::redirect_opens` says which open a file.
const REDIRECTIONS: [&[u8]; 13] = [
    b"&>>", b"<<<", b"<<-", b"&>", b"<<", b">>", b">&", b"<&", b">|", b">!", b"<>", b">", b"<",
];

/// The tree of `text`. It always covers the whole text.
pub(crate) fn read(text: &[u8]) -> Script {
    read_at(text, 0)
}

fn reader(text: &[u8], depth: usize) -> Reader<'_> {
    Reader {
        text,
        at: 0,
        end: text.len(),
        depth,
        left: MAX_NODES,
        bodies: 0,
        pending: Vec::new(),
        in_braces: false,
        no_commands: HashSet::new(),
    }
}

pub(crate) fn read_at(text: &[u8], depth: usize) -> Script {
    let mut reader = reader(text, depth);
    let mut nodes = Vec::new();
    while reader.at < text.len() {
        let start = reader.at;
        if let Err(why) = reader.item(&mut nodes, Close::End) {
            nodes.retain(|node: &Node| node.span.end <= start);
            nodes.push(node(start..text.len(), Kind::Unread(why)));
            break;
        }
    }
    // A here-document still pending has no line: it is empty, and has no `Body`.
    Script { text: None, nodes }
}

fn node(span: Span, kind: Kind) -> Node {
    Node { span, kind }
}

fn blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

// What ends an unquoted word.
fn ends_word(b: Option<u8>) -> bool {
    b.is_none_or(|b| b" \t\n;&|()<>".contains(&b))
}

#[derive(Clone, Copy, PartialEq)]
enum Close {
    End,
    Paren,
    /// The `}` of `${ date; }`. In ksh and zsh no `;` has to stand before it.
    Brace,
    /// The items of a `case` branch.
    Branch,
    Word(&'static [u8]),
}

// What ends a run of pieces.
#[derive(Clone, Copy, PartialEq)]
enum Until {
    Word,
    /// The right side of `=~`: parentheses and bars belong to it.
    Regex,
    Double,
    Brace,
    /// `${` in double quotes.
    BraceInDouble,
    Arithmetic,
    Body,
}

struct Pending {
    id: usize,
    delimiter: Vec<u8>,
    quoted: bool,
    strip: bool,
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
    // The end of the text, or of the here-document body being read.
    end: usize,
    depth: usize,
    left: usize,
    bodies: usize,
    pending: Vec<Pending>,
    // Whether the commands that are read now end with the `}` of a `${ date }`.
    in_braces: bool,
    // Where a `${` stands that holds no commands, though it looks so.
    no_commands: HashSet<usize>,
}

impl<'a> Reader<'a> {
    fn peek(&self, by: usize) -> Option<u8> {
        self.text[..self.end].get(self.at + by).copied()
    }

    fn rest(&self) -> &'a [u8] {
        &self.text[self.at..self.end]
    }

    fn starts(&self, with: &[u8]) -> bool {
        self.rest().starts_with(with)
    }

    // The unquoted run of bytes at the reader, when it is all of its word.
    fn bare(&self) -> &'a [u8] {
        let rest = self.rest();
        let len = rest
            .iter()
            .position(|b| ends_word(Some(*b)))
            .unwrap_or(rest.len());
        &rest[..len]
    }

    fn take(&mut self, len: usize) -> Span {
        let start = self.at;
        self.at += len;
        start..self.at
    }

    fn push(&mut self, nodes: &mut Vec<Node>, len: usize, kind: Kind) -> Read<()> {
        self.left = self.left.checked_sub(1).ok_or(Why::Size)?;
        let span = self.take(len);
        nodes.push(node(span, kind));
        Ok(())
    }

    fn piece(&mut self, out: &mut Vec<Piece>, len: usize, quote: Quote, part: Part) -> Read<()> {
        self.left = self.left.checked_sub(1).ok_or(Why::Size)?;
        let span = self.take(len);
        out.push(Piece { span, quote, part });
        Ok(())
    }

    fn deeper<T>(&mut self, read: impl FnOnce(&mut Self) -> Read<T>) -> Read<T> {
        if self.depth == MAX_DEPTH {
            return Err(Why::Depth);
        }
        self.depth += 1;
        let result = read(self);
        self.depth -= 1;
        result
    }

    // Blanks and joined lines, and with `lines` newlines and comments too.
    fn space(&mut self, nodes: &mut Vec<Node>, lines: bool) -> Read<()> {
        loop {
            let rest = self.rest();
            let mut len = 0;
            while let Some(b) = rest.get(len) {
                if blank(*b) {
                    len += 1;
                } else if rest[len..].starts_with(b"\\\n") {
                    len += 2;
                } else {
                    break;
                }
            }
            if len > 0 {
                self.push(nodes, len, Kind::Blank)?;
            } else if lines && self.peek(0) == Some(b'\n') {
                self.newline(nodes)?;
            } else if lines && self.peek(0) == Some(b'#') {
                self.comment(nodes)?;
            } else {
                return Ok(());
            }
        }
    }

    fn comment(&mut self, nodes: &mut Vec<Node>) -> Read<()> {
        let rest = self.rest();
        let len = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
        self.push(nodes, len, Kind::Comment)
    }

    // A newline, then the here-documents that start behind it.
    fn newline(&mut self, nodes: &mut Vec<Node>) -> Read<()> {
        self.push(nodes, 1, Kind::Operator)?;
        for heredoc in std::mem::take(&mut self.pending) {
            let start = self.at;
            let mut line = start;
            // An unquoted here-document joins the lines a backslash ends, and
            // not every shell looks for the last line at the same point then.
            let mut joined: Vec<u8> = Vec::new();
            let (body, end) = loop {
                // Without its last line it goes on to the end of the text.
                if line >= self.end {
                    break (start..self.end, self.end..self.end);
                }
                let rest = &self.text[line..self.end];
                let len = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
                let tabs = if heredoc.strip {
                    rest.iter().take_while(|b| **b == b'\t').count()
                } else {
                    0
                };
                let is_last = rest[tabs.min(len)..len] == heredoc.delimiter;
                if !heredoc.quoted {
                    let apart = joined.is_empty();
                    joined.extend(rest[..len].iter().filter(|b| **b != b'\t'));
                    let goes_on = joined.last() == Some(&b'\\');
                    let end = heredoc.delimiter.iter().filter(|b| **b != b'\t');
                    if !apart && (is_last || !goes_on && end.eq(&joined)) {
                        return Err(Why::Shells);
                    }
                    if goes_on {
                        joined.pop();
                    } else {
                        joined.clear();
                    }
                }
                if is_last {
                    let newline = usize::from(rest.len() > len);
                    break (start..line, line..line + len + newline);
                }
                line += len + 1;
            };
            let mut text = word(body.clone(), Vec::new());
            if heredoc.quoted {
                if !body.is_empty() {
                    self.piece(&mut text.pieces, body.len(), Quote::Single, Part::Text)?;
                }
            } else {
                let outer = std::mem::replace(&mut self.end, body.end);
                text.pieces = self.pieces(Until::Body)?;
                self.end = outer;
            }
            self.at = end.end;
            let kind = Kind::Body(Body {
                id: heredoc.id,
                quoted: heredoc.quoted,
                strip: heredoc.strip,
                text,
                end: end.clone(),
                script: None,
            });
            nodes.push(node(start..end.end, kind));
        }
        Ok(())
    }

    fn list(&mut self, nodes: &mut Vec<Node>, close: Close) -> Read<()> {
        let outer = std::mem::replace(&mut self.in_braces, close == Close::Brace);
        let result = self.items(nodes, close);
        self.in_braces = outer;
        result
    }

    fn items(&mut self, nodes: &mut Vec<Node>, close: Close) -> Read<()> {
        let last = match close {
            Close::Paren => Some(b')'),
            Close::Brace => Some(b'}'),
            _ => None,
        };
        loop {
            match close {
                _ if last.is_some() && self.peek(0) == last => {
                    return if self.pending.is_empty() {
                        self.push(nodes, 1, Kind::Operator)
                    } else {
                        Err(Why::Open)
                    };
                }
                Close::Word(end) if self.bare() == end => {
                    return self.push(nodes, end.len(), Kind::Keyword);
                }
                Close::Branch if self.starts(b";;") || self.starts(b";&") => {
                    let len = if self.starts(b";;&") { 3 } else { 2 };
                    return self.push(nodes, len, Kind::Operator);
                }
                Close::Branch if self.bare() == b"esac" => return Ok(()),
                _ if self.at >= self.end => return Err(Why::Open),
                _ => self.item(nodes, close)?,
            }
        }
    }

    // One blank, comment, operator, keyword or command.
    fn item(&mut self, nodes: &mut Vec<Node>, close: Close) -> Read<()> {
        let c = self.peek(0).ok_or(Why::Open)?;
        if blank(c) || self.starts(b"\\\n") {
            return self.space(nodes, false);
        }
        let operator = match c {
            b'\n' => return self.newline(nodes),
            b'#' => return self.comment(nodes),
            b';' if matches!(self.peek(1), Some(b';' | b'&')) => return Err(Why::Syntax),
            b'&' if self.peek(1) == Some(b'>') => 0,
            b'&' | b'|' if self.peek(1) == Some(c) || self.starts(b"|&") => 2,
            b';' | b'&' | b'|' => 1,
            b')' => return Err(Why::Syntax),
            _ => 0,
        };
        if operator > 0 {
            return self.push(nodes, operator, Kind::Operator);
        }
        let start = self.at;
        let mut inner = Vec::new();
        let shape = match self.bare() {
            _ if self.starts(b"((") && self.is_arithmetic(1) => None,
            _ if c == b'(' => {
                self.push(&mut inner, 1, Kind::Operator)?;
                self.deeper(|r| r.list(&mut inner, Close::Paren))?;
                Some(Shape::Subshell)
            }
            b"{" => {
                self.push(&mut inner, 1, Kind::Keyword)?;
                self.deeper(|r| r.list(&mut inner, Close::Word(b"}")))?;
                Some(Shape::Group)
            }
            word @ (b"if" | b"while" | b"until") => {
                let (shape, end): (_, &[u8]) = if word == b"if" {
                    (Shape::If, b"fi")
                } else {
                    (Shape::Loop, b"done")
                };
                self.push(&mut inner, word.len(), Kind::Keyword)?;
                self.deeper(|r| r.list(&mut inner, Close::Word(end)))?;
                Some(shape)
            }
            b"for" | b"select" => {
                self.deeper(|r| r.for_loop(&mut inner))?;
                Some(Shape::Loop)
            }
            b"case" => {
                self.deeper(|r| r.case(&mut inner))?;
                Some(Shape::Case)
            }
            b"[[" => {
                self.test(&mut inner)?;
                Some(Shape::Test)
            }
            b"function" => {
                self.push(&mut inner, 8, Kind::Keyword)?;
                self.space(&mut inner, false)?;
                self.word_node(&mut inner)?;
                self.space(&mut inner, false)?;
                self.function(&mut inner)?;
                Some(Shape::Function)
            }
            word @ (b"then" | b"elif" | b"else") if close == Close::Word(b"fi") => {
                return self.push(nodes, word.len(), Kind::Keyword);
            }
            b"do" if close == Close::Word(b"done") => return self.push(nodes, 2, Kind::Keyword),
            b"!" | b"coproc" => return self.push(nodes, self.bare().len(), Kind::Keyword),
            // With an option it may be the program.
            b"time" if self.rest()[4..].iter().find(|b| !blank(**b)) != Some(&b'-') => {
                return self.push(nodes, 4, Kind::Keyword);
            }
            b"then" | b"elif" | b"else" | b"fi" | b"do" | b"done" | b"esac" | b"}" | b"in" => {
                return Err(Why::Syntax);
            }
            _ => None,
        };
        let Some(shape) = shape else {
            return self.command(nodes);
        };
        // The redirections of the whole compound command.
        if shape != Shape::Function {
            loop {
                let before = (self.at, inner.len());
                self.space(&mut inner, false)?;
                if !self.redirect(&mut inner)? {
                    self.at = before.0;
                    inner.truncate(before.1);
                    break;
                }
            }
        }
        nodes.push(node(start..self.at, Kind::Compound(shape, inner)));
        Ok(())
    }

    fn for_loop(&mut self, nodes: &mut Vec<Node>) -> Read<()> {
        self.push(nodes, self.bare().len(), Kind::Keyword)?;
        self.space(nodes, false)?;
        self.word_node(nodes)?;
        self.space(nodes, true)?;
        if self.bare() == b"in" {
            self.push(nodes, 2, Kind::Keyword)?;
            self.space(nodes, false)?;
            while !matches!(self.peek(0), Some(b';' | b'\n')) {
                if self.peek(0) == Some(b'#') {
                    self.comment(nodes)?;
                } else {
                    self.word_node(nodes)?;
                }
                self.space(nodes, false)?;
            }
        }
        self.list(nodes, Close::Word(b"done"))
    }

    fn case(&mut self, nodes: &mut Vec<Node>) -> Read<()> {
        self.push(nodes, 4, Kind::Keyword)?;
        self.space(nodes, false)?;
        self.word_node(nodes)?;
        self.space(nodes, true)?;
        if self.bare() != b"in" {
            return Err(Why::Syntax);
        }
        self.push(nodes, 2, Kind::Keyword)?;
        loop {
            self.space(nodes, true)?;
            if self.bare() == b"esac" {
                return self.push(nodes, 4, Kind::Keyword);
            }
            if self.peek(0) == Some(b'(') {
                self.push(nodes, 1, Kind::Operator)?;
            }
            loop {
                self.space(nodes, false)?;
                self.word_node(nodes)?;
                self.space(nodes, false)?;
                let ends = self.peek(0) == Some(b')');
                if !ends && self.peek(0) != Some(b'|') {
                    return Err(Why::Syntax);
                }
                self.push(nodes, 1, Kind::Operator)?;
                if ends {
                    break;
                }
            }
            self.list(nodes, Close::Branch)?;
        }
    }

    fn test(&mut self, nodes: &mut Vec<Node>) -> Read<()> {
        self.push(nodes, 2, Kind::Keyword)?;
        let mut regex = false;
        loop {
            self.space(nodes, true)?;
            if self.bare() == b"]]" {
                return self.push(nodes, 2, Kind::Keyword);
            }
            let operator = match self.peek(0) {
                Some(b'&' | b'|') if self.peek(1) == self.peek(0) => 2,
                Some(b'(' | b')' | b'<' | b'>') if !regex => 1,
                _ => 0,
            };
            if operator > 0 {
                self.push(nodes, operator, Kind::Operator)?;
                continue;
            }
            let until = if regex { Until::Regex } else { Until::Word };
            regex = self.bare() == b"=~";
            self.word_until(nodes, until)?;
        }
    }

    // From the parentheses of a function on: `()`, then its body.
    fn function(&mut self, nodes: &mut Vec<Node>) -> Read<()> {
        if self.peek(0) == Some(b'(') {
            self.push(nodes, 1, Kind::Operator)?;
            self.space(nodes, false)?;
            if self.peek(0) != Some(b')') {
                return Err(Why::Syntax);
            }
            self.push(nodes, 1, Kind::Operator)?;
        }
        self.space(nodes, true)?;
        self.deeper(|r| r.item(nodes, Close::End))
    }

    fn command(&mut self, nodes: &mut Vec<Node>) -> Read<()> {
        let start = self.at;
        let mut inner = Vec::new();
        let mut words = 0;
        loop {
            self.space(&mut inner, false)?;
            match self.peek(0) {
                None | Some(b'\n' | b';' | b'|' | b')') => break,
                Some(b'&') if self.peek(1) != Some(b'>') => break,
                Some(b'#') => break,
                Some(b'}') if self.in_braces => break,
                Some(b'(') if words == 1 && self.function_follows() => {
                    self.function(&mut inner)?;
                    let kind = Kind::Compound(Shape::Function, inner);
                    nodes.push(node(start..self.at, kind));
                    return Ok(());
                }
                _ => {}
            }
            if !self.redirect(&mut inner)? {
                self.word_node(&mut inner)?;
                words += 1;
            }
        }
        let command = Command {
            nodes: inner,
            name: Fact::Unread,
            wrappers: Vec::new(),
            trusted: false,
            sourced: false,
            cwd: Rc::default(),
        };
        nodes.push(node(start..self.at, Kind::Command(command)));
        Ok(())
    }

    fn function_follows(&self) -> bool {
        let rest = &self.rest()[1..];
        rest.iter().find(|b| !blank(**b)) == Some(&b')')
    }

    fn redirect(&mut self, nodes: &mut Vec<Node>) -> Read<bool> {
        let rest = self.rest();
        let fd = match rest.first() {
            Some(b'{') => {
                let name = name_len(&rest[1..]);
                if name == 0 || rest.get(name + 1) != Some(&b'}') {
                    return Ok(false);
                }
                name + 2
            }
            _ => rest.iter().take_while(|b| b.is_ascii_digit()).count(),
        };
        let rest = &rest[fd..];
        let Some(op) = REDIRECTIONS.iter().find(|op| rest.starts_with(op)) else {
            return Ok(false);
        };
        if op.len() == 1 && rest.get(1) == Some(&b'(') {
            return Ok(false);
        }
        // `>!` is csh and zsh; other shells write a file whose name starts so.
        if *op == b">!" {
            return Err(Why::Shells);
        }
        let start = self.at;
        let fd = self.take(fd);
        let op_span = self.take(op.len());
        let mut blanks = Vec::new();
        self.space(&mut blanks, false)?;
        let target = self.word(Until::Word)?;
        let mut body = None;
        if matches!(*op, b"<<" | b"<<-") {
            let quoted = target.pieces.iter().any(|p| p.quote != Quote::None);
            // What `$'...'` stands for depends on the shell.
            if target
                .pieces
                .iter()
                .any(|p| !matches!(p.part, Part::Mark | Part::Text) || p.quote == Quote::Ansi)
            {
                return Err(Why::Shells);
            }
            let text = target.pieces.iter().filter(|p| p.part == Part::Text);
            body = Some(self.bodies);
            self.pending.push(Pending {
                id: self.bodies,
                delimiter: text
                    .flat_map(|p| self.text[p.span.clone()].to_vec())
                    .collect(),
                quoted,
                strip: *op == b"<<-",
            });
            self.bodies += 1;
        }
        let kind = Kind::Redirect(Redirect {
            fd,
            op: op_span,
            target,
            body,
        });
        nodes.push(node(start..self.at, kind));
        Ok(true)
    }

    fn word_node(&mut self, nodes: &mut Vec<Node>) -> Read<()> {
        self.word_until(nodes, Until::Word)
    }

    fn word_until(&mut self, nodes: &mut Vec<Node>, until: Until) -> Read<()> {
        let word = self.word(until)?;
        nodes.push(node(word.span.clone(), Kind::Word(word)));
        Ok(())
    }

    fn word(&mut self, until: Until) -> Read<Word> {
        let start = self.at;
        let mut pieces = self.pieces(until)?;
        if self.at == start {
            return Err(Why::Syntax);
        }
        settle(self.text, &mut pieces);
        Ok(word(start..self.at, pieces))
    }

    fn pieces(&mut self, until: Until) -> Read<Vec<Piece>> {
        self.deeper(|r| {
            let mut out = Vec::new();
            r.run(until, &mut out)?;
            Ok(out)
        })
    }

    // The pieces up to what ends them, which stays unread.
    fn run(&mut self, until: Until, out: &mut Vec<Piece>) -> Read<()> {
        let quote = match until {
            Until::Double | Until::Body | Until::BraceInDouble => Quote::Double,
            _ => Quote::None,
        };
        let shell_word = matches!(until, Until::Word | Until::Regex);
        let braces = matches!(until, Until::Brace | Until::BraceInDouble);
        // Quotes mean something here, as they do not in a body.
        let quotes = shell_word || braces;
        let (mut parens, start) = (0usize, self.at);
        loop {
            let Some(c) = self.peek(0) else {
                return if shell_word || until == Until::Body {
                    Ok(())
                } else {
                    Err(Why::Open)
                };
            };
            let next = self.peek(1);
            match (until, c) {
                (Until::Double, b'"') => return Ok(()),
                (_, b'}') if braces => return Ok(()),
                (Until::Arithmetic, b'(') => parens += 1,
                (Until::Arithmetic, b')') if parens == 0 => return Ok(()),
                (Until::Arithmetic, b')') => parens -= 1,
                (Until::Regex, b'(') => parens += 1,
                (Until::Regex, b')') if parens > 0 => parens -= 1,
                (Until::Regex, _) if parens > 0 && blank(c) => {}
                (Until::Regex, b'|') => {}
                (Until::Word, b'(') => {
                    let before = &self.text[start..self.at];
                    let name = name_len(before);
                    if name > 0 && matches!(&before[name..], b"=" | b"+=") {
                        self.array(out)?;
                        continue;
                    }
                    if before.is_empty() && next == Some(b'(') && self.is_arithmetic(1) {
                        self.at += 2;
                        let inner = self.pieces(Until::Arithmetic)?;
                        self.at = start;
                        let len = inner.last().map_or(2, |p| p.span.end - start) + 2;
                        self.piece(out, len, quote, Part::Arithmetic(inner))?;
                        continue;
                    }
                    if out.last().is_some_and(|p| p.quote == Quote::None)
                        && before.last().is_some_and(|b| b"?*+@!".contains(b))
                    {
                        return Err(Why::Shells);
                    }
                    return Ok(());
                }
                (Until::Word | Until::Regex, b'<' | b'>') if next == Some(b'(') => {
                    self.substitution(2, quote, out)?;
                    continue;
                }
                (Until::Word | Until::Regex, _) if ends_word(Some(c)) => return Ok(()),
                _ => {}
            }
            match c {
                b'\\' if until != Until::Arithmetic => {
                    // In double quotes only these are escapes.
                    let escapes = match until {
                        Until::Double => next.is_some_and(|b| b"$`\"\\\n".contains(&b)),
                        Until::Body => next.is_some_and(|b| b"$`\\\n".contains(&b)),
                        _ => next.is_some(),
                    };
                    if !escapes {
                        self.piece(out, 1, quote, Part::Text)?;
                    } else if next == Some(b'\n') {
                        self.piece(out, 2, quote, Part::Mark)?;
                    } else {
                        let quote = if quotes { Quote::Backslash } else { quote };
                        self.piece(out, 1, quote, Part::Mark)?;
                        self.piece(out, 1, quote, Part::Text)?;
                    }
                }
                b'\'' if quotes => {
                    let rest = &self.rest()[1..];
                    let len = rest.iter().position(|b| *b == b'\'');
                    // Inside "${x:-...}" some shells keep the quotes as text.
                    // Then it matters what stands between them.
                    if until == Until::BraceInDouble
                        && len.is_none_or(|len| rest[..len].iter().any(|b| b"}\"$`\\".contains(b)))
                    {
                        return Err(Why::Shells);
                    }
                    self.piece(out, 1, Quote::Single, Part::Mark)?;
                    self.quoted(out, len.ok_or(Why::Open)?, Quote::Single)?;
                }
                b'"' if quotes => {
                    self.piece(out, 1, Quote::Double, Part::Mark)?;
                    let start = self.at;
                    out.append(&mut self.pieces(Until::Double)?);
                    self.whole_line(start)?;
                    self.piece(out, 1, Quote::Double, Part::Mark)?;
                }
                b'$' if next == Some(b'\'') && quotes => {
                    self.piece(out, 2, Quote::Ansi, Part::Mark)?;
                    let (rest, mut len) = (self.rest(), 0);
                    while *rest.get(len).ok_or(Why::Open)? != b'\'' {
                        len += if rest[len] == b'\\' { 2 } else { 1 };
                    }
                    self.quoted(out, len, Quote::Ansi)?;
                }
                b'$' if next == Some(b'"') && quotes => {
                    self.piece(out, 1, Quote::None, Part::Unsure)?;
                }
                b'$' | b'`' => self.expansion(quote, out)?,
                b'*' | b'?' | b'[' | b']' if shell_word => {
                    self.piece(out, 1, Quote::None, Part::Glob)?;
                }
                b'{' | b',' | b'}' if until == Until::Word => {
                    self.piece(out, 1, Quote::None, Part::Brace)?;
                }
                b'~' if shell_word && self.tilde_starts(start) => {
                    // `~+` and `~name` are directories only the shell knows.
                    let plain = ends_word(next) || next == Some(b'/');
                    let part = if plain { Part::Tilde } else { Part::Unsure };
                    self.piece(out, 1, Quote::None, part)?;
                }
                _ => {
                    let special: &[u8] = match until {
                        Until::Word | Until::Regex => b" \t\n;&|()<>\\'\"$`*?[]{},~",
                        Until::Double => b"\"\\$`",
                        Until::Body => b"\\$`",
                        Until::Brace | Until::BraceInDouble => b"}\\'\"$`",
                        Until::Arithmetic => b"()$`",
                    };
                    let rest = self.rest();
                    let more = rest[1..].iter().position(|b| special.contains(b));
                    let len = more.map_or(rest.len(), |more| more + 1);
                    self.piece(out, len, quote, Part::Text)?;
                }
            }
        }
    }

    // Quoted text without expansions, and the quote behind it.
    fn quoted(&mut self, out: &mut Vec<Piece>, len: usize, quote: Quote) -> Read<()> {
        let start = self.at;
        if len > 0 {
            self.piece(out, len, quote, Part::Text)?;
        }
        self.whole_line(start)?;
        self.piece(out, 1, quote, Part::Mark)
    }

    // Shells disagree on where a here-document starts when its line ends
    // inside a quote or a substitution.
    fn whole_line(&self, start: usize) -> Read<()> {
        if !self.pending.is_empty() && self.text[start..self.at].contains(&b'\n') {
            return Err(Why::Shells);
        }
        Ok(())
    }

    fn tilde_starts(&self, start: usize) -> bool {
        let before = &self.text[start..self.at];
        let name = name_len(before);
        let assigns = name > 0 && before.get(name) == Some(&b'=');
        before.is_empty() || assigns && matches!(before.last(), Some(b'=' | b':'))
    }

    fn array(&mut self, out: &mut Vec<Piece>) -> Read<()> {
        let start = self.at;
        let mut nodes = Vec::new();
        self.push(&mut nodes, 1, Kind::Operator)?;
        self.deeper(|r| {
            loop {
                r.space(&mut nodes, true)?;
                if r.peek(0) == Some(b')') {
                    return r.push(&mut nodes, 1, Kind::Operator);
                }
                r.word_node(&mut nodes)?;
            }
        })?;
        out.push(Piece {
            span: start..self.at,
            quote: Quote::None,
            part: Part::Array(nodes),
        });
        Ok(())
    }

    // What starts with `$` or a backquote.
    fn expansion(&mut self, quote: Quote, out: &mut Vec<Piece>) -> Read<()> {
        let start = self.at;
        if self.peek(0) == Some(b'`') {
            return self.backquoted(quote, out);
        }
        // `$`, a joined line and `'` are `$'`.
        if self.starts(b"$\\\n") {
            return Err(Why::Shells);
        }
        let part = match self.peek(1) {
            Some(b'(') if self.peek(2) == Some(b'(') && self.is_arithmetic(2) => {
                self.at += 3;
                let inner = self.pieces(Until::Arithmetic)?;
                self.at += 2;
                Part::Arithmetic(inner)
            }
            Some(b'(') => return self.substitution(2, quote, out),
            Some(b'{') => {
                let commands = commands_at(&self.rest()[2..]);
                if commands.is_some_and(|at| self.in_braces(at, quote, out)) {
                    return self.whole_line(start);
                }
                self.at += 2;
                let inner_start = self.at;
                let inner = self.pieces(if quote == Quote::Double {
                    Until::BraceInDouble
                } else {
                    Until::Brace
                })?;
                let name = &self.text[inner_start..self.at];
                self.at += 1;
                let plain = !name.is_empty() && name_len(name) == name.len();
                Part::Param(plain.then(|| name.to_vec()), inner)
            }
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => {
                let len = name_len(&self.rest()[1..]);
                self.at += 1 + len;
                // `$x[1]` and `$x:h` are more than the name in zsh.
                let name = self.text[start + 1..self.at].to_vec();
                let more = matches!(self.peek(0), Some(b'[' | b':'));
                Part::Param((!more).then_some(name), Vec::new())
            }
            Some(b) if b.is_ascii_digit() || b"@*#?-$!".contains(&b) => {
                self.at += 2;
                Part::Param(None, Vec::new())
            }
            // zsh reads flags here: `$=x` and `$~x`.
            Some(b'=' | b'~' | b'^') if quote == Quote::None => {
                return self.piece(out, 1, quote, Part::Unsure);
            }
            _ => return self.piece(out, 1, quote, Part::Text),
        };
        self.whole_line(start)?;
        let len = self.at - start;
        self.at = start;
        self.piece(out, len, quote, part)
    }

    // Whether the parentheses open at `by` are `((...))` and not a subshell in
    // a substitution, `((a); b)`.
    fn is_arithmetic(&self, by: usize) -> bool {
        let (mut depth, mut quote) = (0i32, 0);
        let rest = &self.rest()[by..];
        for (i, &c) in rest.iter().enumerate() {
            match c {
                _ if quote != 0 => {
                    if c == quote {
                        quote = 0;
                    }
                }
                b'\'' | b'"' | b'`' => quote = c,
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return rest.get(i + 1) == Some(&b')');
                    }
                }
                _ => {}
            }
        }
        false
    }

    // `$(`, `<(` or `>(`, the commands and `)`.
    fn substitution(&mut self, open: usize, quote: Quote, out: &mut Vec<Piece>) -> Read<()> {
        let start = self.at;
        self.at += open;
        let outer = std::mem::take(&mut self.pending);
        let mut nodes = Vec::new();
        self.deeper(|r| r.list(&mut nodes, Close::Paren))?;
        self.pending = outer;
        self.whole_line(start)?;
        let part = Part::Code(Script { text: None, nodes });
        out.push(Piece {
            span: start..self.at,
            quote,
            part,
        });
        Ok(())
    }

    // The same with braces, or false where that gives no commands.
    fn in_braces(&mut self, open: usize, quote: Quote, out: &mut Vec<Piece>) -> bool {
        let (start, end, left, bodies) = (self.at, self.end, self.left, self.bodies);
        // What stands around it can be read twice.
        if self.no_commands.contains(&start) {
            return false;
        }
        self.at += 2;
        let outer = std::mem::take(&mut self.pending);
        let mut nodes = Vec::new();
        let result = self.deeper(|r| {
            if open > 0 {
                r.push(&mut nodes, open, Kind::Blank)?;
            }
            r.list(&mut nodes, Close::Brace)
        });
        let is_read = result.is_ok();
        self.pending = outer;
        if is_read {
            let part = Part::Code(Script { text: None, nodes });
            out.push(Piece {
                span: start..self.at,
                quote,
                part,
            });
        } else {
            (self.at, self.end, self.left, self.bodies) = (start, end, left, bodies);
            self.no_commands.insert(start);
        }
        is_read
    }

    // The shell removes one level of backslashes before it reads the commands.
    fn backquoted(&mut self, quote: Quote, out: &mut Vec<Piece>) -> Read<()> {
        let start = self.at;
        self.at += 1;
        let mut text = Vec::new();
        loop {
            match self.peek(0).ok_or(Why::Open)? {
                b'`' => break,
                b'\\'
                    if self.peek(1).is_some_and(|b| {
                        b"$`\\".contains(&b) || b == b'"' && quote == Quote::Double
                    }) =>
                {
                    text.extend(self.peek(1));
                    self.at += 2;
                }
                b => {
                    text.push(b);
                    self.at += 1;
                }
            }
        }
        self.at += 1;
        self.whole_line(start)?;
        let script = self.deeper(|r| {
            let mut script = read_at(&text, r.depth);
            match script.nodes.last().map(|n| &n.kind) {
                Some(Kind::Unread(why)) => return Err(*why),
                _ => script.text = Some(text),
            }
            Ok(script)
        })?;
        let len = self.at - start;
        self.at = start;
        self.piece(out, len, quote, Part::Code(script))
    }
}

fn word(span: Span, pieces: Vec<Piece>) -> Word {
    Word {
        span,
        pieces,
        value: Fact::Unread,
        role: Role::Unknown,
        from: 0,
        hidden: false,
        script: None,
    }
}

// A bracket without its partner, and braces that hold neither a comma nor
// `..`, are text. In `[[:alpha:]]` and `[]a]` the first `]` is not the partner,
// so that every one after it counts too.
fn settle(text: &[u8], pieces: &mut [Piece]) {
    let mut bracket = None;
    let mut closed = false;
    let mut braces: Vec<(usize, bool, Vec<usize>)> = Vec::new();
    let mut plain = Vec::new();
    for (i, piece) in pieces.iter().enumerate() {
        let c = text[piece.span.start];
        match piece.part {
            Part::Glob if c == b'[' && bracket.is_none() => bracket = Some(i),
            Part::Glob if c == b']' => {
                closed |= bracket.take().is_some();
                if !closed {
                    plain.push(i);
                }
            }
            Part::Brace if c == b'{' => braces.push((i, false, vec![i])),
            Part::Brace if c == b',' => match braces.last_mut() {
                Some(open) => {
                    open.1 = true;
                    open.2.push(i);
                }
                None => plain.push(i),
            },
            Part::Brace => match braces.pop() {
                Some((_, true, _)) => {}
                Some((_, false, mut held)) => {
                    held.push(i);
                    plain.append(&mut held);
                }
                None => plain.push(i),
            },
            Part::Text if piece.quote == Quote::None => {
                if text[piece.span.clone()].windows(2).any(|w| w == b"..") {
                    if let Some(open) = braces.last_mut() {
                        open.1 = true;
                    }
                }
            }
            _ => {}
        }
    }
    plain.extend(bracket);
    plain.extend(braces.into_iter().flat_map(|open| open.2));
    for i in plain {
        pieces[i].part = Part::Text;
    }
}
