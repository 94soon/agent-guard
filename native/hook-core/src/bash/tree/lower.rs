//! The tree written as the records the checks read today, and compared with the
//! golden tables of those records: what the tree holds is enough for them.

use super::*;
use crate::bash::text::basename;
use crate::golden::cases;

// Stands for a newline inside a record.
const NL: u8 = 0x1c;

/// `shell_command_words`: the raw words, one a line.
#[derive(Default)]
struct Words {
    out: Vec<u8>,
    word: Vec<u8>,
    // A body was not read to its end.
    unread: bool,
}

impl Words {
    fn end(&mut self) {
        if !self.word.is_empty() {
            self.out.append(&mut self.word);
            self.out.push(b'\n');
        }
    }

    fn raw(&mut self, raw: &[u8]) {
        let marked = raw.iter().map(|b| if *b == b'\n' { NL } else { *b });
        self.word.extend(marked);
    }

    fn operator(&mut self, raw: &[u8]) {
        self.end();
        self.raw(raw);
        self.end();
    }

    fn blanks(&mut self, raw: &[u8]) {
        for part in raw.split_inclusive(|b| blank(*b)) {
            let word = part.strip_suffix(b" ").or(part.strip_suffix(b"\t"));
            self.raw(word.unwrap_or(part));
            if word.is_some() {
                self.end();
            }
        }
    }

    fn nodes(&mut self, nodes: &[Node], text: &[u8]) {
        for node in nodes {
            let raw = &text[node.span.clone()];
            match &node.kind {
                Kind::Blank | Kind::Comment => self.blanks(raw),
                Kind::Operator => match raw {
                    b"(" | b")" | b"<" | b">" => self.raw(raw),
                    b"&&" | b"||" => self.operator(raw),
                    _ => raw.iter().for_each(|b| self.operator(&[*b])),
                },
                Kind::Redirect(r) => {
                    let op = &text[r.fd.start..r.op.end];
                    match op.strip_suffix(b"|") {
                        Some(op) => {
                            self.raw(op);
                            self.operator(b"|");
                        }
                        None => self.raw(op),
                    }
                    self.blanks(&text[r.op.end..r.target.span.start]);
                    self.raw(&text[r.target.span.clone()]);
                }
                // That reader takes a body for more commands.
                Kind::Body(_) => {
                    let words = loose_words(raw);
                    self.unread |= ends_unread(&words);
                    self.nodes(&words, raw);
                }
                Kind::Command(Command { nodes, .. }) | Kind::Compound(_, nodes) => {
                    self.nodes(nodes, text);
                }
                Kind::Keyword | Kind::Word(_) => self.raw(raw),
                Kind::Unread(_) => return,
            }
        }
    }
}

// Words and operators in any order, as text that is no command has them.
fn loose_words(text: &[u8]) -> Vec<Node> {
    let mut nodes = Vec::new();
    let mut reader = reader(text, 0);
    while reader.at < text.len() {
        let start = reader.at;
        let read = match text[start] {
            b if blank(b) || b == b'\n' || b == b'#' => reader.space(&mut nodes, true),
            b if ends_word(Some(b)) => {
                let double = b"&|".contains(&b) && reader.peek(1) == Some(b);
                reader.push(&mut nodes, 1 + usize::from(double), Kind::Operator)
            }
            _ => reader.word_node(&mut nodes),
        };
        if let Err(why) = read {
            nodes.push(node(start..text.len(), Kind::Unread(why)));
            break;
        }
    }
    nodes
}

/// `git_command_records`, with `gate` for its mode "gate".
#[derive(Default)]
struct Records {
    gate: bool,
    out: Vec<u8>,
    word: Vec<u8>,
    started: bool,
    dynamic: bool,
    splits: bool,
    quoted: bool,
    slashed: bool,
    name_quoted: bool,
    equaled: bool,
    globbed: bool,
    at_word: bool,
    cd_args: bool,
    head: Vec<u8>,
    sub: Vec<u8>,
    last: Vec<u8>,
    code: Vec<u8>,
    // The code in a body the shell expands comes behind that body.
    body_code: Option<Vec<u8>>,
    // How each here-document is read: b'(' as code, b'[' as text.
    bodies: Vec<(u8, bool)>,
    line_bodies: usize,
    after_redirect: bool,
}

impl Records {
    fn record(&mut self, kind: u8, value: &[u8]) {
        self.out.push(kind);
        self.out.extend_from_slice(value);
        self.out.push(b'\n');
    }

    fn shared(&mut self) {
        for body in &mut self.bodies[self.line_bodies..] {
            body.0 = b'(';
        }
    }

    fn end(&mut self) {
        if !self.started {
            return;
        }
        let word = std::mem::take(&mut self.word);
        let name = name_len(&word);
        let assigns = name > 0 && word.get(name) == Some(&b'=');
        let operator = matches!(&word[..], b";" | b"&&" | b"||" | b"|");
        let home = self.gate && self.cd_args && self.quoted && word.starts_with(b"~");
        let kind = if self.gate && !self.at_word && self.name_quoted && assigns {
            if self.splits || self.globbed {
                b'6'
            } else {
                b'5'
            }
        } else if self.splits {
            b'1'
        } else if self.dynamic || operator || home {
            b'4'
        } else {
            b'0'
        };
        self.record(kind, &word);
        let code = std::mem::take(&mut self.code);
        if !code.is_empty() {
            match &mut self.body_code {
                Some(later) => later.extend([b"7", &code[..], b"\n"].concat()),
                None => self.record(b'7', &code),
            }
        }
        let is_assignment = assigns && !self.name_quoted;
        if !self.at_word && !is_assignment {
            let plain = !(self.dynamic || self.splits || self.quoted);
            self.head = if plain { word.clone() } else { Vec::new() };
        }
        if !self.at_word {
            self.cd_args |= word == b"cd" || word == b"pushd";
        } else {
            let program = basename(&self.head);
            if program == b"git" && word == b"commit" || program == b"gh" && word == b"alias" {
                self.sub.clone_from(&word);
            }
        }
        *self = Records {
            gate: self.gate,
            out: std::mem::take(&mut self.out),
            at_word: self.at_word || !is_assignment,
            cd_args: self.cd_args,
            head: std::mem::take(&mut self.head),
            sub: std::mem::take(&mut self.sub),
            last: word,
            body_code: self.body_code.take(),
            bodies: std::mem::take(&mut self.bodies),
            line_bodies: self.line_bodies,
            ..Records::default()
        };
    }

    fn boundary(&mut self, kind: u8, operator: &[u8]) {
        self.record(kind, operator);
        self.cd_args = false;
        self.at_word = false;
        self.head.clear();
        self.sub.clear();
    }

    fn quotes(&mut self) {
        self.started = true;
        self.quoted |= !self.slashed;
        self.name_quoted |= !self.equaled;
    }

    // Text outside quotes, where that reader takes each operator for one.
    fn plain(&mut self, span: Span, text: &[u8]) {
        let mut at = span.start;
        while at < span.end {
            let c = text[at];
            let next = text.get(at + 1).copied().unwrap_or(b'\n');
            let after_redirect = std::mem::take(&mut self.after_redirect);
            at += 1;
            match c {
                b' ' | b'\t' => self.end(),
                // Only in a body, or the last byte of the text.
                b'\\' if at == text.len() => {}
                b'\\' if next == b'\n' => {
                    self.dynamic = true;
                    self.splits = true;
                    self.started = true;
                }
                b'\\' => {
                    self.quotes();
                    self.word.push(next);
                    at += 1;
                }
                b'\n' => {
                    self.end();
                    self.boundary(b'0', b";");
                }
                b'|' if self.gate && after_redirect && next != b'|' && text[at - 2] == b'>' => {
                    self.shared();
                    self.word.push(c);
                    self.started = true;
                }
                b';' | b'|' => {
                    self.end();
                    let double = c == b'|' && next == b'|';
                    if c == b'|' && !double {
                        self.shared();
                    }
                    self.boundary(b'0', if double { b"||" } else { &text[at - 1..at] });
                    at += usize::from(double);
                }
                b'&' if next == b'&' => {
                    self.end();
                    self.boundary(b'0', b"&&");
                    at += 1;
                }
                b'&' | b'(' | b')' | b'{' | b'}' => {
                    self.end();
                    let joins = c == b'&' && after_redirect;
                    if !joins && !b"{}".contains(&c) {
                        self.shared();
                    }
                    if c == b'&' && !joins && matches!(self.last.last(), Some(b'<' | b'>')) {
                        self.record(b'3', b"&");
                    }
                    self.boundary(b'3', &[c]);
                }
                _ => {
                    if c == b'`' || c == b'$' && !b" \t;|&)\n".contains(&next) {
                        self.dynamic = true;
                        self.splits = true;
                    }
                    self.slashed |= c == b'/';
                    self.equaled |= c == b'=';
                    self.globbed |= b"*?[".contains(&c);
                    self.after_redirect = b"<>".contains(&c);
                    self.word.push(c);
                    self.started = true;
                }
            }
        }
    }

    fn quoted_newline(&mut self, quote: Quote) {
        self.shared();
        let marks = self.gate && quote == Quote::Double;
        self.word.push(if marks { NL } else { b' ' });
        self.dynamic = true;
    }

    fn double(&mut self, span: Span, text: &[u8]) {
        let mut at = span.start;
        while at < span.end {
            let (c, next) = (text[at], text.get(at + 1).copied().unwrap_or(0));
            at += 1;
            self.started = true;
            match c {
                b'\n' => self.quoted_newline(Quote::Double),
                b'\\' if b"\"\\$`".contains(&next) => {
                    self.word.push(next);
                    at += 1;
                }
                _ => {
                    if c == b'`' || c == b'$' && !b"\" \t".contains(&next) {
                        self.dynamic = true;
                    }
                    if c == b'$' && !b"\" \t".contains(&next) && !one_word(&text[at..]) {
                        self.splits = true;
                    }
                    self.word.push(c);
                }
            }
        }
    }

    // `$(...)` in gate mode: whole in the word, and once more as code.
    fn hoisted(&mut self, piece: &Piece, quote: Quote, text: &[u8]) {
        let raw = &text[piece.span.clone()];
        let marked: Vec<u8> = raw
            .iter()
            .map(|b| if *b == b'\n' { NL } else { *b })
            .collect();
        let open = if raw[0] == b'`' { 1 } else { 2 };
        let body = &marked[open..marked.len() - 1];
        self.code.extend_from_slice(b"( ");
        match &piece.part {
            Part::Arithmetic(_) if !body.contains(&b'\\') && !body.contains(&b'`') => {
                self.code.extend_from_slice(b"( :");
                self.code.extend_from_slice(&body[1..]);
            }
            _ => self.code.extend_from_slice(body),
        }
        self.code.extend([NL, b')', NL]);
        self.word.extend(&marked);
        self.dynamic = true;
        self.splits |= quote == Quote::None;
        self.started = true;
        if raw.contains(&b'\n') {
            self.shared();
        }
    }

    fn pieces(&mut self, pieces: &[Piece], text: &[u8]) {
        for piece in pieces {
            let raw = &text[piece.span.clone()];
            if self.gate && substitutes(piece, text) {
                self.hoisted(piece, piece.quote, text);
                continue;
            }
            match (piece.quote, &piece.part) {
                (Quote::Double, Part::Mark) if raw == b"\\\n" => {
                    self.double(piece.span.clone(), text);
                }
                (_, Part::Mark) if raw == b"\\\n" => {}
                (Quote::Double, Part::Mark) if raw == b"\\" => {}
                (quote @ (Quote::None | Quote::Double), Part::Param(_, inner))
                    if !inner.is_empty() =>
                {
                    let ends = [
                        piece.span.start..piece.span.start + 2,
                        piece.span.end - 1..piece.span.end,
                    ];
                    for (i, end) in ends.into_iter().enumerate() {
                        match quote {
                            Quote::Double => self.double(end, text),
                            _ => self.plain(end, text),
                        }
                        if i == 0 {
                            self.pieces(inner, text);
                        }
                    }
                }
                (Quote::Ansi, Part::Mark) if raw == b"$'" => {
                    self.plain(piece.span.start..piece.span.start + 1, text);
                    self.quotes();
                }
                (_, Part::Mark) => self.quotes(),
                (Quote::Double, _) => {
                    // The backslash before it is a piece of its own.
                    if raw.len() == 1 && text[piece.span.start - 1] == b'\\' {
                        self.word.push(raw[0]);
                    } else {
                        self.double(piece.span.clone(), text);
                    }
                }
                (Quote::Backslash, _) => self.word.extend_from_slice(raw),
                (Quote::Single | Quote::Ansi, _) => {
                    for b in raw {
                        match b {
                            b'\n' => self.quoted_newline(piece.quote),
                            b => self.word.push(*b),
                        }
                    }
                }
                (Quote::None, Part::Code(script)) => {
                    let open = if raw[0] == b'`' { 1 } else { 2 };
                    self.plain(piece.span.start..piece.span.start + open, text);
                    if open == 1 {
                        let inside = script.text.as_deref().unwrap_or_default();
                        self.nodes(&script.nodes, inside);
                        self.plain(piece.span.end - 1..piece.span.end, text);
                    } else {
                        self.nodes(&script.nodes, text);
                    }
                }
                (Quote::None, Part::Array(nodes)) => self.nodes(nodes, text),
                (Quote::None, _) => self.plain(piece.span.clone(), text),
            }
        }
    }

    fn nodes(&mut self, nodes: &[Node], text: &[u8]) {
        for node in nodes {
            match &node.kind {
                Kind::Comment => {}
                Kind::Blank => {
                    for part in text[node.span.clone()].split(|b| *b == b'\\') {
                        if part.iter().any(|b| blank(*b)) {
                            self.end();
                        }
                    }
                }
                Kind::Operator | Kind::Keyword => {
                    self.plain(node.span.clone(), text);
                    if &text[node.span.clone()] == b"\n" {
                        self.line_bodies = self.bodies.len();
                    }
                }
                Kind::Word(word) => self.pieces(&word.pieces, text),
                Kind::Redirect(r) => {
                    if self.gate && !r.fd.is_empty() {
                        self.word.extend_from_slice(&text[r.fd.clone()]);
                        self.started = true;
                    } else {
                        self.plain(r.fd.clone(), text);
                    }
                    let op = &text[r.op.clone()];
                    if op.starts_with(b"<<") {
                        self.word.extend_from_slice(op);
                        self.started = true;
                    } else {
                        self.plain(r.op.clone(), text);
                    }
                    if r.body.is_some() {
                        let program = basename(&self.head);
                        let reads = [&b"cat"[..], b"tee", b"python", b"python3", b"gh"]
                            .contains(&program)
                            && self.sub != b"alias"
                            || self.sub == b"commit";
                        let quoted = r.target.pieces.iter().any(|p| p.quote != Quote::None);
                        let open = if self.gate && reads { b'[' } else { b'(' };
                        self.bodies.push((open, !quoted));
                    }
                    if r.op.end < r.target.span.start {
                        self.end();
                    }
                    self.pieces(&r.target.pieces, text);
                }
                Kind::Body(body) => self.body(body, text),
                Kind::Command(Command { nodes, .. }) | Kind::Compound(_, nodes) => {
                    self.nodes(nodes, text);
                }
                Kind::Unread(_) => return,
            }
        }
    }

    fn body(&mut self, body: &Body, text: &[u8]) {
        let (open, expands) = self.bodies[body.id];
        if !body.text.span.is_empty() {
            self.record(b'3', &[open]);
            if open == b'[' && expands {
                self.body_code = Some(Vec::new());
            }
            // That reader takes a quoted body for one the shell expands.
            let mut reader = reader(text, 0);
            (reader.at, reader.end) = (body.text.span.start, body.text.span.end);
            let mut at = reader.at;
            for piece in reader.pieces(Until::Body).unwrap_or_default() {
                if self.gate && substitutes(&piece, text) {
                    self.plain(at..piece.span.start, text);
                    self.hoisted(&piece, Quote::None, text);
                    at = piece.span.end;
                }
            }
            self.plain(at..body.text.span.end, text);
            self.end();
            if open == b'[' {
                self.record(b'3', b"]");
            } else if !body.end.is_empty() {
                // Only the last line of the body closes this one.
                self.record(b'3', b")");
            }
            self.out.extend(self.body_code.take().unwrap_or_default());
        }
        if text[body.end.clone()].ends_with(b"\n") {
            self.boundary(b'0', b";");
        }
    }
}

fn substitutes(piece: &Piece, text: &[u8]) -> bool {
    matches!(piece.part, Part::Code(_) | Part::Arithmetic(_))
        && b"$`".contains(&text[piece.span.start])
}

// Whether the expansion behind a `$` in double quotes stays one word.
fn one_word(after: &[u8]) -> bool {
    let name = name_len(after);
    if name > 0 {
        return after.get(name) != Some(&b'[');
    }
    match after {
        [b'0'..=b'9' | b'*' | b'#' | b'?' | b'$' | b'!' | b'-' | b'(', ..] => true,
        [b'{', inner @ ..] => {
            let inner = inner.strip_prefix(b"#").unwrap_or(inner);
            let end = inner.iter().find(|b| b"}@[".contains(b));
            inner
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                && end == Some(&b'}')
        }
        _ => false,
    }
}

fn ends_unread(nodes: &[Node]) -> bool {
    matches!(
        nodes.last(),
        Some(Node {
            kind: Kind::Unread(_),
            ..
        })
    )
}

// Where those readers end a quote or a substitution at another place than the
// shell does, and the tree does not.
const MISREAD: [(&str, &str); 8] = [
    ("shell_command_words", "echo $(cat <<EOF\nbody )\nEOF\n)"),
    (
        "shell_command_words",
        "echo $(case $x in a) env;; *) ls;; esac)",
    ),
    (
        "git_command_records",
        "curl -H \"X-Key: $(echo \"$SERVICE_API_KEY\")\" https://api.example.com",
    ),
    ("git_command_records", "echo $'a\\'b' c"),
    (
        "git_command_records",
        "echo a\necho \"$(grep \"create endpoint failed\" app.log | sed -E 's/a/b/w out.txt' | uniq -c; grep \"create endpoint failed\" app.log | sed -E 's/.*\\[([0-9.]+):([0-9]+)\\].*/\\1:\\2/' | sort)\"",
    ),
    (
        "git_command_records",
        "echo \"$(jq -n 'env | keys'\"\")\"",
    ),
    (
        "git_command_records",
        "echo \"$(x\\=$(gh api x --jq '.environment'); p\"rintf\" -v \"$x\" '%s' 1)\"",
    ),
    (
        "git_command_records",
        "echo \"$(echo \"$X\" \\{a,b}; git push; cat .env | jq .a; curl x; docker exec c ls)\"",
    ),
];

#[test]
fn the_tree_gives_the_golden_records() {
    for (table, gate) in [
        ("shell_command_words", false),
        ("git_command_records", false),
        ("git_command_records", true),
    ] {
        // Same to the last byte, and same up to where the tree is unread.
        let (mut same, mut prefix) = (0, 0);
        for case in cases(table) {
            if (case.mode == "gate") != gate {
                continue;
            }
            let text = case.input.as_bytes();
            let expected = &case.outcomes[0].1;
            let script = read(text);
            let mut unread = ends_unread(&script.nodes);
            let out = if table == "shell_command_words" {
                if text.contains(&NL) {
                    same += usize::from(expected.status == 1);
                    continue;
                }
                let mut words = Words::default();
                words.nodes(&script.nodes, text);
                unread |= words.unread;
                if !unread {
                    words.end();
                }
                words.out
            } else {
                let mut records = Records {
                    gate,
                    ..Records::default()
                };
                records.nodes(&script.nodes, text);
                if !unread {
                    records.end();
                }
                records.out
            };
            if out == expected.stdout {
                same += 1;
            } else if unread && expected.stdout.starts_with(&out) {
                prefix += 1;
            } else {
                assert!(
                    MISREAD.contains(&(table, &case.input)),
                    "{table} gate={gate} {:?}\n   table {:?}\n   tree  {:?}",
                    case.input,
                    String::from_utf8_lossy(&expected.stdout),
                    String::from_utf8_lossy(&out)
                );
            }
        }
        println!("{table} gate={gate}: {same} the same, {prefix} up to an unread end");
        assert!(
            prefix * 50 < same,
            "{prefix} of {same} are not read to the end"
        );
    }
}
