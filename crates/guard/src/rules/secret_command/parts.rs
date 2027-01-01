//! Cuts text that the reader of commands could not follow into what may be its
//! commands. Too many parts only cost time, and a part that is missing is a
//! command that nobody looked at.

use std::collections::HashSet;

use cmdfacts::quote::join_lines;
use cmdfacts::text::{commands_at, is_one_of};

use super::Sort;

const KEYWORDS: &str = "if then elif else while until do time coproc noglob nocorrect repeat !";

/// Every part of `raw` that a shell may run as a command, each one once.
pub fn of(raw: &[u8], sort: Sort) -> HashSet<Vec<u8>> {
    let text = join_lines(raw);
    let mut cutter = Cutter::new(true, sort);
    if !cutter.cut(&text) {
        // It is not sure what the quotes hold, so they hold nothing back.
        let mut plain = Cutter::new(false, sort);
        plain.cut(&text);
        cutter.parts.extend(plain.parts);
    }
    cutter.parts
}

/// One command, or what stands inside a substitution.
#[derive(Default)]
struct Frame {
    said: Vec<u8>,
    close: u8,
    // Whether the text around goes on with the value of this one.
    is_value: bool,
    // Whether it is the inside of `word(...)`, up to the first end of a command.
    is_word: bool,
    quote: u8,
    braces: usize,
}

struct Cutter {
    reads_quotes: bool,
    sort: Sort,
    parts: HashSet<Vec<u8>>,
    // What stands around the frame that is read now.
    around: Vec<Frame>,
    now: Frame,
}

impl Cutter {
    fn new(reads_quotes: bool, sort: Sort) -> Self {
        Cutter {
            reads_quotes,
            sort,
            parts: HashSet::new(),
            around: Vec::new(),
            now: Frame::default(),
        }
    }

    // Whether all shells agree on what the quotes hold.
    fn cut(&mut self, text: &[u8]) -> bool {
        let mut agree = true;
        let mut at = 0;
        while at < text.len() {
            let (c, next) = (text[at], text.get(at + 1).copied().unwrap_or(0));
            let before = self.now.said.last().copied().unwrap_or(b' ');
            at += 1;
            if c == b'\\' && self.now.quote != b'\'' {
                self.now.said.push(c);
                self.now.said.extend(text.get(at));
                at += 1;
                continue;
            }
            if self.reads_quotes && matches!(c, b'\'' | b'"') {
                agree &= !(c == b'\'' && (before == b'$' || self.now.braces > 0));
                if self.now.quote == 0 {
                    self.now.quote = c;
                } else if self.now.quote == c {
                    self.now.quote = 0;
                }
                self.now.said.push(c);
                continue;
            }
            match (self.now.quote, c) {
                (b'\'', _) => self.now.said.push(c),
                (_, b'`') if self.now.close == b'`' => self.leave(),
                (_, b'`') => self.enter(c, true),
                (_, b'}') if self.now.close == b'}' && self.now.braces == 0 => self.leave(),
                (_, b'$') if next == b'{' => {
                    at += 1;
                    if let Some(commands) = commands_at(&text[at..]) {
                        self.enter(b'}', true);
                        at += commands;
                    } else {
                        self.now.braces += 1;
                        self.now.said.extend(b"${");
                    }
                }
                (_, b'}') if self.now.braces > 0 => {
                    self.now.braces -= 1;
                    self.now.said.push(c);
                }
                (_, b'(') if before == b'$' => self.enter(b')', true),
                (b'"', _) => self.now.said.push(c),
                (_, b'(') if next == b')' && self.is_in_words() => {
                    self.now.said.extend(b"()");
                    at += 1;
                    self.end();
                }
                (_, b'(') if !b"<>=".contains(&before) && self.is_in_words() => {
                    self.enter(b')', true);
                    self.now.is_word = true;
                }
                (_, b'(') => self.enter(b')', b"<>=".contains(&before)),
                (_, b')') if self.now.close == b')' => self.leave(),
                (_, b'|') if self.now.is_word => self.now.said.push(c),
                (_, b'{') if next != b'}' && self.is_in_words() => self.now.said.push(c),
                (_, b'{') if next == b'}' => {
                    self.now.said.extend(b"{}");
                    at += 1;
                }
                (_, b'#') if self.reads_quotes && before.is_ascii_whitespace() => {
                    let end = text[at..].iter().position(|b| *b == b'\n');
                    at = end.map_or(text.len(), |end| at + end);
                }
                // What reads the output of a command can run it.
                (_, b'|') if self.reads_quotes && next != b'|' && before != b'|' => {
                    self.now.said.push(c);
                }
                (_, b'\n' | b';' | b'&' | b'|' | b'{' | b'}' | b')') => self.end(),
                _ => {
                    agree &= !(c == b'<' && next == b'<');
                    self.now.said.push(c);
                }
            }
        }
        agree &= self.around.is_empty() && self.now.quote == 0;
        while !self.around.is_empty() {
            self.leave();
        }
        self.end();
        agree
    }

    // Whether a parenthesis or a brace here starts no command in any shell, as in
    // `print(set(a))` and `now (set) it`. A text that a shell reads as a script
    // can hold what only that shell knows.
    fn is_in_words(&self) -> bool {
        const OPEN: &str = "for foreach select case function always [[";
        let said = self.now.said.trim_ascii();
        let word = said.split(u8::is_ascii_whitespace).next();
        self.sort == Sort::Guess
            && word.is_some_and(|word| {
                !word.is_empty() && !is_one_of(word, KEYWORDS) && !is_one_of(word, OPEN)
            })
    }

    fn enter(&mut self, close: u8, is_value: bool) {
        if !is_value {
            self.end();
        }
        let inner = Frame {
            close,
            is_value,
            ..Frame::default()
        };
        self.around.push(std::mem::replace(&mut self.now, inner));
    }

    fn leave(&mut self) {
        self.end();
        if let Some(outer) = self.around.pop() {
            let inner = std::mem::replace(&mut self.now, outer);
            if inner.is_value {
                let value: &[u8] = if inner.close == b'`' { b"$_" } else { b"_" };
                self.now.said.extend(value);
            }
        }
    }

    // The end of a command.
    fn end(&mut self) {
        self.now.braces = 0;
        let is_word = std::mem::take(&mut self.now.is_word);
        let said = std::mem::take(&mut self.now.said);
        let said = without_keywords(&said);
        if !said.is_empty() && !is_word {
            self.parts.insert(said.to_vec());
        }
    }
}

fn without_keywords(mut said: &[u8]) -> &[u8] {
    loop {
        said = said.trim_ascii();
        let blank = |b: &u8| b.is_ascii_whitespace();
        let (word, rest) = said.split_at(said.iter().position(blank).unwrap_or(said.len()));
        if !is_one_of(word, KEYWORDS) {
            return said;
        }
        said = rest;
        if word == b"repeat" {
            let rest = rest.trim_ascii();
            said = &rest[rest.iter().position(blank).unwrap_or(rest.len())..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Sort;

    #[test]
    fn a_text_is_cut_into_all_that_may_be_a_command() {
        let cases: [(&str, &[&str]); 23] = [
            ("a ${ b; c; } d; e", &["a _ d", "b", "c", "e"]),
            ("a \"${| b ${x}; } d\"; e", &["a \"_ d\"", "b ${x}", "e"]),
            ("a ${{x} b } d; e", &["a _ d", "b", "e"]),
            ("a ${ b ${ c; }; } d", &["a _ d", "b _", "c"]),
            (r#"a; b 'c; d' "e; f""#, &["a", r#"b 'c; d' "e; f""#]),
            (r#"a "$(b; c) d"; e"#, &[r#"a "$_ d""#, "b", "c", "e"]),
            (r#"a "`b; c` d"; e"#, &[r#"a "$_ d""#, "b", "c", "e"]),
            (r"a '`b`; \'; c", &[r"a '`b`; \'", "c"]),
            (r"a \'; b", &[r"a \'", "b"]),
            (r#"a "\"; b"; c"#, &[r#"a "\"; b""#, "c"]),
            ("a 'b' 'c;d'; e", &["a 'b' 'c;d'", "e"]),
            ("a < 'x;y'\nb", &["a < 'x;y'", "b"]),
            ("a # b; c\nd", &["a", "d"]),
            ("a#b; c", &["a#b", "c"]),
            ("a | b || c; d", &["a | b", "d", "| c"]),
            ("find {} x; b", &["b", "find {} x"]),
            ("a <(b; c); d", &["a <_", "b", "c", "d"]),
            ("a (b; c); d", &["a", "b", "c", "d"]),
            ("a $(b `c; d` e); f", &["a $_", "b $_ e", "c", "d", "f"]),
            // Shells do not agree on these quotes, so they are also read as none.
            ("a 'b;c", &["a 'b", "a 'b;c", "c"]),
            ("a $'b;c'; d", &["a $'b", "a $'b;c'", "c'", "d"]),
            (
                "a ${b:-'c;d'}; e",
                &["a ${b:-'c", "a ${b:-'c;d'}", "d'", "e"],
            ),
            ("a <<E 'x;y'\nb", &["a <<E 'x", "a <<E 'x;y'", "b", "y'"]),
        ];
        for (text, expected) in cases {
            assert_eq!(cut(text, Sort::Script), expected, "{text}");
        }
    }

    #[test]
    fn a_parenthesis_behind_a_word_starts_no_command_in_a_guess() {
        let cases: [(&str, &[&str]); 14] = [
            ("print(set(a))", &["print_"]),
            ("load(env)\nb", &["b", "load_"]),
            ("a(b; c)", &["a_", "c"]),
            ("a&set(b)", &["a", "set_"]),
            ("^(export )?(a|set)? b", &["^_?_? b"]),
            ("now (a) set", &["now _ set"]),
            ("set()", &["set()"]),
            ("f() { b; }", &["b", "f()"]),
            ("export { a }", &["export { a"]),
            // Here a command does start.
            ("(a); if (b) c", &["a", "b", "c"]),
            ("for f (a) b", &["a", "b", "for f"]),
            ("if [[ -n x ]] { a }", &["[[ -n x ]]", "a"]),
            ("a =(b) $(c)", &["a =_ $_", "b", "c"]),
            ("find {} x; b", &["b", "find {} x"]),
        ];
        for (text, expected) in cases {
            assert_eq!(cut(text, Sort::Guess), expected, "{text}");
        }
    }

    fn cut(text: &str, sort: Sort) -> Vec<String> {
        let parts = super::of(text.as_bytes(), sort);
        let mut parts: Vec<_> = parts
            .into_iter()
            .map(|part| String::from_utf8(part).unwrap())
            .collect();
        parts.sort();
        parts
    }
}
