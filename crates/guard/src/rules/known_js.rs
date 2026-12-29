//! Whether a JavaScript program is made of nothing but a small set of forms: it
//! tests a variable of the environment (`!!V`, `V ? 1 : 0`, `if (V)`,
//! `V.length`, `"A" in process.env`), or prints the whole value with a plain
//! `console.log`. A program with anything else in it is unknown, however
//! harmless it may be, so a form is only added here with all that it can do.

use std::collections::HashMap;

use cmdfacts::text::{is_name_byte, is_one_of};

use crate::rules::program_text::WHOLE;

const OBJECTS: [&[u8]; 4] = [b"process.env", b"import.meta.env", b"Bun.env", b"Deno.env"];

/// The names that keep their meaning.
const KEPT: &str = "console process Boolean Deno Bun undefined null true false if else const let \
    var typeof in import";

const PRINTS: [&[u8]; 4] = [
    b"console.log(",
    b"console.error(",
    b"console.warn(",
    b"console.info(",
];

/// How deep the parts of an expression may stand in each other.
const DEEPEST: usize = 32;

/// What an expression gives.
#[derive(Clone, Copy, PartialEq)]
enum Gives {
    /// `undefined`, `null` and `""`
    Nothing,
    /// A text, with whether a value before and behind it stays apart from it.
    Text(bool, bool),
    /// Another text, a number or an answer, with no part of a value.
    Plain,
    /// The whole value of a variable, or a text that holds it.
    Value,
    /// One of these, that is only good for a condition.
    Either,
}

use Gives::{Either, Nothing, Plain, Text, Value};

impl Gives {
    fn is_plain(self) -> bool {
        !matches!(self, Value | Either)
    }

    // What `a ? self : other` gives.
    fn or(self, other: Gives) -> Gives {
        match (self, other) {
            (Either, _) | (_, Either) => Either,
            (Value, _) | (_, Value) => Value,
            _ => Plain,
        }
    }
}

/// Whether a program is made of the known forms alone.
pub(crate) fn is_known(text: &[u8]) -> bool {
    let mut program = Program {
        text,
        at: 0,
        names: HashMap::new(),
        set: Vec::new(),
        depth: 0,
    };
    program.statements().is_some() && program.at == text.len()
}

struct Program<'a> {
    text: &'a [u8],
    at: usize,
    /// What the names that the program sets stand for.
    names: HashMap<&'a [u8], Gives>,
    /// The names that the open blocks and those around them set, in order.
    set: Vec<&'a [u8]>,
    depth: usize,
}

impl<'a> Program<'a> {
    fn blanks(&mut self) {
        while matches!(self.text.get(self.at), Some(b' ' | b'\t')) {
            self.at += 1;
        }
    }

    // Goes over this sign, and the blanks before it.
    fn takes(&mut self, sign: &[u8]) -> bool {
        self.blanks();
        let is_here = self.text[self.at..].starts_with(sign);
        self.at += if is_here { sign.len() } else { 0 };
        is_here
    }

    fn needs(&mut self, sign: &[u8]) -> Option<()> {
        self.takes(sign).then_some(())
    }

    // The name that starts here, without going over it.
    fn name(&mut self) -> &'a [u8] {
        self.blanks();
        let rest = &self.text[self.at..];
        let is_part = |b: &&u8| is_name_byte(**b) || **b == b'$';
        &rest[..rest.iter().take_while(is_part).count()]
    }

    fn takes_name(&mut self, name: &[u8]) -> bool {
        let is_here = self.name() == name;
        self.at += if is_here { name.len() } else { 0 };
        is_here
    }

    // Up to the end of the program or of the block.
    fn statements(&mut self) -> Option<()> {
        // Whether the line before may go on here: `a\n(b)`.
        let mut goes_on = false;
        loop {
            while self.takes(b";") || self.takes(b"\n") {
                goes_on &= self.text[self.at - 1] != b';';
            }
            match self.text.get(self.at) {
                None | Some(b'}') => return Some(()),
                Some(b'(' | b'`') if goes_on => return None,
                _ => self.statement()?,
            }
            self.blanks();
            goes_on = true;
            if !matches!(self.text.get(self.at), None | Some(b';' | b'\n' | b'}')) {
                return None;
            }
        }
    }

    fn deeper(&mut self) -> Option<()> {
        self.depth += 1;
        (self.depth <= DEEPEST).then_some(())
    }

    fn statement(&mut self) -> Option<()> {
        if self.takes_name(b"if") {
            return self.condition();
        }
        if self.takes_name(b"const") || self.takes_name(b"let") || self.takes_name(b"var") {
            return self.sets();
        }
        if PRINTS.iter().any(|print| self.takes(print)) {
            if self.takes(b")") {
                return Some(());
            }
            let first = self.shown()?;
            // With more behind it, a `%` in the first text is a format.
            while first != Value && self.takes(b",") {
                self.shown()?;
            }
            return self.needs(b")");
        }
        if self.takes(b"process.exit(") {
            return match self.takes(b")") {
                true => Some(()),
                false if self.expression()?.is_plain() => self.needs(b")"),
                false => None,
            };
        }
        self.shown().map(|_| ())
    }

    fn condition(&mut self) -> Option<()> {
        self.deeper()?;
        self.needs(b"(")?;
        self.expression()?;
        self.needs(b")")?;
        self.branch()?;
        let end = self.at;
        self.takes(b";");
        if self.takes_name(b"else") {
            self.branch()?;
        } else {
            self.at = end;
        }
        self.depth -= 1;
        Some(())
    }

    fn branch(&mut self) -> Option<()> {
        let outer = self.set.len();
        if self.takes(b"{") {
            self.statements()?;
            self.needs(b"}")?;
        } else {
            self.statement()?;
        }
        // Behind the block its names mean something else, or nothing.
        for name in self.set.split_off(outer) {
            self.names.remove(name);
        }
        Some(())
    }

    fn set(&mut self, name: &'a [u8], gives: Gives) {
        self.names.insert(name, gives);
        self.set.push(name);
    }

    // `const a = V`, `const { A, B: b } = process.env`
    fn sets(&mut self) -> Option<()> {
        if !self.takes(b"{") {
            let name = self.new_name()?;
            self.needs(b"=")?;
            let gives = self.shown()?;
            let gives = if gives == Value { Value } else { Plain };
            self.set(name, gives);
            return Some(());
        }
        loop {
            let variable = self.name();
            let name = if self.is_variable(variable) {
                let start = self.at;
                self.at += variable.len();
                if !self.takes(b":") {
                    self.at = start;
                }
                self.new_name()?
            } else {
                return None;
            };
            self.set(name, Value);
            if !self.takes(b",") {
                break;
            }
        }
        self.needs(b"}")?;
        self.needs(b"=")?;
        (self.object()? != b"Deno.env").then_some(())
    }

    fn new_name(&mut self) -> Option<&'a [u8]> {
        let name = self.name();
        self.at += name.len();
        let is_new = !name.first()?.is_ascii_digit()
            && !is_one_of(name, KEPT)
            && !self.names.contains_key(name);
        is_new.then_some(name)
    }

    fn is_variable(&self, name: &[u8]) -> bool {
        name.first().is_some_and(|b| !b.is_ascii_digit()) && !is_one_of(name, WHOLE)
    }

    fn object(&mut self) -> Option<&'static [u8]> {
        OBJECTS.into_iter().find(|object| self.takes(object))
    }

    // What the screen may get.
    fn shown(&mut self) -> Option<Gives> {
        self.expression().filter(|gives| *gives != Either)
    }

    fn expression(&mut self) -> Option<Gives> {
        self.deeper()?;
        let mut gives = self.compared()?;
        while self.takes(b"&&") || self.takes(b"||") {
            let other = self.compared()?;
            let is_plain = gives.is_plain() && other.is_plain();
            gives = if is_plain { Plain } else { Either };
        }
        if self.takes(b"?") {
            let first = self.expression()?;
            self.needs(b":")?;
            gives = first.or(self.expression()?);
        }
        self.depth -= 1;
        Some(gives)
    }

    // A value may only be compared with nothing.
    fn compared(&mut self) -> Option<Gives> {
        let left = self.sum()?;
        let is_equal = ["===", "!==", "==", "!="];
        let is_equal = is_equal.iter().any(|sign| self.takes(sign.as_bytes()));
        let is_order = ["<=", ">=", "<", ">"];
        if !is_equal && !is_order.iter().any(|sign| self.takes(sign.as_bytes())) {
            return Some(left);
        }
        let right = self.sum()?;
        let is_asked = is_equal && (left == Nothing || right == Nothing);
        (is_asked || left.is_plain() && right.is_plain()).then_some(Plain)
    }

    // The mask finds a value in a text where no letter stands beside it.
    fn sum(&mut self) -> Option<Gives> {
        let mut last = self.one()?;
        let mut gives = last;
        while self.takes(b"+") {
            let next = self.one()?;
            let stays_whole = match (last, next) {
                (Value, Text(is_apart, _)) | (Text(_, is_apart), Value) => is_apart,
                (left, right) => left.is_plain() && right.is_plain(),
            };
            if !stays_whole {
                return None;
            }
            gives = gives.or(next);
            last = next;
        }
        Some(gives)
    }

    fn one(&mut self) -> Option<Gives> {
        self.deeper()?;
        self.blanks();
        let gives = self.word().unwrap_or_else(|| self.sign())?;
        self.depth -= 1;
        Some(gives)
    }

    // What starts with a sign or a number.
    fn sign(&mut self) -> Option<Gives> {
        match self.text.get(self.at)? {
            b'!' => {
                self.at += 1;
                self.one().map(|_| Plain)
            }
            b'(' => {
                self.at += 1;
                let gives = self.expression()?;
                self.needs(b")")?;
                Some(gives)
            }
            b'`' => self.template(),
            b'"' | b'\'' => {
                let said = self.string()?;
                if !self.takes_name(b"in") {
                    return Some(text(said));
                }
                self.object().map(|_| Plain)
            }
            b'0'..=b'9' => {
                let len = self.name().len();
                self.at += len;
                self.text[self.at - len..self.at]
                    .iter()
                    .all(u8::is_ascii_digit)
                    .then_some(Plain)
            }
            _ => None,
        }
    }

    // What starts with a name. None within it where that is unknown.
    fn word(&mut self) -> Option<Option<Gives>> {
        if let Some(object) = self.object() {
            return Some(self.variable(object));
        }
        let name = self.name();
        if name.first().is_none_or(u8::is_ascii_digit) {
            return None;
        }
        self.at += name.len();
        let known = self.names.get(name).copied();
        Some(match name {
            b"undefined" | b"null" => Some(Nothing),
            b"true" | b"false" => Some(Plain),
            b"typeof" => self.one().map(|_| Plain),
            b"Boolean" => {
                let is_asked = self.takes(b"(") && self.expression().is_some() && self.takes(b")");
                is_asked.then_some(Plain)
            }
            _ => known.map(|gives| self.or_length(gives)),
        })
    }

    // `.A`, `?.A`, `["A"]`, and `.get("A")` of deno
    fn variable(&mut self, object: &[u8]) -> Option<Gives> {
        if object == b"Deno.env" {
            let is_asked = self.takes(b".has(");
            if !is_asked {
                self.needs(b".get(")?;
            }
            self.string()?;
            self.needs(b")")?;
            return Some(if is_asked {
                Plain
            } else {
                self.or_length(Value)
            });
        }
        let name = if self.takes(b"[") {
            let name = self.string()?;
            self.needs(b"]")?;
            name
        } else {
            if !self.takes(b"?.") {
                self.needs(b".")?;
            }
            let name = self.name();
            self.at += name.len();
            name
        };
        self.is_variable(name).then(|| self.or_length(Value))
    }

    fn or_length(&mut self, gives: Gives) -> Gives {
        let start = self.at;
        if (self.takes(b"?.") || self.takes(b".")) && self.takes_name(b"length") {
            return Plain;
        }
        // Whatever else stands there is no part of a known form.
        self.at = start;
        gives
    }

    // A string that says what it is, and is no format of `console.log`.
    fn string(&mut self) -> Option<&'a [u8]> {
        self.blanks();
        let quote = *self.text.get(self.at).filter(|b| b"'\"".contains(b))?;
        let rest = &self.text[self.at + 1..];
        let len = rest.iter().position(|b| *b == quote)?;
        let said = &rest[..len];
        self.at += len + 2;
        is_plain_text(said).then_some(said)
    }

    fn template(&mut self) -> Option<Gives> {
        self.at += 1;
        let mut gives = Plain;
        // Whether a value stays apart from what stands before it.
        let mut is_apart = true;
        let mut is_behind_a_value = false;
        loop {
            let rest = &self.text[self.at..];
            let len = rest.iter().position(|b| b"`$".contains(b))?;
            let said = &rest[..len];
            if !is_plain_text(said) || is_behind_a_value && said.first().is_some_and(is_part) {
                return None;
            }
            is_apart = said.last().map_or(is_apart, |last| !is_part(last));
            self.at += len + 1;
            if rest[len] == b'`' {
                return Some(gives);
            }
            let is_code = self.text.get(self.at) == Some(&b'{');
            if !is_code || is_behind_a_value && said.is_empty() {
                return None;
            }
            self.at += 1;
            let inner = self.shown()?;
            self.needs(b"}")?;
            if inner == Value && !is_apart {
                return None;
            }
            // A number beside a value would be a part of it.
            is_apart = false;
            is_behind_a_value = inner == Value;
            gives = gives.or(inner);
        }
    }
}

fn is_part(b: &u8) -> bool {
    is_name_byte(*b)
}

fn is_plain_text(said: &[u8]) -> bool {
    !said.iter().any(|b| b"\\\n\r%".contains(b))
}

fn text(said: &[u8]) -> Gives {
    match (said.first(), said.last()) {
        (Some(first), Some(last)) => Text(!is_part(first), !is_part(last)),
        _ => Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_of_tests_and_plain_prints_is_known() {
        for text in [
            "V",
            "!!V",
            "V ? 1 : 0",
            "V.length",
            "V?.length > 0 && !W",
            "typeof V",
            "\"GH_TOKEN\" in process.env",
            "console.log(V)",
            "console.log(\"a\", V, 1); console.error();",
            "console.log(\"token=\" + V + \"!\")",
            "console.log(`token: ${V} (${V.length})`)",
            "console.log(V ? \"set\" : \"missing\")",
            "console.log(!!V, V !== undefined, V === \"\")",
            "console.log(process.env[\"GH_TOKEN\"]); console.log(process.env?.GH_TOKEN)",
            "if (!V) process.exit(1); else console.log(\"ok\")",
            "if (V && W.length > 8) {\n  console.log(\"ok\")\n} else {\n  process.exit(1);\n}\n",
            "const t = V\nconsole.log(!!t, t.length)\n",
            "const { GH_TOKEN, API_KEY: k } = process.env; console.log(!!GH_TOKEN, k ? 1 : 0)",
            "console.log(!!Deno.env.get(\"GH_TOKEN\"), Deno.env.has(\"GH_TOKEN\"))",
            "console.log(Boolean(Bun.env.GH_TOKEN))",
            "const a = 1; if (V) { const b = V; console.log(a, !!b) }\nconsole.log(a)",
        ] {
            let text = text.replace('V', "process.env.GH_TOKEN");
            let text = text.replace('W', "process.env.API_KEY");
            assert!(is_known(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn a_program_with_any_other_form_is_unknown() {
        for text in [
            "f(V)",
            "V.slice(0, 4)",
            "V[0]",
            "V || \"a\"",
            "V, 1",
            "V\n(1)",
            "V\n`a`",
            "V === \"a\"",
            "V < \"a\"",
            "throw V",
            "return V",
            "() => V",
            "() =>\n  V",
            "console.log(\nV)",
            "console.log(V || 1)",
            "console.log(V, 1)",
            "console.log(V, \"a\")",
            "console.log(\"a\" + V)",
            "console.log(V + W)",
            "console.log(V + 1)",
            "console.log(\"\" + V)",
            "console.log(`${V}${W}`)",
            "console.log(`${V}a`)",
            "console.log(`a${V}`)",
            "console.log(`$ {V}`)",
            "console.log(`${1}${V}`)",
            "console.log(`${V}${1}`)",
            "console.log(\"%c\", V)",
            "console.log(\"\\x41\", V)",
            "console.log({ a: V })",
            "console.log(...V)",
            "console.table(V)",
            "console[a](V)",
            "console.log(V).a",
            "console.log(process.env)",
            "console.log(process.env.toString)",
            "console.log(process.env.toString())",
            "console.log(process.env[k])",
            "console.log(process.env[\"a\" + \"b\"])",
            "console.log(process.env[\"A\"]())",
            "console.log(Deno.env[m]())",
            "console.log(Deno.env.toObject())",
            "console.log(Deno.env.GH_TOKEN)",
            "\"A\" in process.env.B",
            "const { env } = process",
            "const { A = 1 } = process.env",
            "const { ...a } = process.env",
            "const { A } = Deno.env",
            "const { toString } = process.env",
            "const console = V",
            "const t = V; t < \"m\"",
            "const t = V; t === \"guess\"",
            "const t = V; process.exit(t)",
            "const t = V; \"a\" + t",
            "const { GH_TOKEN: t } = process.env; \"a\" + t",
            "(V ? V : \"a\") < \"m\"",
            "process.exit(V ? V : 1)",
            "\"a\" + (V ? V : \"b\")",
            "console.log(`%c`, V)",
            "`\\x41 ${V}`",
            "`a\n${V}`",
            "if (0) { const globalThis = 1 }\nconsole.log(!!V, globalThis)",
            "if (0) { const a = 1 } else { a }",
            "if (0) var a = 1\na",
            "const a = 1, b = V",
            "let a; a = V",
            "const a = V; const a = 1",
            "process.exit(V)",
            "process.title = V",
            "{ V }",
            "if (V) { V",
            "// a\nV",
            "V /* a */",
            "V <!-- a",
            "x",
            "while (V) {}",
        ] {
            let text = text.replace('V', "process.env.GH_TOKEN");
            let text = text.replace('W', "process.env.API_KEY");
            assert!(!is_known(text.as_bytes()), "{text}");
        }
        let deep = "(".repeat(100_000);
        assert!(!is_known(deep.as_bytes()));
        assert!(!is_known("!".repeat(100_000).as_bytes()));
        assert!(!is_known("typeof ".repeat(100_000).as_bytes()));
        assert!(!is_known("if (1) ".repeat(100_000).as_bytes()));
    }
}
