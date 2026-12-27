//! Whether a jq program uses the whole environment. `env.HOME` and
//! `$ENV["HOME"]` name one member.

use cmdfacts::text::is_name_byte;
use cmdfacts::{Fact, Role, Word};

use super::outline;

pub fn prints_environment(name: &[u8], args: &[&Word], text: &[u8]) -> bool {
    args.iter().any(|word| {
        let is_program = match word.role {
            Role::Program("jq") => true,
            // A program with the same language that is not in the table.
            Role::Unknown => name == b"jaq",
            _ => false,
        };
        is_program && {
            let said = match &word.value {
                Fact::Known(_) => outline(word, text),
                // `"env | .[$x]"`: the quotes and the variables of the shell.
                _ => text[word.span.clone()].to_vec(),
            };
            uses_whole(&said[word.from.min(said.len())..])
        }
    })
}

fn uses_whole(program: &[u8]) -> bool {
    // The brackets that are open. A string is one, and `\(` opens one in it.
    let mut open: Vec<u8> = Vec::new();
    // The last byte that is no blank.
    let mut before = b' ';
    let mut at = 0;
    while let Some(&byte) = program.get(at) {
        if open.last() == Some(&b'"') {
            match program[at..] {
                [b'\\', b'(', ..] => {
                    open.push(b'(');
                    before = b'(';
                    at += 2;
                }
                [b'\\', _, ..] => at += 2,
                [b'"', ..] => {
                    open.pop();
                    before = b'"';
                    at += 1;
                }
                _ => at += 1,
            }
            continue;
        }
        let is_name = byte == b'$' || is_name_byte(byte);
        if !is_name {
            match byte {
                b'#' => {
                    let end = program[at..].iter().position(|b| *b == b'\n');
                    at = end.map_or(program.len(), |end| at + end);
                    continue;
                }
                b'"' | b'(' | b'[' | b'{' => open.push(byte),
                b')' | b']' | b'}' => _ = open.pop(),
                _ => {}
            }
            if !byte.is_ascii_whitespace() {
                before = byte;
            }
            at += 1;
            continue;
        }
        let len = 1 + program[at + 1..]
            .iter()
            .take_while(|b| is_name_byte(**b))
            .count();
        let word = &program[at..at + len];
        let rest = &program[at + len..];
        let next = rest.iter().find(|b| !b.is_ascii_whitespace());
        // `{env: 1}` and `{env}` name a member of the input.
        let is_key = open.last() == Some(&b'{') && matches!(before, b'{' | b',');
        let is_env = match word {
            b"env" => before != b'.' && !(is_key && matches!(next, Some(b':' | b',' | b'}'))),
            b"$ENV" => true,
            _ => false,
        };
        if is_env && !names_member(rest) {
            return true;
        }
        before = byte;
        at += len;
    }
    false
}

// `.HOME`, `."HOME"`, `["HOME"]`, `.["HOME"]` or `[$name]` right behind it.
fn names_member(rest: &[u8]) -> bool {
    match rest {
        [b'.', b'[', b'"' | b'$', ..] | [b'[', b'"' | b'$', ..] => true,
        [b'.', next, ..] => next.is_ascii_alphabetic() || b"_\"".contains(next),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_whole_environment_counts() {
        for program in [
            "env",
            "$ENV",
            "env | keys",
            "[env[]]",
            "env[]",
            "{a: env}",
            "{$ENV}",
            "\"x \\(env)\"",
            ".a as $x | env",
            "env .HOME",
            "# comment\nenv",
            "\"abc\\\"\" | env",
            "[{a: 1}, env, 2]",
        ] {
            assert!(uses_whole(program.as_bytes()), "{program}");
        }
        for program in [
            "env.HOME",
            "$ENV.PATH",
            "env[\"HOME\"]",
            "env[$name]",
            "env.\"HOME\"",
            ".env",
            ".a.env | keys",
            "$env",
            "\"env\"",
            "\"a\\\" env\"",
            "{env: 1}",
            "{env}",
            "{a, env, b}",
            ".environment",
            "# env\n.a",
            "\"x \\(env.HOME)\"",
        ] {
            assert!(!uses_whole(program.as_bytes()), "{program}");
        }
    }
}
