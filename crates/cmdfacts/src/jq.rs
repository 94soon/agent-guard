//! What a jq program uses of the environment.

use crate::text::is_name_byte;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Environment {
    Unused,
    /// Only by name: `env.HOME`, `$ENV["HOME"]`.
    Member,
    Whole,
}

pub fn environment(program: &[u8]) -> Environment {
    let mut used = Environment::Unused;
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
        if is_env {
            if !names_member(rest) {
                return Environment::Whole;
            }
            used = Environment::Member;
        }
        before = byte;
        at += len;
    }
    used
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
    fn a_member_of_the_environment_is_not_the_whole() {
        let used = |program: &str| environment(program.as_bytes());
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
            "env.HOME, env",
        ] {
            assert_eq!(used(program), Environment::Whole, "{program}");
        }
        for program in [
            "env.HOME",
            "$ENV.PATH",
            "env[\"HOME\"]",
            "env[$name]",
            "env.\"HOME\"",
            "\"x \\(env.HOME)\"",
            "{env: env.HOME}",
        ] {
            assert_eq!(used(program), Environment::Member, "{program}");
        }
        for program in [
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
        ] {
            assert_eq!(used(program), Environment::Unused, "{program}");
        }
    }
}
