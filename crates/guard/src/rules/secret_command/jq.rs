//! Whether a jq program uses the whole environment. `env.HOME` and
//! `$ENV["HOME"]` name one member.

use cmdfacts::jq::{Environment, environment};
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
            environment(&said[word.from.min(said.len())..]) == Environment::Whole
        }
    })
}
