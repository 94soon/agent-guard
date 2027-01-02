//! Tells which commands stand behind one that may write files. What they add to a
//! commit is then not yet where its name says.

use std::collections::{HashMap, HashSet};
use std::ptr;

use cmdfacts::text::is_one_of;
use cmdfacts::{
    Command, Fact, Item, Kind, Node, Script, Shape, Step, Word, walk_through, words_of,
};

use super::{git_args, git_at, options};
use crate::changes;
use crate::folders::is_shell;

/// Commands that put no text into a file, beside those that only read.
const NO_TEXT: &str = "break continue declare exit export local mkdir readonly return rm rmdir set \
                       setopt shift shopt touch typeset umask unset unsetopt";
/// The same of git. What it records is there already.
const GIT_NO_TEXT: &str = "add branch commit config fetch init push remote rm stage tag";

/// The commands of a text behind one that may write a file. With `is_behind` they
/// all are.
pub fn behind_writes(script: &Script, text: &[u8], is_behind: bool) -> HashSet<*const Command> {
    let mut has_written = is_behind;
    // A command opens the file for its output itself.
    let mut opens = false;
    let mut commands: Vec<(*const Command, bool)> = Vec::new();
    // How many commands stand in front of each list.
    let mut before: HashMap<*const Node, usize> = HashMap::new();
    walk_through(script, text, &mut |step, text| {
        let node = match step {
            Step::Item(Item::Nodes(nodes)) => {
                before.insert(nodes.as_ptr(), commands.len());
                return;
            }
            Step::Item(Item::Piece(_)) => return,
            Step::End(node) => node,
        };
        match &node.kind {
            Kind::Redirect(redirect) => opens |= changes::writes_to_file(redirect, text),
            Kind::Command(command) => {
                commands.push((ptr::from_ref(command), has_written));
                has_written |= std::mem::take(&mut opens) || may_write(command);
            }
            Kind::Compound(shape, inner) => {
                has_written |= std::mem::take(&mut opens);
                // What stands last in a loop runs before its next turn.
                if *shape == Shape::Loop && has_written {
                    let start = before.get(&inner.as_ptr()).copied().unwrap_or_default();
                    commands[start..].iter_mut().for_each(|(_, is)| *is = true);
                }
            }
            Kind::Unread(_) => has_written = true,
            Kind::Operator | Kind::Keyword => has_written |= std::mem::take(&mut opens),
            Kind::Blank | Kind::Comment | Kind::Word(_) | Kind::Body(_) => {}
        }
    });
    let behind = commands.into_iter().filter(|(_, is)| *is);
    behind.map(|(command, _)| command).collect()
}

fn may_write(command: &Command) -> bool {
    let words: Vec<&Word> = words_of(command).collect();
    if let Some(at) = git_at(command, &words) {
        let args = git_args(&words, at);
        return match options::globals(&args).1 {
            Some((Some(name), rest)) => {
                let rest = rest.iter().filter_map(Option::as_deref);
                !is_one_of(name, GIT_NO_TEXT) && !changes::git_only_reads(name, rest)
            }
            Some((None, _)) => true,
            None => false,
        };
    }
    // What a shell runs was visited, if it can be read.
    let is_read =
        words.iter().any(|word| is_shell(word)) && words.iter().any(|word| word.script.is_some());
    let is_known = command.trusted
        && (is_read || matches!(&command.name, Fact::Known(name) if is_one_of(name, NO_TEXT)));
    !is_known && !changes::only_reads(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::World;

    #[test]
    fn a_command_behind_one_that_may_write_is_known() {
        let world = World {
            home: b"/h",
            cwd: b"/w",
            path: b"/usr/bin:/bin",
            variable: &|_| None,
        };
        for (text, is_behind) in [
            ("git add a", false),
            ("ls; cat b | head -2 && git add a", false),
            ("git status && git -C b diff && git -C b add a", false),
            ("git add b && git commit -m x && git add a", false),
            ("echo x >/dev/null 2>&1; git add a", false),
            ("git add a > log", false),
            ("git add a && mv b c", false),
            ("set -e; export A=1; mkdir -p b; git add a", false),
            ("sh -c 'ls'; git add a", false),
            ("sh -c 'git add a'", false),
            ("for f in b c; do git add a; done", false),
            ("x=$(git log -1); git add a", false),
            ("mv b a && git add a", true),
            ("sudo cp b a; git add a", true),
            ("cat b >> a; git add a", true),
            ("echo x > a; git add a", true),
            ("{ cat b; } > a; git add a", true),
            ("(cat b > a); git add a", true),
            ("if true; then mv b a; fi; git add a", true),
            ("cat b | tee a; git add a", true),
            ("make; git add a", true),
            ("$x; git add a", true),
            ("git mv b a; git add a", true),
            ("git -C b pull; git add a", true),
            ("git diff --output=a; git add a", true),
            ("git add $(mv b a; echo a)", true),
            ("sh -c 'mv b a'; git add a", true),
            ("sh -c 'mv b a; git add a'", true),
            ("for f in b c; do git add a; mv $f a; done", true),
            ("ls() { mv b a; }; ls; git add a", true),
        ] {
            let script = world.read(text.as_bytes());
            let mut all = Vec::new();
            walk_through(&script, text.as_bytes(), &mut |step, _| {
                if let Step::End(Node {
                    kind: Kind::Command(command),
                    ..
                }) = step
                {
                    let words: Vec<&Word> = words_of(command).collect();
                    let adds = words.iter().filter_map(|word| cmdfacts::literal(word));
                    let adds: Vec<&[u8]> = adds.collect();
                    if git_at(command, &words).is_some() && adds.contains(&&b"add"[..]) {
                        all.push(ptr::from_ref(command));
                    }
                }
            });
            let behind = behind_writes(&script, text.as_bytes(), false);
            let last = all.last().expect("one adds a file");
            assert_eq!(behind.contains(last), is_behind, "{text}");
            assert!(behind_writes(&script, text.as_bytes(), true).contains(last));
        }
    }
}
