//! Which words of a command another shell reads as a script, where the table of
//! roles does not tell.

use cmdfacts::text::{basename, is_one_of};
use cmdfacts::{Command, Fact, Role, Word, literal, output, words_of};

pub(super) fn is_shell(name: &[u8]) -> bool {
    is_one_of(
        name,
        "sh bash dash zsh ksh ash csh tcsh fish mksh yash rbash pwsh ssh",
    )
}

/// Programs, besides the shells, that run their words as shell code, there and
/// then or later.
pub(super) fn runs_words(name: &[u8]) -> bool {
    is_one_of(
        name,
        "eval alias trap watch parallel su script flock entr hyperfine tmux screen mosh at batch \
         crontab expect make gmake just busybox",
    )
}

/// The options that hold a script in the same word.
const HOLDERS: [&[u8]; 2] = [b"--command=", b"--run="];

/// Finds the script among the words of a command, which it gets one by one:
/// `docker exec x sh -c SCRIPT`, `nix-shell --run SCRIPT`.
#[derive(Default)]
pub(super) struct Scripts {
    shell: bool,
    next: bool,
}

impl Scripts {
    /// Whether this word is the script, or holds it.
    pub fn is_next(&mut self, word: &Word, text: &[u8]) -> bool {
        if std::mem::take(&mut self.next) {
            return true;
        }
        let said = literal(word).unwrap_or_default();
        self.shell |= is_shell(basename(said));
        self.next = match said {
            b"--command" | b"--run" => true,
            [b'-', letters @ ..] => {
                self.shell && letters.iter().all(u8::is_ascii_alphabetic) && letters.contains(&b'c')
            }
            _ => false,
        };
        let raw = &text[word.span.clone()];
        let raw = raw.strip_prefix(b"\"").unwrap_or(raw);
        let mut said = HOLDERS.iter();
        said.any(|option| raw.starts_with(option))
    }
}

/// A script without the option that holds it.
pub(super) fn without_option(said: &[u8]) -> &[u8] {
    let mut options = HOLDERS.iter();
    options
        .find_map(|option| said.strip_prefix(*option))
        .unwrap_or(said)
}

/// The words of a command that a shell reads, in groups that make one text
/// each, without the scripts that the reader has read.
pub(super) fn scripts_of<'c>(command: &'c Command, text: &[u8]) -> Vec<Vec<&'c Word>> {
    if words_of(command).any(|w| w.script.is_some()) {
        return Vec::new();
    }
    let mut scripts = Scripts::default();
    let mut found: Vec<Vec<&Word>> = words_of(command)
        .filter(|w| scripts.is_next(w, text))
        .map(|w| vec![w])
        .collect();
    let joined = joined(command);
    if !joined.is_empty() {
        found.push(joined);
    }
    found
}

/// The words that `eval` and ssh make one text of. Another program may start
/// ssh: `sshpass ssh h x`, `gcloud compute ssh h -- x`.
pub(super) fn joined(command: &Command) -> Vec<&Word> {
    let Fact::Known(name) = &command.name else {
        return Vec::new();
    };
    let args: Vec<&Word> = output::after_name(command).collect();
    let is_script = |w: &&Word| w.role == Role::Program("sh");
    if let (b"eval" | b"ssh", Some(at)) = (&name[..], args.iter().position(is_script)) {
        return args[at..].to_vec();
    }
    if name == b"eval" {
        return args;
    }
    let is_ssh =
        |w: &&Word| w.role == Role::Unknown && literal(w).is_some_and(|w| basename(w) == b"ssh");
    let behind = match args.iter().position(is_ssh) {
        _ if name == b"ssh" => &args[..],
        Some(at) => &args[at + 1..],
        None => return Vec::new(),
    };
    if let Some(at) = behind.iter().position(|w| literal(w) == Some(b"--")) {
        return behind[at + 1..].to_vec();
    }
    let is_option = |w: &&Word| literal(w).is_some_and(|w| w.starts_with(b"-"));
    let host = behind.iter().position(|w| !is_option(w));
    let words = host.map_or(&[][..], |at| &behind[at + 1..]);
    // `gcloud compute ssh h --zone x`
    if words.first().is_some_and(is_option) {
        return Vec::new();
    }
    words.to_vec()
}
