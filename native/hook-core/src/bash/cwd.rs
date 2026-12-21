//! Whether a command can move the directory its relative operands resolve
//! against, and the one static directory it may move to (bin/lib/bash-paths.sh),
//! read from git_command_records.
// Called by the template token step, which is wired with the others.
#![allow(dead_code)]

use super::words::git_command_records;
use crate::holds;

fn records(text: &[u8]) -> Vec<u8> {
    git_command_records(text, false)
}

fn split(records: &[u8]) -> impl Iterator<Item = &[u8]> {
    records.split(|b| *b == b'\n').filter(|r| !r.is_empty())
}

fn base(word: &[u8]) -> &[u8] {
    word.rsplit(|b| *b == b'/').next().unwrap_or_default()
}

fn separator(word: &[u8]) -> bool {
    matches!(word, b";" | b"&&" | b"||" | b"|")
}

fn blank(word: &[u8]) -> bool {
    word.iter().any(|b| matches!(b, b' ' | b'\t'))
}

// bash_command_sources_script.
pub(crate) fn sources_script(text: &[u8]) -> bool {
    let mut start = true;
    for record in split(&records(text)) {
        if record[0] == b'3' {
            start = true;
            continue;
        }
        match &record[1..] {
            word if separator(word) => start = true,
            b"." | b"source" if start => return true,
            b"." | b"source" | b"builtin" | b"command" | b"eval" | b"time" | b"!" => {}
            [first, rest @ ..]
                if (first.is_ascii_alphabetic() || *first == b'_') && rest.contains(&b'=') => {}
            _ => start = false,
        }
    }
    false
}

#[derive(Debug, PartialEq)]
enum Change<'a> {
    No,
    Cd,
    Next,
    Value(&'a [u8]),
    Owner,
    Any,
}

// bash_cwd_change: how word `word` of a command whose -C or -D option owner is
// `owner` moves the working directory.
fn change<'a>(word: &'a [u8], owner: &[u8]) -> Change<'a> {
    let c_owner = matches!(
        owner,
        b"env" | b"tar" | b"git" | b"make" | b"ninja" | b"cmake"
    );
    match base(word) {
        b"cd" | b"pushd" => return Change::Cd,
        b"popd" | b"chroot" => return Change::Any,
        b"env" | b"tar" | b"git" | b"make" | b"ninja" | b"cmake" | b"sudo" | b"find" => {
            return Change::Owner
        }
        _ => {}
    }
    let long = |w: &[u8]| {
        w == b"--chdir"
            || w == b"--directory"
            || w.starts_with(b"--chdir=")
            || w.starts_with(b"--directory=")
    };
    if word == b"-execdir" || word.starts_with(b"-execdir=") {
        Change::Any
    } else if word == b"--chdir" || word == b"--directory" {
        Change::Next
    } else if long(word) {
        let at = word.iter().position(|b| *b == b'=').unwrap_or_default();
        Change::Value(&word[at + 1..])
    } else if word.starts_with(b"-C") || word.starts_with(b"-D") {
        let taken = match word[1] {
            b'C' => c_owner,
            _ => owner == b"sudo",
        };
        match (taken, word.len()) {
            (false, _) => Change::No,
            (true, 2) => Change::Next,
            (true, _) => Change::Value(&word[2..]),
        }
    } else if word.contains(&b'/') {
        let name = base(word);
        if name == b"-execdir"
            || name.starts_with(b"-execdir=")
            || long(name)
            || name.starts_with(b"-C") && c_owner
            || name.starts_with(b"-D") && owner == b"sudo"
        {
            Change::Any
        } else {
            Change::No
        }
    } else {
        Change::No
    }
}

// cwd_inert_argument: an expanded argument of echo or printf that holds only
// plain parameter references. Without `echo` it is never one.
struct Inert {
    echo: bool,
    command_next: bool,
    command: bool,
}

impl Inert {
    fn new(echo: bool) -> Self {
        Inert {
            echo,
            command_next: true,
            command: false,
        }
    }

    fn argument(&mut self, record: &[u8]) -> bool {
        if !self.echo {
            return false;
        }
        let token = &record[1..];
        if record[0] == b'3' || matches!(record[0], b'0' | b'4') && separator_or_amp(base(token)) {
            self.command_next = true;
            return false;
        }
        if std::mem::take(&mut self.command_next) {
            self.command = record == b"0echo" || record == b"0printf";
            return false;
        }
        matches!(record[0], b'1' | b'4')
            && !token.ends_with(b"$")
            && ![&b"$("[..], b"${", b"$[", b"`"]
                .iter()
                .any(|open| holds(token, open))
            && self.command
    }
}

fn separator_or_amp(word: &[u8]) -> bool {
    separator(word) || word == b"&"
}

// bash_command_may_rebase_relative_paths.
pub(crate) fn may_rebase(text: &[u8], echo: bool) -> bool {
    if sources_script(text) {
        return true;
    }
    let mut inert = Inert::new(echo);
    let mut owner: &[u8] = b"";
    let records = records(text);
    for record in split(&records) {
        if inert.argument(record) {
            continue;
        }
        let token = &record[1..];
        match record[0] {
            b'4' if separator(token) => {
                owner = b"";
                continue;
            }
            b'1' | b'2' | b'4' => return true,
            b'3' => {
                owner = b"";
                continue;
            }
            _ => {}
        }
        // A quoted word with blanks may be code a shell runs later.
        if blank(token) && token != text && may_rebase(token, false) {
            return true;
        }
        if separator(base(token)) {
            owner = b"";
            continue;
        }
        match change(token, owner) {
            Change::Owner => owner = base(token),
            Change::No => {}
            _ => return true,
        }
    }
    false
}

// bash_command_rebase_target: the one static directory, if there is exactly
// one change of directory and it names it.
pub(crate) fn rebase_target(text: &[u8], echo: bool) -> Option<Vec<u8>> {
    if sources_script(text) {
        return None;
    }
    let mut inert = Inert::new(echo);
    let mut owner: &[u8] = b"";
    let (mut target, mut count) = (Vec::new(), 0);
    // Some(true) after cd, Some(false) after a directory option.
    let mut expect = None;
    let mut by_cd = false;
    let records = records(text);
    for record in split(&records) {
        if inert.argument(record) {
            continue;
        }
        let token = &record[1..];
        if blank(token) && token != text && may_rebase(token, false) {
            return None;
        }
        if let Some(cd) = expect.take() {
            if record[0] != b'0' || separator(token) || token.iter().any(|b| b"<>".contains(b)) {
                return None;
            }
            (target, by_cd) = (token.to_vec(), cd);
            count += 1;
            continue;
        }
        match record[0] {
            b'4' if separator(token) => {
                owner = b"";
                continue;
            }
            b'1' | b'2' | b'4' => return None,
            b'3' => {
                owner = b"";
                continue;
            }
            _ => {}
        }
        if separator(base(token)) {
            owner = b"";
            continue;
        }
        match change(token, owner) {
            Change::Cd => expect = Some(true),
            Change::Next => expect = Some(false),
            Change::Value(value) => {
                (target, by_cd) = (value.to_vec(), false);
                count += 1;
            }
            Change::Owner => owner = base(token),
            Change::Any => return None,
            Change::No => {}
        }
    }
    if expect.is_some() || count != 1 {
        return None;
    }
    let dynamic = target.is_empty()
        || b"-+=~".contains(&target[0])
        || target.iter().any(|b| b"*?[{<>".contains(b));
    let loose = by_cd
        && (!(target.starts_with(b"/") || target.starts_with(b"./"))
            || target.split(|b| *b == b'/').any(|part| part == b".."));
    (!dynamic && !loose).then_some(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::cases;

    #[test]
    fn bash_command_sources_script_gives_what_the_shell_gives() {
        for case in cases("bash_command_sources_script") {
            let status = i32::from(!sources_script(case.input.as_bytes()));
            for (locale, expected) in &case.outcomes {
                assert_eq!(status, expected.status, "{:?} {locale}", case.input);
            }
        }
    }

    #[test]
    fn bash_command_may_rebase_relative_paths_gives_what_the_shell_gives() {
        for case in cases("bash_command_may_rebase_relative_paths") {
            let status = i32::from(!may_rebase(case.input.as_bytes(), case.mode == "echo"));
            for (locale, expected) in &case.outcomes {
                assert_eq!(
                    status, expected.status,
                    "{:?} {:?} {locale}",
                    case.input, case.mode
                );
            }
        }
    }

    #[test]
    fn bash_command_rebase_target_gives_what_the_shell_gives() {
        for case in cases("bash_command_rebase_target") {
            let target = rebase_target(case.input.as_bytes(), case.mode == "echo");
            for (locale, expected) in &case.outcomes {
                assert_eq!(
                    (
                        i32::from(target.is_none()),
                        target.clone().unwrap_or_default()
                    ),
                    (expected.status, expected.stdout.clone()),
                    "{:?} {:?} {locale}",
                    case.input,
                    case.mode
                );
            }
        }
    }
}
