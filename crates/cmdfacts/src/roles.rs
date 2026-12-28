//! What each argument of a command is, as roles.tsv says.

use std::sync::OnceLock;

use crate::glob::bracket;
use crate::text::holds;

const TABLE: &str = include_str!("roles.tsv");

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Role {
    /// The command name, a subcommand or an assignment.
    Name,
    Option,
    Value,
    Read,
    Write,
    /// A file that lists the names of the files to read.
    List,
    Folder,
    Chdir,
    /// A name the command looks up or lists, without opening the file.
    Look,
    Pattern,
    Filter,
    Message,
    Printed,
    Url,
    Program(&'static str),
    Command,
    Unknown,
}

impl Role {
    /// Whether a command may open, change or run what this word names when the
    /// name is not in the text.
    pub fn opens(self) -> bool {
        match self {
            Role::Read | Role::List | Role::Write | Role::Folder | Role::Chdir => true,
            // The files that `git add` or `grep --include` takes.
            Role::Filter => true,
            // `file://`
            Role::Url => true,
            // It can hold the name in its text, or be a name to run.
            Role::Program(_) | Role::Command => true,
            Role::Option | Role::Unknown => true,
            // Text, or a name nothing opens.
            Role::Name | Role::Value | Role::Look => false,
            Role::Pattern | Role::Message | Role::Printed => false,
        }
    }
}

/// The same for the target of a redirection.
pub fn redirect_opens(op: &[u8]) -> bool {
    match op {
        b"<" | b"<>" | b">" | b">>" | b">|" | b">!" | b"&>" | b"&>>" => true,
        // A descriptor, or in some shells a file.
        b">&" | b"<&" => true,
        // Text. A shell that reads it as commands gives it the role of a
        // program.
        b"<<<" | b"<<" | b"<<-" => false,
        _ => unreachable!("not in REDIRECTIONS"),
    }
}

fn named(name: &'static str) -> Option<Role> {
    Some(match name {
        "value" => Role::Value,
        "read" => Role::Read,
        "list" => Role::List,
        "write" => Role::Write,
        "folder" => Role::Folder,
        "chdir" => Role::Chdir,
        "look" => Role::Look,
        "pattern" => Role::Pattern,
        "filter" => Role::Filter,
        "message" => Role::Message,
        "printed" => Role::Printed,
        "url" => Role::Url,
        "command" => Role::Command,
        "unknown" => Role::Unknown,
        _ => Role::Program(name.strip_prefix("program:")?),
    })
}

/// A line of roles.tsv, which explains the columns.
pub struct Row {
    pub commands: &'static str,
    pub under: &'static str,
    pub place: &'static str,
    /// None for options without a value.
    pub role: Option<Role>,
    pub unless: &'static str,
}

pub fn rows() -> impl Iterator<Item = &'static Row> {
    static ROWS: OnceLock<Vec<Row>> = OnceLock::new();
    let rows = ROWS.get_or_init(|| {
        TABLE
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .filter_map(row)
            .collect()
    });
    #[cfg(test)]
    let rows = rows
        .iter()
        .filter(|row| HIDDEN.get() != Some(std::ptr::from_ref(*row)));
    #[cfg(not(test))]
    let rows = rows.iter();
    rows
}

#[cfg(test)]
thread_local! {
    /// The table reads as if it did not have this row.
    pub(crate) static HIDDEN: std::cell::Cell<Option<*const Row>> =
        const { std::cell::Cell::new(None) };
}

fn row(line: &'static str) -> Option<Row> {
    let mut fields = line.split('\t');
    let mut field = || fields.next();
    let (commands, under, place) = (field()?, field()?, field()?);
    let role = match field()? {
        "flag" => None,
        name => Some(named(name)?),
    };
    Some(Row {
        commands,
        under,
        place,
        role,
        unless: field()?,
    })
}

/// Whether the table has a program of this name.
pub fn is_listed(name: &[u8]) -> bool {
    rows().any(|row| listed(row.commands, ',', name))
}

pub(crate) fn listed(list: &str, by: char, word: &[u8]) -> bool {
    list.split(by).any(|item| item.as_bytes() == word)
}

fn of_command(name: &[u8], under: &[u8]) -> Vec<&'static Row> {
    rows()
        .filter(|r| listed(r.commands, ',', name))
        .filter(|r| r.under == "-" || listed(r.under, ',', under))
        .collect()
}

/// Whether the table says what this option of a command does.
pub(crate) fn takes(name: &[u8], under: &[u8], word: &[u8]) -> bool {
    match option(&of_command(name, under), word) {
        Opt::Flag => true,
        Opt::Value(_, row) => row.role != Some(Role::Unknown),
        Opt::Unlisted => false,
    }
}

/// Whether a word gives a command this option, alone, with its value or among
/// other letters.
pub fn has_option(name: &[u8], under: &[u8], word: &[u8], given: &[u8]) -> bool {
    if word == given || given.ends_with(b"=") && word.starts_with(given) {
        return true;
    }
    let ([b'-', letter], [b'-', letters @ ..]) = (given, word) else {
        return false;
    };
    let rows = of_command(name, under);
    let valued = |l: &u8| {
        rows.iter()
            .any(|r| r.role.is_some() && r.takes(&[b'-', *l]))
    };
    !letters.starts_with(b"-")
        && letters
            .iter()
            .take_while(|l| !valued(l))
            .any(|l| l == letter)
}

impl Row {
    // The letters of its `-[...]`.
    fn letter(&self, letter: u8) -> bool {
        self.place.split(' ').any(|item| {
            item.strip_prefix("-[")
                .is_some_and(|set| set.as_bytes().contains(&letter) && letter != b']')
        })
    }

    fn takes(&self, option: &[u8]) -> bool {
        listed(self.place, ' ', option) || self.takes_two(option) || self.takes_joined(option)
    }

    // Its value stands in the same word, or it may have none.
    fn takes_joined(&self, option: &[u8]) -> bool {
        listed(self.place, ' ', &[option, b"="].concat())
    }

    fn takes_two(&self, option: &[u8]) -> bool {
        listed(self.place, ' ', &[option, b"/2"].concat())
    }
}

/// How an option word reads.
enum Opt<'a> {
    Flag,
    /// Its value starts at this byte of the word, or is the next word.
    Value(Option<usize>, &'a Row),
    Unlisted,
}

fn option<'a>(rows: &[&'a Row], word: &[u8]) -> Opt<'a> {
    let valued = |option: &[u8]| rows.iter().find(|r| r.role.is_some() && r.takes(option));
    let flag = |option: &[u8]| rows.iter().any(|r| r.role.is_none() && r.takes(option));
    let equals = word.iter().position(|b| *b == b'=');
    // `--*`: another long option leaves the words after it what they are.
    let other = || match flag(b"--*") {
        true => Opt::Flag,
        false => Opt::Unlisted,
    };
    if let Some(at) = equals.filter(|_| word.starts_with(b"--")) {
        return match valued(&word[..at]) {
            Some(row) => Opt::Value(Some(at + 1), row),
            None => other(),
        };
    }
    if flag(word) {
        return Opt::Flag;
    }
    let next = |row: &'a Row, option: &[u8]| match row.takes_joined(option) {
        true => Opt::Unlisted,
        false => Opt::Value(None, row),
    };
    if let Some(row) = valued(word).filter(|_| equals.is_none()) {
        return next(row, word);
    }
    if word.starts_with(b"--") {
        return other();
    }
    for (at, letter) in word.iter().enumerate().skip(1) {
        let option = [b'-', *letter];
        if let Some(row) = valued(&option) {
            if at + 1 < word.len() {
                return Opt::Value(Some(at + 1), row);
            }
            return next(row, &option);
        }
        if !rows.iter().any(|r| r.role.is_none() && r.letter(*letter)) {
            return Opt::Unlisted;
        }
    }
    Opt::Flag
}

/// Whether the next word is the value of this option, for a command without
/// subcommands.
pub fn takes_next(name: &[u8], word: &[u8]) -> bool {
    let of_name = |row: &&Row| listed(row.commands, ',', name);
    let rows: Vec<&Row> = rows().filter(of_name).collect();
    word.starts_with(b"-") && matches!(option(&rows, word), Opt::Value(None, _))
}

/// What is known of a word after the command name.
#[derive(Clone, Copy, PartialEq)]
pub enum Arg<'a> {
    Known(&'a [u8]),
    /// One word that is no option.
    One,
    /// Any number of words, none of them an option.
    Many,
    /// Any number of words, options too.
    Any,
}

impl<'a> Arg<'a> {
    pub fn known(self) -> Option<&'a [u8]> {
        match self {
            Arg::Known(word) => Some(word),
            _ => None,
        }
    }
}

/// The roles of the words after the command name, each with the place in its
/// word where it starts. After a `Command` role the list ends: what follows
/// belongs to that command.
pub fn assign(name: &[u8], args: &[Arg<'_>]) -> Vec<(Role, usize)> {
    let words: Vec<Option<&[u8]>> = args.iter().map(|arg| arg.known()).collect();
    let words = &words[..];
    let is_option = |word: &[u8]| word.len() > 1 && word[0] == b'-';
    let unknown = |words: &[Option<&[u8]>]| -> Vec<(Role, usize)> {
        words
            .iter()
            .map(|word| match word {
                Some(word) if is_option(word) => (Role::Option, 0),
                _ => (Role::Unknown, 0),
            })
            .collect()
    };
    let all: Vec<&Row> = rows()
        .filter(|row| listed(row.commands, ',', name))
        .collect();
    let mut out: Vec<(Role, usize)> = Vec::new();
    let mut under: Vec<&Row> = all.iter().filter(|r| r.under == "-").copied().collect();
    if under.len() < all.len() {
        // The options before the subcommand, and the subcommand.
        let mut is_known = true;
        while let Some(Some(word)) = words.get(out.len()) {
            if !is_option(word) {
                break;
            }
            match option(&under, word) {
                Opt::Flag => out.push((Role::Option, 0)),
                Opt::Value(None, row) if out.len() + 1 < words.len() => {
                    let role = row.role.unwrap_or(Role::Unknown);
                    // `git -c` can change what the subcommand runs.
                    is_known &= role != Role::Unknown;
                    out.extend([(Role::Option, 0), (role, 0)]);
                }
                _ => {
                    is_known = false;
                    out.push((Role::Option, 0));
                }
            }
        }
        if !is_known {
            // It still runs in the folder that `-C` names.
            let mut roles = unknown(words);
            for (role, found) in roles.iter_mut().zip(out) {
                if found.0 == Role::Chdir {
                    *role = found;
                }
            }
            return roles;
        }
        for len in [2, 1] {
            let sub: Option<Vec<&[u8]>> = words[out.len()..].iter().take(len).copied().collect();
            let sub = sub.filter(|sub| sub.len() == len).unwrap_or_default();
            let found: Vec<&Row> = all
                .iter()
                .filter(|r| listed(r.under, ',', &sub.join(&b' ')))
                .copied()
                .collect();
            if !found.is_empty() {
                under = found;
                out.extend(vec![(Role::Name, 0); len]);
                break;
            }
        }
    }
    let first = out.len();
    if under.is_empty() || first == 0 && under.len() < all.len() {
        return unknown(words);
    }
    let mut given: Vec<&Row> = Vec::new();
    // The operands: their places among the words.
    let mut operands = Vec::new();
    let mut only_operands = false;
    let joins = |row: &&Row| row.place == "*" && row.role == Some(Role::Program("sh"));
    while out.len() < words.len() {
        let word = words[out.len()];
        // Before the operands have started, it may be any option. The values of
        // the options before it stay what they are.
        if args[out.len()] == Arg::Any
            && operands.is_empty()
            && under.iter().any(|r| r.place == "1")
        {
            out.extend(unknown(&words[out.len()..]));
            return out;
        }
        let Some(word) =
            word.filter(|w| !only_operands && (is_option(w) || option_like(&under, w)))
        else {
            let instead = |options: &str| {
                let mut options = options.split(' ');
                options.any(|o| given.iter().any(|row| row.takes(o.as_bytes())))
            };
            if under.iter().any(|r| {
                r.role == Some(Role::Command)
                    && r.place == (operands.len() + 1).to_string()
                    && !instead(r.unless)
            }) {
                break;
            }
            operands.push(out.len());
            out.push((Role::Unknown, 0));
            // The words that a shell gets as one text are its own, options too.
            let place = operands.len().to_string();
            only_operands |= under.iter().any(joins) && !under.iter().any(|r| r.place == place);
            continue;
        };
        if word == b"--" {
            only_operands = true;
            out.push((Role::Option, 0));
            continue;
        }
        match option(&under, word) {
            Opt::Flag => out.push((Role::Option, 0)),
            Opt::Value(at, row) => {
                given.push(row);
                let role = row.role.unwrap_or(Role::Unknown);
                match at {
                    Some(at) => out.push((role, at)),
                    None => {
                        out.push((Role::Option, 0));
                        if row.takes_two(word) {
                            out.push((Role::Value, 0));
                        }
                        out.push((role, 0));
                        out.truncate(words.len());
                    }
                }
            }
            // `echo` prints an option that it does not know.
            Opt::Unlisted if under.iter().any(|r| r.role == Some(Role::Printed)) => {
                operands.push(out.len());
                out.push((Role::Unknown, 0));
            }
            Opt::Unlisted => return unknown(words),
        }
    }
    let present = |options: &str| {
        options.split(' ').any(|option| {
            option != "-"
                && (given.iter().any(|row| row.takes(option.as_bytes()))
                    || words[first..]
                        .iter()
                        .flatten()
                        .any(|w| *w == option.as_bytes()))
        })
    };
    let count = operands.len();
    let mut positional = vec![false; out.len()];
    // Whether an operand is the same with more of them before it.
    let mut stays = vec![false; out.len()];
    for (i, at) in operands.into_iter().enumerate() {
        positional[at] = true;
        let is_later = |row: &&Row| {
            row.place == "last" || row.place.parse().is_ok_and(|place: usize| place > i)
        };
        stays[at] = !under.iter().any(is_later);
        let place = (i + 1).to_string();
        let row = under.iter().find(|row| {
            (row.place == place
                || row.place == "last" && count > 1 && i + 1 == count
                || row.place == "*")
                && !present(row.unless)
        });
        // An operand that another option displaced is one of the others.
        if let Some(role) = row.and_then(|row| row.role) {
            out[at].0 = role;
        }
    }
    let edited = |row: &&Row| row.role == Some(Role::Message) && present(row.unless);
    if under.iter().any(edited) {
        for slot in out.iter_mut().filter(|slot| slot.0 == Role::Message) {
            *slot = (Role::Unknown, 0);
        }
    }
    // A word that may be an option can take the one after it, and `-e` makes a
    // file of the first operand of grep.
    let opens = |row: &&Row| {
        row.role.is_some_and(|role| {
            !matches!(
                role,
                Role::Look | Role::Printed | Role::Value | Role::Command
            )
        })
    };
    if under.iter().any(opens) {
        for at in 0..out.len() {
            let certain = match out[at].0 {
                Role::Program("sh") => true,
                Role::Pattern | Role::Program(_) | Role::Filter | Role::Message => {
                    let (before, after) = (&args[..at], &args[at + 1..]);
                    !before.contains(&Arg::Any)
                        && (!positional[at]
                            || (stays[at] || !before.contains(&Arg::Many))
                                && (before.contains(&Arg::Known(b"--"))
                                    || !after
                                        .iter()
                                        .take_while(|arg| **arg != Arg::Known(b"--"))
                                        .any(|arg| *arg == Arg::Any)))
                }
                Role::Look | Role::Printed => !args[..at].contains(&Arg::Any),
                _ => true,
            };
            if !certain {
                out[at] = (Role::Unknown, 0);
            }
        }
    }
    if out.len() < words.len() {
        out.push((Role::Command, 0));
    }
    out
}

// `!` of find has no dash.
fn option_like(rows: &[&Row], word: &[u8]) -> bool {
    word == b"!" && rows.iter().any(|r| r.role.is_none() && r.takes(word))
}

/// The role of what a here-document gives the command.
pub(crate) fn stdin(name: &[u8], args: &[Arg<'_>]) -> Option<Role> {
    let word = |at: usize| args.get(at).and_then(|arg| arg.known()).unwrap_or_default();
    let sub = [word(0), b" ", word(1)].concat();
    let row = rows().find(|row| {
        row.place == "stdin"
            && listed(row.commands, ',', name)
            && (row.under == "-" || listed(row.under, ',', word(0)) || listed(row.under, ',', &sub))
    })?;
    row.role
}

/// Whether a program in this language could open a file, as far as its text
/// shows. Only jq filters, Go templates and the plain forms of sed and awk are
/// known not to.
pub fn can_open(language: &str, text: &[u8]) -> bool {
    let holds_any = |words: &[&str]| words.iter().any(|w| holds(text, w.as_bytes()));
    match language {
        "jq" => holds_any(&["import", "include"]),
        "template" => false,
        "awk" => {
            holds_any(&[
                "getline", "system", "ARGV", "ARGC", "SYMTAB", "FUNCTAB", "ENVIRON", "FILENAME",
                "close", "|", "@", "`",
            ]) || holds(text, b"print") && text.contains(&b'>')
        }
        "sed" => !sed_only_edits(text),
        _ => true,
    }
}

// A script of addresses, `s` and `y` without the flags that write or run, and
// the commands that print, delete or move lines.
fn sed_only_edits(script: &[u8]) -> bool {
    let mut at = 0;
    // The rest of a section that `end` closes, a backslash escaping it.
    let section = |mut at: usize, end: u8| loop {
        match script.get(at)? {
            b'\\' => at += 2,
            b if *b == end => return Some(at + 1),
            _ => at += 1,
        }
    };
    // The same for a regular expression. The seds disagree about a separator and
    // about a backslash before the end of a bracket.
    let expression = |mut at: usize, end: u8| loop {
        match script.get(at)? {
            b'\\' => at += 2,
            b if *b == end => return Some(at + 1),
            b'[' => {
                let len = bracket(&script[at..])?;
                let held = &script[at..at + len - 1];
                if held.contains(&end) || held.ends_with(b"\\") {
                    return None;
                }
                at += len;
            }
            _ => at += 1,
        }
    };
    while let Some(&c) = script.get(at) {
        at += 1;
        let after = match c {
            b's' | b'y' => {
                let Some(&end) = script.get(at).filter(|b| b.is_ascii_punctuation()) else {
                    return false;
                };
                let first = match c {
                    b's' => expression(at + 1, end),
                    _ => section(at + 1, end),
                };
                let Some(mut after) = first.and_then(|at| section(at, end)) else {
                    return false;
                };
                while script
                    .get(after)
                    .is_some_and(|b| b.is_ascii_digit() || b"gpIiM".contains(b))
                {
                    after += 1;
                }
                if !matches!(script.get(after), None | Some(b';' | b'\n' | b' ' | b'}')) {
                    return false;
                }
                Some(after)
            }
            b'/' => expression(at, b'/'),
            b'0'..=b'9'
            | b'$'
            | b','
            | b'~'
            | b'+'
            | b'!'
            | b';'
            | b' '
            | b'\n'
            | b'{'
            | b'}'
            | b'p'
            | b'd'
            | b'q'
            | b'n'
            | b'N'
            | b'g'
            | b'G'
            | b'h'
            | b'H'
            | b'x'
            | b'D'
            | b'P'
            | b'=' => Some(at),
            _ => None,
        };
        match after {
            Some(after) => at = after,
            None => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_of_the_table_is_a_row() {
        let lines = TABLE
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        for line in lines {
            assert!(row(line).is_some(), "{line}");
            assert_eq!(line.split('\t').count(), 5, "{line}");
        }
    }

    fn roles(line: &'static str) -> Vec<Role> {
        let mut words = line.split(' ');
        let name = words.next().unwrap();
        let arg = |word: &'static str| match word {
            "ONE" => Arg::One,
            "MANY" => Arg::Many,
            "ANY" => Arg::Any,
            word => Arg::Known(word.as_bytes()),
        };
        let args: Vec<_> = words.map(arg).collect();
        assign(name.as_bytes(), &args)
            .into_iter()
            .map(|r| r.0)
            .collect()
    }

    #[test]
    fn a_word_that_may_be_an_option_leaves_the_roles_open() {
        use Role::*;
        for (line, expected) in [
            ("grep a ANY", [Unknown, Read]),
            ("grep a MANY", [Pattern, Read]),
            ("grep a ONE", [Pattern, Read]),
            ("jq MANY .a", [Program("jq"), Read]),
            ("echo ANY a", [Printed, Printed]),
            ("echo a --b=c", [Printed, Printed]),
            ("printf -v a", [Option, Unknown]),
            ("ls ANY a", [Look, Look]),
        ] {
            assert_eq!(roles(line), expected, "{line}");
        }
        for (line, expected) in [
            ("grep -e a ANY", [Option, Pattern, Unknown]),
            ("grep -- a ANY", [Option, Pattern, Read]),
            ("grep a -- ANY", [Pattern, Option, Read]),
            ("grep ANY -e a", [Unknown, Option, Unknown]),
        ] {
            assert_eq!(roles(line), expected, "{line}");
        }
    }

    #[test]
    fn a_command_that_is_not_in_the_table_has_no_known_argument() {
        use Role::*;
        assert_eq!(roles("frobnicate a -x b"), [Unknown, Option, Unknown]);
        // Nor does one with an option, or a subcommand, that is not.
        assert_eq!(roles("grep --odd a b"), [Option, Unknown, Unknown]);
        assert_eq!(roles("git odd a"), [Unknown, Unknown]);
        assert_eq!(roles("gh -x pr"), [Option, Unknown]);
    }

    #[test]
    fn options_decide_what_the_operands_are() {
        use Role::*;
        for (line, expected) in [
            ("grep -rn a b c", vec![Option, Pattern, Read, Read]),
            ("grep -e a b", vec![Option, Pattern, Read]),
            ("grep -A3 a b", vec![Value, Pattern, Read]),
            ("grep a -f b", vec![Read, Option, Read]),
            ("grep -- -a b", vec![Option, Pattern, Read]),
            ("rg a -g b", vec![Pattern, Option, Filter]),
            ("cp a b c", vec![Read, Read, Write]),
            ("find . -name a", vec![Folder, Option, Filter]),
            ("git -C d commit -m a b", {
                vec![Option, Chdir, Name, Option, Message, Filter]
            }),
            // `-c` leaves open what the subcommand does, and not where.
            (
                "git -c a.b=c -C d --odd -C e show f",
                vec![
                    Option, Unknown, Option, Chdir, Option, Option, Chdir, Unknown, Unknown,
                ],
            ),
            ("git -c -C d show", vec![Option, Option, Unknown, Unknown]),
            ("git commit -e -m a", vec![Name, Option, Option, Unknown]),
            ("gh pr create --body=a", vec![Name, Name, Message]),
            (
                "gh api a --jq b",
                vec![Name, Unknown, Option, Program("jq")],
            ),
            ("sudo -u a cat b", vec![Option, Value, Command]),
            ("sh -c a", vec![Option, Program("sh")]),
        ] {
            assert_eq!(roles(line), expected, "{line}");
        }
    }

    #[test]
    fn a_value_that_only_the_same_word_gives_leaves_the_next_word_open() {
        use Role::*;
        for (line, expected) in [
            (
                "grep --context 3 a b",
                vec![Option, Unknown, Unknown, Unknown],
            ),
            ("grep --context=3 a b", vec![Value, Pattern, Read]),
            ("grep --color a b", vec![Option, Pattern, Read]),
            ("grep --color=always a b", vec![Value, Pattern, Read]),
            ("rg --context 3 a b", vec![Option, Value, Pattern, Read]),
            ("git grep --context 3 a", vec![Name, Option, Value, Pattern]),
            ("ag -C 3 a b", vec![Option, Unknown, Unknown, Unknown]),
            ("ag -nC 3 a b", vec![Option, Unknown, Unknown, Unknown]),
            ("ag -nC3 a b", vec![Value, Pattern, Read]),
            ("ag -C= a b", vec![Value, Pattern, Read]),
            ("git diff -U 3", vec![Unknown, Option, Unknown]),
            ("git diff -U3 a", vec![Name, Value, Filter]),
        ] {
            assert_eq!(roles(line), expected, "{line}");
        }
    }

    #[test]
    fn only_sed_scripts_that_edit_lines_open_no_file() {
        for script in [
            "s/a/b/g",
            "1,5p",
            "/x/d",
            "s|a|b|;s/c/d/p",
            "$!N",
            "/a\\/b/,/c/{p;d}",
            "s/.*\\[([0-9.]+)[[:blank:]\\t]*/[\\1/",
            "y/[/x/",
        ] {
            assert!(sed_only_edits(script.as_bytes()), "{script}");
        }
        for script in [
            "r x",
            "s/a/b/w x",
            "s/a/b/e",
            "1e x",
            "w x",
            "s/a/b",
            "a x",
            "s/[/]/w x/p",
            "s/[\\]/w x/]/p/",
            "s/[a/b/",
        ] {
            assert!(!sed_only_edits(script.as_bytes()), "{script}");
        }
    }
}
