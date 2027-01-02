//! What `find` gives on. No exclusion of the search behind it holds for a file
//! that it gets by name, so that they go into the `find` itself.

use cmdfacts::{Fact, Word, literal};

use super::{Folders, Place, Search, Takes, Tool};
use crate::held::Walk;

/// Whether a word makes `find` run a command.
pub fn runs(word: Option<&[u8]>) -> bool {
    matches!(word, Some(b"-exec" | b"-execdir" | b"-ok" | b"-okdir"))
}

// Goes on after the command of an `-exec`, which ends with `;` or `{} +`.
fn skip_run<'a>(rest: &mut impl Iterator<Item = Option<&'a [u8]>>) {
    let mut last = None;
    rest.find(|word| {
        let is_end = *word == Some(b";") || *word == Some(b"+") && last == Some(&b"{}"[..]);
        last = *word;
        is_end
    });
}

/// The search of a `find` in the folder `here`, whose `words` start with its
/// name. `sure` tells whether the text may take more words, and `enters` whether
/// a folder it finds is read with all that is in it.
pub fn search(here: &Folders, words: &[&Word], sure: bool, enters: bool) -> Search {
    let mut each = words[1..].iter().map(|w| match &w.value {
        Fact::Known(values) if values.len() == 1 => Some(&values[0].bytes[..]),
        _ => None,
    });
    let mut values: Vec<Option<&[u8]>> = Vec::new();
    while let Some(value) = each.next() {
        values.push(value);
        if runs(value) {
            skip_run(&mut each);
        }
    }
    let is_flag = |v: &&Option<&[u8]>| matches!(v, Some(b"-H" | b"-L" | b"-P" | b"-E"));
    let skip = values.iter().take_while(is_flag).count();
    let is_folder = |v: &&Option<&[u8]>| !matches!(v, Some([b'-' | b'(' | b'!', ..]));
    let mut folders: Vec<&Option<&[u8]>> = values[skip..].iter().take_while(is_folder).collect();
    let rest = &values[skip + folders.len()..];
    // These hold for the whole search and come before its tests.
    let ahead = |v: &Option<&[u8]>| match v {
        Some(b"-maxdepth" | b"-mindepth") => 2,
        Some(b"-xdev" | b"-mount" | b"-depth" | b"-follow") => 1,
        _ => 0,
    };
    let mut before = skip + folders.len();
    while let Some(more @ 1..) = values.get(before).map(ahead) {
        before += more;
    }
    let shape = shape(words, before).filter(|_| {
        // An option in front that is not read here, such as `-f FOLDER`.
        !matches!(
            values.get(skip),
            Some(Some([b'-', _] | [b'-', b'O' | b'D', ..]))
        ) && !values.contains(&Some(b"-files0-from"))
    });
    let only_files = shape == Some(Shape::Plain)
        && values
            .windows(2)
            .any(|v| v == [Some(&b"-type"[..]), Some(b"f")])
        && !values
            .iter()
            .any(|v| matches!(v, Some(b"!" | b"-not" | b"(")));
    let sure = sure && (!enters || only_files);
    let place = shape.filter(|_| sure).map(|shape| Place::Tests {
        start: words[before].span.end,
        end: words[words.len() - 1].span.end,
        is_split: shape == Shape::Split,
    });
    if folders.is_empty() {
        folders.push(&Some(b"."));
    }
    let below =
        |folder: &Option<&[u8]>| folder.map_or_else(Folders::unknown, |folder| here.below(folder));
    let follows = |value: &Option<&[u8]>| matches!(value, Some(b"-L" | b"-follow"));
    Search {
        tool: Tool::Find,
        place,
        folders: Folders::all(folders.into_iter().map(below)),
        walk: Walk {
            follows_links: values.iter().any(follows),
            ..Walk::default()
        },
        takes: takes(rest),
        is_top: false,
        reads_commits: false,
    }
}

#[derive(PartialEq)]
enum Shape {
    /// Each test and action counts only where those before it hold.
    Plain,
    /// A `-o` or a `,` stands outside of all parentheses.
    Split,
}

// The shape of the expression after `words[before]`. None where a word that only
// the running shell knows may be a part of it.
fn shape(words: &[&Word], before: usize) -> Option<Shape> {
    let mut rest = words.get(before + 1..)?.iter().map(|word| literal(word));
    let mut depth = 0usize;
    let mut shape = Shape::Plain;
    while let Some(word) = rest.next() {
        match word? {
            b"(" => depth += 1,
            b")" => depth = depth.checked_sub(1)?,
            b"-o" | b"-or" | b"," if depth == 0 => shape = Shape::Split,
            word if runs(Some(word)) => skip_run(&mut rest),
            _ => {}
        }
    }
    (depth == 0).then_some(shape)
}

// The names that the expression lets through.
fn takes(expression: &[Option<&[u8]>]) -> Takes {
    let mut rest = expression.iter();
    let mut ways = vec![Vec::new()];
    let mut not = Vec::new();
    let mut last: Option<&[u8]> = None;
    while let Some(value) = rest.next() {
        let is_negated = matches!(last, Some(b"!" | b"-not"));
        match value {
            Some(b"-name" | b"-iname") => {
                let pattern = rest.next().copied().flatten();
                let pattern = pattern.filter(|p| !p.contains(&b'\\'));
                match pattern {
                    Some(p) if is_negated && !p.iter().any(|b| b"?[".contains(b)) => {
                        not.push(p.to_vec());
                    }
                    Some(p) if !is_negated => {
                        ways.last_mut()
                            .expect("it starts with one")
                            .push(p.to_vec());
                    }
                    _ => {}
                }
            }
            Some(b"-o" | b"-or" | b",") => ways.push(Vec::new()),
            // `! ( ... )` turns the names in it around.
            Some(b"(" | b"!" | b"-not") if is_negated => return Takes::All,
            None => return Takes::All,
            _ => {}
        }
        last = *value;
    }
    if ways.len() > 1 {
        not.clear();
    }
    Takes::Named { ways, not }
}
