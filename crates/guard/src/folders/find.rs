//! What `find` gives on. No exclusion of the search behind it holds for a file
//! that it gets by name.

use cmdfacts::{Fact, Word};

use super::{Folders, Search, Takes, Tool};
use crate::held::Walk;

/// Whether a word makes `find` run a command.
pub fn runs(word: Option<&[u8]>) -> bool {
    matches!(word, Some(b"-exec" | b"-execdir" | b"-ok" | b"-okdir"))
}

/// The search of a `find` in the folder `here`, with these words behind its name.
pub fn search(here: &Folders, words: &[&Word]) -> Search {
    let values: Vec<Option<&[u8]>> = words
        .iter()
        .map(|w| match &w.value {
            Fact::Known(values) if values.len() == 1 => Some(&values[0].bytes[..]),
            _ => None,
        })
        .take_while(|value| !runs(*value))
        .collect();
    let is_flag = |v: &&Option<&[u8]>| matches!(v, Some(b"-H" | b"-L" | b"-P" | b"-E"));
    let skip = values.iter().take_while(is_flag).count();
    let is_folder = |v: &&Option<&[u8]>| !matches!(v, Some([b'-' | b'(' | b'!', ..]));
    let mut folders: Vec<&Option<&[u8]>> = values[skip..].iter().take_while(is_folder).collect();
    let rest = &values[skip + folders.len()..];
    if folders.is_empty() {
        folders.push(&Some(b"."));
    }
    let place =
        |folder: &Option<&[u8]>| folder.map_or_else(Folders::unknown, |folder| here.below(folder));
    let follows = |value: &Option<&[u8]>| matches!(value, Some(b"-L" | b"-follow"));
    Search {
        tool: Tool::Grep,
        place: None,
        folders: Folders::all(folders.into_iter().map(place)),
        walk: Walk {
            follows_links: values.iter().any(follows),
            is_flat: false,
        },
        takes: takes(rest),
        is_top: false,
    }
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
