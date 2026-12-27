//! The personal exceptions of a policy pack: findings that the user let through
//! by their exact value.

use std::fs;
use std::path::Path;

use secret_filter::Found;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{names_rule, Error};

/// The exceptions that apply to the place of a check. The CLI selects them and
/// marks those that are `expired` or `forbidden`.
#[derive(Default)]
pub(super) struct Exceptions {
    all: Vec<Value>,
    /// The places in `all` of those that let a finding through.
    used: Vec<usize>,
    /// The places in `all` of those that match a finding but may not be used.
    unusable: Vec<usize>,
}

impl Exceptions {
    pub(super) fn read(file: &Path) -> Result<Exceptions, Error> {
        let text = fs::read(file).map_err(|e| format!("the exceptions cannot be read: {e}"))?;
        let all = serde_json::from_slice(&text)
            .map_err(|_| "the exceptions are not a JSON array".to_owned())?;
        Ok(Exceptions {
            all,
            ..Exceptions::default()
        })
    }

    /// Removes the findings of `text` that an exception lets through.
    pub(super) fn apply(&mut self, text: &[u8], found: &mut Vec<Found>) {
        if self.all.is_empty() {
            return;
        }
        found.retain(|item| {
            let (blocked, usable): (Vec<usize>, Vec<usize>) = (0..self.all.len())
                .filter(|&i| matches(&self.all[i]["scope"]["finding"], text, item))
                .partition(|&i| self.all[i]["expired"] == true || self.all[i]["forbidden"] == true);
            let keep = usable.is_empty();
            let (list, matched) = if keep {
                (&mut self.unusable, blocked)
            } else {
                (&mut self.used, usable)
            };
            list.extend(matched);
            keep
        });
        for list in [&mut self.used, &mut self.unusable] {
            list.sort_unstable();
            list.dedup();
        }
    }

    /// `{"used": [...], "unusable": [...]}` with the exceptions as they came.
    pub(super) fn report(&self) -> String {
        let pick = |list: &[usize]| {
            list.iter()
                .map(|&i| self.all[i].clone())
                .collect::<Vec<_>>()
        };
        json!({"used": pick(&self.used), "unusable": pick(&self.unusable)}).to_string()
    }
}

/// Whether the finding has the rule, the value and, when the exception names
/// one, the key of `scope.finding`.
fn matches(scope: &Value, text: &[u8], found: &Found) -> bool {
    let field = |name: &str| scope[name].as_str();
    let value = &text[found.start..found.end];
    let same_value = if let Some(exact) = field("value") {
        exact.as_bytes() == value
    } else if let Some(sum) = field("value_sha256") {
        format!("{:x}", Sha256::digest(value)) == sum
    } else {
        is_uuid(value)
    };
    same_value
        && field("rule").is_some_and(|rule| names_rule(rule, found))
        && field("key").is_none_or(|key| name_before(text, found.start) == key.as_bytes())
}

fn is_uuid(value: &[u8]) -> bool {
    value.len() == 36
        && value.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// The name that the value at `start` is assigned to, as in `"clientId": "`.
fn name_before(text: &[u8], start: usize) -> &[u8] {
    let is_name = |b: &u8| b.is_ascii_alphanumeric() || b"_.$-".contains(b);
    let before = &text[..start];
    let end = before.iter().rposition(is_name).map_or(0, |i| i + 1);
    let between = &before[end..];
    if between.contains(&b'\n') || !between.iter().any(|b| b"=:".contains(b)) {
        return b"";
    }
    let start = before[..end]
        .iter()
        .rposition(|b| !is_name(b))
        .map_or(0, |i| i + 1);
    &before[start..end]
}
