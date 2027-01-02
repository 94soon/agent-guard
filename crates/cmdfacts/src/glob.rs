//! Patterns of file names.

use crate::text::find;

/// Whether `text` fits a pattern of literals, `*` and `?`, where `*` also stands
/// for a `/`.
pub fn fits(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t, mut star) = (0, 0, None);
    while t < text.len() {
        if pattern.get(p) == Some(&b'*') {
            star = Some((p, t));
            p += 1;
        } else if pattern.get(p) == Some(&text[t]) {
            p += 1;
            t += 1;
        } else if pattern.get(p) == Some(&b'?') && text[t] != b'/' {
            p += 1;
            t += 1 + text[t + 1..].iter().take_while(|b| goes_on(**b)).count();
        } else if let Some((at, from)) = star {
            star = Some((at, from + 1));
            p = at + 1;
            t = from + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|b| *b == b'*')
}

// Whether a byte is part of the character before it.
fn goes_on(byte: u8) -> bool {
    byte & 0xc0 == 0x80
}

/// Whether a glob of a shell and a pattern with `*` and `?` can stand for the
/// same name. All characters outside ASCII are taken for one.
pub fn meets(glob: &[u8], pattern: &[u8]) -> bool {
    let bytes = |text: &[u8]| -> Vec<u8> {
        let starts = text.iter().filter(|b| !goes_on(**b));
        starts
            .map(|b| if b.is_ascii() { *b } else { 0xff })
            .collect()
    };
    let (glob, pattern) = (bytes(glob), bytes(pattern));
    // Any bracket stands for one character here, and one whose end the shells
    // read differently, with what follows, for any.
    let mut one = Vec::with_capacity(glob.len());
    for (count, part) in glob.split(|b| *b == b'/').enumerate() {
        if count > 0 {
            one.push(b'/');
        }
        // No bracket starts behind the last `]`, and none is looked for there.
        let last = part.iter().rposition(|b| *b == b']');
        let mut at = 0;
        while at < part.len() {
            if part[at] != b'[' || last.is_none_or(|last| at > last) {
                one.push(part[at]);
                at += 1;
            } else if let Some(len) = bracket(&part[at..]) {
                one.push(b'?');
                at += len;
            } else {
                one.push(b'*');
                break;
            }
        }
    }
    // ok[j]: the glob from its byte i on meets the pattern from its byte j on.
    let mut ok = vec![false; pattern.len() + 1];
    for i in (0..=one.len()).rev() {
        let below = ok.clone();
        let w = one.get(i).copied();
        for j in (0..=pattern.len()).rev() {
            let n = pattern.get(j).copied();
            let in_part = |b: Option<u8>| b.is_some_and(|b| b != b'/');
            ok[j] = match (w, n) {
                (None, None) => true,
                (Some(b'*'), _) => below[j] || in_part(n) && ok[j + 1],
                (_, Some(b'*')) => ok[j + 1] || in_part(w) && below[j],
                (Some(b'?'), _) => in_part(n) && below[j + 1],
                (_, Some(b'?')) => in_part(w) && below[j + 1],
                (Some(w), Some(n)) => w == n && below[j + 1],
                _ => false,
            };
        }
    }
    ok[0]
}

/// The length of the bracket `glob` starts with, where every shell ends it at the
/// same place. A `]` that comes first is one of its letters.
pub fn bracket(glob: &[u8]) -> Option<usize> {
    let mut at = match glob {
        // dash takes `^` for a letter.
        [b'[', b'^', b']', ..] => return None,
        [b'[', b'!' | b'^', ..] => 2,
        [b'[', ..] => 1,
        _ => return None,
    };
    at += usize::from(glob.get(at) == Some(&b']'));
    loop {
        match glob.get(at..)? {
            [b']', ..] => return Some(at + 1),
            // `[:alpha:]`
            [b'[', kind @ (b':' | b'.' | b'='), more @ ..] => {
                at += 4 + find(more, &[*kind, b']'])?;
            }
            [_, ..] => at += 1,
            [] => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_star_of_a_pattern_also_stands_for_folders() {
        for (pattern, text, expected) in [
            ("*.pem", "a/b.pem", true),
            ("*/a/*", "/x/a/b/c", true),
            ("a*b*c", "a1b2b3c", true),
            ("a*b", "a1c", false),
            ("a", "ab", false),
            ("", "", true),
            ("a?c", "abc", true),
            ("a?c", "aéc", true),
            ("a?c", "ac", false),
            ("a?c", "a/c", false),
        ] {
            assert_eq!(
                fits(pattern.as_bytes(), text.as_bytes()),
                expected,
                "{pattern} {text}"
            );
        }
    }

    #[test]
    fn a_glob_meets_a_pattern_that_can_stand_for_the_same_name() {
        for (glob, pattern, expected) in [
            ("*.pem", "*.pem", true),
            ("a*", "*.pem", true),
            ("*.txt", "*.pem", false),
            ("a/*", "*.pem", false),
            ("id_[re]sa", "id_rsa", true),
            ("[[:alpha:]]d_rsa", "id_rsa", true),
            ("?.p?m", "*.pem", true),
            ("??", "id_rsa", false),
            ("config", "*", true),
            ("c*g", "config", true),
            ("c?nfi[a-g]", "config", true),
            ("*x", "id_*", true),
            ("a/*", "a/b/c", false),
            ("", "config", false),
            ("[![:digit:]]onfi[[=g=]]", "config", true),
            ("[]c]onfig", "config", true),
            ("[^]x]onfig", "config", true),
            ("c[[:x]fig", "config", true),
            ("[[:alpha:]]onfig", "a/config", false),
            ("a[b/config", "a[b/config", true),
            ("caf?", "café", true),
            ("cafe", "caf?", true),
            ("a/b", "a?b", false),
        ] {
            assert_eq!(
                meets(glob.as_bytes(), pattern.as_bytes()),
                expected,
                "{glob} {pattern}"
            );
        }
    }

    #[test]
    fn a_bracket_ends_where_all_shells_end_it() {
        for (glob, len) in [
            ("[ab]c", Some(4)),
            ("[]a]", Some(4)),
            ("[!]a]", Some(5)),
            ("[[:alpha:]x]", Some(12)),
            ("[^]a]", None),
            ("[a", None),
            ("a", None),
        ] {
            assert_eq!(bracket(glob.as_bytes()), len, "{glob}");
        }
    }
}
