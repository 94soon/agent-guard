//! Small questions about a text of bytes.

/// What a command substitution gives for this output: without NUL bytes and
/// without the newlines at the end.
pub(crate) fn captured(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.retain(|b| *b != 0);
    while bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    bytes
}

pub fn find(text: &[u8], word: &[u8]) -> Option<usize> {
    memchr::memmem::find(text, word)
}

pub fn holds(text: &[u8], word: &[u8]) -> bool {
    find(text, word).is_some()
}

/// Whether `word` is in a list separated by single blanks.
pub fn is_one_of(word: &[u8], list: &str) -> bool {
    list.split(' ').any(|item| item.as_bytes() == word)
}

pub fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The length of the variable name `text` starts with.
pub fn name_len(text: &[u8]) -> usize {
    match text.first() {
        Some(b) if b.is_ascii_alphabetic() || *b == b'_' => {
            text.iter().take_while(|b| is_name_byte(**b)).count()
        }
        _ => 0,
    }
}

/// Where the commands start in what follows a `${`, or None if it is the name of
/// a variable: `${ date; }`, `${| date; }` and, in zsh, `${{name} date }`.
pub fn commands_at(inner: &[u8]) -> Option<usize> {
    let mut at = 0;
    while inner[at..].starts_with(b"\\\n") {
        at += 2;
    }
    match inner.get(at)? {
        b' ' | b'\t' | b'\n' => Some(at),
        b'|' => Some(at + 1),
        b'{' => {
            let name = name_len(&inner[at + 1..]);
            let end = at + 1 + name;
            let ends = matches!(inner[end..], [b'}', b' ' | b'\t' | b'\n', ..]);
            (name > 0 && ends).then_some(end + 1)
        }
        _ => None,
    }
}

/// What follows the last `/`.
pub fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|b| *b == b'/').next().unwrap_or(path)
}
