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

/// What follows the last `/`.
pub fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|b| *b == b'/').next().unwrap_or(path)
}
