//! Tells the checksums of a lockfile from secrets.

use std::sync::LazyLock;

use regex::bytes::Regex;

/// The lockfiles, and where the checksum stands in a line of each: the first
/// group of the pattern.
const CHECKSUMS: [(&str, &str); 5] = [
    ("go.sum", r"^\S+\s+\S+\s+(h1:[A-Za-z0-9+/]{43}=)\s*$"),
    (
        "package-lock.json",
        r#"(?:^|[{,])\s*"integrity"\s*:\s*"(SRI)""#,
    ),
    (
        "yarn.lock",
        r"^\s+(?:integrity|checksum:)\s*(SRI|(?:[0-9a-z]+/)?(?:[0-9a-f]{64}|[0-9a-f]{128}))\s*$",
    ),
    ("Cargo.lock", r#"^checksum\s*=\s*"([0-9a-f]{64})"\s*$"#),
    ("uv.lock", r#"[{,]\s*hash\s*=\s*"(sha256:[0-9a-f]{64})""#),
];

const SRI: &str = "(?:sha1-[A-Za-z0-9+/]{27}=|sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64}\
                   |sha512-[A-Za-z0-9+/]{86}==)";

static PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let pattern = |(_, checksum): &(&str, &str)| {
        Regex::new(&checksum.replace("SRI", SRI)).expect("the patterns are tested")
    };
    CHECKSUMS.iter().map(pattern).collect()
});

/// The place of a lockfile in the table.
#[derive(Clone, Copy)]
pub struct Kind(usize);

impl Kind {
    pub fn of(path: &str) -> Option<Kind> {
        let name = path.rsplit('/').next()?;
        CHECKSUMS.iter().position(|row| row.0 == name).map(Kind)
    }

    /// Whether all of `start..end` belongs to checksums.
    pub fn is_checksum(self, text: &[u8], start: usize, end: usize) -> bool {
        // A lockfile can be long, and a checksum is on one line.
        let from = text[..start].iter().rposition(|b| *b == b'\n');
        let from = from.map_or(0, |at| at + 1);
        let to = text[end..].iter().position(|b| *b == b'\n');
        let to = to.map_or(text.len(), |at| end + at);
        let found = PATTERNS[self.0].captures_iter(&text[from..to]);
        let mut checksums = found.filter_map(|line| line.get(1));
        checksums.any(|sum| from + sum.start() <= start && end <= from + sum.end())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_checksum_field_of_the_named_file_counts() {
        let base64 = |len: usize| "Ab1+".repeat(len / 4 + 1)[..len].to_owned();
        let hex = |len: usize| "0a1b".repeat(len / 4);
        let sri = format!("sha512-{}==", base64(86));
        for (path, line, value) in [
            (
                "a/go.sum",
                "example.com/a v1.0.0 VALUE",
                format!("h1:{}=", base64(43)),
            ),
            (
                "package-lock.json",
                "  \"integrity\": \"VALUE\",",
                sri.clone(),
            ),
            ("yarn.lock", "  integrity VALUE", sri),
            ("yarn.lock", "  checksum: 10c0/VALUE", hex(128)),
            ("Cargo.lock", "checksum = \"VALUE\"", hex(64)),
            (
                "uv.lock",
                "sdist = { url = \"x\", hash = \"VALUE\" }",
                format!("sha256:{}", hex(64)),
            ),
        ] {
            let text = format!("first line\n{}\nlast line", line.replace("VALUE", &value));
            let start = text.find(&value).unwrap();
            let is_checksum = |text: &str, start, end| {
                Kind::of(path)
                    .unwrap()
                    .is_checksum(text.as_bytes(), start, end)
            };
            assert!(is_checksum(&text, start, start + value.len()), "{text}");
            // More than the checksum, and what stands before it in the line.
            assert!(!is_checksum(&text, 0, start + value.len()), "{text}");
            let line = "first line\n".len();
            assert!(!is_checksum(&text, line, start), "{text}");
            let long = text.replace(&value, &format!("{value}x"));
            assert!(!is_checksum(&long, start, start + value.len()), "{long}");
            // A field of another name.
            let other = format!("token_VALUE = {value}x");
            let start = other.find(&value).unwrap();
            assert!(!is_checksum(&other, start, start + value.len()), "{other}");
        }
        assert!(Kind::of("a/go.sum.txt").is_none());
    }
}
