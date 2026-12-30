//! Tells the checksums of a lockfile from secrets.

use std::ops::Range;
use std::sync::LazyLock;

use memchr::{memchr, memrchr};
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
}

/// The checksums in the text of a lockfile. It keeps those of the last line, because
/// a lockfile can be a single one, and nothing may read it for each value.
pub struct Checksums<'a> {
    kind: Kind,
    text: &'a [u8],
    line: Range<usize>,
    places: Vec<Range<usize>>,
}

impl<'a> Checksums<'a> {
    /// None if `path` names no lockfile.
    pub fn of(path: &str, text: &'a [u8]) -> Option<Self> {
        let mut checksums = Checksums {
            kind: Kind::of(path)?,
            text,
            line: 0..0,
            places: Vec::new(),
        };
        checksums.read_line(0);
        Some(checksums)
    }

    fn read_line(&mut self, at: usize) {
        let from = memrchr(b'\n', &self.text[..at]).map_or(0, |at| at + 1);
        let to = memchr(b'\n', &self.text[at..]).map_or(self.text.len(), |n| at + n);
        let found = PATTERNS[self.kind.0].captures_iter(&self.text[from..to]);
        let places = found.filter_map(|line| line.get(1));
        self.places = places
            .map(|sum| from + sum.start()..from + sum.end())
            .collect();
        self.line = from..to;
    }

    /// Whether all of `start..end` belongs to a checksum, which is on one line.
    pub fn hold(&mut self, start: usize, end: usize) -> bool {
        if !(self.line.start..=self.line.end).contains(&start) {
            self.read_line(start);
        }
        let next = self.places.partition_point(|sum| sum.end < end);
        self.places.get(next).is_some_and(|sum| sum.start <= start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::assert_in_proportion;

    #[test]
    fn a_lockfile_of_one_line_takes_time_in_proportion() {
        let field = format!("\"integrity\":\"sha512-{}==\",", "a1".repeat(43));
        let first = "\"integrity\":\"".len();
        assert_in_proportion(300, |fields| {
            let text = field.repeat(fields);
            let mut checksums = Checksums::of("package-lock.json", text.as_bytes()).unwrap();
            for at in (first..text.len()).step_by(field.len()) {
                assert!(checksums.hold(at, at + field.len() - first - 2));
            }
        });
    }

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
                let checksums = Checksums::of(path, text.as_bytes());
                checksums.unwrap().hold(start, end)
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
