use std::fs;

use secret_filter_fake::{fake, seed};

use super::*;
use crate::tests::Folder;

fn rules(found: Result<Vec<Found>, Error>) -> Vec<String> {
    let found = found.unwrap_or_else(|error| panic!("{error}"));
    found.iter().map(|item| item.rule.to_string()).collect()
}

#[test]
fn each_place_acts_on_its_own_findings() {
    let scanner = Scanner::default();
    let none = IgnoreList::default();
    for (rule, masks, blocks) in [
        ("github-pat", true, true),
        ("jwt", true, true),
        ("vendor-token", true, true),
        ("bearer-token", true, false),
        ("url-login", true, false),
        ("assigned-value", true, false),
        ("generic-api-key", false, true),
        ("generic-named-value", false, false),
        ("generic-joined-reference-id", false, true),
        ("generic-joined-idempotency-key", false, true),
    ] {
        let text = fake(rule, seed()).text;
        let text = text.as_bytes();
        let held = |found| rules(found).iter().any(|found| found == rule);
        assert!(held(scanner.find_in_prompt(text)), "{rule}");
        assert_eq!(held(scanner.find_in_output(text, &[])), masks, "{rule}");
        assert_eq!(held(scanner.find_in_input(text, None)), blocks, "{rule}");
        let in_repository = scanner.find_in_repository(text, Some("a.txt"), &[], &none);
        assert_eq!(held(in_repository), blocks, "{rule}");
    }
}

#[test]
fn an_allow_comment_counts_in_the_repository_alone() {
    let text = format!("{} # gitleaks:allow\n", fake("jwt", seed()).text);
    let scanner = Scanner::default();
    let none = IgnoreList::default();
    let in_repository = scanner.find_in_repository(text.as_bytes(), Some("a"), &[], &none);
    assert_eq!(rules(in_repository), [""; 0]);
    assert_eq!(
        rules(scanner.find_in_input(text.as_bytes(), Some("a"))),
        ["jwt"]
    );
}

#[test]
fn known_values_are_found_in_output() {
    let scanner = Scanner::default();
    let found = scanner.find_in_output(b"a plain-word b plain-word", &["plain-word"]);
    let places: Vec<_> = found.unwrap().iter().map(|f| (f.start, f.end)).collect();
    assert_eq!(places, [(2, 12), (15, 25)]);
}

#[test]
fn a_checksum_of_a_lockfile_is_no_secret() {
    let scanner = Scanner::default();
    let none = IgnoreList::default();
    let hash = fake("generic-api-key", seed());
    let hash = hash.value().chars().filter(char::is_ascii_alphanumeric);
    let hash: String = hash.cycle().take(43).collect();
    let token = fake("jwt", seed());
    let text = format!("example.com/token v1.0.0 h1:{hash}=\n{}\n", token.value());
    let blocked = |path| {
        [
            rules(scanner.find_in_input(text.as_bytes(), Some(path))),
            rules(scanner.find_in_repository(text.as_bytes(), Some(path), &[], &none)),
        ]
    };
    assert_eq!(blocked("a/go.sum"), [["jwt"], ["jwt"]]);
    assert_eq!(
        blocked("a/sums"),
        [["generic-api-key", "jwt"], ["generic-api-key", "jwt"]]
    );
}

#[test]
fn an_ignore_file_covers_a_rule_at_a_line_of_a_file() {
    let folder = Folder::new("ignore");
    let heuristic = fake("generic-api-key", seed()).text;
    let token = fake("jwt", seed()).text;
    let text = format!("first\n{heuristic}\n{token}\n");
    let line = 3 + heuristic.matches('\n').count();
    let scanner = Scanner::default();
    for (entry, left) in [
        ("# a.txt:generic-api-key:2", &["generic-api-key", "jwt"][..]),
        ("a.txt:generic-api-key:2", &["jwt"]),
        ("a.txt:agent-guard-reference-id-concatenation:2", &["jwt"]),
        ("b.txt:generic-api-key:2", &["generic-api-key", "jwt"]),
        ("a.txt:generic-api-key:1", &["generic-api-key", "jwt"]),
        (&format!("a.txt:jwt:{line}"), &["generic-api-key"]),
        // The old name stands for no rule with a sure shape.
        (
            &format!("a.txt:generic-api-key:{line}"),
            &["generic-api-key", "jwt"],
        ),
    ] {
        fs::write(folder.path().join(IGNORE_FILE), entry).unwrap();
        let ignored = IgnoreList::read(&[&folder.path().join("missing"), folder.path()]).unwrap();
        let found = scanner.find_in_repository(text.as_bytes(), Some("a.txt"), &[], &ignored);
        let mut found = rules(found);
        found.dedup();
        assert_eq!(found, left, "{entry}");
    }
    folder.make("folder/.gitleaksignore");
    assert!(IgnoreList::read(&[&folder.path().join("folder")]).is_err());
}

#[test]
fn the_pieces_of_a_large_text_share_their_ends() {
    for text in [
        vec![b'a'; MAX_INPUT_BYTES * 2],
        b"0123456789abcde\n".repeat(MAX_INPUT_BYTES / 8),
    ] {
        let pieces = pieces(&text);
        assert_eq!(pieces[0].start, 0);
        assert_eq!(pieces.last().unwrap().end, text.len());
        for pair in pieces.windows(2) {
            assert!(pair[0].len() <= PIECE_BYTES);
            assert!(pair[0].end - pair[1].start >= PIECE_OVERLAP);
            if text[15] == b'\n' {
                assert_eq!(text[pair[1].start - 1], b'\n');
            }
        }
    }
}

#[test]
fn a_large_text_is_searched_to_its_end() {
    let token = fake("jwt", seed()).text;
    let mut text = b"0123456789abcde\n".repeat(MAX_INPUT_BYTES / 16 + 1);
    let lines = text.len() / 16;
    text.extend(token.as_bytes());
    let found = Scanner::default().find_in_input(&text, None).unwrap();
    let [found] = &found[..] else {
        panic!("{} findings", found.len());
    };
    assert_eq!((&*found.rule, found.line), ("jwt", lines + 1));
}

#[test]
fn a_configuration_adds_to_the_built_in_rules_or_replaces_them() {
    let folder = Folder::new("config");
    let write = |name: &str, text: &str| {
        let file = folder.path().join(name);
        fs::write(&file, text).unwrap();
        file
    };
    let rule = |id: &str| format!("[[rules]]\nid = \"{id}\"\nregex = '''{id}-[0-9]+'''\n");
    let token = fake("jwt", seed()).text;
    let text = format!("mine-1 base-1\n{token}");
    let text = text.as_bytes();

    let alone = write("alone.toml", &rule("mine"));
    let scanner = Scanner::with_config(&alone, false).unwrap();
    assert_eq!(rules(scanner.find_in_input(text, None)), ["mine"]);
    // Output is masked by the built-in rules all the same.
    assert!(rules(scanner.find_in_output(text, &[])).contains(&"jwt".to_owned()));

    let base = write(
        "base.toml",
        &format!("[Extend]\nuseDefault = true\n{}", rule("base")),
    );
    let extended = write(
        "extended.toml",
        &format!("[extend]\npath = '{}'\n{}", base.display(), rule("mine")),
    );
    let scanner = Scanner::with_config(&extended, false).unwrap();
    let mut found = rules(scanner.find_in_input(text, None));
    found.sort();
    assert_eq!(found, ["base", "jwt", "mine"]);

    let relative = write("relative.toml", "[extend]\npath = 'base.toml'\n");
    let broken = write("broken.toml", "[[rules]\n");
    let bad_rule = write("bad.toml", "[[rules]]\nid = \"a\"\nregex = '''('''\n");
    for file in [
        relative,
        broken,
        bad_rule,
        folder.path().join("missing.toml"),
    ] {
        let error = Scanner::with_config(&file, false).err().expect("no error");
        assert!(
            error.to_string().contains(&*file.to_string_lossy()),
            "{error}"
        );
    }
}
