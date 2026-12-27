use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use secret_filter_fake::{fake, seed};
use serde_json::{json, Value};

use super::*;
use crate::tests::fresh_dir;

const USER_RULE: &str = "[[rules]]\nid = \"ticket\"\nregex = '''ticket-[0-9]{4}'''\n";
const DEFAULT_RULES: &str = "[extend]\nuseDefault = true\n";

fn rules(found: &[Found]) -> Vec<&str> {
    found.iter().map(|item| &*item.rule).collect()
}

fn scanner_with(texts: &[(&str, &str)]) -> Result<Scanner, Error> {
    let dir = fresh_dir("config");
    for (name, text) in texts {
        let text = text.replace("DIR", dir.to_str().unwrap());
        fs::write(dir.join(name), text).unwrap();
    }
    Scanner::with_config(&dir.join(texts[0].0), false)
}

fn masked(input: &Value, known: &[&str]) -> Value {
    let known: Vec<String> = known.iter().map(|value| (*value).to_owned()).collect();
    let input = input.to_string();
    let masked = mask::json(
        &SCANNER,
        input.as_bytes(),
        &known,
        &mut Exceptions::default(),
    );
    serde_json::from_slice(&masked.unwrap().json).unwrap()
}

#[test]
fn each_place_acts_on_its_own_findings() {
    let seed = seed();
    // The rule, and whether it masks output and blocks a command.
    let rows = [
        ("github-pat", true, true),
        ("jwt", true, true),
        ("openai-api-key", true, true),
        ("vendor-token", true, true),
        ("bearer-token", true, false),
        ("url-login", true, false),
        ("assigned-value", true, false),
        ("generic-api-key", false, true),
        ("generic-named-value", false, false),
    ];
    for (rule, masks, blocks) in rows {
        let text = fake(rule, seed).text;
        let has = |found: Result<Vec<Found>, Error>| rules(&found.unwrap()).contains(&rule);
        let text = text.as_bytes();
        assert!(has(SCANNER.find_in_prompt(text)), "{rule} in a prompt");
        assert_eq!(has(SCANNER.find_in_output(text, &[])), masks, "{rule}");
        assert_eq!(has(SCANNER.find_in_input(text)), blocks, "{rule}");
        let repository = SCANNER.find_in_repository(text, None, &IgnoreList::default());
        assert_eq!(has(repository), blocks, "{rule}");
    }
}

/// A name in front of a value must not hide the rule that blocks it.
#[test]
fn a_token_behind_a_name_still_blocks() {
    let seed = seed();
    for rule in [
        "github-pat",
        "jwt",
        "openai-api-key",
        "slack-bot-token",
        "slack-config-refresh-token",
    ] {
        let token = fake(rule, seed);
        for name in ["api_key=", "auth_token: ", "\"secret\": \""] {
            let text = format!("{name}{}\"\n", token.value());
            let found = SCANNER.find_in_input(text.as_bytes()).unwrap();
            assert!(rules(&found).contains(&rule), "{rule} behind {name}");
        }
    }
}

/// A rule that the crate renames would otherwise stop blocking without a word.
#[test]
fn the_named_rules_are_in_the_crate_and_block() {
    let seed = seed();
    for rule in CRATE_RULES_THAT_BLOCK {
        let mut text = fake(rule, seed).text;
        if rule == "generic-joined-reference-id" {
            // More than one, because the rule skips a UUID with a word in it.
            text = [0, 1, 2]
                .map(|i| format!("token_ref=\"{}\"rest\n", fake(rule, seed + i).value()))
                .concat();
        }
        let found = SCANNER.find_in_input(text.as_bytes()).unwrap();
        let item = found.iter().find(|item| item.rule == rule);
        let item = item.unwrap_or_else(|| panic!("{rule} finds nothing"));
        assert_eq!(item.origin, Origin::SecretFilter);
    }
}

#[test]
fn only_the_repository_can_allow_a_finding() {
    let token = fake("github-pat", seed());
    let line = format!("{} # gitleaks:allow\n", token.value());
    let line = line.as_bytes();
    let in_repository = |ignored| {
        SCANNER
            .find_in_repository(line, Some("a/b.txt"), &ignored)
            .unwrap()
    };
    assert!(in_repository(IgnoreList::default()).is_empty());
    assert!(!SCANNER.find_in_input(line).unwrap().is_empty());
    assert!(!SCANNER.find_in_output(line, &[]).unwrap().is_empty());
}

#[test]
fn an_ignore_file_names_path_rule_and_line() {
    let seed = seed();
    let left = |rule: &str, entries: &str| {
        let text = format!("\n{}\n", fake(rule, seed).text);
        let found = |entries| {
            let mut ignored = IgnoreList::default();
            ignored.add(entries);
            let found = SCANNER.find_in_repository(text.as_bytes(), Some("a/b.txt"), &ignored);
            rules(&found.unwrap()).contains(&rule)
        };
        assert!(found(""), "{rule} finds nothing");
        found(entries)
    };
    assert!(!left("github-pat", "a/b.txt:github-pat:2"));
    assert!(!left("github-pat", "  a\\b.txt:github-pat:2  "));
    assert!(left("github-pat", "#a/b.txt:github-pat:2"));
    assert!(left("github-pat", "a/b.txt:github-pat:3"));
    assert!(left("github-pat", "b.txt:github-pat:2"));
    assert!(left("github-pat", "a/b.txt:jwt:2"));
    // Names of earlier releases.
    assert!(!left(
        "vendor-token",
        "a/b.txt:agent-guard-vendor-token-shape:2"
    ));
    assert!(!left(
        "generic-joined-idempotency-key",
        "a/b.txt:generic-api-key:2"
    ));
    assert!(left("github-pat", "a/b.txt:generic-api-key:2"));
}

#[test]
fn a_large_text_is_cut_into_pieces_that_overlap() {
    let lines = b"0123456\n".repeat((3 * PIECE_BYTES + 5) / 8);
    for text in [lines, vec![b'x'; 3 * PIECE_BYTES + 5]] {
        let pieces = pieces(&text);
        assert_eq!(pieces[0].start, 0);
        assert_eq!(pieces.last().unwrap().end, text.len());
        assert!(pieces.iter().all(|piece| piece.len() <= PIECE_BYTES));
        for pair in pieces.windows(2) {
            assert!(pair[0].end - pair[1].start >= PIECE_OVERLAP);
            assert!(text[0] == b'x' || text[pair[1].start - 1] == b'\n');
        }
    }
}

#[test]
fn a_large_text_is_searched_to_its_end() {
    let token = fake("github-pat", seed());
    let mut text = b"\n".repeat(MAX_INPUT_BYTES + 1);
    text.extend_from_slice(token.value().as_bytes());
    let found = SCANNER.find_in_input(&text).unwrap();
    let item = found.iter().find(|item| item.rule == "github-pat").unwrap();
    assert_eq!(&text[item.start..item.end], token.value().as_bytes());
    assert_eq!(item.line, MAX_INPUT_BYTES + 2);
}

#[test]
fn a_configuration_adds_its_rules_to_those_it_asks_for() {
    let token = fake("github-pat", seed());
    let text = format!("ticket-1234 {}\n", token.value());
    let text = text.as_bytes();
    let base = format!("{DEFAULT_RULES}{USER_RULE}");
    let above = "title = \"above\"\n[extend]\npath = \"DIR/base.toml\"\n";
    for texts in [
        &[("own.toml", &*base)][..],
        &[("own.toml", above), ("base.toml", &*base)],
    ] {
        let scanner = scanner_with(texts).unwrap();
        let found = scanner.find_in_input(text).unwrap();
        assert!(rules(&found).contains(&"ticket"));
        assert!(rules(&found).contains(&"github-pat"));
    }

    // Without the built-in rules only output is still masked by them.
    let scanner = scanner_with(&[("own.toml", USER_RULE)]).unwrap();
    assert_eq!(rules(&scanner.find_in_input(text).unwrap()), ["ticket"]);
    let output = scanner.find_in_output(text, &[]).unwrap();
    assert!(rules(&output).contains(&"ticket"));
    assert!(rules(&output).contains(&"github-pat"));
}

#[test]
fn the_built_in_rules_can_be_told_from_none() {
    assert!(has_builtin_rules(&Filter::builtin()));
    assert!(has_builtin_rules(
        &Filter::with_configs(&[DEFAULT_RULES]).unwrap()
    ));
    assert!(!has_builtin_rules(
        &Filter::with_configs(&["title = \"no rules\""]).unwrap()
    ));
    // The file that Agent Guard ships asks for them.
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../plugins/agent-guard/config/gitleaks.toml");
    let scanner = Scanner::with_config(&shipped, false).unwrap();
    assert!(has_builtin_rules(&scanner.filter));
}

#[test]
fn a_configuration_that_cannot_be_used_is_an_error() {
    let missing = "[extend]\npath = \"DIR/missing.toml\"\n";
    let relative = "[extend]\npath = \"base.toml\"\n";
    let both = "[extend]\npath = \"DIR/base.toml\"\nuseDefault = true\n";
    for text in [
        "not TOML",
        "[[rules]]\nid = \"x\"\nregex = '''('''\n",
        missing,
        relative,
        both,
    ] {
        let result = scanner_with(&[("own.toml", text), ("base.toml", USER_RULE)]);
        assert!(result.is_err(), "{text}");
    }
}

#[test]
fn json_keeps_everything_but_the_secrets() {
    let seed = seed();
    let token = fake("github-pat", seed);
    let token = token.value();
    let clean = b"{ \"b\" : [1.50, 1e400, \"\\u00e9\"] ,\"a\":null }";
    let unchanged = mask::json(&SCANNER, clean, &[], &mut Exceptions::default()).unwrap();
    assert_eq!(unchanged.json, clean);
    assert!(unchanged.values.is_empty());

    assert_eq!(
        masked(
            &json!({"z": format!("a {token} b"), token: [1, {"type": "text", "kind": token}]}),
            &[]
        ),
        json!({"z": "a [REDACTED] b", token: [1, {"type": "text", "kind": "[REDACTED]"}]})
    );
    // Words of the host stay even when they are known values.
    assert_eq!(
        masked(
            &json!({"type": "tool_result", "text": "tool_result", "status": "inline"}),
            &["tool_result", "inline"]
        ),
        json!({"type": "tool_result", "text": "[REDACTED]", "status": "inline"})
    );
    // A NUL can cut a secret in two.
    assert_eq!(
        masked(&json!({"stdout": "a\0b", "stderr": "c"}), &[]),
        json!({"stdout": "[REDACTED]", "stderr": "c"})
    );
    let deep = "[".repeat(5000) + &"]".repeat(5000);
    assert!(mask::json(&SCANNER, deep.as_bytes(), &[], &mut Exceptions::default()).is_err());
}

#[test]
fn a_key_block_in_separate_strings_is_masked() {
    let key = fake("private-key", seed());
    let lines: Vec<&str> = key.value().lines().collect();
    assert!(lines.len() > 2);
    let result = masked(&json!({ "lines": lines }), &[]);
    for line in result["lines"].as_array().unwrap() {
        assert_eq!(line, "[REDACTED]");
    }
}

#[test]
fn a_long_value_that_repeats_itself_is_masked_in_time() {
    let token = fake("token", seed());
    let text = format!("API_KEY='{}{}'", "a".repeat(30_000), token.value());
    let start = Instant::now();
    let result = mask::text(&SCANNER, text.as_bytes(), &[]).unwrap();
    assert_eq!(result, b"API_KEY='[REDACTED]'");
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_found_value_is_masked_wherever_it_stands() {
    let password = fake("strong-password", seed());
    let password = password.value();
    let text = format!("db_password = {password}\nsaid {password}, x{password}y");
    let result = mask::text(&SCANNER, text.as_bytes(), &[]).unwrap();
    assert_eq!(
        String::from_utf8(result).unwrap(),
        "db_password = [REDACTED]\nsaid [REDACTED], x[REDACTED]y"
    );
    // A value of words is part of longer names.
    let result = masked(
        &json!("my-service my-service-2 (my-service)"),
        &["my-service"],
    );
    assert_eq!(result, json!("[REDACTED] [REDACTED]-2 ([REDACTED])"));
}

#[test]
fn masked_values_have_a_family() {
    let seed = seed();
    let (token, password) = (fake("github-pat", seed), fake("strong-password", seed));
    let input = json!([
        token.value(),
        format!("db_password = {}", password.value()),
        "marigold"
    ]);
    let known = ["marigold".to_owned()];
    let input = input.to_string();
    let result = mask::json(
        &SCANNER,
        input.as_bytes(),
        &known,
        &mut Exceptions::default(),
    );
    let family = |value: &str| {
        let values = &result.as_ref().unwrap().values;
        let item = values.iter().find(|item| item["value"] == value);
        item.unwrap()["family"].clone()
    };
    assert_eq!(family(token.value()), "key");
    assert_eq!(family(password.value()), "assigned");
    assert_eq!(family("marigold"), "known-value");
}

#[test]
fn an_exception_lets_its_exact_value_through() {
    let seed = seed();
    let (token, other) = (fake("vendor-token", seed), fake("vendor-token", seed + 1));
    let text = format!("api = {}\n{}\n", token.value(), other.value());
    let scope = json!({"rule": "agent-guard-vendor-token-shape", "value": token.value()});
    let run = |entry: Value| {
        let file = fresh_dir("exceptions").join("list.json");
        fs::write(&file, json!([entry]).to_string()).unwrap();
        let mut exceptions = Exceptions::read(&file).unwrap();
        let mut found = SCANNER.find_in_input(text.as_bytes()).unwrap();
        found.retain(|item| item.rule == "vendor-token");
        exceptions.apply(text.as_bytes(), &mut found);
        let report: Value = serde_json::from_str(&exceptions.report()).unwrap();
        let count = |list: &str| report[list].as_array().unwrap().len();
        (found.len(), count("used"), count("unusable"))
    };
    let finding = |scope: &Value| json!({"scope": {"finding": scope}});
    assert_eq!(run(finding(&scope)), (1, 1, 0));

    let mut expired = finding(&scope);
    expired["expired"] = json!(true);
    assert_eq!(run(expired), (2, 0, 1));

    let mut with_key = scope.clone();
    with_key["key"] = json!("api");
    assert_eq!(run(finding(&with_key)), (1, 1, 0));
    with_key["key"] = json!("app");
    assert_eq!(run(finding(&with_key)), (2, 0, 0));
}

#[test]
fn a_rewrite_does_not_destroy_a_value() {
    let token = fake("github-pat", seed());
    let token = token.value();
    let dir = fresh_dir("rewrite");
    let run = |text: &str, kept: &[&str], file: Option<&Path>| -> Value {
        let edit = json!({"texts": ["a", text], "kept": kept}).to_string();
        let result = mask::rewrite(&SCANNER, edit.as_bytes(), file).unwrap();
        serde_json::from_slice(&result).unwrap()
    };
    let line = format!("key: {token}!");
    let new = dir.join("new.txt");
    assert_eq!(
        run(&line, &[], Some(&new)),
        json!({"texts": ["a", "key: AGENT_GUARD_REDACTED!"], "places": 1})
    );
    let refused = |answer: Value| answer["why"].is_string();
    assert!(refused(run("no secret", &[], None)));
    assert!(refused(run(&line, &[&line], None)));
    fs::write(&new, &line).unwrap();
    assert!(refused(run(&line, &[], Some(&new))));
    assert!(refused(run(&line, &[], Some(&dir))));
}

#[test]
fn a_folder_is_searched_without_the_files_that_gitleaks_skips() {
    let seed = seed();
    let token = fake("github-pat", seed);
    let line = format!("{}\n", token.value());
    let dir = fresh_dir("folder");
    let write = |name: &str, bytes: &[u8]| {
        let file = dir.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, bytes).unwrap();
    };
    let with_start = |start: &[u8]| [start, line.as_bytes()].concat();
    write("found.txt", line.as_bytes());
    write(".hidden/found.txt", line.as_bytes());
    write("found.dat", &with_start(b"\0\x01"));
    write(
        "allowed.txt",
        format!("{} gitleaks:allow\n", token.value()).as_bytes(),
    );
    write("node_modules/a.js", line.as_bytes());
    write("a.tar.old", line.as_bytes());
    write("program", &with_start(b"MZ"));
    write("yarn.lock", line.as_bytes());
    write("own.toml", line.as_bytes());
    write("ignored.txt", line.as_bytes());
    symlink(dir.join("found.txt"), dir.join("link")).unwrap();
    let ignored = dir.join("ignored.txt");
    let entries: String = ["github-pat", "vendor-token"]
        .map(|rule| format!("{}:{rule}:1\n", ignored.display()))
        .concat();
    write(IGNORE_FILE, entries.as_bytes());

    let findings = files::scan(&SCANNER, &dir, Some(&dir.join("own.toml"))).unwrap();
    let mut files: Vec<PathBuf> = findings
        .iter()
        .map(|line| {
            let path = line.split(':').next().unwrap();
            Path::new(path).strip_prefix(&dir).unwrap().to_owned()
        })
        .collect();
    files.dedup();
    assert_eq!(
        files,
        [".hidden/found.txt", "found.dat", "found.txt"].map(PathBuf::from)
    );
    assert!(findings.iter().all(|line| !line.contains(token.value())));
}
