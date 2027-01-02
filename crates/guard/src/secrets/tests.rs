use std::fs;

use secret_filter_fake::{Fake, fake, seed};

use super::*;
use crate::tests::{Folder, assert_in_proportion};

fn rules(found: Result<Vec<Found>, Error>) -> Vec<String> {
    let found = found.unwrap_or_else(|error| panic!("{error}"));
    found.iter().map(|item| item.rule.to_string()).collect()
}

// A token that the rule `jwt` finds and no other one: some random tokens fit a
// second rule too.
fn token() -> String {
    let scanner = Scanner::default();
    let mut tokens = (seed()..).map(|seed| fake("jwt", seed).text);
    let is_alone = |text: &String| rules(scanner.find_in_output(text.as_bytes(), &[])) == ["jwt"];
    tokens.find(is_alone).expect("a token")
}

fn in_repository(scanner: &Scanner, text: &str, path: &str, ignored: &IgnoreList) -> Vec<String> {
    let mut time = Duration::from_secs(10);
    let found = scanner.find_in_repository(text.as_bytes(), Some(path), &[], ignored, &mut time);
    rules(found.and_then(|(found, added)| added.map(|()| found)))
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
        ("generic-api-key", true, true),
        ("discord-client-secret", true, true),
        ("generic-named-value", true, false),
        ("generic-joined-reference-id", true, true),
        ("generic-joined-idempotency-key", true, true),
    ] {
        let made = fake(rule, seed()).text;
        let text = made.as_bytes();
        let held = |found| rules(found).iter().any(|found| found == rule);
        assert!(held(scanner.find_in_prompt(text)), "{rule}");
        assert_eq!(held(scanner.find_in_output(text, &[])), masks, "{rule}");
        assert_eq!(held(scanner.find_in_input(text, None)), blocks, "{rule}");
        let found = in_repository(&scanner, &made, "a.txt", &none);
        assert_eq!(found.iter().any(|found| found == rule), blocks, "{rule}");
    }
}

#[test]
fn an_update_of_the_rules_masks_no_fewer_kinds_of_values() {
    /// Raise it when more are masked. Look at each name before you lower it.
    const MASKED: usize = 235;
    let scanner = Scanner::default();
    let is_masked = |name: &&str| {
        let made = fake(name, 11);
        let start = made.text.find(made.value()).unwrap();
        let end = start + made.value().len();
        let found = scanner.find_in_output(made.text.as_bytes(), &[]).unwrap();
        found
            .iter()
            .any(|item| item.start <= start && end <= item.end)
    };
    let names = secret_filter_fake::rules().chain(secret_filter_fake::shapes());
    let (masked, shown): (Vec<&str>, Vec<&str>) = names.partition(is_masked);
    assert!(masked.len() >= MASKED, "{} and not {shown:?}", masked.len());
}

// A random value with a digit in front of a letter, and one of small and capital
// letters, which is always the same.
pub(super) fn values() -> (Fake, Fake) {
    let has_digit = |made: &Fake| {
        let digit = |c: char| c.is_ascii_digit();
        made.value().trim_end_matches(digit).contains(digit)
    };
    let mut made = (seed()..).map(|seed| fake("assigned-value", seed));
    let mixed = fake("assigned-value", 110);
    assert!(!has_digit(&mixed), "take another seed");
    (made.find(has_digit).expect("a value"), mixed)
}

#[test]
fn a_value_behind_words_a_ticket_or_a_path_is_found() {
    let scanner = Scanner::default();
    let (value, mixed) = values();
    let finds = |text: &str| {
        let output = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
        let prompt = scanner.find_in_prompt(text.as_bytes()).unwrap();
        (output, !prompt.is_empty())
    };
    for text in [
        "db password: must be VALUE today",
        "db password: should be VALUE from now",
        "API token: will be VALUE soon",
        "API_TOKEN: AB-123 is VALUE now",
        "API_TOKEN: #123 VALUE",
        "API_TOKEN: xxxxxxxx VALUE",
        "API_TOKEN=/etc/app/VALUE",
        "API_TOKEN=/etc/app/token # VALUE",
        "API_TOKEN=/etc/app/token\nVALUE",
        "secret: `PUT /v1/secret` with VALUE",
    ] {
        for value in [value.value(), mixed.value()] {
            let text = text.replace("VALUE", value);
            let at = text.find(value).unwrap();
            let (found, stops) = finds(&text);
            let is_found = |item: &Found| item.start <= at && item.end >= at + value.len();
            let shape = text.replace(value, "#");
            assert!(found.iter().any(is_found), "{shape}: {found:?} for {at}");
            assert!(stops, "{shape}");
        }
    }
    for text in [
        "API_TOKEN: AB-123 is done since 2026-01-02 and v1.2.3",
        "client secret: must be a 12-character text for sha256",
        "API_TOKEN=/etc/ssl/id_ed25519",
        "API_TOKEN=/etc/app/server1.pem",
    ] {
        let (found, _) = finds(text);
        let is_own = |item: &Found| item.rule.starts_with("value-");
        assert!(!found.iter().any(is_own), "{text}: {found:?}");
    }
    // Words between slashes are a file only below a folder of the system.
    for (text, stops) in [
        ("DB_PASSWORD=/quiet/harbor", true),
        ("API_TOKEN=/quiet/harbor.txt", true),
        ("DB_PASSWORD=/etc/quiet/harbor", false),
        ("DB_PASSWORD=~/quiet/harbor", false),
        ("client secret: /quiet/harbor", false),
    ] {
        assert_eq!(finds(text).1, stops, "{text}");
    }
}

#[test]
fn a_value_that_is_not_right_behind_its_name_is_found() {
    let scanner = Scanner::default();
    let (value, mixed) = values();
    let (value, mixed) = (value.value(), mixed.value());
    let (letters, digits) = ("quietharborstone", "20480517311");
    for text in [
        // A line of a log or of a listing in front of the name.
        "2026-01-02 03:04:05 password: VALUE",
        "[worker] password: VALUE",
        "ERROR: login failed, password: VALUE",
        "50%\rpassword: VALUE",
        "src/a.yml:14:  password: VALUE",
        "    14\tpassword: VALUE",
        "+  password: VALUE",
        "| db | password: VALUE | 5432 |",
        r#"{"text":"password: VALUE"}"#,
        // A frame around the value, or a word in front of it.
        "password: <VALUE>",
        "password: trueVALUE입니다",
        "password: ${NAME}VALUE",
        "password=\"first line\nVALUE\"",
        // A name that is quoted without a value.
        "`password:` VALUE",
        "Set `password:` to VALUE now",
        "Set `password:` like this:\nVALUE",
        "\"token:\" (from the mail) VALUE",
    ] {
        for value in [value, mixed, letters, digits] {
            // Words alone are found only where nothing else can be the value.
            let prose = ["`password:` to", "`password:` like", "from the mail"];
            let is_prose = value == letters && prose.iter().any(|words| text.contains(words));
            let text = text.replace("VALUE", value);
            let found = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
            let at = text.find(value).unwrap();
            let is_found = found
                .iter()
                .any(|item| item.start <= at && item.end >= at + value.len());
            assert!(is_found || is_prose, "{text}");
            assert!(is_prose || !scanner.find_in_prompt(text.as_bytes()).unwrap().is_empty());
            let blocks = scanner.find_in_input(text.as_bytes(), None).unwrap();
            let own = ["value-after-", "value-in-", "value-behind-"];
            let is_own = |item: &Found| own.iter().any(|own| item.rule.starts_with(own));
            assert!(!blocks.iter().any(is_own), "{text}");
        }
    }
    for text in [
        "the line `token:` is empty",
        "`password:` in v1.2.3",
        "`password:` of ABC-1234 and src/a1/b.rs",
        "\"token:\" and \"password:\" are unset.",
        "\"token:\" since 2026-01-02",
    ] {
        let found = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
        assert!(found.is_empty(), "{text}: {found:?}");
    }
}

const ADDED: &str = "
version = 1
rules = [
  { id = 'jwt', regex = 'key-[0-9]' },
  { id = 'number', regex = 'CUST-[0-9]+', class = 'personal' },
]
";

// Each text passes as it is. The second one has a value close by, which is found.
const ORDINARY: [(&str, &str); 31] = [
    (
        "login(password=\"\", self.user1)",
        "login(password=\"\", self.VALUE)",
    ),
    (
        "{\"password\": \"\", \"new_password2\": \"\"}",
        "{\"password\": \"\", \"VALUE\": \"\"}",
    ),
    (
        "sign(secret=\"\", utf8Encoder.encode(part))",
        "sign(secret=\"\", VALUE(part))",
    ),
    (
        "API_KEY=your-api-key-here",
        "API_KEY=your-api-key-here VALUE",
    ),
    ("token: your-token-here", "token: your-VALUE-here"),
    (
        "const handler = (req, same) => ({ token: same });",
        "const handler = (req, same) => ({ token: \"VALUE\" });",
    ),
    (
        "const f = same => ({ password: same.value });",
        "const f = same => ({ password: VALUE });",
    ),
    (
        "((same) => ({ password: same, migratingPassword: same }))(",
        "((same) => ({ password: same, migratingPassword: VALUE }))(",
    ),
    (
        "client: { token_endpoint_auth_method: \"client_secret_post\" },\nstyle: { text: \"#fff\" },",
        "client: { token_endpoint_auth_method: \"client_secret_post\", client: \"VALUE\" },",
    ),
    (
        "keyPrefix: \"user:token:\",\nuserPrefix: \"user:\",",
        "keyPrefix: \"user:token:\",\npassword: \"VALUE\",",
    ),
    (
        "def ask(self, prompt=\"Password: \"):\n    p = getpass(prompt=prompt)\n    raise Error(\"aborted\")",
        "def ask(self, password=\"\nVALUE\n\"):",
    ),
    (
        "{\"usable_password\": \"false\", \"password1\": \"\"},",
        "{\"usable_password\": \"VALUE\", \"password1\": \"\"},",
    ),
    (
        "\"password\": \"\",\n\"email\": \"test@example.com\",",
        "\"password\": \"\", VALUE\n\"email\": \"test@example.com\",",
    ),
    (
        "{\"snapshotToken\": \"v:10\"}",
        "{\"snapshotToken\": \"VALUE\"}",
    ),
    (
        "API_TOKEN=../secrets/api_token_2",
        "API_TOKEN=../secrets/VALUE",
    ),
    (
        "private_key: ~/.ssh/id_ed25519",
        "private_key: ~/.ssh/VALUE",
    ),
    (
        "API_TOKEN=/run/secrets/api_token\nAPI_KEY=your-api-key",
        "API_TOKEN=/run/secrets/api_token\nAPI_KEY=VALUE",
    ),
    (
        "access token: when expired the client asks again",
        "access token: when expired the client sends VALUE",
    ),
    (
        "error: password: authentication is disabled",
        "error: password: VALUE is disabled",
    ),
    (
        "error: password: does not match the policy",
        "error: password: VALUE does not match",
    ),
    (
        "setClientSecret: ABC-123 adds 2 checks in v1.2.3",
        "setClientSecret: ABC-123 adds VALUE in v1.2.3",
    ),
    (
        "setClientSecret: PROJ-42の受け入れ条件に従う。",
        "setClientSecret: PROJ-42の受け入れ条件に従う。 VALUE",
    ),
    (
        "client secret: `/v1/providers/rotation`",
        "client secret: `/v1/providers/VALUE`",
    ),
    ("clientSecret: OKTA_CLIENT_SECRET,", "clientSecret: VALUE,"),
    (
        "const token = await createToken(db);",
        "const token = VALUE;",
    ),
    (
        "existingSecret: egress-credentials",
        "existingSecret: VALUE",
    ),
    ("+  password: password,", "+  password: VALUE,"),
    (
        "'@octokit/auth-token': 4.0.0",
        "'@octokit/auth-token': VALUE",
    ),
    (
        "`API_KEY=` is **** in the log",
        "`API_KEY=` is VALUE in the log",
    ),
    (
        "`API_KEY=` is backwards-compatible with it",
        "`API_KEY=` is VALUE, backwards-compatible with it",
    ),
    (
        "`API_KEY=` is set in the panel (settings), under \"development\"",
        "`API_KEY=` is set in the panel (VALUE), under \"development\"",
    ),
];

#[test]
fn ordinary_text_passes_and_a_value_close_to_it_does_not() {
    let scanner = Scanner::default();
    let (value, _) = values();
    let mut wrong = Vec::new();
    for (text, with_value) in ORDINARY {
        if !scanner
            .find_in_output(text.as_bytes(), &[])
            .unwrap()
            .is_empty()
        {
            wrong.push(text);
        }
        if !finds_value(&scanner, with_value, value.value()) {
            wrong.push(with_value);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_value_after_a_name_without_one_is_found_in_a_sentence() {
    let scanner = Scanner::default();
    let (value, _) = values();
    let mut wrong = Vec::new();
    for (text, value) in [
        // Only a symbol, or its place, tells it from a word.
        ("- `DB_PASSWORD=` is VALUE for now", "harbor!"),
        ("- `DB_PASSWORD=` is VALUE for now", "!harbor"),
        ("`API_KEY=` is now VALUE", "!@%&"),
        ("`API_KEY=` is VALUE here", "密码玄!"),
        ("`API_KEY=` is now VALUE", "quietharbor-stonebridge"),
        ("`API_KEY=` VALUE", "\u{d7b0}\u{d7b1}"),
        (
            "`API_KEY=` is now set to use for all the other calls to (VALUE) so far",
            "harborq",
        ),
        ("Run `ls` with API_KEY=` VALUE `", "harbor quiet stone"),
        (
            "\"API_KEY=\" then DB_PASSWORD=\" VALUE \"",
            "harbor quiet stone",
        ),
        ("- `API_KEY=` VALUE\r\n- `DB_PASSWORD=`\r\n", value.value()),
        ("- `API_KEY=`\n- VALUE", value.value()),
        ("the`client secret:` VALUE", value.value()),
        ("the\"client secret:\" VALUE", value.value()),
        // Brackets that are open, doubled or closed before the value ends.
        ("API_KEY=VALUE", "<harbor stone"),
        ("API_KEY=VALUE", "<<harbor stone>>"),
        ("API_KEY=VALUE", "<harbor\nstone>"),
        ("token=VALUEstone-2b", "<harbor quiet>)"),
        ("token=VALUEstone-2b", "<harbor quiet>\""),
    ] {
        if !finds_value(&scanner, text, value) {
            wrong.push((text, value));
        }
    }
    for text in [
        "- `DB_PASSWORD=` is great! Run it again",
        "`API_KEY=` is **bold** && required",
        "`API_KEY=` is not set (optional) in this file",
        "`API_KEY=` is read in src/config.rs:12\r\n- `DB_PASSWORD=`\r\n",
        "- `API_KEY=`\n- `DB_PASSWORD=`\n- `DEPLOY_TOKEN=` is read in src/config.rs:12",
        "the`client secret:` 값은 따로 보관합니다",
        "API_KEY=<your key>",
    ] {
        if !scanner
            .find_in_output(text.as_bytes(), &[])
            .unwrap()
            .is_empty()
        {
            wrong.push((text, ""));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_passphrase_is_found_after_a_name_without_a_value_and_a_sentence_is_not() {
    let scanner = Scanner::default();
    let passphrase = fake("passphrase", seed());
    for text in [
        "`API_KEY=` VALUE",
        "`API_KEY=` VALUE\r\n- `DB_PASSWORD=`\r\n",
        "`API_KEY=`\n- VALUE",
        "API_KEY= (empty) VALUE",
        "API_KEY=\"${API_KEY:-}\" VALUE",
        "API_KEY=\"<값을 넣으세요>\" VALUE",
    ] {
        assert!(finds_value(&scanner, text, passphrase.value()), "{text}");
        for sentence in [
            "read from the settings file",
            "comes with every new release",
            "ends the list",
        ] {
            let text = text.replace("VALUE", sentence);
            let found = rules(scanner.find_in_output(text.as_bytes(), &[]));
            assert!(found.is_empty(), "{text}: {found:?}");
        }
    }
    let letters = passphrase.value().replace(' ', "");
    assert!(finds_value(&scanner, "`API_KEY=`\n- VALUE", &letters));
    let status = format!("error: password: {}", passphrase.value());
    let found = scanner.find_in_prompt(status.as_bytes()).unwrap();
    assert!(!found.is_empty(), "{status}");
}

// Each text is close to an ordinary one that passes, and v3.23.0 finds its value.
#[test]
fn a_value_that_looks_like_code_or_a_path_is_found() {
    let scanner = Scanner::default();
    let (value, mixed) = values();
    let mut wrong = Vec::new();
    for text in [
        "(app) => ({ token: \"app.VALUE\" })",
        "(app) => ({ token: `app.VALUE` })",
        "() => ({ password: \".VALUE\" })",
        "password: <see note> self.VALUE",
        "password: (see note) this.VALUE",
        "password: (see note) VALUE",
        "password: \"\" VALUE",
        "password: (empty) password1 is VALUE",
        "client secret: \"/v1/vault/harbor-VALUE\"",
        "client secret: /v1/VALUE/rotate",
        "{\"snapshotToken\": \"d12:abc\", \"credential\": \"VALUE\"}",
    ] {
        if !finds_value(&scanner, text, value.value()) {
            wrong.push(text);
        }
    }
    for text in ["password: (see note) VALUE", "password: \"\" VALUE"] {
        if !finds_value(&scanner, text, mixed.value()) {
            wrong.push(text);
        }
    }
    let short = fake("password", seed());
    for text in [
        "password: <see note> self.VALUE",
        "client secret: /v1/harbor-VALUE/rotate",
        "client secret: /vault/harbor-VALUE",
    ] {
        if !finds_value(&scanner, text, short.value()) {
            wrong.push(text);
        }
    }
    let strong = fake("strong-password", seed());
    for text in [
        "password: (empty), password1: VALUE",
        "password: (empty) password1 VALUE",
    ] {
        if !finds_value(&scanner, text, strong.value()) {
            wrong.push(text);
        }
    }
    let route = "client secret: /v1/VALUE/rotate";
    if !finds_value(&scanner, route, &mixed.value()[..12]) {
        wrong.push(route);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A value with the form of a path, and the page or the file that a sentence names.
    for (text, is_found) in [
        ("client secret: \"/harbor-12/stone_3/river\"", true),
        ("{\"secret\": \"/harbor-12/stone_3/river\"}", true),
        ("client secret: \"/v1/harbor/stone\"", true),
        ("client secret: \"/vault/quiet-harbor-12\"", true),
        ("client secret: /docs/step-12", false),
        ("client secret: /v1/harbor/stone", false),
        ("client secret: /docs/chapter_3/rotate", false),
        ("client secret: \"/home/user/.ssh/id_ed25519\"", false),
    ] {
        let found = scanner.find_in_prompt(text.as_bytes()).unwrap();
        assert_eq!(!found.is_empty(), is_found, "{text}: {found:?}");
    }
    let handle = format!("{{\"snapshotToken\": \"d12:{}\"}}", value.value());
    assert!(
        scanner
            .find_in_prompt(handle.as_bytes())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn random_letters_in_a_route_are_found_and_joined_words_are_not() {
    let scanner = Scanner::default();
    let route = "client secret: /v1/VALUE/rotate";
    let hard = regex::Regex::new("(?i)[b-df-hj-np-tv-xz]{5}").unwrap();
    for (letters, is_hard) in [("[a-z]{5,}[A-Z]", false), ("[a-z]{3,}[A-Z][a-z]{3,}", true)] {
        let letters = regex::Regex::new(letters).unwrap();
        let made = (seed()..).map(|seed| fake("assigned-value", seed));
        let mut found =
            made.filter_map(|made| Some(letters.find(made.value())?.as_str().to_owned()));
        let value = found.find(|value| hard.is_match(value) == is_hard).unwrap();
        assert!(finds_value(&scanner, route, &value), "{letters}");
    }
    for route in ["/v1/userTokens/rotate", "/v2/https/clientSecrets"] {
        let text = format!("client secret: {route}");
        let found = scanner.find_in_prompt(text.as_bytes()).unwrap();
        assert!(found.is_empty(), "{route}");
    }
}

// Such letters are a name in code elsewhere.
#[test]
fn letters_behind_a_note_are_found() {
    let scanner = Scanner::default();
    let letters = regex::Regex::new("[a-z]{2,}[A-Z]{3,}[a-z]{2,}").unwrap();
    let made = (seed()..).map(|seed| fake("assigned-value", seed));
    let mut found = made.filter_map(|made| Some(letters.find(made.value())?.as_str().to_owned()));
    let value = found.find(|value| value.len() >= 8).unwrap();
    for text in [
        "password: (see note) VALUE",
        "password: <see note> VALUE",
        "password: (see note) VALUE, please",
    ] {
        assert!(finds_value(&scanner, text, &value), "{text}");
    }
}

#[test]
fn code_with_a_numbered_name_passes() {
    let scanner = Scanner::default();
    for text in [
        "{\"password1\": \"form.password1\"}",
        "{\"new_password1\": \"must_be_8_chars\"}",
        "password1 = getpass(prompt)",
        "user.set_password(password1)",
        "login(password=\"\", getAPIKey)",
        "login(password=\"\", readDBName, 3)",
    ] {
        let output = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
        let prompt = scanner.find_in_prompt(text.as_bytes()).unwrap();
        assert!(output.is_empty() && prompt.is_empty(), "{text}");
    }
}

#[test]
fn a_value_far_behind_its_name_is_found() {
    let scanner = Scanner::default();
    let (value, _) = values();
    for words in [10, 110, 300, 10_000] {
        let far = "and so on ".repeat(words);
        for start in ["password: must be", "password: PROJ-42 is about"] {
            let text = format!("{start} {far}VALUE, and so on");
            assert!(finds_value(&scanner, &text, value.value()), "{words}");
        }
    }
}

#[test]
fn every_value_in_a_sentence_about_its_name_is_found() {
    let (value, _) = values();
    let text = "password: must be changed from item12 to VALUE";
    assert!(finds_value(&Scanner::default(), text, value.value()));
}

// All of one long line of ordinary output would go otherwise.
#[test]
fn only_a_sentence_about_its_name_leads_to_a_value_far_behind() {
    let scanner = Scanner::default();
    let far = "and so on ".repeat(110);
    for start in [
        "{\"secret\": \"present\", \"items\": \"",
        "{\"webhook\": \"/api/hooks/github\", \"items\": \"",
        "error: token: expired is ",
        "password: cannot be ",
        "\"password\": must be ",
        "`password`: must be ",
    ] {
        let text = format!("{start}{far}item12");
        let found = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
        let end = start.len() + far.len();
        assert!(found.iter().all(|item| item.end <= end), "{start}");
    }
}

// Each name in a long line would read all of it, and the time grew with its square.
#[test]
fn the_time_of_a_long_line_grows_with_its_length() {
    let scanner = Scanner::default();
    for (part, is_found) in [
        ("password: must be changed, and so on. ", false),
        ("password: must be changed to utf8 or so. ", true),
        // without a blank, and also behind a name with another word
        ("token=is:2026:token=is:2026:token=is:2026:", true),
        ("token=ab:token=is:2026:token=ab=token=is:2026:", true),
        // each value goes on to the end of the line
        ("token:7&token:7&token:7&token:7&", true),
        ("token%3A7%26token%3A7%26token%3A7%26", true),
    ] {
        println!("{part}");
        assert_in_proportion(1_500, |names| {
            let text = part.repeat(names);
            let found = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
            assert_eq!(!found.is_empty(), is_found);
        });
    }
}

#[test]
fn values_in_each_other_are_read_only_so_many_times() {
    let scanner = Scanner::default();
    let read = |names: usize| {
        let text = "token:7&".repeat(names);
        let found = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
        let bytes = found.iter().zip(readable(&found));
        let bytes = bytes.map(|(item, is_readable)| match is_readable {
            true => item.end - item.start,
            false => 0,
        });
        let all: usize = found.iter().map(|item| item.end - item.start).sum();
        (bytes.sum::<usize>(), all, text.len())
    };
    let (bytes, all, _) = read(12);
    assert_eq!(bytes, all);
    let (bytes, all, len) = read(4_000);
    assert!(bytes < len * 100 && len * 1_000 < all, "{bytes} of {all}");
}

// Whether output hides the whole value in the place of VALUE, and a prompt stops.
fn finds_value(scanner: &Scanner, text: &str, value: &str) -> bool {
    let text = text.replace("VALUE", value);
    let at = text.find(value).unwrap();
    let found = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
    let is_found = |item: &Found| item.start <= at && item.end >= at + value.len();
    found.iter().any(is_found) && !scanner.find_in_prompt(text.as_bytes()).unwrap().is_empty()
}

#[test]
fn a_rule_file_adds_to_each_place_by_the_class_of_a_rule() {
    let mut scanner = Scanner::default();
    scanner.add_rules("rules".to_owned(), ADDED).unwrap();
    let none = IgnoreList::default();
    for (text, masks, blocks) in [("key-1", true, true), ("CUST-1", true, false)] {
        let is_found = |found| !rules(found).is_empty();
        let bytes = text.as_bytes();
        assert_eq!(is_found(scanner.find_in_output(bytes, &[])), masks);
        assert_eq!(is_found(scanner.find_in_prompt(bytes)), blocks);
        assert_eq!(is_found(scanner.find_in_input(bytes, None)), blocks);
        let found = in_repository(&scanner, text, "a.txt", &none);
        assert_eq!(!found.is_empty(), blocks);
    }
    // The built-in rule of the same name goes on.
    let token = token();
    let both = format!("CUST-1 {token}");
    let found = scanner.find_in_output(both.as_bytes(), &[]);
    assert_eq!(rules(found), ["jwt", "number"]);
}

#[test]
fn a_rule_file_that_finds_too_much_hides_no_other_finding() {
    let mut scanner = Scanner::default();
    let greedy = "version = 1\nrules = [{ id = 'a', regex = 'x' }]";
    scanner.add_rules("greedy".to_owned(), greedy).unwrap();
    scanner.add_rules("other".to_owned(), ADDED).unwrap();
    let many = "x".repeat(secret_filter::MAX_FINDINGS + 1);
    let unfinished = scanner.find_in_input(many.as_bytes(), None).unwrap_err();
    let why = unfinished.to_string();
    assert!(why.starts_with("the rules of greedy: "), "{why}");
    assert!(scanner.find_in_prompt(many.as_bytes()).is_err());
    assert!(scanner.find_in_output(many.as_bytes(), &[]).is_err());

    // The first is found by the built-in rule of this name.
    let token = token();
    for text in [&*token, "key-1"] {
        let text = format!("{many}\n{text}\n");
        let text = text.as_bytes();
        assert_eq!(rules(scanner.find_in_input(text, None)), ["jwt"]);
        assert_eq!(rules(scanner.find_in_prompt(text)), ["jwt"]);
        let none = IgnoreList::default();
        let mut time = Duration::from_secs(10);
        let found = scanner.find_in_repository(text, None, &[], &none, &mut time);
        let (found, added) = found.unwrap();
        assert_eq!(rules(Ok(found)), ["jwt"]);
        assert!(added.is_err());
    }
}

#[test]
fn an_allow_comment_counts_in_the_repository_alone() {
    let text = format!("{} # gitleaks:allow\n", token());
    let scanner = Scanner::default();
    let none = IgnoreList::default();
    assert_eq!(in_repository(&scanner, &text, "a", &none), [""; 0]);
    assert_eq!(
        rules(scanner.find_in_input(text.as_bytes(), Some("a"))),
        ["jwt"]
    );
}

#[test]
fn known_values_are_found_in_output() {
    let scanner = Scanner::default();
    let found = scanner.find_in_output(b"a plain-word b plain-word", &["plain-word".to_owned()]);
    let places: Vec<_> = found.unwrap().iter().map(|f| (f.start, f.end)).collect();
    assert_eq!(places, [(2, 12), (15, 25)]);
}

#[test]
fn a_checksum_of_a_lockfile_is_no_secret() {
    let scanner = Scanner::default();
    let none = IgnoreList::default();
    // Not every value looks like a secret in this line.
    let line = (seed()..).find_map(|seed| {
        let hash = fake("generic-api-key", seed);
        let hash = hash.value().chars().filter(char::is_ascii_alphanumeric);
        let hash: String = hash.cycle().take(43).collect();
        let line = format!("example.com/token v1.0.0 h1:{hash}=\n");
        let found = rules(scanner.find_in_input(line.as_bytes(), None));
        (found == ["generic-api-key"]).then_some(line)
    });
    let text = line.unwrap() + &token() + "\n";
    let blocked = |path| {
        [
            rules(scanner.find_in_input(text.as_bytes(), Some(path))),
            in_repository(&scanner, &text, path, &none),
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
    let token = token();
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
        let mut found = in_repository(&scanner, &text, "a.txt", &ignored);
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
        // The only line break is too far away to cut there.
        [&b"a\n"[..], &vec![b'a'; MAX_INPUT_BYTES * 2]].concat(),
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
    let token = token();
    let mut text = b"0123456789abcde\n".repeat(MAX_INPUT_BYTES / 16 + 1);
    let lines = text.len() / 16;
    text.extend(token.as_bytes());
    let found = Scanner::default().find_in_input(&text, None).unwrap();
    let [found] = &found[..] else {
        panic!("{} findings", found.len());
    };
    assert_eq!((&*found.rule, found.line), ("jwt", lines + 1));
    assert_eq!((found.start, found.end), (lines * 16, text.len()));
}

#[test]
fn a_known_value_over_the_end_of_a_piece_is_found() {
    let value = fake("word", seed()).value().to_owned();
    let start = PIECE_BYTES - value.len() / 2;
    let mut text = vec![b' '; MAX_INPUT_BYTES + 1];
    text[start..start + value.len()].copy_from_slice(value.as_bytes());
    assert_eq!(pieces(&text)[0].end, PIECE_BYTES);
    let found = Scanner::default().find_in_output(&text, &[value]).unwrap();
    assert!(!found.is_empty(), "seed {}", seed());
    for item in found {
        assert_eq!((item.start, item.end), (start, start + 9));
    }
}

#[test]
fn the_old_name_of_the_vendor_rule_covers_that_rule_alone() {
    let folder = Folder::new("ignore-vendor");
    let entry = "a.txt:agent-guard-vendor-token-shape:1";
    fs::write(folder.path().join(IGNORE_FILE), entry).unwrap();
    let ignored = IgnoreList::read(&[folder.path()]).unwrap();
    let scanner = Scanner::default();
    for (rule, is_covered) in [("vendor-token", true), ("jwt", false)] {
        let text = fake(rule, seed()).text;
        let found = in_repository(&scanner, &text, "a.txt", &ignored);
        assert_eq!(!found.contains(&rule.to_owned()), is_covered, "{rule}");
    }
}

#[test]
fn a_configuration_leaves_files_out_by_their_path_in_a_repository() {
    let folder = Folder::new("config-path");
    let file = folder.path().join("a.toml");
    let config = "[allowlist]\npaths = ['''^docs/''']\n\
                  [[rules]]\nid = \"mine\"\nregex = '''mine-[0-9]+'''\n";
    fs::write(&file, config).unwrap();
    let scanner = Scanner::with_config(&file, false).unwrap();
    let none = IgnoreList::default();
    for (path, is_left_out) in [("docs/a", true), ("a", false)] {
        assert_eq!(scanner.excludes_path(path).unwrap(), is_left_out, "{path}");
        let found = in_repository(&scanner, "mine-1", path, &none);
        assert_eq!(found.is_empty(), is_left_out, "{path}");
    }
}

#[test]
fn a_file_of_a_repository_is_judged_by_its_content() {
    let none = IgnoreList::default();
    let folder = Folder::new("left-out");
    let (file, text) = (folder.path().join("a.toml"), token());
    let of = |config: &str| {
        fs::write(&file, config).unwrap();
        Scanner::with_config(&file, false).unwrap()
    };
    let default = "[extend]\nuseDefault = true\n";
    let own = |list: &str| of(&format!("{default}{list}"));
    let list = "paths = ['''^src/boot''', '''\\.svg$''']";
    let names = [
        "src/bootstrap.js",
        "a.svg",
        "go.mod",
        "pnpm-lock.yaml",
        "node_modules/a/b.js",
    ];
    for (scanner, left_out) in [
        (Scanner::default(), &[][..]),
        (of(default), &[]),
        (own(&format!("[allowlist]\n{list}")), &names[..2]),
        (own(&format!("[[allowlists]]\n{list}")), &names[..2]),
        (
            own("[[Allowlists]]\ncondition = \"OR\"\nPaths = ['go']\nregexes = ['!']"),
            &names[2..3],
        ),
        (
            own("[[allowlists]]\ncondition = \"AND\"\npaths = ['go']\nregexes = ['!']"),
            &[],
        ),
        (
            own("[[allowlists]]\ntargetRules = [\"github-pat\"]\npaths = ['go']"),
            &[],
        ),
    ] {
        for name in names {
            let found = in_repository(&scanner, &text, name, &none);
            assert_eq!(found.is_empty(), left_out.contains(&name), "{name}");
        }
    }
    let scanner = own("[allowlist]\npaths = ['''yarn''']");
    for (name, is_left_out) in [("yarn.lock", true), ("go.sum", false), ("go.mod", true)] {
        assert_eq!(scanner.excludes_path(name).unwrap(), is_left_out, "{name}");
    }
}

#[test]
fn letters_behind_the_sign_of_a_password_are_no_name_in_code() {
    let like_code = regex::Regex::new("^[^@]*[0-9][^@]*@[a-z]+[A-Z]+[a-z]*$").unwrap();
    let mut made = (seed()..).map(|seed| fake("url-login-with-at", seed));
    let made = made.find(|made| like_code.is_match(made.value())).unwrap();
    let scanner = Scanner::default();
    for text in ["`API_KEY=` VALUE", "password: \"\"\nVALUE"] {
        assert!(finds_value(&scanner, text, made.value()), "{made:?} {text}");
    }
}

#[test]
fn a_value_behind_one_quote_is_read_to_its_end() {
    let scanner = Scanner::default();
    let (halves, made) = (
        fake("sidekiq-sensitive-url", seed()),
        fake("password", seed()),
    );
    for (text, value) in [
        ("API_KEY=\" VALUE", halves.value()),
        ("password: \"\nVALUE for the server", made.value()),
        ("password: \"\nthen VALUE for the server", made.value()),
        ("API_KEY=` VALUE\nnext line", halves.value()),
        // the quote is a part of the value
        ("password: \"ab\"VALUE", made.value()),
        ("password=`\na1b`VALUE", made.value()),
    ] {
        assert!(finds_value(&scanner, text, value), "{made:?} {text}");
    }
}

#[test]
fn a_value_is_found_in_usual_formats_and_its_neighbours_stay() {
    let scanner = Scanner::default();
    let (value, mixed) = values();
    for text in [
        // JSON
        "{\"user\": \"app\", \"password\": \"VALUE\", \"port\": 5432}",
        "{\n  \"token\": \"VALUE\",\n  \"email\": \"app1@mail.example\"\n}",
        "{\"api_key\":\"VALUE\",\"region\":\"eu-west-1\"}",
        // YAML
        "db:\n  password: VALUE\n  port: 5432",
        "client_secret: 'VALUE'\nimage: app:1.2.3",
        // a log
        "2026-01-02T03:04:05Z INFO login token=VALUE user=app1",
        "[warn] access_key: VALUE, retry 3 of 5",
        // a diff
        "@@ -1,2 +1,2 @@\n-DB_PASSWORD=\n+DB_PASSWORD=VALUE\n HOST=db1.example",
        "+  \"secret\": \"VALUE\",\n   \"commit\": \"1a2b3c4\"",
    ] {
        for value in [value.value(), mixed.value()] {
            assert!(finds_value(&scanner, text, value), "{text}");
            let text = text.replace("VALUE", value);
            let found = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
            let is_value = |item: &Found| &text[item.start..item.end] == value;
            assert!(found.iter().all(is_value), "{text}");
        }
    }
}

#[test]
fn text_behind_a_quoted_value_is_no_value() {
    let scanner = Scanner::default();
    for text in [
        "\"password\": \"password\",\n\"email\": \"user1@mail.example\"",
        "secret: 'secret',\nalg: 'HS256'",
        "password = \"password\"\n\ndef assertUserInDBSession(self):",
        "if (starts(part, \"password=\")) {\n\tfree(password);\n\tpassword = copy(\"\");",
    ] {
        let found = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
        let line = text.find('\n').unwrap();
        assert!(found.iter().all(|item| item.end <= line), "{text}");
    }
    let made = fake("password", seed());
    for text in ["`API_KEY=`empty `\n`VALUE", "\"password\": \"\", VALUE"] {
        assert!(finds_value(&scanner, text, made.value()), "{made:?} {text}");
    }
}

#[test]
fn a_value_in_a_note_or_after_another_value_is_found() {
    let scanner = Scanner::default();
    let (made, (_, mixed)) = (fake("password", seed()), values());
    for text in [
        "API_TOKEN=ab== ` VALUE for the server",
        "password: (staging VALUE)",
        "password: [VALUE, until May]",
        "API_TOKEN=first `\n` VALUE",
    ] {
        for value in [made.value(), mixed.value()] {
            assert!(finds_value(&scanner, text, value), "{made:?} {text}");
        }
    }
    for text in [
        "password: (the one of the staging server)",
        "PASSWORD_HASHERS=[\"app.hashers.MD5PasswordHasher\"]",
    ] {
        let found = scanner.find_in_output(text.as_bytes(), &[]).unwrap();
        assert!(found.is_empty(), "{text}");
    }
}

#[test]
fn an_added_rule_ends_with_the_time_it_is_given() {
    let mut scanner = Scanner::default();
    scanner.add_rules("rules".to_owned(), ADDED).unwrap();
    let none = IgnoreList::default();
    let mut time = Duration::ZERO;
    let text = b"key-1\n".repeat(1000);
    let found = scanner.find_in_repository(&text, None, &[], &none, &mut time);
    assert!(found.unwrap().1.is_err());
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
    let token = token();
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

    // What the third file extends is not read.
    let extends = |name: &str| {
        let file = folder.path().join(name);
        format!("[extend]\npath = '{}'\n", file.display())
    };
    write("third.toml", &(extends("missing.toml") + &rule("mine")));
    write("second.toml", &extends("third.toml"));
    let first = write("first.toml", &extends("second.toml"));
    let scanner = Scanner::with_config(&first, false).unwrap();
    assert_eq!(rules(scanner.find_in_input(text, None)), ["mine"]);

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
