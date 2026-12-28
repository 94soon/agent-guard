use guard::{Lists, Patterns, names_secret};

use super::*;

#[test]
fn a_variable_with_a_word_for_a_secret_at_its_end_names_a_secret() {
    let words = "password passwd passphrase dbpass db_pass secret secretkey secret_key token \
                 sessionkey session_key apikey api_key accesskey access_key privatekey private_key \
                 signingkey signing_key encryptionkey encryption_key credential bearer webhook \
                 x_pat x_pwd _pat _pwd dbpassword client_secret refresh_token";
    let ends = "id ids value val hash b64 base64 hex enc encrypted encoded raw str string pem cert \
                json prod production dev development staging stage test local old new current \
                primary secondary backup main default 2 007";
    let is_secret = |name: &str| {
        let upper = name.to_uppercase();
        assert_eq!(
            names_secret(name.as_bytes()),
            names_secret(upper.as_bytes())
        );
        names_secret(name.as_bytes())
    };
    for word in words.split_whitespace() {
        for start in ["", "my_", "x", "next_page_"] {
            assert!(is_secret(&format!("{start}{word}")), "{start}{word}");
        }
        for end in ends.split_whitespace() {
            assert!(is_secret(&format!("{word}_{end}")), "{word}_{end}");
            assert!(is_secret(&format!("{word}_old_{end}")), "{word}_old_{end}");
            // The end has to be a word of its own.
            assert!(!is_secret(&format!("{word}__{end}")), "{word}__{end}");
            assert!(!is_secret(&format!("{word}{end}x")), "{word}{end}x");
        }
        for end in [
            "file", "url", "path", "name", "policy", "idx", "values", "x", "1a",
        ] {
            assert!(!is_secret(&format!("{word}_{end}")), "{word}_{end}");
        }
    }
    for name in "pat pwd path my_path pass my_pass key my_key api__key passwor toke secre my-token"
        .split(' ')
    {
        assert!(!is_secret(name), "{name}");
    }
}

fn reads(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| format!("cat '{name}'")).collect()
}

// Each name is protected by one line of the list only.
#[test]
fn each_name_of_the_list_is_protected() {
    let place = Place::new("names");
    let names = [
        ".envx",
        "app.env",
        "app.env.local",
        "app.envrc",
        "app.envrc.uat",
        "env.preview",
        "envrc.uat",
        ".flaskenv",
        ".flaskenv.x",
        ".dev.vars",
        ".dev.vars.production",
        "tls.pem",
        "tls.key",
        "tls.pfx",
        "tls.p12",
        "AuthKey.p8",
        "store.jks",
        "store.keystore",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".ssh/config",
        ".ssh/id_work",
        ".aws/credentials",
        ".aws/config",
        ".kube/config",
        ".config/gcloud/application_default_credentials.json",
        ".config/gcloud/credentials.db",
        "credentials.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "service-account-ci.json",
        "gcp-sa-ci.json",
        ".vault-token",
        "main.tfstate",
        "prod.tfvars",
        ".terraformrc",
        "terraform.rc",
        ".git-credentials",
        ".config/gh/hosts.yml",
        ".netrc",
        ".pgpass",
        ".my.cnf",
        ".docker/config.json",
        ".npmrc",
        ".pypirc",
        "pip.conf",
        "pypoetry/auth.toml",
        ".bunfig.toml",
        ".bundle/config",
        ".gem/credentials",
        ".local/share/gem/credentials",
        ".cargo/credentials.toml",
        ".composer/auth.json",
        ".config/composer/auth.json",
        ".m2/settings.xml",
        ".gradle/gradle.properties",
    ];
    place.all("protected_file", &reads(&names));
    let below = names.map(|name| format!("a b/{name}"));
    place.all("protected_file", &reads(&below.each_ref().map(|n| &**n)));
    // The same words in the name of another file.
    let others = [
        ".flaskenvironment",
        ".dev.varsheet",
        "environment.ts",
        "tls.pem.txt",
        "id_rsa.pub",
        "main.tf",
        "ssh/config",
        "vendor/gem/credentials",
        ".cargo/config.toml",
        "tests/fixtures/auth.json",
        "gradle.properties",
        "bunfig.toml",
        "pyproject.toml",
        "config.json",
        "hosts.yml",
        "settings.xml",
    ];
    place.all("pass", &reads(&others));
}

#[test]
fn a_template_and_a_module_may_be_read_and_a_copy_of_them_may_not() {
    let place = Place::new("templates");
    let stems = [
        ".env",
        ".env.local",
        "env",
        "env.local",
        "app.env",
        ".envrc",
        ".envrc.local",
        "envrc",
        "envrc.local",
        "app.envrc",
        ".flaskenv",
        ".flaskenv.local",
        ".dev.vars",
        ".dev.vars.local",
    ];
    let (mut free, mut held) = (Vec::new(), Vec::new());
    for stem in stems {
        for end in ["example", "sample", "template", "dist", "tpl", "tmpl"] {
            free.extend([".", "_", "-"].map(|between| format!("{stem}{between}{end}")));
            held.push(format!("{stem}.{end}.bak"));
        }
        held.extend(["default", "local", "json"].map(|end| format!("{stem}.{end}")));
    }
    for start in ["example", "sample", "template"] {
        free.extend([".env", ".envrc"].map(|end| format!("{start}{end}")));
        free.extend([".env", ".envrc"].map(|end| format!(".{start}{end}")));
        held.push(format!("{start}.env.local"));
        held.push(format!(".ssh/id_rsa.{start}"));
        held.push(format!("tls.{start}.pem"));
    }
    for end in "ts tsx js jsx mjs cjs py rb go rs java kt kts swift".split(' ') {
        free.extend(
            ["env", "env.d", "app.env", "app.env.config", "envrc"].map(|s| format!("{s}.{end}")),
        );
        held.extend([".env", ".env.d", ".dev.vars", "env.a.b"].map(|s| format!("{s}.{end}")));
        held.push(format!("env.{end}.bak"));
    }
    free.push("pkg/env/settings.py".to_owned());
    let names =
        |names: &[String]| -> Vec<_> { names.iter().map(|n| format!("cat '{n}'")).collect() };
    place.all("pass", &names(&free));
    place.all("protected_file", &names(&held));
}

#[test]
fn a_list_of_the_user_also_protects_a_template_and_a_module() {
    let place = Place::new("user-list");
    let mut guard = Guard::new(Host::Claude);
    guard.lists = Lists::new("sample.env\nenv.d.ts\nbox[!0-9]\nrow[[:digit:]].db\n");
    let is_held = |name: &str| place.ask(&guard, &format!("cat {name}"), "").is_err();
    for name in ["sample.env", "a/env.d.ts", "boxa", "row7.db"] {
        assert!(is_held(name), "{name}");
    }
    for name in ["example.env", "env.ts", "box", "boxab", "row.db", ".env"] {
        assert!(!is_held(name), "{name}");
    }
}

#[test]
fn a_pattern_of_the_user_blocks_a_command() {
    let place = Place::new("user-pattern");
    let mut guard = Guard::new(Host::Claude);
    guard.patterns = Patterns::read("# mine\ndrop +table\n").unwrap();
    let block = place
        .ask(&guard, "psql -c 'drop  table a'", "")
        .unwrap_err();
    assert_eq!(block.reason.code(), "secret_command");
    assert!(block.text.contains("line 2"), "{}", block.text);
    assert_eq!(place.ask(&guard, "psql -c 'select 1'", ""), Ok(None));
    // The built-in checks stay.
    assert!(place.ask(&guard, "cat .env", "").is_err());
}
