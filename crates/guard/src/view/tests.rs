use secret_filter_fake::{fake, seed};

use super::*;
use crate::tests::Folder;

fn view(name: &str, text: &str) -> Result<View, String> {
    let folder = Folder::new("view");
    folder.write(name);
    let file = folder.path().join(name);
    fs::write(&file, text).unwrap();
    View::read(&file)
}

fn paths(view: &View) -> String {
    view.paths().collect::<Vec<_>>().join("\n")
}

#[test]
fn the_name_of_a_file_tells_its_format() {
    for (name, format) in [
        ("x.json", Some(Format::Json)),
        (".env.json", Some(Format::Json)),
        (".env.yaml", Some(Format::Yaml)),
        ("x.yml", Some(Format::Yaml)),
        ("x.cfg", Some(Format::Ini)),
        (".pypirc", Some(Format::Ini)),
        (".npmrc", Some(Format::Npmrc)),
        (".aws/credentials", Some(Format::Ini)),
        ("a/credentials", None),
        ("config", None),
        (".env", Some(Format::Dotenv)),
        (".env.local", Some(Format::Dotenv)),
        ("x.env", Some(Format::Dotenv)),
        (".dev.vars.prod", Some(Format::Dotenv)),
        (".envx", None),
        (".envrc", None),
        (".env.envrc", None),
        ("x.pem", None),
        ("x.toml", None),
    ] {
        assert_eq!(Format::of(Path::new(name)), format, "{name}");
    }
    // A link has the format of what it leads to.
    let folder = Folder::new("view-link");
    folder.write("notes.txt");
    folder.link("notes.txt", "a.env");
    assert!(View::read(&folder.path().join("a.env")).is_err());
}

#[test]
fn dotenv_values_go_and_the_rest_stays() {
    let text = "# note\n\nexport A=x\nB = y z\nC=\"a \\\" b\" # c\nD='x'\r\nE=\n  F=x\nh.i=x # c\n\
                U=https://x.example/?a=1&b=2 # it's (ok)\nexportG=x\n";
    let expected = "# note\n\nexport A=[REDACTED]\nB = [REDACTED]\nC=[REDACTED]\nD=[REDACTED]\nE=\n  \
                    F=[REDACTED]\nh.i=[REDACTED]\nU=[REDACTED]\nexportG=[REDACTED]\n";
    let view = view(".env", text).unwrap();
    assert_eq!(view.masked(), expected);
    assert_eq!(paths(&view), "A\nB\nC\nD\nF\nh.i\nU\nexportG");
}

#[test]
fn ini_values_go_and_the_rest_stays() {
    let text = "; a\n# b\ntop = x\n\n[profile dev]\nkey = x = y\nr=x ; c\nempty =\n";
    let view_of = view("a.ini", text).unwrap();
    assert_eq!(
        view_of.masked(),
        "; a\n# b\ntop = [REDACTED]\n\n[profile dev]\nkey = [REDACTED]\nr=[REDACTED]\nempty =\n"
    );
    assert_eq!(paths(&view_of), "top\nprofile dev.key\nprofile dev.r");
    let npm = view(".npmrc", "//registry.example/:_auth=x\n").unwrap();
    assert_eq!(npm.masked(), "//registry.example/:_auth=[REDACTED]\n");
}

#[test]
fn json_values_go_and_the_rest_stays() {
    let text = r#"{"db":{"host":"x","port":5,"n":null},"s":[{"h":"x"},"y"],"e":{},"l":[]}"#;
    let view = view("a.json", text).unwrap();
    let expected = r#"{
  "db": {
    "host": "[REDACTED]",
    "port": "[REDACTED]",
    "n": "[REDACTED]"
  },
  "s": [
    {
      "h": "[REDACTED]"
    },
    "[REDACTED]"
  ],
  "e": {},
  "l": []
}
"#;
    assert_eq!(view.masked(), expected);
    assert_eq!(paths(&view), "db.host\ndb.port\ndb.n\ns.0.h\ns.1");
}

#[test]
fn yaml_values_go_and_the_rest_stays() {
    let text = "---\n# top\ndb:\n  host: x  # c\n  \"q k\": 'it''s'\n  d: \"a \\\" b\"\n  \
                'it''s': x\n\ns:\n- name: x\n  tags:\n    - x\n    - \"y\"\n- name: x\nempty:\n\
                list:\n  - a #b: c\n  - k: x\n    k2: x\nurl: https://x.example:84/x\n";
    let view = view("a.yaml", text).unwrap();
    let expected = "---\n# top\ndb:\n  host: [REDACTED]\n  \"q k\": [REDACTED]\n  d: [REDACTED]\n  \
                    'it''s': [REDACTED]\n\ns:\n- name: [REDACTED]\n  tags:\n    - [REDACTED]\n    \
                    - [REDACTED]\n- name: [REDACTED]\nempty:\nlist:\n  - [REDACTED]\n  - k: [REDACTED]\n    \
                    k2: [REDACTED]\nurl: [REDACTED]\n";
    assert_eq!(view.masked(), expected);
    assert_eq!(
        paths(&view),
        "db.host\ndb.q k\ndb.d\ndb.it's\ns.0.name\ns.0.tags.0\ns.0.tags.1\ns.1.name\nlist.0\n\
         list.1.k\nlist.1.k2\nurl"
    );
}

#[test]
fn a_value_that_may_go_on_in_the_next_line_leaves_no_view() {
    for (name, texts) in [
        (
            ".env",
            &[
                "A=\"x",
                "A='x",
                "A=\"x\"tail",
                "A=\"x\"#'\n#y'",
                "A-B=x",
                "WORD",
                "A=x\\\n#y",
                "A=a'x\n#y'",
                "A=$'x\n#y'",
                "A=$(x\n#y)",
                "A=`x\n#y`",
                "A=(x\n#y)",
                "A=x\\ #'\n#y'",
                "A=\"${B:-\"\n#y\"}\"",
                "A=\"`x`\"",
                "A=x <<B=y\n#z\nB=y",
                "# a\rB=x",
            ][..],
        ),
        (
            "a.ini",
            &[
                "[s]\nword",
                "[s]\nk = x\n  y",
                "[s\nk = x",
                "[]\nk = x",
                "[a[b]\nk = x",
                "k = x\\\n#y",
                "k: x=y",
                "=x",
            ],
        ),
        (
            "a.json",
            &["{\"a\":1", "{\"a\":1}\n{}", "\"x\"", "", "{\"a\\nb\":1}"],
        ),
        (
            "a.yaml",
            &[
                "a:\n\tb: x",
                "a: |\n  x",
                "a: >\n  x",
                "a: {b: x}",
                "a: [x]",
                "a: &x y",
                "a: *x",
                "a: !!str x",
                "a:\n  <<: x",
                "? x\n: b",
                "a: x\n---\nb: y",
                "a: x\n...\nb: y",
                "%YAML 1.2",
                "a: x\n  y",
                "a: \"x\n  y\"",
                "a: x\n  b: c",
                "x",
                "\"a\\u005fb\": x",
                "- - x",
                "- - a: x",
                "-",
                "- # b: x",
                "-\n  x",
                "--- a: x",
                "a: x\n... b: x",
                "%a: x",
                "\"a\":x",
                "a: x\n- y",
                "# a\u{85}b: x",
            ],
        ),
    ] {
        for text in texts {
            assert!(view(name, text).is_err(), "{name}: {text:?}");
        }
    }
    assert!(view(".env", &"#".repeat(64 * 1024)).is_ok());
    assert!(view(".env", &"#".repeat(64 * 1024 + 1)).is_err());
}

#[test]
fn a_view_shows_and_hides_what_the_user_says() {
    let scanner = Scanner::default();
    let text = "# see ORG-12\nLOG=debug\nTOKEN=x\nHOST=ORG-34\na.b=1\n";
    let dotenv = view(".env", text).unwrap();
    let mut rules = ViewRules::default();
    rules.hide("hidden", "# mine\nORG-[0-9]+\n").unwrap();
    rules.show("shown", "^LOG$\nHOST|a.b\n").unwrap();
    assert_eq!(
        dotenv.for_agent(&rules, &scanner).unwrap(),
        "# see [REDACTED]\nLOG=debug\nTOKEN=[REDACTED]\nHOST=[REDACTED]\na.b=[REDACTED]\n"
    );
    rules.hide("more", "\nTOK\n").unwrap();
    let error = dotenv.for_agent(&rules, &scanner).unwrap_err();
    assert!(error.contains("line 2 of more"), "{error}");

    let json = view("a.json", r#"{"port":80,"1":"x","l":["y"]}"#).unwrap();
    let mut rules = ViewRules::default();
    rules.show("shown", "port\n1\nl.0").unwrap();
    assert_eq!(
        json.for_agent(&rules, &scanner).unwrap(),
        "{\n  \"port\": 80,\n  \"1\": \"[REDACTED]\",\n  \"l\": [\n    \"y\"\n  ]\n}\n"
    );

    // A name with a dot in it could be two names.
    for (name, text) in [
        ("a.ini", "[a.b]\nc = x\n"),
        ("a.ini", "[a]\nb.c = x\n"),
        ("a.yaml", "a.b:\n  c: x\n"),
        ("a.yaml", "a:\n  b.c: x\n"),
    ] {
        let mut rules = ViewRules::default();
        rules.show("shown", "a.b.c").unwrap();
        let shown = view(name, text).unwrap();
        let shown = shown.for_agent(&rules, &scanner).unwrap();
        assert_eq!(shown, text.replace('x', "[REDACTED]"));
    }

    for text in ["(", "x*", "^.+$", "[A-Z0-9_]+"] {
        assert!(ViewRules::default().show("f", text).is_err(), "{text}");
    }
    assert!(ViewRules::default().hide("f", "a\nx*").is_err());
}

#[test]
fn a_view_holds_no_other_secret_and_is_short() {
    let scanner = Scanner::default();
    let token = fake("github-pat", seed());
    let text = format!("# old {}\nA=x\n", token.value());
    let shown = view(".env", &text).unwrap();
    let shown = shown.for_agent(&ViewRules::default(), &scanner).unwrap();
    assert_eq!(shown, "# old [REDACTED]\nA=[REDACTED]\n", "seed {}", seed());
    let long = view(".env", &"# x\n".repeat(1600)).unwrap();
    assert!(long.for_agent(&ViewRules::default(), &scanner).is_err());
}

#[test]
fn a_command_shows_a_file_only_in_its_plainest_form() {
    for (command, path) in [
        ("cat .env", Some(".env")),
        (" cat\t-- ~/a/.env ", Some("~/a/.env")),
        ("cat -- -x.env", Some("-x.env")),
        ("cat -n", None),
        ("cat -", None),
        ("cat", None),
        ("cat ~x/.env", None),
        ("cat a b", None),
        ("cat '.env'", None),
        ("cat .env | head", None),
        ("cat .env\n", None),
        ("catalog .env", None),
    ] {
        assert_eq!(shown_by_command(command), path, "{command}");
    }
}

#[test]
fn only_distinct_values_of_protected_files_are_known() {
    let folder = Folder::new("view-known");
    let write = |name: &str, text: &str| fs::write(folder.path().join(name), text).unwrap();
    write(
        ".env",
        "A=quiet-harbor-7\nB=short-1\nC=localhost\nD=12345.6789\nE=\"two words\" # c\n",
    );
    write(".env.example", "A=not-a-secret-1\n");
    write("a.ini", "A=not-a-secret-2\n");
    write(".env.bad", "A=not-a-secret-3\nB=${A}\n");
    folder.link(".env.bad", ".env.link");
    let values = known_values(folder.path(), &Lists::default());
    assert_eq!(values, ["quiet-harbor-7", "two words"]);
}
