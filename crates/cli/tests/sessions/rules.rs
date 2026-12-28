use super::*;

fn rule(id: &str, effect: &str) -> String {
    format!("[[rule]]\nid = '{id}'\ncommand = 'make'\neffect = '{effect}'\n")
}

#[test]
fn the_strictest_rule_that_fits_decides() {
    let mut session = Session::new("strictest");
    session
        .variables
        .push(("CLAUDE_CODE_ENTRYPOINT", "cli".to_owned()));
    let (warn, ask, deny) = (rule("w", "warn"), rule("a", "ask"), rule("d", "deny"));
    let counted = deny.clone() + "mode = 'count'\n";
    for (rules, expected) in [
        ([&warn, &ask, &deny], "deny"),
        ([&deny, &ask, &warn], "deny"),
        ([&ask, &warn, &counted], "ask"),
        ([&counted, &warn, &counted], "warn"),
    ] {
        // Every rule has an id of its own.
        let mut text = "version = 1\n".to_owned();
        for (at, rule) in rules.iter().enumerate() {
            text += &rule.replacen("id = '", &format!("id = '{at}"), 1);
        }
        session.set("rules.toml", &text);
        let mut input = bash("make");
        input["permission_mode"] = "default".into();
        let answer = session.hook(PRE, input);
        let decision = answer.output("permissionDecision");
        let found = match decision.as_str() {
            _ if answer.code == 2 => "deny",
            Some(asked) => asked,
            _ if answer.output("additionalContext").is_string() => "warn",
            _ => "",
        };
        assert_eq!(found, expected, "{text}");
    }
}

#[test]
fn a_rule_that_asks_blocks_where_nobody_sees_the_question() {
    let old = "claude-code_2-1-213_harness";
    let new = "claude-code_2-1-214_harness";
    for (host, agent, entry, mode, asks) in [
        ("claude", new, "cli", "default", true),
        ("claude", new, "cli", "bypassPermissions", true),
        ("claude", new, "cli", "yolo", false),
        ("claude", new, "cli", "", false),
        ("claude", new, "sdk-cli", "default", false),
        ("claude", new, "", "default", false),
        ("claude", old, "cli", "default", false),
        ("codex", new, "cli", "default", false),
    ] {
        let mut session = Session::of(host, "asks");
        session.variables = vec![
            ("AI_AGENT", agent.to_owned()),
            ("CLAUDE_CODE_ENTRYPOINT", entry.to_owned()),
        ];
        session.set(
            "rules.toml",
            &("version = 1\n".to_owned() + &rule("a", "ask")),
        );
        let mut input = bash("make");
        input["permission_mode"] = mode.into();
        let answer = session.hook(PRE, input);
        let state = format!("{host} {agent} {entry} {mode}");
        assert_eq!(
            answer.output("permissionDecision") == "ask",
            asks,
            "{state}"
        );
        let reason = if asks { "" } else { "added_rule" };
        assert_eq!(answer.reason(), reason, "{state}");
    }
}
