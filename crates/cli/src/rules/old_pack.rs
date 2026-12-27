//! Tells how to move the policy packs of releases before 4.0.

use guard::secrets::explain_rules;
use serde_json::Value;

/// What becomes of a rule of a pack.
#[derive(Debug, PartialEq)]
pub enum Move {
    /// A text for `rules.toml` that does the same.
    ToRules(String),
    /// A text for `secrets.toml` that does the same in the output of every tool.
    ToSecrets(String),
    ByHand(&'static str),
    Gone(&'static str),
}

/// The rules of a pack with their names.
pub fn read(text: &str) -> Result<Vec<(String, Move)>, String> {
    let pack: Value = serde_json::from_str(text).map_err(|e| format!("it is no JSON: {e}"))?;
    let rules = pack["rules"].as_array().ok_or("it has no rules")?;
    let rules = rules.iter().map(|rule| {
        let id = rule["id"].as_str().unwrap_or("?").to_owned();
        let mode = rule["mode"].as_str().or(pack["mode"].as_str());
        let moved = target(&id, rule, mode == Some("count"));
        (id, moved)
    });
    Ok(rules.collect())
}

fn target(id: &str, rule: &Value, counts: bool) -> Move {
    let effect = rule["effect"].as_str().unwrap_or_default();
    match effect {
        "allow" => match rule["check"].as_str() {
            Some("secret") => Move::ByHand("an [[allow]] in rules.toml lets one value pass"),
            _ => Move::Gone("an exception is for one value in a file only"),
        },
        "mask" => {
            let regex = &rule["match"];
            let text = format!(
                "[[rules]]\nid = {}\nregex = {regex}\nclass = \"personal\"\n",
                quoted(id)
            );
            match explain_rules(&format!("version = 1\n{text}")) {
                Ok(_) => Move::ToSecrets(text),
                Err(_) => Move::ByHand("secrets.toml reads another syntax of regular expressions"),
            }
        }
        "deny" | "ask" | "warn" | "audit" => {
            if has_fact(&rule["when"], "agent.") {
                return Move::Gone("a call of a subagent is judged like any other");
            }
            let Some((names, input)) = call(&rule["when"]) else {
                return Move::ByHand(
                    "write a rule for the tool, the command or the file that it is about",
                );
            };
            let rules = names.iter().enumerate().map(|(at, name)| {
                let id = match at {
                    0 => id.to_owned(),
                    at => format!("{id}-{}", at + 1),
                };
                let (id, name) = (quoted(&id), quoted(name));
                let mut text = format!("[[rule]]\nid = {id}\ntool = {name}\n");
                if !input.is_empty() {
                    text += &format!("input = {{ {} }}\n", input.join(", "));
                }
                let effect = if effect == "audit" { "warn" } else { effect };
                text += &format!("effect = \"{effect}\"\n");
                if counts || rule["effect"] == "audit" {
                    text += "mode = \"count\"\n";
                }
                if let Some(message) = rule["message"].as_str() {
                    text += &format!("message = {}\n", quoted(message));
                }
                text
            });
            Move::ToRules(rules.collect::<Vec<_>>().join("\n"))
        }
        _ => Move::Gone("it did nothing"),
    }
}

/// A string of JSON is one of TOML too.
fn quoted(text: &str) -> String {
    Value::from(text).to_string()
}

fn has_fact(when: &Value, start: &str) -> bool {
    match when {
        Value::Object(fields) => fields.iter().any(|(name, value)| {
            name == "fact" && value.as_str().is_some_and(|fact| fact.starts_with(start))
                || has_fact(value, start)
        }),
        Value::Array(items) => items.iter().any(|item| has_fact(item, start)),
        _ => false,
    }
}

/// The names of the tools and the fields of the input that a condition asks for,
/// if it asks for nothing else.
fn call(when: &Value) -> Option<(Vec<String>, Vec<String>)> {
    let conditions = match when["all"].as_array() {
        Some(all) => all,
        None => &vec![when.clone()],
    };
    let (mut names, mut input) = (None, Vec::new());
    for condition in conditions {
        let fact = condition["fact"].as_str().unwrap_or_default();
        let found = match (condition["tool_name"].as_str(), fact) {
            (Some(regex), _) => patterns(regex)?,
            (None, "tool.name") => match condition["eq"].as_str() {
                Some(name) => vec![name.to_owned()],
                None => patterns(condition["matches"].as_str()?)?,
            },
            _ => {
                let field = fact.strip_prefix("tool.input.")?;
                let field: Vec<String> = field.split('.').map(quoted).collect();
                let value = condition.get("eq").filter(|value| !value.is_null())?;
                input.push(format!("{} = {value}", field.join(".")));
                continue;
            }
        };
        if names.replace(found).is_some() {
            return None;
        }
    }
    Some((names.unwrap_or_else(|| vec!["*".to_owned()]), input))
}

/// The names with `*` that a simple regular expression stands for.
fn patterns(regex: &str) -> Option<Vec<String>> {
    let (body, start) = match regex.strip_prefix('^') {
        Some(body) => (body, ""),
        None => (regex, "*"),
    };
    let (body, end) = match body.strip_suffix('$') {
        Some(body) => (body, ""),
        None => (body, "*"),
    };
    let group = body.strip_prefix('(').and_then(|b| b.strip_suffix(')'));
    let choices: Vec<&str> = match group {
        Some(group) => group.split('|').collect(),
        None => vec![body],
    };
    let names = choices.into_iter().map(|name| {
        let parts: Vec<&str> = name.split(".*").collect();
        let is_plain = |c: char| c.is_ascii_alphanumeric() || "_-:".contains(c);
        let is_known = parts.iter().all(|part| part.chars().all(is_plain));
        is_known.then(|| format!("{start}{}{end}", parts.join("*")))
    });
    names.collect()
}

#[cfg(test)]
mod tests {
    use guard::added;

    use super::*;

    const PACK: &str = r#"{"id": "docs", "version": 1, "mode": "count", "rules": [
      {"id": "publish", "effect": "ask", "mode": "enforce", "message": "say \"yes\"",
       "when": {"all": [{"tool_name": "^mcp__docs__(publish|share)$"},
                        {"fact": "tool.input.to.kind", "eq": "public"}]}},
      {"id": "both", "effect": "deny", "when": {"tool_name": "^(A|B.*)$"}},
      {"id": "look", "effect": "audit", "when": {"tool_name": "mcp__docs"}},
      {"id": "names", "effect": "deny", "when": {"any": [{"tool_name": "^A$"}]}},
      {"id": "agents", "effect": "deny",
       "when": {"all": [{"tool_name": "^A$"}, {"fact": "agent.is_subagent", "eq": true}]}},
      {"id": "customer", "effect": "mask", "when": {"tool_name": "."}, "match": "\\bCUST-[0-9]{6}"},
      {"id": "behind", "effect": "mask", "when": {"tool_name": "."}, "match": "(?<=a)b"},
      {"id": "value", "effect": "allow", "check": "secret"},
      {"id": "read", "effect": "allow", "check": "read"}
    ]}"#;

    #[test]
    fn each_rule_of_a_pack_is_moved_or_told_why_not() {
        let moves = read(PACK).unwrap();
        let of = |id: &str| &moves.iter().find(|(name, _)| name == id).unwrap().1;
        let explained = |id: &str| -> Vec<String> {
            let Move::ToRules(text) = of(id) else {
                panic!("{id}: {:?}", of(id));
            };
            let rules = added::read(&format!("version = 1\n{text}")).unwrap();
            rules
                .rules
                .iter()
                .map(|r| format!("{}: {}", r.id, r.explain()))
                .collect()
        };
        assert_eq!(
            explained("both"),
            [
                "both: only counts calls of A",
                "both-2: only counts calls of B*"
            ]
        );
        assert_eq!(
            explained("look"),
            ["look: only counts calls of *mcp__docs*"]
        );
        let Move::ToSecrets(text) = of("customer") else {
            panic!("{:?}", of("customer"));
        };
        assert!(explain_rules(&format!("version = 1\n{text}")).is_ok());
        for id in ["publish", "names", "behind", "value"] {
            assert!(matches!(of(id), Move::ByHand(_)), "{id}: {:?}", of(id));
        }
        for id in ["agents", "read"] {
            assert!(matches!(of(id), Move::Gone(_)), "{id}: {:?}", of(id));
        }
    }

    #[test]
    fn a_rule_keeps_its_input_and_its_message() {
        let rule = serde_json::json!({
            "effect": "ask", "message": "say \"yes\"",
            "when": {"all": [{"tool_name": "^A$"}, {"fact": "tool.input.to.kind", "eq": "public"}]},
        });
        let Move::ToRules(text) = target("a", &rule, false) else {
            panic!();
        };
        let rules = added::read(&format!("version = 1\n{text}")).unwrap().rules;
        assert_eq!(
            rules[0].explain(),
            r#"asks the user about calls of A with the input {"to":{"kind":"public"}}"#
        );
        assert_eq!(rules[0].message.as_deref(), Some("say \"yes\""));
    }
}
