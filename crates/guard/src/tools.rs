//! Reads the files and the text of a tool call that is no shell command. The
//! names of the tools and of their fields are those of Claude Code and Codex.

use cmdfacts::text::find;
use serde_json::Value;

/// A file that a call writes, and the text it puts there.
#[derive(Debug, PartialEq)]
pub struct Edit {
    pub path: Option<String>,
    pub text: String,
}

/// What a call would write, or None for a tool that writes no file.
pub fn edits(tool: &str, input: &Value) -> Option<Vec<Edit>> {
    let text = |name: &str| input[name].as_str().unwrap_or_default().to_owned();
    let one = |path: &str, text: String| {
        let path = input[path].as_str().or(input["path"].as_str());
        vec![Edit {
            path: path.map(str::to_owned),
            text,
        }]
    };
    Some(match tool {
        "Write" => one("file_path", text("content")),
        "Edit" => one("file_path", text("new_string")),
        "MultiEdit" => {
            let edits = input["edits"].as_array().into_iter().flatten();
            let texts: Vec<&str> = edits.filter_map(|e| e["new_string"].as_str()).collect();
            one("file_path", texts.join("\n"))
        }
        "NotebookEdit" => {
            let path = match input["notebook_path"].is_string() {
                true => "notebook_path",
                false => "file_path",
            };
            one(path, text("new_source"))
        }
        "apply_patch" => patch(&patch_text(input)),
        _ => return None,
    })
}

fn patch_text(input: &Value) -> String {
    let fields = ["command", "patch", "input", "diff", "content"];
    match fields
        .iter()
        .map(|name| &input[name])
        .find(|v| !v.is_null())
    {
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

// The files of a patch in the format of Codex, or of a unified diff, with the
// lines it adds to each.
fn patch(text: &str) -> Vec<Edit> {
    #[derive(PartialEq)]
    enum In {
        Added,
        Changed,
        Diff,
        Hunk,
    }
    let mut edits: Vec<Edit> = Vec::new();
    let mut place = In::Diff;
    for line in text.lines() {
        let named = |prefix| line.strip_prefix(prefix).map(str::trim);
        let file = if let Some(path) = named("*** Add File:") {
            place = In::Added;
            path
        } else if let Some(path) = named("*** Update File:") {
            place = In::Changed;
            path
        } else if let Some(path) = named("*** Move to:") {
            path
        } else if let Some(path) = named("*** Delete File:") {
            place = In::Diff;
            path
        } else if line.starts_with("*** ") {
            continue;
        } else if matches!(place, In::Diff | In::Hunk) && line.starts_with("diff --git ") {
            place = In::Diff;
            continue;
        } else if place == In::Diff && line.starts_with("+++ ") {
            named("+++ b/").or(named("+++ ")).unwrap_or_default()
        } else if place == In::Diff && line.starts_with("@@") {
            place = In::Hunk;
            continue;
        } else {
            let added = match place {
                In::Added => Some(line.strip_prefix('+').unwrap_or(line)),
                In::Changed | In::Hunk => line.strip_prefix('+'),
                In::Diff => None,
            };
            if let Some(added) = added {
                if edits.is_empty() {
                    edits.push(Edit {
                        path: None,
                        text: String::new(),
                    });
                }
                if let Some(edit) = edits.last_mut() {
                    edit.text += added;
                    edit.text += "\n";
                }
            }
            continue;
        };
        edits.push(Edit {
            path: Some(file.to_owned()),
            text: String::new(),
        });
    }
    edits
}

/// The names of files that a call reads by, or None for a tool that reads none.
pub fn reads(tool: &str, input: &Value) -> Option<Vec<Read>> {
    if !matches!(
        tool,
        "Read" | "NotebookRead" | "Grep" | "WebFetch" | "WebSearch"
    ) {
        return None;
    }
    // A call that is no object has no fields to tell apart.
    let Some(fields) = input.as_object() else {
        return Some(strings(input).into_iter().map(Read::File).collect());
    };
    let mut reads = Vec::new();
    for name in ["file_path", "notebook_path", "path"] {
        if let Some(value) = fields.get(name) {
            reads.extend(strings(value).into_iter().map(Read::File));
        }
    }
    for value in fields.get("glob").iter().flat_map(|v| strings(v)) {
        // A glob that starts with `!` leaves files out.
        let globs = value.split_whitespace().filter(|g| !g.starts_with('!'));
        reads.extend(globs.map(|glob| Read::Glob(glob.to_owned())));
    }
    for value in fields.get("url").iter().flat_map(|v| strings(v)) {
        reads.extend(file_of_url(&value).map(Read::File));
    }
    Some(reads)
}

/// How a call names the files it reads.
#[derive(Debug, PartialEq)]
pub enum Read {
    File(String),
    Glob(String),
}

/// Every string of a value.
pub fn strings(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(items) => items.iter().flat_map(strings).collect(),
        Value::Object(fields) => fields.values().flat_map(strings).collect(),
        _ => Vec::new(),
    }
}

// The file of a `file:` address, also one behind another scheme such as
// `view-source:`. A web address names no file here.
fn file_of_url(url: &str) -> Option<String> {
    // Whoever reads an address drops the blanks around it and the line breaks
    // in it.
    let blank = |c: char| c.is_whitespace() || c.is_control() || c == '\u{feff}';
    let url: String = url.trim_matches(blank).replace(['\t', '\n', '\r'], "");
    let lower = url.to_ascii_lowercase();
    let at = find(lower.as_bytes(), b"file:")?;
    let web = ["http://", "https://"].map(|web| lower.find(web));
    if web.iter().flatten().any(|web| *web < at) {
        return None;
    }
    let path = url[at + 5..].split(['?', '#']).next()?;
    let path = path.trim_start_matches('/');
    Some(format!("/{}", percent_decoded(path)))
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let code = text.get(at + 1..at + 3).filter(|_| bytes[at] == b'%');
        match code.and_then(|code| u8::from_str_radix(code, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether a call hands a text to another agent. Codex may write the group of a
/// tool before its name, as in `collaborationspawn_agent`.
pub fn is_for_an_agent(tool: &str) -> bool {
    let of_codex = ["spawn_agent", "send_input", "send_message", "followup_task"];
    matches!(tool, "Agent" | "Task") || of_codex.iter().any(|name| tool.ends_with(name))
}

/// The input of a call as the text to search for secrets. The key of a Figma
/// file names a document and opens nothing, so it is left out there.
pub fn text_of(tool: &str, input: &Value) -> String {
    if is_figma(tool) {
        let mut input = input.clone();
        without_figma_keys(&mut input);
        return input.to_string();
    }
    input.to_string()
}

pub fn is_figma(tool: &str) -> bool {
    let server = tool.strip_prefix("mcp__").and_then(|t| t.split_once("__"));
    server.is_some_and(|(server, _)| server.to_ascii_lowercase().contains("figma"))
}

/// Whether a field holds the key of a Figma file.
pub fn is_figma_key(field: &str, text: &str) -> bool {
    matches!(field, "fileKey" | "file_key")
        && text.len() == 22
        && text.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn without_figma_keys(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(without_figma_keys),
        Value::Object(fields) => {
            for (name, value) in fields {
                if value.as_str().is_some_and(|text| is_figma_key(name, text)) {
                    *value = "".into();
                } else {
                    without_figma_keys(value);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn edit(path: &str, text: &str) -> Edit {
        Edit {
            path: Some(path.into()),
            text: text.into(),
        }
    }

    #[test]
    fn an_edit_is_its_file_and_its_new_text() {
        for (tool, input, expected) in [
            ("Write", json!({"file_path": "a", "content": "x"}), "x"),
            (
                "Edit",
                json!({"file_path": "a", "old_string": "y", "new_string": "x"}),
                "x",
            ),
            (
                "MultiEdit",
                json!({"file_path": "a", "edits": [{"new_string": "x"}, {"new_string": "y"}]}),
                "x\ny",
            ),
            (
                "NotebookEdit",
                json!({"notebook_path": "a", "new_source": "x"}),
                "x",
            ),
        ] {
            assert_eq!(
                edits(tool, &input),
                Some(vec![edit("a", expected)]),
                "{tool}"
            );
        }
        assert_eq!(edits("Read", &json!({"file_path": "a"})), None);
    }

    #[test]
    fn a_patch_is_the_lines_it_adds_to_each_file() {
        let codex = "*** Begin Patch\n*** Add File: a\n+one\n+two\n*** Update File: b\n\
                     *** Move to: c\n@@ x\n-old\n+new\n same\n*** Delete File: d\n*** End Patch\n";
        assert_eq!(
            edits("apply_patch", &json!({ "command": codex })),
            Some(vec![
                edit("a", "one\ntwo\n"),
                edit("b", ""),
                edit("c", "new\n"),
                edit("d", "")
            ])
        );
        // A line that adds `++ x` looks like a header.
        let diff = "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1,2 @@\n-old\n+new\n+++ x\n\
                    diff --git a/b b/b\n--- a/b\n+++ b/b\n@@ -0,0 +1 @@\n+one\n";
        assert_eq!(
            edits("apply_patch", &json!({ "patch": diff })),
            Some(vec![edit("a", "new\n++ x\n"), edit("b", "one\n")])
        );
    }

    #[test]
    fn a_read_is_the_fields_that_name_files() {
        let input = json!({"pattern": "tls.key", "path": "src", "glob": "*.rs !*.key a/b.pem"});
        let glob = |glob: &str| Read::Glob(glob.into());
        assert_eq!(
            reads("Grep", &input),
            Some(vec![
                Read::File("src".into()),
                glob("*.rs"),
                glob("a/b.pem")
            ])
        );
        assert_eq!(
            reads("Read", &json!("a")),
            Some(vec![Read::File("a".into())])
        );
        assert_eq!(
            reads("Read", &json!([{"a": "b"}, 1, "c"])),
            Some(vec![Read::File("b".into()), Read::File("c".into())])
        );
        assert_eq!(
            reads("WebSearch", &json!({"query": "tls.key"})),
            Some(vec![])
        );
        assert_eq!(reads("Glob", &json!({"path": "tls.key"})), None);
    }

    #[test]
    fn an_address_of_a_file_names_it() {
        for (url, file) in [
            ("file:///a/b%2ekey?x#y", Some("/a/b.key")),
            (" FILE:/a/b ", Some("/a/b")),
            ("file:/a/b\u{1}", Some("/a/b")),
            ("view-source:file:///a", Some("/a")),
            ("https://example.test/file:/a", None),
            ("https://example.test/a.key", None),
        ] {
            assert_eq!(file_of_url(url).as_deref(), file, "{url}");
        }
    }

    #[test]
    fn only_the_key_of_a_figma_file_is_left_out() {
        let key = "a1".repeat(11);
        let input = json!({"fileKey": key, "a": [{"file_key": key, "token": key}]});
        let left = json!({"fileKey": "", "a": [{"file_key": "", "token": key}]});
        assert_eq!(text_of("mcp__my_figma__get", &input), left.to_string());
        assert_eq!(text_of("mcp__other__get", &input), input.to_string());
    }
}
