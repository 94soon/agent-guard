//! Reads the gitleaks configuration of the user and the files it extends.

use std::fs;
use std::path::{Path, PathBuf};

use toml::{Table, Value};

use super::Error;

/// How many files gitleaks lays over each other. It ignores what the last one
/// extends.
const MAX_LAYERS: usize = 3;

/// The files of a configuration, the innermost first.
pub struct Layers {
    pub texts: Vec<String>,
    /// Whether one of them asks for the built-in rules.
    pub has_default_rules: bool,
    /// A configuration that only leaves out the files that these leave out.
    pub left_out: String,
}

impl Layers {
    /// Reads `file` and, one after the other, the file that each `extend.path`
    /// names. A relative one starts in the working directory, as in gitleaks,
    /// and only when that is `trusted`.
    pub fn read(file: &Path, trusted: bool) -> Result<Self, Error> {
        let mut layers = Layers {
            texts: Vec::new(),
            has_default_rules: false,
            left_out: String::new(),
        };
        let mut next = Some(file.to_owned());
        while let Some(file) = next.take() {
            let failed = |why: &str| Error(format!("the gitleaks config {} {why}", file.display()));
            let text =
                fs::read_to_string(&file).map_err(|e| failed(&format!("cannot be read: {e}")))?;
            let table: Table = text.parse().map_err(|_| failed("is not valid TOML"))?;
            layers.left_out += &left_out(&table);
            if layers.texts.len() + 1 < MAX_LAYERS {
                let extend = field(&table, "extend").and_then(Value::as_table);
                let field = |name| extend.and_then(|extend| field(extend, name));
                layers.has_default_rules |=
                    field("usedefault").and_then(Value::as_bool) == Some(true);
                let path = field("path").and_then(Value::as_str);
                next = path.filter(|path| !path.is_empty()).map(PathBuf::from);
                if !trusted && next.as_ref().is_some_and(|path| path.is_relative()) {
                    let why = "extends a relative path, which the working directory would choose";
                    return Err(failed(why));
                }
            }
            layers.texts.insert(0, text);
        }
        Ok(layers)
    }
}

// The lists of `table` that leave out a whole file by its path.
fn left_out(table: &Table) -> String {
    let lists = ["allowlist", "allowlists"].into_iter();
    let lists = lists.filter_map(|name| field(table, name));
    let lists = lists.flat_map(|lists| match lists {
        Value::Array(lists) => lists.iter().collect(),
        list => vec![list],
    });
    let lists = lists.filter_map(Value::as_table).filter(|list| {
        let has = |name| field(list, name).is_some();
        // One for some rules, or for some text.
        let condition = field(list, "condition").and_then(Value::as_str);
        let needs_more = condition.is_some_and(|said| said.starts_with(['a', 'A', '&']))
            && ["regexes", "stopwords", "commits"].into_iter().any(has);
        !has("targetrules") && !needs_more
    });
    let paths = lists.filter_map(|list| field(list, "paths")?.as_array());
    let paths = paths.filter(|paths| !paths.is_empty());
    let texts = paths.map(|paths| {
        let paths: Vec<&str> = paths.iter().filter_map(Value::as_str).collect();
        // An array of texts is the same in JSON and in TOML.
        format!("[[allowlists]]\npaths = {}\n", serde_json::json!(paths))
    });
    texts.collect()
}

// gitleaks reads names without regard to case.
fn field<'a>(table: &'a Table, name: &str) -> Option<&'a Value> {
    let mut fields = table.iter();
    let named = fields.find(|(key, _)| key.eq_ignore_ascii_case(name));
    named.map(|(_, value)| value)
}
