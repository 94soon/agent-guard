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
}

impl Layers {
    /// Reads `file` and, one after the other, the file that each `extend.path`
    /// names. A relative one starts in the working directory, as in gitleaks,
    /// and only when that is `trusted`.
    pub fn read(file: &Path, trusted: bool) -> Result<Self, Error> {
        let mut layers = Layers {
            texts: Vec::new(),
            has_default_rules: false,
        };
        let mut next = Some(file.to_owned());
        while let Some(file) = next.take() {
            let failed = |why: &str| Error(format!("the gitleaks config {} {why}", file.display()));
            let text =
                fs::read_to_string(&file).map_err(|e| failed(&format!("cannot be read: {e}")))?;
            if layers.texts.len() + 1 < MAX_LAYERS {
                let table: Table = text.parse().map_err(|_| failed("is not valid TOML"))?;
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

// gitleaks reads names without regard to case.
fn field<'a>(table: &'a Table, name: &str) -> Option<&'a Value> {
    let mut fields = table.iter();
    let named = fields.find(|(key, _)| key.eq_ignore_ascii_case(name));
    named.map(|(_, value)| value)
}
