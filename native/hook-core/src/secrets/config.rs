//! Reads the gitleaks configuration of the user and the files it extends.

use std::fs;
use std::path::{Path, PathBuf};

use super::Error;

/// How many files gitleaks lays over each other. It ignores what the last one
/// extends.
const MAX_LAYERS: usize = 3;

/// The files of a configuration, the innermost first.
pub(super) struct Layers {
    pub(super) texts: Vec<String>,
    /// Whether one of them asks for the built-in rules.
    pub(super) has_default_rules: bool,
}

impl Layers {
    /// Reads `file` and, one after the other, the file that each `extend.path`
    /// names.
    ///
    /// A relative `extend.path` starts in the working directory, as in gitleaks.
    /// `trusted` tells whether that directory may choose the rules. For a hook it
    /// may not, because the agent can write there.
    pub(super) fn read(file: &Path, trusted: bool) -> Result<Layers, Error> {
        let mut layers = Layers {
            texts: Vec::new(),
            has_default_rules: false,
        };
        let mut next = Some(file.to_owned());
        while let Some(file) = next.take() {
            let failed = |why: String| format!("the gitleaks config {} {why}", file.display());
            let text =
                fs::read_to_string(&file).map_err(|e| failed(format!("cannot be read: {e}")))?;
            if layers.texts.len() + 1 < MAX_LAYERS {
                let extend =
                    Extend::parse(&text).ok_or_else(|| failed("is not valid TOML".to_owned()))?;
                layers.has_default_rules |= extend.default_rules;
                if let Some(path) = extend.path {
                    if !trusted && path.is_relative() {
                        return Err(failed(
                            "extends a relative path, which hook input cannot use".to_owned(),
                        ));
                    }
                    next = Some(path);
                }
            }
            layers.texts.insert(0, text);
        }
        Ok(layers)
    }
}

/// The `[extend]` table of one file.
struct Extend {
    path: Option<PathBuf>,
    default_rules: bool,
}

impl Extend {
    fn parse(text: &str) -> Option<Extend> {
        let file: toml::Table = text.parse().ok()?;
        let extend = field(&file, "extend").and_then(toml::Value::as_table);
        let field = |name| extend.and_then(|extend| field(extend, name));
        Some(Extend {
            path: field("path")
                .and_then(toml::Value::as_str)
                .filter(|path| !path.is_empty())
                .map(PathBuf::from),
            default_rules: field("usedefault").and_then(toml::Value::as_bool) == Some(true),
        })
    }
}

/// gitleaks reads names without regard to case.
fn field<'a>(table: &'a toml::Table, name: &str) -> Option<&'a toml::Value> {
    table
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}
