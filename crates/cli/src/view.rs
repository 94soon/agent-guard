//! What the user says about the views of protected files, and the command that
//! prints one.

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use guard::view::{View, ViewRules};

use crate::owned;
use crate::settings::{self, Settings};

/// Patterns for text that no view shows, in the personal folder.
const HIDDEN: &str = "mask-deny-values.txt";
/// Patterns for the keys whose values a view shows.
const SHOWN: &str = "mask-allow-keys.txt";

/// Reads the patterns. A file that hides has to be usable. One that shows does
/// not, and the text beside the rules then tells why it does not count.
pub fn rules(home: &Path, settings: &Settings) -> Result<(ViewRules, Option<String>), String> {
    let folder = home.join(settings::FOLDER);
    let mut rules = ViewRules::default();
    let file = folder.join(HIDDEN);
    match fs::read_to_string(&file) {
        Ok(text) => rules.hide(HIDDEN, &text)?,
        Err(e) if e.kind() == ErrorKind::NotFound && !file.is_symlink() => {}
        Err(e) => return Err(format!("{HIDDEN} cannot be read: {e}")),
    }
    for file in settings.paths(settings::MASK_DENY_VALUES) {
        let name = "the file in AGENT_GUARD_MASK_DENY_VALUES";
        let text = fs::read_to_string(file).map_err(|e| format!("{name} cannot be read: {e}"))?;
        rules.hide(name, &text)?;
    }
    let file = folder.join(SHOWN);
    if !file.exists() && !file.is_symlink() {
        return Ok((rules, None));
    }
    // What a session works on can come from somewhere else.
    let here = env::current_dir().and_then(|here| here.canonicalize());
    let read = |real: PathBuf| match &here {
        Ok(here) if real.starts_with(here) => Err("it is in the working folder".to_owned()),
        _ => fs::read_to_string(real).map_err(|e| format!("it cannot be read: {e}")),
    };
    let text = owned::check(&file).and_then(read);
    let shown = text
        .map_err(|why| format!("{SHOWN} does not count: {why}"))
        .and_then(|text| rules.show(SHOWN, &text));
    Ok((rules, shown.err()))
}

/// `mask-file [--key-paths] [--] FILE`
pub fn mask_file(args: &[&Path]) -> Option<ExitCode> {
    let is = |arg: &&Path, name: &str| arg.as_os_str() == name;
    let (paths, args) = match args {
        [first, rest @ ..] if is(first, "--key-paths") => (true, rest),
        args => (false, args),
    };
    let file = match args {
        [first, file] if is(first, "--") => file,
        [file] if !file.as_os_str().as_encoded_bytes().starts_with(b"-") => file,
        _ => return None,
    };
    let view = match View::read(file) {
        Ok(view) => view,
        Err(why) => {
            eprintln!("agent-guard: the keys of this file cannot be shown: {why}");
            return Some(ExitCode::FAILURE);
        }
    };
    if paths {
        view.paths().for_each(|path| println!("{path}"));
    } else {
        print!("{}", view.masked());
    }
    Some(ExitCode::SUCCESS)
}
