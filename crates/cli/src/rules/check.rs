//! `rules check`: tells what the added rules do, before they go to a company or
//! after they were changed. It works also while a file blocks every call.

use std::env;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use guard::added;
use guard::secrets::explain_rules;
use guard::{Guard, Host, World};
use serde_json::json;

use super::old_pack::{self, Move};
use super::{COMPANY, Owner, PACKS, RULES, SECRETS, folders, packs, text_of};

/// The rules that were read, and whether something has to change.
struct Check {
    guard: Guard,
    has_failed: bool,
}

/// `rules check [FOLDER] [--try COMMAND]`
pub fn run(args: &[&str]) -> Option<ExitCode> {
    let (mut folder, mut tried) = (None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            "--try" => tried = Some(*args.next()?),
            arg if arg.starts_with('-') || folder.is_some() => return None,
            arg => folder = Some(PathBuf::from(arg)),
        }
    }
    let home = PathBuf::from(env::var_os("HOME").unwrap_or_default());
    let in_use = folders(&home).map(|(folder, owner)| (folder, Some(owner)));
    let folders = match folder {
        None => in_use.to_vec(),
        // One that is not in use yet can belong to anybody.
        Some(folder) => match in_use.into_iter().find(|(used, _)| *used == folder) {
            Some(used) => vec![used],
            None => vec![(folder, None)],
        },
    };
    let mut check = Check {
        guard: Guard::new(Host::Claude),
        has_failed: false,
    };
    let is_in_use = folders.len() > 1;
    for (folder, owner) in folders {
        check.folder(&folder, owner);
    }
    // Older releases read this folder too.
    for folder in PACKS
        .iter()
        .filter(|folder| is_in_use && **folder != COMPANY)
    {
        for pack in packs(Path::new(folder)) {
            println!("{folder}");
            check.pack(&pack);
        }
    }
    if let Some(command) = tried {
        check.command(command, &home);
    }
    Some(match check.has_failed {
        true => ExitCode::FAILURE,
        false => ExitCode::SUCCESS,
    })
}

impl Check {
    fn wrong(&mut self, why: &str) {
        self.has_failed = true;
        println!("  FIX   {why}");
    }

    fn folder(&mut self, folder: &Path, owner: Option<Owner>) {
        println!("{}", folder.display());
        let mut has_files = false;
        for name in [RULES, SECRETS] {
            let file = folder.join(name);
            let checked = match text_of(&file, owner) {
                Ok(None) => continue,
                Ok(Some(text)) => self.file(name, &text),
                Err(why) => Err(why),
            };
            has_files = true;
            if let Err(why) = checked {
                self.wrong(&format!("{name}: {why}"));
            }
        }
        let packs = packs(folder);
        if packs.is_empty() && !has_files {
            println!("  it has no rules");
        }
        for pack in packs {
            self.pack(&pack);
        }
    }

    fn file(&mut self, name: &str, text: &str) -> Result<(), String> {
        if name == RULES {
            let added = added::read(text)?;
            for rule in &added.rules {
                println!("  ok    {name}: {} {}", rule.id, rule.explain());
            }
            for allow in &added.allows {
                println!("  ok    {name}: {} {}", allow.id, allow.explain());
            }
            if added.forbids_personal {
                println!("  ok    {name}: the exceptions of a user do not count");
            }
            self.guard.add(added);
            return Ok(());
        }
        for rule in explain_rules(text)? {
            match rule.is_slow {
                false => println!("  ok    {name}: {} {}", rule.id, rule.does),
                true => self.wrong(&format!(
                    "{name}: {} is too slow or finds too much. Begin the expression with letters \
                     that are always there, and repeat less",
                    rule.id
                )),
            }
        }
        self.guard.scanner.add_rules(name.to_owned(), text)
    }

    fn pack(&mut self, file: &Path) {
        self.wrong(&format!(
            "{} is a policy pack of an older release, which blocks every call until you remove it",
            file.display()
        ));
        let text = std::fs::read_to_string(file).map_err(|e| format!("it cannot be read: {e}"));
        let rules = match text.and_then(|text| old_pack::read(&text)) {
            Ok(rules) => rules,
            Err(why) => return println!("        {why}"),
        };
        for (id, moved) in rules {
            let (what, text) = match &moved {
                Move::ToRules(text) => (format!("put this into {RULES}"), &**text),
                Move::ToSecrets(text) => (
                    format!("put this into {SECRETS}. It masks in the output of every tool"),
                    &**text,
                ),
                Move::ByHand(how) => (format!("change it by hand: {how}"), ""),
                Move::Gone(why) => (
                    format!("it cannot be moved, so remove it with the pack: {why}"),
                    "",
                ),
            };
            println!("        {id}: {what}");
            for line in text.lines() {
                println!("          {line}");
            }
        }
    }

    fn command(&self, command: &str, home: &Path) {
        let variable = |name: &str| env::var_os(name).unwrap_or_default().into_vec();
        let folder = env::current_dir().unwrap_or_default();
        let world = World {
            home: home.as_os_str().as_encoded_bytes(),
            cwd: folder.as_os_str().as_encoded_bytes(),
            path: &variable("PATH"),
            variable: &|name| {
                env::var_os(String::from_utf8_lossy(name).as_ref()).map(OsString::into_vec)
            },
        };
        println!("{command}");
        if let Err(block) = self.guard.check_command(command, &world) {
            return println!("  {}", block.to_string().trim_end().replace('\n', "\n  "));
        }
        let input = json!({ "command": command });
        let fits = self.guard.added(("Bash", Some(command), &input), &world);
        if fits.is_empty() {
            println!("  it passes, and no added rule fits");
        }
        for rule in fits {
            println!("  {} {}", rule.id, rule.explain());
        }
    }
}
