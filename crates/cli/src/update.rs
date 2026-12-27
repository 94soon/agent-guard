//! Installs the newest release over a standalone installation.

use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use crate::install::Install;

const INSTALLER: &str =
    "https://github.com/94soon/agent-guard/releases/latest/download/bootstrap.sh";

/// `update`
pub fn run() -> ExitCode {
    match update() {
        Ok(code) => code,
        Err(why) => {
            eprintln!("agent-guard: not updated: {why}");
            ExitCode::FAILURE
        }
    }
}

fn update() -> Result<ExitCode, String> {
    let install = Install::find().map_err(|e| e.to_string())?;
    if install.versions().is_some() {
        return Err(
            "this is a plugin, and its host updates it. In Claude Code, run \
                    `claude plugin update agent-guard@agent-guard`. In Codex, run \
                    `codex plugin marketplace upgrade agent-guard`."
                .to_owned(),
        );
    }
    if install.is_of_homebrew() {
        return Err("Homebrew installed it. Run `brew upgrade agent-guard`.".to_owned());
    }
    let installer = Command::new("curl")
        .args(["-fsSL", INSTALLER])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("curl does not run: {e}"))?;
    if !installer.status.success() {
        return Err(format!("{INSTALLER} cannot be read"));
    }
    let mut shell = Command::new("sh");
    shell.env("AGENT_GUARD_HOME", install.root());
    // Together they make the installer download from another repository.
    shell.env_remove("AG_PLUGIN_TEST_MODE");
    shell.env_remove("AGENT_GUARD_REPO");
    // The link to the command can be in a folder that the user chose.
    let is_chosen = env::var_os("AGENT_GUARD_BIN_DIR").is_some();
    if let Some(folder) = linked_from(&install).filter(|_| !is_chosen) {
        shell.env("AGENT_GUARD_BIN_DIR", folder);
    }
    let mut shell = shell
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let input = shell.stdin.take().unwrap().write_all(&installer.stdout);
    let status = shell.wait().map_err(|e| e.to_string())?;
    input.map_err(|e| e.to_string())?;
    match status.success() {
        true => Ok(ExitCode::SUCCESS),
        false => Err("the installer failed".to_owned()),
    }
}

/// The folder in PATH that has a link to this installation.
fn linked_from(install: &Install) -> Option<PathBuf> {
    find_link(&env::var_os("PATH")?, &install.command())
}

fn find_link(path: &OsString, command: &Path) -> Option<PathBuf> {
    let command = command.canonicalize().ok()?;
    let is_link = |folder: &PathBuf| {
        let link = folder.join("agent-guard");
        link.is_symlink() && link.canonicalize().is_ok_and(|real| real == command)
    };
    env::split_paths(path).find(is_link)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Folder;

    #[test]
    fn the_folder_of_the_link_is_found_in_the_path() {
        let folder = Folder::new("update-link");
        let [own, other, linked] = ["own", "other", "linked"].map(|name| {
            let folder = folder.path().join(name);
            std::fs::create_dir(&folder).unwrap();
            folder
        });
        let command = own.join("agent-guard");
        std::fs::write(&command, "").unwrap();
        std::fs::write(other.join("agent-guard"), "").unwrap();
        let path = env::join_paths([&own, &other, &linked]).unwrap();
        assert_eq!(find_link(&path, &command), None);
        std::os::unix::fs::symlink(&command, linked.join("agent-guard")).unwrap();
        assert_eq!(find_link(&path, &command), Some(linked));
    }
}
