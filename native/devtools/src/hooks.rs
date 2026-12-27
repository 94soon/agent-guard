use crate::common::*;
use std::path::{Path, PathBuf};

/// A clean Git repository with a home, a temporary and a state directory of
/// its own. The base is short and has no symbolic link: the CLI refuses a
/// state directory behind one.
pub struct Sandbox {
    _dir: tempfile::TempDir,
    pub base: PathBuf,
    pub repo: String,
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        if let Err(error) = remove_tree(&self.base) {
            eprintln!("could not remove {}: {error}", self.base.display());
        }
    }
}
impl Sandbox {
    pub fn new() -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("agl")
            .tempdir_in(std::fs::canonicalize("/tmp")?)?;
        let base = dir.path().to_path_buf();
        remove_on_interrupt(base.clone())?;
        let sandbox = Self {
            _dir: dir,
            repo: base.join("repo").display().to_string(),
            base,
        };
        sandbox.reset()?;
        Ok(sandbox)
    }
    /// The repository, home, temporary and state directories as they are
    /// before any hook ran. The commit has a fixed date, so every reset
    /// builds the same repository at the same path.
    pub fn reset(&self) -> Result<()> {
        let base = &self.base;
        for name in ["repo", "home", "t", "s"] {
            remove_tree(&base.join(name))?;
        }
        let repo = base.join("repo");
        std::fs::create_dir_all(repo.join("src"))?;
        for name in ["home", "t"] {
            std::fs::create_dir(base.join(name))?;
        }
        std::fs::write(repo.join("README.md"), "# demo\nplain text line\n")?;
        let lib: Vec<_> = (0..60)
            .map(|i| format!("export function f{i}(x) {{ return x + {i}; }}\n"))
            .collect();
        std::fs::write(repo.join("src/lib.js"), lib.concat())?;
        self.git(&["init", "-q"])?;
        self.git(&["add", "."])?;
        self.git(&[
            "-c",
            "user.email=bench@example.invalid",
            "-c",
            "user.name=bench",
            "commit",
            "-qm",
            "init",
        ])
    }
    pub fn git(&self, args: &[&str]) -> Result<()> {
        // No background maintenance: it would still be writing into the
        // repository when the first hook runs.
        let mut command: Vec<String> = [
            "git",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "-C",
        ]
        .map(String::from)
        .to_vec();
        command.push(self.repo.clone());
        command.extend(args.iter().map(|s| s.to_string()));
        let mut env = self.env();
        for name in ["GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE"] {
            env.insert(name.into(), "2000-01-01T00:00:00Z".into());
        }
        invoke_isolated(&command, b"", &env, None, 30.0).and_then(|(_, out)| {
            ensure(
                out.status.success(),
                "could not build the synthetic repository",
            )
        })
    }
    /// Nothing of the caller's session reaches a hook: only the search path,
    /// the locale and directories made here.
    pub fn env(&self) -> Env {
        let mut env = Env::new();
        for name in ["PATH", "LANG", "LC_ALL", "LC_CTYPE"] {
            if let Ok(value) = std::env::var(name) {
                env.insert(name.into(), value);
            }
        }
        for (name, value) in [
            ("HOME", self.base.join("home").display().to_string()),
            ("TMPDIR", self.base.join("t").display().to_string()),
            ("GIT_CONFIG_GLOBAL", "/dev/null".into()),
            ("GIT_CONFIG_SYSTEM", "/dev/null".into()),
            ("AGENT_GUARD_RELEASE_CHECK", "off".into()),
        ] {
            env.insert(name.into(), value);
        }
        env
    }
}

/// The host event a hook subcommand answers.
pub fn hook_event(sub: &str) -> Option<&'static str> {
    Some(match sub {
        "hook-pre-tool" => "PreToolUse",
        "hook-post-tool" => "PostToolUse",
        "hook-post-tool-failure" => "PostToolUseFailure",
        "hook-stop" => "Stop",
        "hook-session-start" => "SessionStart",
        "hook-user-prompt" => "UserPromptSubmit",
        _ => return None,
    })
}

/// The command a host runs for one hook: the CLI itself, or the host's
/// plugin manifest command, which goes through the launcher.
pub fn hook_command(
    binary: &str,
    manifest: bool,
    host: &str,
    sub: &str,
    env: &mut Env,
) -> Result<Vec<String>> {
    if !manifest {
        env.insert("AGENT_GUARD_HOOK_HOST".into(), host.into());
        return Ok(vec![binary.into(), sub.into()]);
    }
    let root = Path::new(binary)
        .parent()
        .and_then(Path::parent)
        .ok_or("the binary has no plugin root")?;
    // The launcher runs bin/agent-guard of the root, whatever file was named.
    ensure(
        std::fs::canonicalize(root.join("bin/agent-guard"))
            .ok()
            .as_deref()
            == Some(Path::new(binary)),
        "a manifest command runs bin/agent-guard of its plugin root; the CLI named must be that file",
    )?;
    let (file, variable) = if host == "codex" {
        ("hooks.json", "PLUGIN_ROOT")
    } else {
        ("hooks/hooks.json", "CLAUDE_PLUGIN_ROOT")
    };
    let event = hook_event(sub).ok_or_else(|| format!("no hook event for {sub}"))?;
    let hooks = read_json(root.join(file))?;
    let command = hooks["hooks"][event][0]["hooks"][0]["command"]
        .as_str()
        .ok_or_else(|| format!("the {host} plugin manifest has no command for {event}"))?;
    env.insert(variable.into(), root.display().to_string());
    Ok(vec!["sh".into(), "-c".into(), command.into()])
}
