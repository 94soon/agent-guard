//! Tells the user whether agent-guard can work here.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use guard::Host;

use crate::codex::{self, Hooks};
use crate::event::Event;
use crate::settings::{self, Settings};
use crate::shell::{self, State};
use crate::{hook, rules, view};

/// `check`: whether the settings and the lists can be used. The status tells.
pub fn check() -> ExitCode {
    let checked = Settings::of_user(&home()).and_then(|settings| usable(&settings));
    match checked {
        Ok(()) => {
            println!("agent-guard: ready");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("agent-guard: not ready: {why}");
            ExitCode::FAILURE
        }
    }
}

fn home() -> PathBuf {
    env::var_os("HOME").unwrap_or_default().into()
}

fn usable(settings: &Settings) -> Result<(), String> {
    let home = home();
    if let Some(why) = hook::left_behind(Event::PreTool, settings, &home) {
        return Err(why);
    }
    hook::guard(Host::Claude, &home, settings)?;
    rules::of_user(&home)?;
    let (_, unused) = view::rules(&home, settings)?;
    unused.map_or(Ok(()), Err)
}

/// What `doctor` says, and whether something has to change.
#[derive(Default)]
struct Report {
    has_failed: bool,
}

impl Report {
    fn fine(&self, text: &str) {
        println!("  ok    {text}");
    }

    fn note(&self, text: &str) {
        println!("  note  {text}");
    }

    fn wrong(&mut self, text: &str) {
        self.has_failed = true;
        println!("  FIX   {text}");
    }
}

/// `doctor`
pub fn run() -> ExitCode {
    let mut report = Report::default();
    let (system, machine) = (env::consts::OS, env::consts::ARCH);
    println!(
        "agent-guard {} on {system} {machine}",
        env!("CARGO_PKG_VERSION")
    );
    let git = Command::new("git")
        .arg("--version")
        .stdout(Stdio::null())
        .status();
    match git.is_ok_and(|status| status.success()) {
        true => report.fine("git runs"),
        false => report.wrong("git does not run, so every commit and push is blocked"),
    }

    let settings = Settings::of_user(&home());
    match settings.as_ref().map_err(String::clone).and_then(usable) {
        Ok(()) => report.fine("the settings and the lists can be used"),
        Err(why) => report.wrong(&format!("every call is blocked, because {why}")),
    }
    let settings = settings.unwrap_or_default();
    let [company, user] = rules::of_user(&home()).unwrap_or_default();
    if company.forbids_personal {
        report.note("your company lets no exception of yours count");
    }
    for (whose, added) in [("your company", company), ("you", user)] {
        for allow in added.allows {
            let (id, does) = (&allow.id, allow.explain());
            report.note(&format!("an exception of {whose}, {id}, {does}"));
        }
    }
    for name in &settings.ignored {
        report.note(&format!(
            "AGENT_GUARD_{name} of the environment would make a check looser, so the hooks do not \
             read it. ~/{}/settings can set it.",
            settings::FOLDER
        ));
    }
    for name in &settings.retired {
        report.note(&format!(
            "AGENT_GUARD_{name} does nothing since version 4.0"
        ));
    }
    if Path::new(".gitleaksignore").exists() {
        report.note(
            ".gitleaksignore lets findings pass in the checks of files and commits, and not in \
             the ones of a command or an edit",
        );
    }

    let rc_files = shell::rc_files(&home());
    for rc in &rc_files {
        let file = rc.display();
        match shell::state(&home(), rc) {
            State::Wrapped => report.fine(&format!("{file} loads the shell integration")),
            State::Unwrapped => report.fine(&format!("{file} loads agx alone, as you chose")),
            State::Missing => report.note(&format!(
                "{file} does not load the shell integration, which masks the output of commands \
                 after `!` in Claude Code. `agent-guard setup-shell` sets it up."
            )),
            State::Old => report.note(&format!(
                "{file} loads the shell integration of an older release. It works, and \
                 `agent-guard setup-shell` writes the new one."
            )),
            State::Broken => report.wrong(&format!(
                "{file} cannot load the shell integration. Run `agent-guard setup-shell`."
            )),
        }
    }

    let asks = !settings.is_off(settings::CODEX_TRUST_CHECK);
    let folder = env::current_dir().unwrap_or_default();
    let has_codex = env::var_os("PATH")
        .is_some_and(|path| env::split_paths(&path).any(|dir| dir.join("codex").is_file()));
    if has_codex && asks {
        match codex::hooks(&folder) {
            Hooks::Trusted => report.fine("Codex trusts the hooks"),
            Hooks::Absent => report.note("Codex has no hooks of agent-guard"),
            Hooks::Untrusted(names) => report.wrong(&format!(
                "Codex skips these hooks until you trust them: {names}. Start `codex` here, \
                 choose \"Review hooks\", look at each, and start your Codex sessions again."
            )),
            Hooks::Off(names) => report.wrong(&format!(
                "these hooks are off in Codex: {names}. Turn them on in its list of hooks."
            )),
            Hooks::Unknown(why) => report.note(&format!(
                "whether Codex trusts the hooks is not known: {why}"
            )),
        }
    }

    println!("\nThe settings that the hooks use here:");
    for (name, value) in settings.shown() {
        println!("  AGENT_GUARD_{name}={value}");
    }
    println!(
        "\nThis does not show that a host calls the hooks. To see that, ask the agent to read a \
         file named .env. It has to be blocked."
    );
    match report.has_failed {
        true => ExitCode::FAILURE,
        false => ExitCode::SUCCESS,
    }
}
