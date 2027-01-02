//! The agent-guard program behind every hook and command.

mod answer;
mod codex;
mod deadline;
mod doctor;
mod event;
mod exec;
mod hook;
mod injected;
mod install;
mod logs;
mod owned;
mod rules;
mod scan;
mod settings;
mod shell;
mod smoke;
mod state;
#[cfg(test)]
mod tests;
mod update;
mod view;

use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
usage: agent-guard check
       agent-guard doctor
       agent-guard exec [--] COMMAND [ARGUMENT...]
       agent-guard hook claude|codex EVENT
       agent-guard logs [status|export [--output FILE]]
       agent-guard mask-file [--key-paths] [--] FILE
       agent-guard rules check [FOLDER] [--try COMMAND]
       agent-guard scan-path [--] PATH...
       agent-guard scan-staged
       agent-guard scan-working-tree
       agent-guard setup-shell [--bash|--zsh|--rc FILE] [--no-command-wrapping]
       agent-guard setup-shell [--bash|--zsh|--rc FILE] --print-command-wrapping
       agent-guard shell-init [--no-command-wrapping]
       agent-guard smoke-test
       agent-guard update
       agent-guard version";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let words: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap_or("?")).collect();
    let paths: Vec<_> = args.iter().skip(1).map(Path::new).collect();
    let texts = || -> Option<Vec<&str>> { args[1..].iter().map(|arg| arg.to_str()).collect() };
    let done = match words[..] {
        ["hook", host, event] => Some(hook::run(host, event, 0)),
        // `hooks/run` gives the status that means a pass, because a damaged
        // program that a shell reads as an empty script ends with 0 too.
        ["hook", host, event, pass] => pass.parse().ok().map(|pass| hook::run(host, event, pass)),
        // Settings files written for older releases call a hook like this.
        [event] if event.starts_with("hook-") => {
            let host = std::env::var("AGENT_GUARD_HOOK_HOST");
            Some(hook::run(host.as_deref().unwrap_or("claude"), event, 0))
        }
        // The shell integration of older releases gives the option.
        ["check"] | ["check", "--record-unmasked"] => Some(doctor::check()),
        ["doctor" | "setup"] => Some(doctor::run()),
        ["exec", ..] => exec::run(&args[1..]),
        ["logs", ..] => texts().and_then(|args| logs::run(&args)),
        ["mask-file", ..] => view::mask_file(&paths),
        ["rules", "check", ..] => texts().and_then(|args| rules::check::run(&args[1..])),
        ["scan-path", ..] => scan::run("scan-path", &paths),
        ["scan-staged"] => scan::run("scan-staged", &[]),
        ["scan-working-tree"] => scan::run("scan-working-tree", &[]),
        ["setup-shell", ..] => texts().and_then(|args| shell::setup(&args)),
        ["shell-init", ..] => texts().and_then(|args| shell::init(&args)),
        ["smoke-test"] => Some(smoke::run()),
        ["update"] => Some(update::run()),
        // `bin/agent-guard` asks before it hands over.
        ["is-whole"] => Some(ExitCode::from(10)),
        ["version" | "--version"] => {
            println!("agent-guard {}", env!("CARGO_PKG_VERSION"));
            Some(ExitCode::SUCCESS)
        }
        _ => None,
    };
    done.unwrap_or_else(|| {
        eprintln!("{USAGE}");
        ExitCode::from(2)
    })
}
