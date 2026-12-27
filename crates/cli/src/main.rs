//! The agent-guard program behind every hook and command.

mod answer;
mod deadline;
mod event;
mod exec;
mod hook;
mod injected;
mod install;
mod owned;
mod scan;
mod settings;
mod shell;
mod state;
#[cfg(test)]
mod tests;
mod view;

use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
usage: agent-guard hook claude|codex EVENT
       agent-guard exec [--] COMMAND [ARGUMENT...]
       agent-guard mask-file [--key-paths] [--] FILE
       agent-guard scan-path [--] PATH...
       agent-guard scan-staged
       agent-guard scan-working-tree
       agent-guard setup-shell [--bash|--zsh|--rc FILE] [--no-command-wrapping]
       agent-guard setup-shell [--bash|--zsh|--rc FILE] --print-command-wrapping
       agent-guard shell-init [--no-command-wrapping]
       agent-guard version";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let words: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap_or("?")).collect();
    let paths: Vec<_> = args.iter().skip(1).map(Path::new).collect();
    let texts = || -> Option<Vec<&str>> { args[1..].iter().map(|arg| arg.to_str()).collect() };
    let done = match words[..] {
        ["hook", host, event] => Some(hook::run(host, event)),
        ["exec", ..] => exec::run(&args[1..]),
        ["mask-file", ..] => view::mask_file(&paths),
        ["scan-path", ..] => scan::run("scan-path", &paths),
        ["scan-staged"] => scan::run("scan-staged", &[]),
        ["scan-working-tree"] => scan::run("scan-working-tree", &[]),
        ["setup-shell", ..] => texts().and_then(|args| shell::setup(&args)),
        ["shell-init", ..] => texts().and_then(|args| shell::init(&args)),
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
