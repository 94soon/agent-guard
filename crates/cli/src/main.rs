//! The agent-guard program behind every hook and command.

mod answer;
mod deadline;
mod event;
mod hook;
mod injected;
mod owned;
mod settings;
mod state;
#[cfg(test)]
mod tests;

use std::process::ExitCode;

const USAGE: &str = "usage: agent-guard hook claude|codex EVENT";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let args: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap_or("?")).collect();
    match args[..] {
        ["hook", host, event] => hook::run(host, event),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
