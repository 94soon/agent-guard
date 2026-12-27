//! The agent-guard program behind every hook and command.

mod answer;
mod deadline;
mod event;
mod hook;
mod injected;
mod owned;
mod scan;
mod settings;
mod state;
#[cfg(test)]
mod tests;
mod view;

use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
usage: agent-guard hook claude|codex EVENT
       agent-guard mask-file [--key-paths] [--] FILE
       agent-guard scan-path [--] PATH...
       agent-guard scan-staged
       agent-guard scan-working-tree";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let words: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap_or("?")).collect();
    let paths: Vec<_> = args.iter().skip(1).map(Path::new).collect();
    let done = match words[..] {
        ["hook", host, event] => Some(hook::run(host, event)),
        ["mask-file", ..] => view::mask_file(&paths),
        ["scan-path", ..] => scan::run("scan-path", &paths),
        ["scan-staged"] => scan::run("scan-staged", &[]),
        ["scan-working-tree"] => scan::run("scan-working-tree", &[]),
        _ => None,
    };
    done.unwrap_or_else(|| {
        eprintln!("{USAGE}");
        ExitCode::from(2)
    })
}
