mod common;
mod coverage;
mod hooks;
mod measure;
mod parity;
use common::*;

fn main() {
    install_interrupt_cleanup();
    if let Err(error) = main_result() {
        eprintln!("agent-guard-devtools: {error}");
        std::process::exit(1);
    }
}

const COMMANDS: &[Subcommand] = &[
    // The destination and child argv are positional and must pass through.
    Subcommand {
        name: "resource-sample",
        options: None,
        flags: &[],
        run: measure::resource_sample,
    },
    Subcommand {
        name: "masking-latency",
        options: Some(&[
            "--binary",
            "--baseline",
            "--scanner",
            "--runs",
            "--timeout",
            "--case",
        ]),
        flags: &[],
        run: measure::latency,
    },
    Subcommand {
        name: "cli-differential",
        options: Some(&[
            "--baseline",
            "--candidate",
            "--baseline-shell",
            "--candidate-shell",
            "--baseline-env",
            "--candidate-env",
            "--corpus",
            "--entry",
            "--case",
            "--timeout",
            "--locale",
            "--out",
            "--native-allow",
        ]),
        flags: &["--names", "--candidate-native"],
        run: parity::differential,
    },
    Subcommand {
        name: "refresh-selected-bash",
        options: Some(&[]),
        flags: &[],
        run: coverage::refresh_selected_bash,
    },
    Subcommand {
        name: "measure-selected-bash",
        options: Some(&[]),
        flags: &[],
        run: coverage::selected_bash,
    },
];

fn main_result() -> Result<()> {
    let (command, args) = Args::new(COMMANDS)?;
    (command.run)(&args)
}
