use std::process::Output;

use super::*;

const LOADER: &str = ".agent-guard/shell-init.sh";
const UNWRAPPED: &str = ".agent-guard/shell-init-no-wrapping.sh";

/// Runs a command of the installed program in the shell of a user.
fn run(session: &Session, shell: &str, args: &str) -> Output {
    let mut command = session.command(session.path("app/bin/agent-guard"));
    let command = command.args(args.split(' ')).env("SHELL", shell);
    command.output().unwrap()
}

fn said(output: Output) -> String {
    String::from_utf8(output.stdout).unwrap()
}

/// The rc files that load the functions.
fn loaded(session: &Session) -> Vec<&'static str> {
    let mut names = vec![".bashrc", ".zshrc"];
    names.retain(|name| {
        let text = fs::read_to_string(session.path(name)).unwrap_or_default();
        text.contains(LOADER) || text.contains(UNWRAPPED)
    });
    names
}

#[test]
fn the_setup_writes_each_rc_file_that_an_agent_may_read() {
    for (shell, has_fish, option, files) in [
        ("/bin/bash", false, "", &[".bashrc"][..]),
        ("/bin/zsh", false, "", &[".zshrc"]),
        ("/usr/bin/fish", false, "", &[".bashrc", ".zshrc"]),
        ("/bin/zsh", true, "", &[".bashrc", ".zshrc"]),
        ("/usr/bin/fish", false, " --zsh", &[".zshrc"]),
        ("/bin/zsh", false, " --bash", &[".bashrc"]),
    ] {
        let session = Session::new("rc-files");
        session.install();
        if has_fish {
            fs::create_dir_all(session.path(".config/fish")).unwrap();
        }
        let output = run(&session, shell, &format!("setup-shell{option}"));
        assert!(output.status.success(), "{output:?}");
        assert_eq!(loaded(&session), files, "{shell} {option}");
    }
}

#[test]
fn the_doctor_names_each_rc_file_and_changes_none() {
    let session = Session::new("rc-doctor");
    session.install();
    session.write(".zshrc", "# mine\n");
    run(&session, "/bin/zsh", "setup-shell");
    session.write(".bashrc", "# mine\n");
    fs::remove_file(session.path(LOADER)).unwrap();
    let files = [".bashrc", ".zshrc"].map(|name| session.path(name));
    let texts = || files.clone().map(|file| fs::read(file).unwrap());
    let before = texts();
    let doctor = said(run(&session, "/usr/bin/fish", "doctor"));
    let line = |file: &Path| {
        let name = format!("{} ", file.display());
        doctor.lines().find(|line| line.contains(&name)).unwrap()
    };
    assert!(line(&files[0]).contains("does not load"), "{doctor}");
    assert!(line(&files[1]).starts_with("  FIX "), "{doctor}");
    assert_eq!(texts(), before);
    assert!(!session.path(LOADER).exists());
}

#[test]
fn the_functions_for_other_commands_go_only_when_the_user_says_so() {
    let session = Session::new("unwrapped");
    session.install();
    let zsh = |args: &str| run(&session, "/bin/zsh", args);
    let choice = || said(zsh("setup-shell --print-command-wrapping"));
    assert_eq!(choice(), "on\n");
    assert!(zsh("setup-shell --no-command-wrapping").status.success());
    assert_eq!(choice(), "off\n");
    assert!(session.path(UNWRAPPED).exists() && !session.path(LOADER).exists());
    let (all, less) = (
        said(zsh("shell-init")),
        said(zsh("shell-init --no-command-wrapping")),
    );
    assert!(all.contains("\n__agentguard_wrap()") && all.contains("\nagx()"));
    assert!(!less.contains("\n__agentguard_wrap()") && less.contains("\nagx()"));
    assert!(zsh("setup-shell").status.success());
    assert_eq!(choice(), "on\n");
}

#[test]
fn a_setup_that_cannot_be_done_changes_no_file() {
    let session = Session::new("refused");
    session.install();
    let zsh = |args: &str| run(&session, "/bin/zsh", args);
    for args in [
        "setup-shell --fish",
        "setup-shell --rc",
        "setup-shell --bash --capture",
        "shell-init --fish",
    ] {
        let output = zsh(args);
        assert_eq!(output.status.code(), Some(2), "{args}");
        assert_eq!(output.stdout, b"", "{args}");
    }
    assert!(!session.path(".agent-guard").exists());

    session.write(".zshrc", "# mine\n");
    fs::create_dir_all(session.path(LOADER)).unwrap();
    assert_eq!(zsh("setup-shell").status.code(), Some(1));
    let rc = fs::read_to_string(session.path(".zshrc")).unwrap();
    assert_eq!(rc, "# mine\n");
}

#[test]
fn only_the_user_can_change_what_every_shell_runs() {
    let session = Session::new("loader-mode");
    session.install();
    let mode = |name: &str| {
        let data = fs::metadata(session.path(name)).unwrap();
        data.permissions().mode() & 0o777
    };
    session.write(".bashrc", "# mine\n");
    allow(&session.path(".bashrc"), 0o664);
    let setup = "umask 000; exec app/bin/agent-guard setup-shell --bash";
    let start = || {
        let mut sh = session.command("sh");
        let sh = sh.args(["-c", setup]).current_dir(session.path("."));
        assert!(sh.status().unwrap().success());
        assert_eq!((mode(LOADER), mode(".bashrc")), (0o600, 0o664));
    };
    start();
    allow(&session.path(LOADER), 0o666);
    start();
}

#[test]
fn an_rc_file_that_ends_at_an_error_goes_on() {
    let session = Session::new("loader-errexit");
    session.install();
    run(&session, "/bin/fish", "setup-shell");
    for (shell, rc) in [("bash", ".bashrc"), ("zsh", ".zshrc")] {
        for alias in ["", "alias cat='cat -u'; "] {
            let script = format!("set -e; {alias}. ~/{rc}; typeset -f cat head printenv");
            let done = session.command(shell).args(["-c", &script]).output();
            let said = said(done.unwrap());
            let functions = said.matches("__agentguard_wrap ").count();
            assert_eq!(functions, 3, "{shell} {script}: {said}");
        }
    }
}

#[test]
fn an_rc_file_starts_the_installed_program_and_no_other() {
    let session = Session::new("loader");
    let app = session.install();
    run(&session, "/bin/bash", "setup-shell");
    let other = session.path("bin/agent-guard");
    fs::create_dir(session.path("bin")).unwrap();
    common::write_program(&other, "#!/bin/sh\n");
    let start = |script: &str| {
        let path = format!("{}:/usr/bin:/bin", session.path("bin").display());
        let mut bash = session.command("bash");
        let bash = bash.args(["-c", &format!(". ~/.bashrc && {script}")]);
        let bash = bash.env("AGENT_GUARD_SHELL_INIT_VERSION", "old");
        said(bash.env("PATH", path).output().unwrap())
    };
    let program = app.join("bin/agent-guard").display().to_string();
    assert_eq!(start("__agentguard_exe"), program);
    let version = "echo \"${AGENT_GUARD_SHELL_INIT_VERSION-none}\"";
    let is = concat!(env!("CARGO_PKG_VERSION"), "\n");
    assert_eq!(start(version), is);
    // Without a program, nothing says that the functions are there.
    fs::remove_dir_all(app).unwrap();
    assert_eq!(start(version), "none\n");
    fs::remove_file(session.path(LOADER)).unwrap();
    assert_eq!(start("echo on"), "on\n");
}
