//! The deny-pattern step's ports against the golden tables, and the step's
//! block report for each host.

use std::path::Path;

use super::code::*;
use super::guard::writes_personal_config;
use super::heredoc::*;
use super::message::*;
use super::patterns::{network_command_holds, Step3};
use super::text::*;
use crate::golden::{cases, Outcome};

// The PATH and the places the generator ran the functions with.
const SHELL: Shell = Shell {
    path: b"/usr/bin:/bin",
    home: b"/nonexistent-home",
};
const INPUT: &[u8] = br#"{"cwd":"/nonexistent-agr"}"#;
const LIST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../plugins/agent-guard");

// What the shell printed, as a command substitution of it holds it, and its
// status. A port gives None for a status other than 0.
fn same(function: &str, port: impl Fn(&[u8], &str, &str) -> Option<Vec<u8>>) {
    for case in cases(function) {
        for (locale, expected) in &case.outcomes {
            let got = port(case.input.as_bytes(), &case.mode, locale);
            let shell = (expected.status == 0).then(|| captured(expected.stdout.clone()));
            assert!(
                got == shell,
                "{function}: input {:?} mode {:?} locale {locale}\nshell: {:?}\nrust:  {:?}",
                case.input,
                case.mode,
                shell.map(|s| String::from_utf8_lossy(&s).into_owned()),
                got.map(|s| String::from_utf8_lossy(&s).into_owned())
            );
        }
    }
}

fn status(holds: bool) -> Option<Vec<u8>> {
    holds.then(Vec::new)
}

fn step<'a>(input: &'a [u8], role: &'a [u8], host: &'a str) -> Step3<'a> {
    Step3 {
        shell: SHELL,
        input,
        role,
        compose_project: b"",
        root: Path::new(LIST),
        host,
        grep: "/usr/bin/grep".into(),
    }
}

fn heredocs() -> Heredocs<'static> {
    Heredocs {
        shell: SHELL,
        input: INPUT,
    }
}

// Held by every test here that runs grep, which goes through run_limited.
fn one_child() -> std::sync::MutexGuard<'static, ()> {
    crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn the_inert_commands_are_the_clis() {
    let data = include_str!("../../../../plugins/agent-guard/bin/lib/data-inert-commands.sh");
    let pattern = format!("'^({})$'", INERT_COMMANDS.replace(' ', "|"));
    assert!(data.contains(&pattern), "{pattern}");
}

#[test]
fn the_personal_settings_check_gives_what_the_shell_gives() {
    for case in cases("bash_personal_config_write") {
        let got = writes_personal_config(case.input.as_bytes());
        for (locale, Outcome { status, .. }) in &case.outcomes {
            assert_eq!(got, *status == 2, "{:?} {locale}", case.input);
        }
    }
}

#[test]
fn the_message_readers_give_what_the_shell_gives() {
    same("bash_reads_as_written", |t, _, _| {
        status(reads_as_written(t))
    });
    same("message_command_has_glob", |t, _, _| {
        status(command_has_glob(t))
    });
    same("bash_command_sources_script", |t, _, _| {
        status(command_sources_script(t))
    });
    same("message_value_records", |t, mode, _| {
        let records = records_of(t, false);
        let found = value_records(SHELL, &records, mode == "files");
        let lines: Vec<String> = found.iter().map(usize::to_string).collect();
        Some(lines.join("\n").into_bytes())
    });
    same("message_heredoc_placeholders", |t, _, _| {
        heredoc_placeholders(t)
    });
    same("bash_strip_message_values", |t, _, _| {
        Some(strip_message_values(SHELL, t))
    });
}

#[test]
fn the_here_document_readers_give_what_the_shell_gives() {
    for case in cases("heredoc_body_rewrite") {
        let mode = match case.mode.as_str() {
            "0" => Rewrite::Bodies,
            "1" => Rewrite::Neutral,
            "0 view" => Rewrite::View,
            "0 targets" => Rewrite::Targets,
            _ => Rewrite::Skip,
        };
        let (status, out) = match rewrite(case.input.as_bytes(), mode) {
            Some((out, piped)) => (if piped { 3 } else { 0 }, out),
            None => (1, Vec::new()),
        };
        for (locale, expected) in &case.outcomes {
            assert_eq!(
                (status, captured(out.clone())),
                (expected.status, captured(expected.stdout.clone())),
                "{:?} {:?} {locale}",
                case.input,
                case.mode
            );
        }
    }
    same("literal_consumers_inert", |t, mode, _| {
        status(consumers_inert(
            SHELL,
            &records_of(t, false),
            mode == "heredoc",
        ))
    });
    same("bash_strip_heredoc_bodies", |t, _, _| {
        Some(heredocs().strip_bodies(t))
    });
    same("bash_neutralize_literal_substitutions", |t, _, _| {
        Some(heredocs().neutralize_literal_substitutions(t))
    });
}

#[test]
fn the_second_looks_give_what_the_shell_gives() {
    same("bash_strip_safe_env_lookups", |t, _, _| {
        Some(strip_safe_env_lookups(t))
    });
    same("bash_neutralize_search_words", |t, _, _| {
        neutralize_search_words(SHELL, t)
    });
    same("bash_shell_code_texts", |t, _, _| {
        shell_code_texts(t, false, 0).map(captured)
    });
    same("bash_network_command_scope", |t, _, _| {
        status(network_command_holds(t))
    });
}

#[test]
fn a_match_is_placed_where_the_shell_places_it() {
    // grep follows the locale, which the core's child inherits; the tables of
    // the other locales agree unless the text is not ASCII.
    let _one = one_child();
    for case in cases("bash_match_words") {
        if !case.input.is_ascii() {
            continue;
        }
        let got = step(INPUT, b"", "claude")
            .match_words(case.input.as_bytes(), case.mode.as_bytes())
            .unwrap()
            .flatten();
        for (locale, expected) in &case.outcomes {
            let shell = (expected.status == 0).then(|| String::from_utf8_lossy(&expected.stdout));
            assert_eq!(
                got.as_deref(),
                shell.as_deref(),
                "{:?} {:?} {locale}",
                case.input,
                case.mode
            );
        }
    }
}

#[test]
fn the_container_boundary_gives_what_the_shell_gives() {
    let _one = one_child();
    for case in cases("container_session_boundary") {
        let got = step(b"", case.mode.as_bytes(), "claude")
            .container_refusal(case.input.as_bytes(), b"/r/stack")
            .unwrap()
            .map(|r| r.stderr);
        for (locale, expected) in &case.outcomes {
            let message = expected
                .globals
                .iter()
                .find(|(name, _)| name == "cb_message")
                .map(|(_, value)| format!("{}\n", String::from_utf8_lossy(value)))
                .filter(|_| expected.status == 2);
            assert_eq!(got, message, "{:?} {:?} {locale}", case.input, case.mode);
        }
    }
}

fn refusal(command: &str, host: &str) -> Option<String> {
    step(INPUT, b"", host)
        .check(command.as_bytes(), b"/r")
        .unwrap()
        .map(|r| r.stderr)
}

#[test]
fn a_deny_match_is_reported_in_the_hosts_words() {
    let _one = one_child();
    // The CLI's dp_read and dp_next, Codex's first. The differential reaches
    // Claude's alone: the launcher gives no Codex PreToolUse call to the core.
    let cli = std::str::from_utf8(crate::CLI_BIN).unwrap();
    let advice = |name: &str| -> Vec<&str> {
        cli.lines()
            .filter_map(|l| l.trim().strip_prefix(name)?.strip_suffix('\''))
            .collect()
    };
    let (read, next) = (advice("dp_read='"), advice("dp_next='"));
    for (at, host) in ["codex", "claude"].into_iter().enumerate() {
        let report = refusal("ls && printenv", host).unwrap();
        assert!(report.starts_with("agent-guard: blocked risky shell command by deny pattern\n"));
        assert!(report.contains(" at word 3 of the command"), "{report}");
        assert!(
            report.contains(&format!(" {}, and let", read[at])),
            "{report}"
        );
        assert!(report.contains(&format!(": {}; if", next[at])), "{report}");
    }
    let quoted = refusal("bash -c 'printenv'", "claude").unwrap();
    assert!(
        quoted.contains(" in quoted text that a shell runs\n"),
        "{quoted}"
    );
    for passed in [
        "ls -la",
        "git commit -m 'printenv was blocked'",
        "grep -rn 'x|printenv' .",
    ] {
        assert_eq!(refusal(passed, "claude"), None, "{passed}");
    }
}

// The CLI fails closed on a pattern grep cannot read.
#[test]
fn a_pattern_grep_rejects_refuses_the_command() {
    let _one = one_child();
    let root = std::env::temp_dir().join(format!("agr-patterns-{}", std::process::id()));
    std::fs::create_dir_all(root.join("config")).unwrap();
    std::fs::write(root.join("config/deny-bash-patterns.txt"), "(\n").unwrap();
    let got = Step3 {
        root: &root,
        ..step(INPUT, b"", "claude")
    }
    .check(b"ls", b"/r")
    .unwrap();
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(
        got.unwrap().stderr,
        "agent-guard: deny-bash-patterns scan failed; refusing to allow command\n"
    );
}

// As tests/grep-signal.sh holds the shell to.
#[test]
fn a_grep_that_dies_by_a_signal_keeps_the_block() {
    let _one = one_child();
    let dir = crate::tests::fresh_dir("dead-grep");
    let refused = |role: &[u8], command: &str, dies: &str| {
        let grep = dir.join("grep");
        let body = format!(
            "#!/bin/sh\ncase \" $* \" in {dies}) kill -SEGV $$ ;; esac\nexec /usr/bin/grep \"$@\"\n"
        );
        crate::tests::script(&grep, &body);
        Step3 {
            grep,
            ..step(INPUT, role, "claude")
        }
        .check(command.as_bytes(), b"/r")
        .unwrap()
        .map(|r| r.stderr)
    };
    let whole = refusal("ls && printenv", "claude").unwrap();
    let (head, rest) = whole.split_once(" at word 3 ").unwrap();
    let (_, tail) = rest.split_once('\n').unwrap();
    assert_eq!(
        refused(b"", "ls && printenv", "*' -o '*").unwrap(),
        format!("{head}\n{tail}")
    );
    assert_eq!(
        refused(b"", "ls && printenv", "*").unwrap(),
        "agent-guard: deny-bash-patterns scan failed; refusing to allow command\n"
    );
    // Only the grep that prints the exec lines dies.
    let exec = refused(b"review", "docker exec \"$DB\" ls /", "' -E -e '*").unwrap();
    assert!(exec.contains("reason=bash_container_unresolved_target;"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_write_to_the_personal_settings_carries_its_audit_reason() {
    let got = step(INPUT, b"", "claude")
        .check(b"rm -rf ~/.config/agent-guard", b"/r")
        .unwrap()
        .unwrap();
    assert_eq!(got.reason, Some("bash_personal_config_write"));
}
