//! Step 5 of check_bash_command. Only a text match may show a masked
//! view. A pending warning is emitted only if the later checks pass.

use crate::{Step, Verdict};
use std::collections::BTreeSet;

pub(super) enum Finding {
    Text(String),
    Clear,
    #[cfg(test)]
    Failed,
    ScanFailed(&'static str),
    Unknown(String),
    Resolved(String),
}

pub(super) enum View {
    Masked(String),
    Unsupported,
    TooLarge,
    Sensitive,
    Unavailable,
    RuleError(String),
}

pub(super) fn masked_block(target: &str, view: View, warning: &str) -> String {
    let mut out = format!("agent-guard: blocked sensitive file access: {target}\n{warning}");
    let reason = match view {
        View::Masked(text) => {
            out.push_str("agent-guard: masked view follows (values replaced with [MASKED]; the file itself was not read by the tool)\n");
            out.push_str(&text);
            return out;
        }
        View::TooLarge => "the file is too large for a masked view",
        View::Sensitive => "the masked view still contains secret-like text",
        View::Unavailable => "the secret scanner could not check the masked view",
        View::RuleError(ref message) => message,
        View::Unsupported => "the file is not a readable json, yaml, ini or dotenv file within the supported subset and 64 KiB",
    };
    out.push_str(&format!("agent-guard: no masked view: {reason}\n"));
    out
}

const UNRESOLVED: &str = "agent-guard: reason=bash_protected_path_unresolved_operand; a file operand or input redirect of a reading program is built from a command substitution or variable the guard cannot resolve, so it";
const LITERAL: &str = "name the file literally in the command (an assignment earlier in the same command is followed)";
const LIMITS: &str =
    "ask the user. Do not weaken the deny list or reshape the command to pass this check.\n";

pub(super) fn outcome(
    finding: Finding,
    host: &str,
    mode: &str,
    infra: &str,
    masked: impl FnOnce() -> Step<Option<String>>,
) -> Step<Verdict> {
    let block = |reason, stderr| Ok(Verdict::Block { stderr, reason });
    let codex = host == "codex";
    let mask = mode == "mask";
    let line = |report: &str| {
        if report.is_empty() {
            String::new()
        } else {
            format!("agent-guard: {report}\n")
        }
    };
    match finding {
        Finding::Clear => Ok(Verdict::Allow),
        #[cfg(test)]
        Finding::Failed => block(None, String::new()),
        Finding::ScanFailed(stage) => block(
            None,
            format!("agent-guard: deny-read-paths {stage} failed; refusing to allow command\n"),
        ),
        Finding::Unknown(_) if infra != "closed" => {
            let default = if infra == "open" {
                ""
            } else {
                " (the default for this check)"
            };
            Ok(Verdict::AllowWithNotice { marker: "unresolved-operand", notice: format!("{UNRESOLVED} was not checked against the deny list; {LITERAL} to have it checked; continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open{default}.") })
        }
        Finding::Unknown(report) | Finding::Resolved(report) => {
            let advice = if codex {
                "and read an ordinary file with a shell command on that file alone."
            } else {
                "or read an ordinary file with the Read tool. The Read tool cannot open a protected file either."
            };
            block(Some("bash_protected_path_unresolved_operand"), format!("agent-guard: blocked shell command whose file operand is only known at run time\n{UNRESOLVED} may name a protected file; command was not executed\n{}agent-guard: {LITERAL}, {advice}\nagent-guard: if the content of a protected file is needed, {LIMITS}",line(&report)))
        }
        Finding::Text(report) => {
            if mask {
                if let Some(stderr) = masked()? {
                    return block(None, stderr);
                }
            }
            let read = if mask {
                "The Read tool shows a protected file only as a masked view."
            } else {
                "The Read tool cannot open a protected file either."
            };
            let advice = if codex {
                "edit it with apply_patch and read it with a shell command on that file alone; Codex searches run as shell commands, so keep file name and content searches to paths that hold no protected file.".to_owned()
            } else {
                format!("use the Read, Edit or Write tool (write a document body with the Write tool, not a here-document); search outside protected paths: if your session has the Glob and Grep tools, find file names with the Glob tool and search contents with the Grep tool, otherwise write the search pattern to a file with the Write tool and pass it with grep -f, git grep -f or rg -f. {read}")
            };
            let writer = if codex {
                "apply_patch"
            } else {
                "the Write tool"
            };
            let notice = match mode {
                "" | "block" => "",
                "mask" if codex => "agent-guard: for a masked view, read the protected file alone with `cat <path>`\n",
                "mask" => "agent-guard: for a masked view, read the protected file alone with the read tool or `cat <path>`\n",
                _ => "agent-guard: AGENT_GUARD_DENY_READ_MODE must be block or mask; no masked view\n",
            };
            block(Some("bash_protected_path_text_match"), format!("agent-guard: blocked shell command referencing a deny-listed path\n\
agent-guard: reason=bash_protected_path_text_match; a protected name stands where a program may open it as a file, or where the guard cannot tell; command was not executed\n\
{}agent-guard: for an ordinary file, {advice} A program an interpreter runs (python3 - <<EOF, node -e) stays blocked while its text names a protected file, because the guard cannot tell a string from a path it opens.\n\
agent-guard: if the text is a request for claude or codex that only mentions a protected name, write it to an ordinary file with {writer} and pass that file as standard input: claude -p < FILE or codex exec - < FILE.\n\
agent-guard: `ls`, `test -f`, `stat` and `git ls-files` may name a protected file; if its content is needed, {LIMITS}{notice}", line(&report)))
        }
    }
}

/// A search of a folder with a protected file, `name`, where the exclusions
/// have no sure place.
pub(super) fn folder_search(name: Option<String>, host: &str) -> Verdict {
    let holds = name.map_or("may hold protected files".into(), |name| {
        format!("holds a protected file ({name})")
    });
    let tools = if host == "codex" {
        ""
    } else {
        " or use the Grep tool if your session has it"
    };
    Verdict::Block {
        stderr: format!("agent-guard: blocked folder search that could read a protected file\n\
agent-guard: reason=bash_protected_path_unresolved_operand; the search reads a folder that {holds}, and the guard cannot tell for sure where in this command to leave protected files out; command was not executed\n\
agent-guard: write the search as a command of its own with its options spelled out, such as `grep -rn PATTERN FOLDER` or `rg PATTERN FOLDER`, and the guard leaves the protected files out of it{tools}\n\
agent-guard: if the content of a protected file is needed, {LIMITS}"),
        reason: Some("bash_protected_path_unresolved_operand"),
    }
}

/// A search whose exclusions could not be noted for the check after it ran.
pub(crate) fn exclusions_not_kept() -> Verdict {
    Verdict::Block {
        stderr: "agent-guard: blocked folder search that could read a protected file\n\
agent-guard: reason=bash_protected_path_unresolved_operand; the guard could not write down which protected files it leaves out of the search, so it could not check afterwards that they were left out; command was not executed\n\
agent-guard: ask the user to check that the disk is not full and that the folder agent-guard-warnings-UID in the temporary directory (or AGENT_GUARD_WARNING_DIR) is their own with mode 0700\n".into(),
        reason: Some("bash_protected_path_unresolved_operand"),
    }
}

/// A search that would run with exclusions, where the call has to go to the
/// shell engine, which leaves nothing out.
pub(super) fn state_not_written(dir: &str) -> Verdict {
    Verdict::Block {
        stderr: format!("agent-guard: blocked folder search that could read a protected file\n\
agent-guard: reason=bash_protected_path_unresolved_operand; the search reads a folder that holds protected files, and the guard can leave them out only where it can write its state directory; command was not executed\n\
agent-guard: ask the user to check that the disk is not full and that {dir} is their own with mode 0700 and no link in its path\n"),
        reason: Some("bash_protected_path_unresolved_operand"),
    }
}

/// What the agent is told about a search that ran with exclusions.
pub(super) fn left_out(names: Option<BTreeSet<String>>) -> String {
    let Some(names) = names else {
        return "agent-guard: this command searches a folder that is only known at run time or is too large to look through, so it ran with every protected name left out. That includes templates and modules such as .env.example and env.ts; name a smaller folder literally to search those.".into();
    };
    let shown: Vec<&str> = names.iter().take(10).map(String::as_str).collect();
    let more = match names.len() - shown.len() {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    format!(
        "agent-guard: this folder search ran without the protected files, so its result does not cover files named {}{more}.",
        shown.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{cases, Outcome};

    // Where the shell engine says what holds for its text match alone.
    const REWORDED: [(&str, &str); 3] = [
        (
            "raw Bash command text matched a protected-path pattern and may be a file operand or source/search text;",
            "a protected name stands where a program may open it as a file, or where the guard cannot tell;",
        ),
        (
            "checking whether a protected file exists or reading its metadata is not supported; if that or the content of a protected file is needed,",
            "`ls`, `test -f`, `stat` and `git ls-files` may name a protected file; if its content is needed,",
        ),
        (
            "apart from a masked view, checking a protected file or reading its metadata is not supported; if that or the content of a protected file is needed,",
            "`ls`, `test -f`, `stat` and `git ls-files` may name a protected file; if its content is needed,",
        ),
    ];

    #[test]
    fn path_blocks_and_pending_warnings_match_the_shell() {
        for case in cases("bash_path_outcome") {
            let (host, infra) = case.mode.split_once('/').unwrap();
            let fields: Vec<_> = case.input.split(' ').collect();
            let report = if fields[2] == "none" { "" } else { fields[2] }.to_owned();
            let finding = match fields[0] {
                "0" => Finding::Text(report),
                "1" => Finding::Clear,
                "2" => Finding::Failed,
                "3" => Finding::Unknown(report),
                "4" => Finding::Resolved(report),
                _ => unreachable!(),
            };
            let verdict = outcome(finding, host, fields[1], infra, || {
                assert_eq!((fields[0], fields[1]), ("0", "mask"));
                let view = match fields[3] {
                    "none" => return Ok(None),
                    "0" => View::Masked("PORT=[MASKED]\n\n".into()),
                    "11" => View::TooLarge,
                    "12" => View::Sensitive,
                    "13" => View::Unavailable,
                    "14" => View::RuleError("rule error".into()),
                    _ => View::Unsupported,
                };
                Ok(Some(masked_block("/fixture/test.ini", view, "")))
            })
            .unwrap();
            let status = verdict.exit();
            let stderr = match verdict {
                Verdict::Allow => String::new(),
                Verdict::AllowWithNotice { notice, .. } => format!("{notice}\n"),
                Verdict::Block { stderr, reason } => {
                    // The audit record holds the name the message prints.
                    let printed = stderr
                        .split_once("reason=")
                        .and_then(|(_, rest)| rest.split(';').next());
                    assert_eq!(reason, printed, "{} {}", case.input, case.mode);
                    stderr
                }
                _ => unreachable!("not a verdict of the path check"),
            };
            let got = Outcome {
                status,
                stdout: vec![],
                stderr: stderr.into_bytes(),
                globals: vec![],
            };
            for (locale, mut expected) in case.outcomes {
                let shell = String::from_utf8(expected.stderr).unwrap();
                let reworded = |text: String, (from, to): &(&str, &str)| text.replace(from, to);
                expected.stderr = REWORDED.iter().fold(shell, reworded).into_bytes();
                assert_eq!(got, expected, "{locale} {} {}", case.input, case.mode);
            }
        }
    }
}
