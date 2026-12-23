//! check_git_command past its records, for a command that runs git commit or
//! push: the flags that disable hooks, and the scan of what each command would
//! record (scan_git_command_group, scan_commit_candidate).
//!
//! What handle_hook_infrastructure_failure would report defers, and so do the
//! rare inputs this port leaves to the CLI: a GIT_DIR or GIT_WORK_TREE of the
//! command's own, `git add -f` before a commit, a merge in progress, and a
//! lockfile in the diff.

use super::{git, Host};
use crate::bash::words::git_command_records;
use crate::*;

const BYPASS: &str = "agent-guard: blocked git command that disables hooks/signing\n";
const SPLIT_BYPASS: &str = "agent-guard: blocked git command that may disable hooks: an unquoted git -C value is only known at run time and may split into more words, one of them the subcommand commit, which reads -n as --no-verify; quote the value (git -C \"$DIR\") or write the path out\n";

/// Scans a text as the repository's own content, from the directory given:
/// gitleaks's finding under the label, or none.
pub(crate) type Scan<'a> = dyn FnMut(&str, &[u8], RepoDir) -> Step<Option<String>> + 'a;

pub(super) fn is_git_hook_bypass(cmd: &[u8]) -> bool {
    git_command_records(cmd, false)
        .split(|b| *b == b'\n')
        .any(|record| matches!(record.get(1..), Some(b"--no-verify" | b"--no-gpg-sign")))
}

// The block of the command whose records are `records`, or none when nothing
// it would record holds a secret.
pub(super) fn check(
    host: &Host,
    cmd: &[u8],
    workdir: &[u8],
    records: &[u8],
    notice: &mut Option<String>,
    scan: &mut Scan,
) -> Step<Option<String>> {
    let lines = super::words::lines(records);
    let has = |wanted: &[u8]| lines.iter().any(|line| line == wanted);
    if is_git_hook_bypass(cmd) || has(b"N") {
        return Ok(Some(BYPASS.into()));
    }
    if has(b"S") {
        return Ok(Some(SPLIT_BYPASS.into()));
    }
    let git = host.program("git").ok_or("bash-git-missing")?;
    if has(b"U") {
        if has(b"F") || (host.env)(b"AGENT_GUARD_INFRA_FAILURE_MODE") == b"closed" {
            return Err("bash-git-unresolved");
        }
        let why = lines
            .iter()
            .find_map(|line| line.strip_prefix(b"Y"))
            .filter(|v| !v.is_empty())
            .unwrap_or(b"unresolved");
        let why = std::str::from_utf8(why).map_err(|_| "bash-git-unresolved")?;
        *notice = Some(format!("agent-guard: a git commit or push may run in a working directory, or with arguments, a git alias or shell code, that could not be resolved safely ({why}); run that git command as its own Bash call, as git -C <absolute path> with literal arguments;"));
    }
    let mut found = String::new();
    // Every group is scanned, also past a finding. `G` leads each one.
    for group in lines.split(|line| line == b"G").skip(1) {
        if !group.iter().any(|line| line == b"U") {
            found.extend(scan_group(host, &git, workdir, group, scan)?);
        }
    }
    if found.is_empty() {
        return Ok(None);
    }
    // A warning followed by a finding needs both outputs and a degraded
    // audit record. Leave that infrastructure failure to the CLI.
    if notice.is_some() {
        return Err("bash-git-unresolved");
    }
    let staged_by_git = lines
        .iter()
        .any(|line| matches!(line.first(), Some(b'W' | b'I' | b'P' | b'X')));
    found += "agent-guard: ";
    found += if staged_by_git {
        "changes this git commit would stage contain secret-like values; blocking git command\n"
    } else {
        "staged changes contain secret-like values; blocking git command\n"
    };
    Ok(Some(found))
}

// The lines `git diff ARGS` adds, as `$( )` leaves them.
fn diff_added(git: &Path, at: &RepoDir, args: &[&OsStr]) -> Step<Vec<u8>> {
    let mut command: Vec<&OsStr> = [
        "-c",
        "diff.autoRefreshIndex=false",
        "diff",
        "--text",
        "--no-textconv",
        "--no-color",
    ]
    .map(OsStr::new)
    .to_vec();
    command.extend_from_slice(args);
    let (status, diff) = git_output(git, at, &command, SCAN_COMPONENT_LIMIT)?;
    if status != Some(0) {
        return Err("git-diff");
    }
    let mut added = added_lines(&diff)?;
    while added.last() == Some(&b'\n') {
        added.pop();
    }
    Ok(added)
}

fn scan_group(
    host: &Host,
    git: &Path,
    workdir: &[u8],
    records: &[Vec<u8>],
    scan: &mut Scan,
) -> Step<Option<String>> {
    let (mut all, mut untracked) = (false, false);
    let mut dirs = Vec::new();
    let mut specs: Vec<&OsStr> = Vec::new();
    for record in records {
        match record.split_first() {
            Some((b'D', dir)) => {
                dirs.extend_from_slice(dir);
                dirs.push(b'\n');
            }
            Some((b'P', spec)) => specs.push(OsStr::from_bytes(spec)),
            _ if record == b"W" => all = true,
            _ if record == b"I" => (all, untracked) = (true, true),
            _ => return Err("bash-git-record"),
        }
    }
    let at = git::enter(&host.cwd, workdir, &dirs).ok_or("bash-git-directory")?;
    let here = |dir| RepoDir {
        dir,
        oldpwd: &host.cwd,
    };
    let (status, out) = git_output(git, &here(&at), &["rev-parse", "--show-toplevel"], 4096)?;
    if status != Some(0) {
        return Err("git-repo");
    }
    let top = PathBuf::from(OsStr::from_bytes(trim_newlines(&out)));
    merge_absent(host, git, &here(&at), &top)?;

    let [cached, unified, no_ext, end, dot] =
        ["--cached", "--unified=0", "--no-ext-diff", "--", "."].map(OsStr::new);
    let mut added = diff_added(git, &here(&top), &[cached, unified, no_ext, end, dot])?;
    if all || !specs.is_empty() {
        let head = ["rev-parse", "--verify", "--quiet", "HEAD"];
        let mut args = vec![unified, no_ext];
        match git_output(git, &here(&at), &head, 4096)?.0 {
            Some(0) => args.push(OsStr::new("HEAD")),
            Some(1..=128) => {}
            _ => return Err("git-head"),
        }
        args.push(end);
        let more = if all {
            args.push(dot);
            diff_added(git, &here(&top), &args)?
        } else {
            args.extend(specs);
            diff_added(git, &here(&at), &args)?
        };
        if !more.is_empty() {
            if !added.is_empty() {
                added.push(b'\n');
            }
            added.extend(more);
        }
    }
    // A finding in the untracked files ends the group before the added lines.
    if untracked {
        let blob = untracked_blob(git, &here(&top))?;
        if !blob.is_empty() {
            if let found @ Some(_) = scan("untracked files", &blob, here(&top))? {
                return Ok(found);
            }
        }
    }
    if added.is_empty() {
        return Ok(None);
    }
    // scan_text_direct: printf '%s\n'.
    added.push(b'\n');
    scan("commit candidate added lines", &added, here(&at))
}

// read_merge_parents, for no merge: a merge in progress narrows the added
// lines to those no parent holds, which is left to the CLI.
fn merge_absent(host: &Host, git: &Path, at: &RepoDir, top: &Path) -> Step<()> {
    let own = top.join(".git");
    let head = if (host.env)(b"GIT_DIR").is_empty() && own.is_dir() {
        own.join("MERGE_HEAD")
    } else {
        let args = ["rev-parse", "--git-path", "MERGE_HEAD"];
        let (status, out) = git_output(git, at, &args, 4096)?;
        if status != Some(0) {
            return Err("git-merge");
        }
        at.dir.join(OsStr::from_bytes(trim_newlines(&out)))
    };
    if head.is_file() {
        return Err("git-merge");
    }
    Ok(())
}
