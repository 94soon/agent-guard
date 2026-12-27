//! Native hook fast path. Bash PreToolUse calls get the seven checks in bash/.
//! Other calls are answered only on a silent allow. On exit 3 the launcher
//! replays the input through the CLI. The core never runs the shell itself.
//!
//! For the Read tool, a possible deny-read match defers to the CLI, including
//! paths it might allow by exception. Bash checks its own exceptions.

use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod bash;
#[cfg(test)]
mod golden;
mod secrets;
mod verdict;
use secrets::{IgnoreList, SCANNER};
use verdict::Verdict;

// The CLI this core was reviewed against, byte for byte, and the bundled deny
// list it reads. A different bin/agent-guard or deny list defers every call.
const CLI_BIN: &[u8] = include_bytes!("../../../plugins/agent-guard/bin/agent-guard");
const CLI_VERSION: &str = release_named_in(CLI_BIN);
// The files of bin/lib the CLI sources (its AG_LIB_FILES, in order): they
// decide its checks as much as bin/agent-guard does.
const CLI_LIB: &[(&str, &[u8])] = &[
    (
        "data-lockfiles.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/data-lockfiles.sh"),
    ),
    (
        "data-doctor-settings.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/data-doctor-settings.sh"),
    ),
    (
        "data-inert-commands.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/data-inert-commands.sh"),
    ),
    (
        "data-shell-names.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/data-shell-names.sh"),
    ),
    (
        "bash-paths.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/bash-paths.sh"),
    ),
    (
        "shell-words.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/shell-words.sh"),
    ),
    (
        "git-gate.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/git-gate.sh"),
    ),
    (
        "setup.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/setup.sh"),
    ),
    (
        "prompt.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/prompt.sh"),
    ),
    (
        "secrets.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/secrets.sh"),
    ),
    (
        "masking.sh",
        include_bytes!("../../../plugins/agent-guard/bin/lib/masking.sh"),
    ),
];
// policy_packs_present's and policy_pack_check's directories (bin/agent-guard,
// and the launcher's copy of the first).
const POLICY_ORG_DIRS: [&str; 2] = [
    "/Library/Application Support/agent-guard/policies",
    "/etc/agent-guard/policies",
];
const POLICY_PERSONAL_DIR: &str = ".config/agent-guard/policies";
// personal_settings_apply (bin/agent-guard) reads this file, which can replace
// the deny list or the scanner this core is built against.
const PERSONAL_SETTINGS_FILE: &str = ".config/agent-guard/settings";
// A longer file is the CLI's to read.
const PERSONAL_SETTINGS_LIMIT: u64 = 65_536;
const DENY_READ_PATHS: &[u8] =
    include_bytes!("../../../plugins/agent-guard/config/deny-read-paths.txt");

// LOCKFILE_TABLE's names (bin/lib/data-lockfiles.sh): a Write to one is
// filtered before its scan, which this core does not do.
const LOCKFILES: [&str; 5] = [
    "go.sum",
    "package-lock.json",
    "yarn.lock",
    "Cargo.lock",
    "uv.lock",
];
// The release the embedded CLI names on its first VERSION= line: the release
// bump rewrites that line, so audit events name the same release as the CLI's.
// A missing or unusual value fails the build: it goes into JSON unescaped.
const fn release_named_in(bin: &[u8]) -> &str {
    const KEY: &[u8] = b"VERSION=";
    let mut start = 0;
    while start < bin.len() {
        let mut end = start;
        while end < bin.len() && bin[end] != b'\n' {
            end += 1;
        }
        let mut k = 0;
        while k < KEY.len() && start + k < end && bin[start + k] == KEY[k] {
            k += 1;
        }
        if k == KEY.len() {
            let (_, value) = bin.split_at(end).0.split_at(start + k);
            let mut i = 0;
            while i < value.len() {
                if !value[i].is_ascii_digit() && value[i] != b'.' {
                    panic!("VERSION= in bin/agent-guard is not digits and dots");
                }
                i += 1;
            }
            match std::str::from_utf8(value) {
                Ok(v) if !v.is_empty() => return v,
                _ => panic!("VERSION= in bin/agent-guard is empty"),
            }
        }
        start = end + 1;
    }
    panic!("bin/agent-guard has no VERSION= line");
}

const INPUT_LIMIT: usize = 262_144;
// The processor time this process may use, children not counted: work that
// does not end is stopped here, long before the launcher's core_wait, the
// only limit on how long a call may wait for a child or a busy computer.
const CPU_LIMIT_SECONDS: u64 = 3;
const EXIT_DEFER: i32 = 3;
// 128 + SIGTERM and 128 + SIGXCPU. The launcher blocks on any status but 0, 2
// and EXIT_DEFER.
const EXIT_TERMINATED: i32 = 143;
const EXIT_CPU_LIMIT: i32 = 152;
const RUNDIR_REAP_INTERVAL_SECONDS: u64 = 3600;
const AUDIT_RETENTION_SECONDS: u64 = 604_800;
const AUDIT_KEEP: usize = 999;
// What a prune takes besides: events this close to the retention, and all
// but this many.
const AUDIT_EARLY_SECONDS: u64 = 3600;
const AUDIT_KEEP_AFTER_PRUNE: usize = 899;
const AUDIT_LIST_LIMIT: usize = 2000;

extern "C" {
    fn geteuid() -> u32;
    fn access(path: *const c_char, mode: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn clock() -> std::os::raw::c_ulong;
}
#[cfg(target_os = "macos")]
extern "C" {
    fn acl_get_link_np(path: *const c_char, kind: c_int) -> *mut std::ffi::c_void;
    fn acl_to_text(acl: *mut std::ffi::c_void, len: *mut isize) -> *mut c_char;
    fn acl_free(object: *mut std::ffi::c_void) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
}
const SIGKILL: c_int = 9;
const SIGTERM: c_int = 15;
const SIG_DFL: usize = 0;
// The files a call makes in its run directory: the input and output of a
// filter, each unlinked once open, and the two that the mask rules (bash/mask)
// hand to awk by name. Cleanup removes what an interrupted call leaves.
const RUN_FILES: [&str; 4] = [
    "native-filter-input",
    "native-filter-output",
    "native-mask-rules",
    "native-mask-view",
];
// Below OUTPUT_SCAN_MAX_BYTES, above which the CLI masks a tool's output
// without scanning it.
const OUTPUT_LIMIT: usize = 262_144;
// The longest number jq prints for a double (%.17g with sign and exponent),
// which may replace a shorter literal.
const NUMBER_GROWTH: usize = 24;

type Step<T> = Result<T, &'static str>;

// O_NOFOLLOW | O_NONBLOCK as each kernel numbers them: on ARM Linux the x86
// value of O_NOFOLLOW is O_LARGEFILE, which follows a link. Any other platform
// does not build rather than guess.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const O_NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
const O_NOFOLLOW_NONBLOCK: i32 = 0o400000 | 0o4000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_NONBLOCK: i32 = 0o100000 | 0o4000;
#[cfg(not(any(
    target_os = "macos",
    target_os = "freebsd",
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    )
)))]
compile_error!("no O_NOFOLLOW and O_NONBLOCK values for this platform");

// committed: the audit event is written, so the answer stands.
static COMMIT: Mutex<bool> = Mutex::new(false);
static RUNDIR: Mutex<Option<PathBuf>> = Mutex::new(None);
// The jq or git call that runs, so that stop ends it too.
static CHILD: Mutex<Option<c_int>> = Mutex::new(None);
static TERMINATED: AtomicBool = AtomicBool::new(false);
// RUNDIR and CHILD are the process's: one test at a time sets them, and every
// test that starts a child through run_child holds this.
#[cfg(test)]
static RUNDIR_TEST: Mutex<()> = Mutex::new(());

extern "C" fn terminated(_: c_int) {
    TERMINATED.store(true, Ordering::Relaxed);
}

// The status to end with when the launcher asked for it or the processor time
// is used up. clock counts microseconds here and on Linux.
fn overrun(cpu_seconds: u64) -> Option<i32> {
    if TERMINATED.load(Ordering::Relaxed) {
        return Some(EXIT_TERMINATED);
    }
    (unsafe { clock() } as u64 >= cpu_seconds * 1_000_000).then_some(EXIT_CPU_LIMIT)
}

// Ends the process without an answer, unless one is committed.
fn stop(status: i32) {
    // Both held through exit, the child's first: no child starts once this
    // has looked, and no commit lands between the check and exit.
    let child = CHILD.lock();
    let committed = COMMIT.lock();
    if !matches!(committed.as_deref(), Ok(true)) {
        // Its whole process group: git may have started processes of its own.
        if let Ok(Some(pid)) = child.as_deref() {
            unsafe { kill(-*pid, SIGKILL) };
        }
        cleanup();
        answer_trace(&format!("stopped {status}"));
        exit(status);
    }
}

fn watch(cpu_seconds: u64) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(20));
        if let Some(status) = overrun(cpu_seconds) {
            return stop(status);
        }
    });
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|word| word == "secrets") {
        exit(secrets::run(&args[2..]));
    }
    // A handler, not a blocked signal or a resource limit: a child would
    // inherit those.
    unsafe { signal(SIGTERM, terminated as extern "C" fn(c_int) as usize) };
    watch(CPU_LIMIT_SECONDS);
    let code = match hook_of(&args).and_then(|hook| run(hook, &args[1])) {
        Ok(verdict) => {
            // The answer is out: a TERM now ends the process at once.
            unsafe { signal(SIGTERM, SIG_DFL) };
            answer_trace(verdict.word());
            verdict.exit()
        }
        Err(reason) => {
            // A check cut short is no hand-over, whatever it failed on.
            if let Some(status) = overrun(CPU_LIMIT_SECONDS) {
                stop(status);
            }
            cleanup();
            answer_trace(&format!("defer {reason}"));
            EXIT_DEFER
        }
    };
    exit(code);
}

fn cleanup() {
    if let Ok(mut guard) = RUNDIR.try_lock() {
        if let Some(dir) = guard.take() {
            for name in RUN_FILES {
                let _ = fs::remove_file(dir.join(name));
            }
            let _ = fs::remove_dir(dir);
        }
    }
}

// The core that wrote a trace line: the short commit scripts/build-hook-core.sh
// builds from ("dev" for another build).
// A timing record keeps the line, so a measurement can tell the cores apart.
const CORE_BUILD: &str = match option_env!("AGENT_GUARD_CORE_ID") {
    Some(id) => id,
    None => "dev",
};

// The line that ends a call: its answer, then the core. The command is never in it.
fn answer_trace(line: &str) {
    trace(&format!("{line} core-{CORE_BUILD}"));
}

// AGENT_GUARD_NATIVE_TRACE names an absolute file that receives one line per
// call; tests and the differential harness use it to see which side decided.
fn trace_path() -> Option<OsString> {
    std::env::var_os("AGENT_GUARD_NATIVE_TRACE").filter(|path| path.as_bytes().starts_with(b"/"))
}

fn trace(line: &str) {
    let Some(path) = trace_path() else {
        return;
    };
    // Non-blocking and regular files only: a FIFO with no reader must not
    // hold a committed answer past the launcher's watchdog.
    #[cfg(target_os = "macos")]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(not(target_os = "macos"))]
    const O_NONBLOCK: i32 = 0o4000;
    if let Ok(mut f) = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(O_NONBLOCK)
        .open(&path)
    {
        if f.metadata().is_ok_and(|m| m.is_file()) {
            let _ = writeln!(f, "{line}");
        }
    }
}

struct Env {
    home: String,
    path: Vec<u8>,
    state_dir: String,
    tmpdir: String,
}

// The launcher's host and hook arguments, as the CLI records them.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Hook {
    host: &'static str,
    command: &'static str,
}

// A Claude PreToolUse or PostToolUse call, or a prompt from either host.
fn hook_of(args: &[OsString]) -> Step<Hook> {
    if args.len() != 4 {
        return Err("unsupported-call");
    }
    let host = match args[2].to_str() {
        Some("claude") => "claude",
        Some("codex") => "codex",
        _ => return Err("unsupported-call"),
    };
    let command = match args[3].to_str() {
        Some("hook-pre-tool") if host == "claude" => "hook-pre-tool",
        Some("hook-post-tool") if host == "claude" => "hook-post-tool",
        Some("hook-user-prompt") => "hook-user-prompt",
        _ => return Err("unsupported-call"),
    };
    Ok(Hook { host, command })
}

fn run(hook: Hook, plugin: &OsStr) -> Step<Verdict> {
    if !cfg!(target_os = "macos") {
        // The CLI answers the hooks elsewhere, and calls this program for the
        // secrets command alone.
        return Err("platform");
    }
    let start = now()?;

    let uid = unsafe { geteuid() };
    let tmpdir = std::env::var("TMPDIR").unwrap_or_default();
    let tmpdir = if tmpdir.is_empty() { "/tmp" } else { &tmpdir };
    // The CLI reads its own copy of the input, but does not know of the
    // exclusions a search was given. With some to check, what the CLI would
    // take is read here too, and not reading it is a check that failed.
    let recheck = hook.command == "hook-post-tool" && bash::recheck::pending(tmpdir, uid);
    let limit = if recheck {
        SCAN_INPUT_LIMIT
    } else {
        INPUT_LIMIT
    };
    let mut input = Vec::new();
    let read = std::io::stdin()
        .take(limit as u64 + 1)
        .read_to_end(&mut input);
    if recheck && (read.is_err() || input.len() > limit) {
        stop(1);
    }
    if read.is_err() {
        return Err("stdin");
    }
    if recheck {
        // Before any check that could leave the call to the CLI.
        if let Some(verdict) = bash::recheck::withheld(tmpdir, &input, uid) {
            if let Ok(env) = read_env(hook.host, false) {
                let _ = commit(&env.state_dir, uid, start, hook, &verdict);
            }
            verdict.emit(hook);
            return Ok(verdict);
        }
    }
    if input.is_empty() || input.len() > INPUT_LIMIT {
        return Err("input-size");
    }
    let call = match hook.command {
        "hook-pre-tool" => parse_call(&input)?,
        "hook-post-tool" => {
            parse_output(&input, live_probe_in(CLI_BIN, b"\nLIVE_POST_TOOL_PROBE=")?)?
        }
        _ => parse_prompt(&input)?,
    };
    let bash = matches!(call, Call::Bash { .. });
    let env = read_env(hook.host, bash)?;
    let root = plugin_root(plugin)?;
    personal_settings_pass(&env, hook.command)?;
    // The CLI applies a policy pack to PreToolUse, and after a tool its mask
    // rules and the packs it could refuse.
    let (packs, event) = match hook.command {
        "hook-pre-tool" => (policy_pack_files(&env, &input)?, "PreToolUse"),
        "hook-post-tool" => (policy_pack_files(&env, &input)?, "PostToolUse"),
        _ => (Vec::new(), ""),
    };
    let patterns = deny_patterns(&root)?;
    for tool in ["awk", "mktemp", "date", "id", "uname"] {
        path_lookup(&env.path, tool)?;
    }
    let jq = path_lookup(&env.path, "jq")?;
    jq_accepts(&jq, &input)?;
    let scan = matches!(call, Call::Scan(_));
    policy_packs_pass(&jq, hook.host, event, &input, &packs, start, scan)?;
    if path_lookup(&env.path, "stat")? != Path::new("/usr/bin/stat") {
        return Err("stat-not-bsd");
    }
    let key = make_rundir(&env.tmpdir, uid)?;
    let check_bash = |has_state| match &call {
        Call::Bash {
            text,
            workdir,
            workdir_here,
        } => bash::Check {
            env: &env,
            root: &root,
            input: &input,
            host: hook.host,
            has_state,
        }
        .run(text, workdir, *workdir_here),
        _ => Ok(Verdict::Allow),
    };
    // The CLI leaves no protected file out of a folder search. Where the state
    // directory cannot be written, which no later call changes, a call goes to
    // it only if this core has nothing to block or to leave out.
    let without_state = |reason| {
        if !bash || state_dir_writable(&env.state_dir, uid) {
            return Err(reason);
        }
        match check_bash(false) {
            Ok(verdict @ Verdict::Block { .. }) => {
                cleanup();
                verdict.emit(hook);
                Ok(verdict)
            }
            _ => Err(reason),
        }
    };
    let ready = state_dir_ok(&env.state_dir, uid)
        .and_then(|()| rundir_reap_idle(&env.state_dir, &key, start));
    if let Err(reason) = ready {
        return without_state(reason);
    }
    let mut verdict = Verdict::Allow;
    match &call {
        Call::Read(leaves) => {
            for leaf in leaves {
                deny_read_clear(leaf, &env.home, &patterns)?;
            }
        }
        Call::Scan(text) => clean(SCANNER.find_in_input(text.as_deref().unwrap_or_default()))?,
        Call::Prompt(text) => {
            // A notice the CLI would print with this prompt.
            injection_notices_absent(&env.tmpdir, uid)?;
            if hook.host != "codex" {
                for path in mentioned_files(text, &input, &env.home)? {
                    deny_read_clear(&path, &env.home, &patterns)?;
                }
            }
            clean(SCANNER.find_in_prompt(text))?;
        }
        Call::Post(backstop, output) => {
            // A finding here is an output the CLI rewrites, and every check must
            // pass in any order: the one that starts no process comes first.
            if let Some(output) = output {
                clean(SCANNER.find_in_output(&output.strings, &[]))?;
                if output.binary {
                    binary_payloads_absent(&jq, &rundir()?, &input)?;
                }
            }
            if let Some(backstop) = backstop {
                backstop_clean(&env, backstop)?;
            }
        }
        Call::Bash { .. } => verdict = check_bash(true)?,
    }
    let mut kept = None;
    if let Verdict::Rewrite { added, .. } = &verdict {
        let input = serde_json::from_slice(&input).unwrap_or_default();
        if !bash::recheck::remember(&env.tmpdir, &input, added, uid) {
            verdict = bash::protected::exclusions_not_kept();
        }
        kept = Some(input);
    }
    // A call left to the CLI leaves this to it too.
    audit_prune(&env.state_dir, start);
    if let Err(reason) = commit(&env.state_dir, uid, start, hook, &verdict) {
        if let Some(input) = kept {
            bash::recheck::forget(&env.tmpdir, &input, uid);
        }
        return without_state(reason);
    }
    cleanup();
    if matches!(
        verdict,
        Verdict::AllowWithNotice { .. } | Verdict::Rewrite { .. }
    ) {
        let input = serde_json::from_slice(&input).unwrap_or_default();
        let due = |marker: &str| {
            bash::warning::notice_due(marker, &env.tmpdir, hook.host, &input, uid, start)
        };
        match &mut verdict {
            Verdict::AllowWithNotice { marker, .. } if !due(marker) => return Ok(verdict),
            Verdict::Rewrite { notice, .. } => {
                notice.take_if(|(marker, _)| !due(marker));
            }
            _ => {}
        }
    }
    verdict.emit(hook);
    Ok(verdict)
}

fn now() -> Step<u64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "clock")?
        .as_secs();
    if secs == 0 {
        return Err("clock");
    }
    Ok(secs)
}

fn printable_ascii(s: &[u8]) -> bool {
    s.iter().all(|b| (0x20..0x7f).contains(b))
}

fn read_env(host: &str, bash: bool) -> Step<Env> {
    let mut home = None;
    let mut path = None;
    let mut xdg = None;
    let mut tmpdir = None;
    for (key, value) in std::env::vars_os() {
        let k = key.as_bytes();
        let v = value.as_bytes();
        if let Some(name) = k.strip_prefix(b"AGENT_GUARD_") {
            // Every other setting can change what the CLI does or prints.
            let ok = match name {
                b"HOOK_HOST" => v == host.as_bytes(),
                // Read by the launcher, or only by commands other than this
                // hook. The shell integration exports SHELL_INIT_VERSION into
                // every hook of a session started from such a shell, and
                // SessionStart alone reads it.
                b"NATIVE_HOOKS"
                | b"SHELL_INIT_VERSION"
                | b"HOOK_TIMING"
                | b"NATIVE_TRACE"
                | b"RELEASE_CHECK" => true,
                // AG_SETTINGS_RETIRED: nothing reads them any more, and
                // SessionStart tells the user.
                b"KEY_NAME_REDACT"
                | b"GITLEAKS_BIN"
                | b"GITLEAKS_BIN_DIR"
                | b"GITLEAKS_HELPER"
                | b"GITLEAKS_HELPER_TRACE"
                | b"GITLEAKS_HELPER_IDLE_SECONDS"
                | b"GITLEAKS_HELPER_MAX_RSS_MIB"
                | b"RUST_CORE_BIN"
                | b"EXPERIMENTAL_REDACTOR" => true,
                b"SESSION_ROLE"
                | b"SESSION_ID"
                | b"WARNING_DIR"
                | b"DENY_READ_MODE"
                | b"TRACKED_FILE_EXCEPTION"
                | b"MASK_DENY_VALUES" => bash,
                b"LOG_MODE" => v.is_empty() || v == b"on",
                b"INFRA_FAILURE_MODE" => v.is_empty() || v == b"closed" || (bash && v == b"open"),
                _ => false,
            };
            if !ok {
                return Err("env-setting");
            }
            continue;
        }
        match k {
            // Imported by bash acting as sh, and able to change how it parses.
            b"SHELLOPTS" | b"BASHOPTS" => return Err("env-shell"),
            // uname answers what these say, and the CLI asks it its platform.
            _ if k.starts_with(b"UNAME_") => return Err("env-uname"),
            // bash 3.2, which the CLI can stay in, takes a relative PWD that
            // names the working directory as its own and passes it on as
            // OLDPWD; dash does not. With a `..` part the shell's cd goes on
            // from the name, which past a link is another directory than the
            // one on disk.
            b"PWD" if !v.starts_with(b"/") || v.split(|b| *b == b'/').any(|part| part == b"..") => {
                return Err("env-pwd")
            }
            b"HOME" => home = Some(v.to_vec()),
            b"PATH" => path = Some(v.to_vec()),
            b"XDG_STATE_HOME" => xdg = Some(v.to_vec()),
            b"TMPDIR" => tmpdir = Some(v.to_vec()),
            _ => {}
        }
    }
    if std::env::var_os("AGENT_GUARD_HOOK_HOST").as_deref() != Some(OsStr::new(host)) {
        return Err("env-host");
    }
    // The CLI runs under set -u and reads $HOME unguarded.
    let home = home.ok_or("env-home")?;
    let path = path.ok_or("env-path")?;
    for v in [Some(&home), Some(&path), xdg.as_ref(), tmpdir.as_ref()]
        .into_iter()
        .flatten()
    {
        if !printable_ascii(v) {
            return Err("env-bytes");
        }
    }
    let home = String::from_utf8(home).map_err(|_| "env-bytes")?;
    let xdg = xdg
        .map(|v| String::from_utf8(v).unwrap_or_default())
        .unwrap_or_default();
    let base = if xdg.is_empty() {
        format!("{home}/.local/state")
    } else {
        xdg
    };
    let tmpdir = tmpdir
        .map(|v| String::from_utf8(v).unwrap_or_default())
        .unwrap_or_default();
    let tmpdir = if tmpdir.is_empty() {
        "/tmp".to_string()
    } else {
        tmpdir
    };
    Ok(Env {
        home,
        path,
        state_dir: format!("{base}/agent-guard"),
        tmpdir,
    })
}

enum Call {
    // Every string leaf of tool_input. check_sensitive_reads compares only the
    // fields that name a path; a match in any other leaves the call to it.
    Read(Vec<String>),
    // The bytes scan_proposed_write scans, or None when it scans nothing.
    Scan(Option<Vec<u8>>),
    // The prompt hook_user_prompt reads, never empty.
    Prompt(Vec<u8>),
    // hook_post_tool: a mutation tool's changed-file backstop, then the text of
    // the tool's output, or None when redact_tool_output finds no output to
    // check.
    Post(Option<Backstop>, Option<Output>),
    Bash {
        text: String,
        workdir: String,
        workdir_here: bool,
    },
}

#[derive(Debug, PartialEq)]
struct Backstop {
    // JV_WORKDIR, which `CDPATH= cd -- DIR` enters with DIR as the logical PWD.
    workdir: String,
    // tool_write_path of a file tool, when it names one.
    target: Option<String>,
}

#[derive(Debug, PartialEq)]
struct Output {
    // The string leaves joined with newlines, as `secrets mask json` searches
    // them.
    strings: Vec<u8>,
    // A key or string holds base64 or mimeType: the CLI's binary payload pass
    // runs (binary_payloads_absent).
    binary: bool,
}

// jq's A // B // ... over values from anywhere in the event: the first that
// is neither null nor false, of any type.
fn jq_first<'a>(values: impl IntoIterator<Item = Option<&'a Value>>) -> Option<&'a Value> {
    values
        .into_iter()
        .flatten()
        .find(|v| !matches!(v, Value::Null | Value::Bool(false)))
}

// A directory dash's `cd` enters as written: absolute, with no empty, . or ..
// component, so the logical PWD it exports is DIR itself.
fn logical_dir(dir: &str) -> bool {
    !dir.bytes().any(|b| b < 0x20 || b == 0x7f)
        && (dir == "/"
            || dir.strip_prefix('/').is_some_and(|rest| {
                rest.split('/')
                    .all(|part| !part.is_empty() && part != "." && part != "..")
            }))
}

// hook_post_tool, which for a tool is_mutation_tool names first runs the
// changed-file backstops (Backstop), then redact_tool_output, which with the
// default settings prints nothing for an output without a secret. Every value
// that path could rewrite all the same defers before any scan: a control byte
// (NUL leaves are masked), text that names the live probe, and an output too
// long for the ordinary scan. Text that names a binary payload is marked for
// the CLI's own check of it.
fn parse_output(input: &[u8], live: &[u8]) -> Step<Call> {
    let value: Value = serde_json::from_slice(input).map_err(|_| "json")?;
    let obj = value.as_object().ok_or("json-object")?;
    // JV_TOOL, '.tool_name // .tool // .name // empty' read with jq -r.
    let tool = match ["tool_name", "tool", "name"].iter().find_map(|key| {
        obj.get(*key)
            .filter(|v| !matches!(v, Value::Null | Value::Bool(false)))
    }) {
        None => "",
        Some(Value::String(name)) if printable_ascii(name.as_bytes()) => name,
        Some(_) => return Err("tool"),
    };
    // is_mutation_tool. A patch names its files in its own grammar, and a
    // Figma tool's output (is_figma_mcp_tool, any server name holding the
    // word here) is scanned through another view of it.
    let mutation = match tool {
        "apply_patch" => return Err("apply-patch"),
        // The CLI checks that the search ran without the protected files
        // under its folder (grep_exclusions_held).
        "Grep" => return Err("grep-exclusions"),
        _ if tool.starts_with("mcp__") && tool.to_ascii_lowercase().contains("figma") => {
            return Err("figma")
        }
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" | "Bash" => true,
        _ => tool.starts_with("mcp__"),
    };
    // The CLI decodes a string tool_input and reads the call again from it.
    let Some(Value::Object(tool_input)) = obj.get("tool_input") else {
        return Err("tool-input");
    };
    let backstop = if mutation {
        Some(backstop_of(obj, tool_input, tool)?)
    } else {
        None
    };
    // '.tool_response // empty' with jq -c: nothing, null and false are no output.
    let response = match obj.get("tool_response") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {
            return Ok(Call::Post(backstop, None))
        }
        Some(response) => response,
    };
    // The substring tests the CLI makes on the compact JSON text hold for
    // each key and string alone: none of these words holds a character jq
    // escapes or one a JSON token outside a string could supply. It answers
    // whether the text names a binary payload.
    let text_clear = |text: &str| -> Step<bool> {
        let bytes = text.as_bytes();
        if bytes
            .iter()
            .any(|b| (*b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || *b == 0x7f)
        {
            return Err("response-bytes");
        }
        if live.is_empty() || bytes.windows(live.len()).any(|w| w == live) {
            return Err("live-probe");
        }
        Ok(text.contains("base64") || text.contains("mimeType"))
    };
    let mut leaves: Vec<&str> = Vec::new();
    let mut numbers = 0;
    let mut binary = false;
    let mut stack = vec![response];
    // jq's '..': each value, then its members in order (an object's in the
    // order its keys first appear, holding the last value for a repeated key,
    // as serde_json's preserve_order map does).
    while let Some(v) = stack.pop() {
        match v {
            Value::String(text) => {
                binary |= text_clear(text)?;
                leaves.push(text);
            }
            Value::Array(items) => stack.extend(items.iter().rev()),
            Value::Object(map) => {
                for key in map.keys() {
                    binary |= text_clear(key)?;
                }
                stack.extend(map.values().rev());
            }
            Value::Number(_) => numbers += 1,
            _ => {}
        }
    }
    // The jq -c text the CLI measures: serde_json's compact text is as long
    // for every string kept, and jq may print a number longer.
    let compact = serde_json::to_vec(response).map_err(|_| "json")?.len();
    if compact + numbers * NUMBER_GROWTH > OUTPUT_LIMIT {
        return Err("output-size");
    }
    let strings = leaves.join("\n").into_bytes();
    Ok(Call::Post(backstop, Some(Output { strings, binary })))
}

// What hook_post_tool's backstops read of the call: JV_WORKDIR, and for a
// file tool the path scan_post_tool_write_target checks for control
// characters and the one tool_write_path names.
fn backstop_of(
    obj: &serde_json::Map<String, Value>,
    input: &serde_json::Map<String, Value>,
    tool: &str,
) -> Step<Backstop> {
    // jq -r prints any other value as JSON text, and an empty one leaves the
    // backstop in the hook's own directory.
    let workdir = match jq_first([input.get("workdir"), input.get("cwd"), obj.get("cwd")]) {
        Some(Value::String(dir)) if logical_dir(dir) => dir.clone(),
        _ => return Err("workdir"),
    };
    let target = match tool {
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
            let checked = jq_first([
                input.get("file_path"),
                input.get("path"),
                input.get("notebook_path"),
            ]);
            if let Some(Value::String(path)) = checked {
                if path.bytes().any(|b| b < 0x20) {
                    return Err("target-bytes");
                }
            }
            let named = if tool == "NotebookEdit" {
                jq_first([input.get("notebook_path"), input.get("file_path")])
            } else {
                jq_first([input.get("file_path"), input.get("path")])
            };
            match named {
                None => None,
                Some(Value::String(path)) if path.is_empty() => None,
                Some(Value::String(path)) if !path.bytes().any(|b| b < 0x20 || b == 0x7f) => {
                    Some(path.clone())
                }
                Some(_) => return Err("target"),
            }
        }
        _ => None,
    };
    Ok(Backstop { workdir, target })
}

// A live probe (name: newline, variable, =) as the embedded CLI assigns it,
// an unquoted word of capitals, digits and underscores. Another shape defers
// every call of that hook.
fn live_probe_in<'a>(bin: &'a [u8], name: &[u8]) -> Step<&'a [u8]> {
    let mut found = bin
        .windows(name.len())
        .enumerate()
        .filter(|(_, w)| *w == name)
        .map(|(at, _)| at + name.len());
    let (Some(start), None) = (found.next(), found.next()) else {
        return Err("live-probe-literal");
    };
    let rest = &bin[start..];
    let word = &rest[..rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len())];
    if word.is_empty()
        || !word
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err("live-probe-literal");
    }
    Ok(word)
}

// '.prompt // empty' read with jq -r into a command substitution: a string
// with every trailing newline removed. An empty one (the CLI then checks
// nothing), another type (printed as JSON text), or a control byte other than
// tab, newline and carriage return (a NUL the shell drops) defers.
fn parse_prompt(input: &[u8]) -> Step<Call> {
    let value: Value = serde_json::from_slice(input).map_err(|_| "json")?;
    let obj = value.as_object().ok_or("json-object")?;
    let text = match obj.get("prompt") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => return Err("prompt-empty"),
        Some(Value::String(text)) => text,
        Some(_) => return Err("prompt-type"),
    };
    if text
        .bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f)
    {
        return Err("prompt-bytes");
    }
    let text = text.trim_end_matches('\n');
    if text.is_empty() {
        return Err("prompt-empty");
    }
    Ok(Call::Prompt(text.as_bytes().to_vec()))
}

// The paths prompt_mention_paths prints for a prompt sent from dir.
fn mentioned_paths(text: &str, dir: &str, home: &str) -> BTreeSet<String> {
    let blank = |c: char| {
        matches!(c, '\t'..='\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
            | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
    };
    let mark = |c: char| matches!(c, '\u{3001}' | '\u{3002}' | '\u{ff01}' | '\u{ff1f}');
    let mut names: Vec<&str> = text
        .split(blank)
        .filter_map(|word| {
            word.strip_prefix('@').or_else(|| {
                word.match_indices('@')
                    .find(|(at, _)| word[..*at].ends_with(mark))
                    .map(|(at, _)| &word[at + 1..])
            })
        })
        .map(|name| name.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
        .collect();
    let mut open = false;
    for (i, part) in text.split('"').enumerate() {
        if open {
            names.push(part);
        }
        open = part.strip_suffix('@').is_some_and(|before| {
            (i == 0 && before.is_empty()) || before.ends_with(|c| blank(c) || mark(c))
        });
    }
    let mut paths = BTreeSet::new();
    for name in names {
        let name = name.trim_matches(blank);
        let head = name.split('#').next().unwrap_or_default();
        for name in [name, head.trim_matches(blank)] {
            let path = match name {
                "" => continue,
                _ if name.starts_with('/') => name.to_string(),
                _ if name == "~" || name.starts_with("~/") => format!("{home}{}", &name[1..]),
                _ => format!("{dir}/{name}"),
            };
            let mut parts = Vec::new();
            for part in path.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    _ => parts.push(part),
                }
            }
            paths.insert(format!("/{}", parts.join("/")));
        }
    }
    paths
}

// More files than this block the prompt in check_prompt_mentions.
const MENTION_LIMIT: usize = 50;

// The files check_prompt_mentions compares with deny-read-paths.
fn mentioned_files(text: &[u8], input: &[u8], home: &str) -> Step<Vec<String>> {
    let text = std::str::from_utf8(text).map_err(|_| "prompt-bytes")?;
    if mentioned_paths(text, "", home).is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_slice(input).map_err(|_| "json")?;
    let dir = match value.get("cwd") {
        Some(Value::String(dir)) if dir.starts_with('/') => dir,
        _ => return Err("prompt-cwd"),
    };
    let mut files = Vec::new();
    for path in mentioned_paths(text, dir, home) {
        match fs::symlink_metadata(&path) {
            Ok(_) => files.push(path),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(_) => return Err("mention-stat"),
        }
        if files.len() > MENTION_LIMIT {
            return Err("mention-count");
        }
    }
    Ok(files)
}

fn parse_call(input: &[u8]) -> Step<Call> {
    let value: Value = serde_json::from_slice(input).map_err(|_| "json")?;
    let obj = value.as_object().ok_or("json-object")?;
    let tool = obj.get("tool_name").and_then(Value::as_str);
    if !matches!(tool, Some("Read" | "Write" | "Edit" | "Bash")) {
        return Err("tool");
    }
    let tool_input = obj.get("tool_input").ok_or("tool-input")?;
    if !tool_input.is_object() {
        return Err("tool-input");
    }
    if tool == Some("Bash") {
        return bash_call(obj, tool_input);
    }
    Ok(match tool {
        Some("Read") => Call::Read(read_leaves(tool_input)?),
        Some("Write") => {
            // scan_file_text_direct filters a lockfile's checksum fields first.
            if let Some(path) = jq_alternative(tool_input, &["file_path", "path"])? {
                let path = path.trim_end_matches('\n');
                if path.contains('\0') {
                    return Err("path-bytes");
                }
                if LOCKFILES.contains(&path.rsplit('/').next().unwrap_or_default()) {
                    return Err("lockfile");
                }
            }
            Call::Scan(scan_bytes(jq_alternative(tool_input, &["content"])?)?)
        }
        _ => Call::Scan(scan_bytes(jq_alternative(tool_input, &["new_string"])?)?),
    })
}

// JV_COMMAND and JV_WORKDIR as jq -r substitutions. An exception needs
// EXCEPTION_WORKDIR_JQ to name this same absolute directory, without a newline.
fn bash_call(obj: &serde_json::Map<String, Value>, tool_input: &Value) -> Step<Call> {
    let text = tool_input
        .get("command")
        .and_then(Value::as_str)
        .ok_or("bash-command")?
        .trim_end_matches('\n');
    let inner = jq_first([tool_input.get("workdir"), tool_input.get("cwd")]);
    let event = jq_first([obj.get("cwd")]);
    let dir = match inner.or(event) {
        Some(Value::String(dir)) => dir.as_str(),
        None => "",
        _ => return Err("bash-workdir"),
    };
    if text.contains('\0') || dir.contains('\0') {
        return Err("bash-bytes");
    }
    // With fd 9 occupied the CLI cannot hand off to dash. In a UTF-8 locale
    // Bash treats non-ASCII blanks as space even in unquoted template names.
    if text.chars().any(|c| !c.is_ascii() && c.is_whitespace())
        && (Path::new("/dev/fd/9").exists()
            || !executable(Path::new("/bin/dash")) && !executable(Path::new("/usr/bin/dash")))
    {
        return Err("env-shell");
    }
    let workdir = dir.trim_end_matches('\n');
    // Where `..` leads, and whether `cd` enters it, hangs on each part before
    // it: a link, a file, a closed directory. The shell answers those.
    if workdir.split('/').any(|part| part == "..") {
        return Err("bash-workdir");
    }
    let workdir_here =
        dir.starts_with('/') && !dir.contains('\n') && event.is_none_or(|v| v == "" || v == dir);
    Ok(Call::Bash {
        text: text.to_owned(),
        workdir: workdir.to_owned(),
        workdir_here,
    })
}

fn holds(text: &[u8], word: &[u8]) -> bool {
    memchr::memmem::find(text, word).is_some()
}

// ${LC_ALL:-${NAME:-${LANG:-}}}
fn locale(name: &str) -> OsString {
    ["LC_ALL", name, "LANG"]
        .iter()
        .filter_map(std::env::var_os)
        .find(|v| !v.is_empty())
        .unwrap_or_default()
}

// '.tool_input.a // .tool_input.b // empty' read with jq -r: the first value
// that is neither null nor false. A value of another type would print as JSON
// text, which this core does not reproduce.
fn jq_alternative<'a>(tool_input: &'a Value, keys: &[&str]) -> Step<Option<&'a str>> {
    for key in keys {
        match tool_input.get(key) {
            None | Some(Value::Null) | Some(Value::Bool(false)) => continue,
            Some(Value::String(text)) => return Ok(Some(text)),
            Some(_) => return Err("tool-input"),
        }
    }
    Ok(None)
}

// The text a command substitution leaves (every trailing newline removed),
// then printf '%s\n': nothing when that is empty. A NUL is dropped or warned
// about by the shell, so it defers.
fn scan_bytes(text: Option<&str>) -> Step<Option<Vec<u8>>> {
    let Some(text) = text else {
        return Ok(None);
    };
    if text.contains('\0') {
        return Err("text-bytes");
    }
    let text = text.trim_end_matches('\n');
    if text.is_empty() {
        return Ok(None);
    }
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(b'\n');
    Ok(Some(bytes))
}

// The string leaves of tool_input, as the CLI reads a field with
// jq -r: a leaf with a newline would be several candidates, so any control
// character, like any byte outside printable ASCII, defers.
fn read_leaves(tool_input: &Value) -> Step<Vec<String>> {
    let mut leaves = Vec::new();
    let mut stack = vec![tool_input];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => {
                if !printable_ascii(s.as_bytes()) {
                    return Err("leaf-bytes");
                }
                if !s.is_empty() {
                    leaves.push(s.clone());
                }
            }
            Value::Array(items) => stack.extend(items.iter()),
            Value::Object(map) => stack.extend(map.values()),
            _ => {}
        }
    }
    Ok(leaves)
}

// policy_packs_present read with every doubt as present: a dot name, an entry
// that cannot be read, a HOME the CLI would read from its working directory.
fn policy_packs_absent(home: &str) -> Step<()> {
    if !home.is_empty() && !home.starts_with('/') {
        return Err("policy-pack");
    }
    let personal = (!home.is_empty()).then(|| format!("{home}/{POLICY_PERSONAL_DIR}"));
    let dirs: Vec<String> = POLICY_ORG_DIRS
        .iter()
        .map(|dir| dir.to_string())
        .chain(personal)
        .collect();
    no_policy_pack_in(&dirs)
}

// personal_settings_apply: before a tool runs, the core goes on without a
// personal settings file, or beside one the CLI takes that sets only
// AGENT_GUARD_MASK_MEASURE, which nothing reads before PostToolUse. Any other
// file, a doubt about one (a HOME the CLI would read from its working
// directory, a directory that cannot be searched, a file that changes while it
// is read) and every other hook beside a file leave the call to the CLI.
fn personal_settings_pass(env: &Env, command: &str) -> Step<()> {
    const R: &str = "personal-settings";
    if env.home.is_empty() {
        return Ok(());
    }
    if !env.home.starts_with('/') {
        return Err(R);
    }
    let path = format!("{}/{PERSONAL_SETTINGS_FILE}", env.home);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Ok(_) if command == "hook-pre-tool" => {}
        _ => return Err(R),
    }
    let state = || match fs::metadata(&path) {
        Ok(m) if m.is_file() => Ok((m.len(), m.dev(), m.ino(), m.ctime(), m.ctime_nsec())),
        _ => Err(R),
    };
    let before = state()?;
    let mut text = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(PERSONAL_SETTINGS_LIMIT).read_to_end(&mut text))
        .map_err(|_| R)?;
    if text.len() as u64 != before.0 || !sets_only_mask_measure(&text) {
        return Err(R);
    }
    let here = std::env::current_dir().map_err(|_| R)?;
    let top = work_tree_at(env, &here).map_err(|_| R)?;
    mask_allow_source(env, Path::new(&path), top.as_deref(), None).map_err(|_| R)?;
    if state()? != before {
        return Err(R);
    }
    Ok(())
}

// personal_settings_read on a file with one setting. A shell can read a NUL or
// a broken character, even in a comment, another way.
fn sets_only_mask_measure(text: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(text) else {
        return false;
    };
    let mut lines = text
        .split('\n')
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    !text.contains('\0')
        && matches!(
            lines.next(),
            Some("AGENT_GUARD_MASK_MEASURE=on" | "AGENT_GUARD_MASK_MEASURE=off")
        )
        && lines.next().is_none()
}

fn no_policy_pack_in(dirs: &[String]) -> Step<()> {
    for dir in dirs {
        match fs::symlink_metadata(dir) {
            // A directory it can list and enter, with no *.json name in it, a
            // link that leads nowhere included.
            Ok(_) => {
                if !fs::metadata(dir).is_ok_and(|meta| meta.is_dir())
                    || fs::metadata(format!("{dir}/.")).is_err()
                {
                    return Err("policy-pack");
                }
                for entry in fs::read_dir(dir).map_err(|_| "policy-pack")? {
                    let name = entry.map_err(|_| "policy-pack")?.file_name();
                    if name.as_bytes().ends_with(b".json") {
                        return Err("policy-pack");
                    }
                }
            }
            // The nearest directory above that exists must be searchable, or it
            // hides whether the policy directory is there.
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let mut up = dir.as_str();
                while let Some(cut) = up.rfind('/') {
                    up = &up[..cut];
                    if up.is_empty() {
                        break;
                    }
                    match fs::metadata(up) {
                        Ok(meta) if meta.is_dir() => {
                            if fs::metadata(format!("{up}/.")).is_err() {
                                return Err("policy-pack");
                            }
                            break;
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == ErrorKind::NotFound => {}
                        Err(_) => return Err("policy-pack"),
                    }
                }
            }
            Err(_) => return Err("policy-pack"),
        }
    }
    Ok(())
}

// --- Policy packs: policy_pack_check (bin/agent-guard) ----------------------
// The engine is the CLI's own jq program, read from the embedded CLI and run
// on the files policy_pack_check would list, with the arguments it would
// pass. The core goes on only when the program reports no rule that applied
// and no pack that cannot be used: a deny, ask, warning, audit or count record,
// a mask rule after a tool, and every refusal, is the CLI's to give. Every
// check before the program defers where the CLI could refuse.

const POLICY_MAX_FILES: usize = 32;
const POLICY_ORG_OWNER: u32 = 0;

fn accessible(path: &Path, mode: c_int) -> bool {
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { access(c.as_ptr(), mode) == 0 }
}

// POLICY_PACK_JQ as sh assigns it: the text between its single quotes.
fn policy_pack_program(bin: &[u8]) -> Step<&[u8]> {
    const KEY: &[u8] = b"\nPOLICY_PACK_JQ='";
    let mut found = bin
        .windows(KEY.len())
        .enumerate()
        .filter(|(_, w)| *w == KEY)
        .map(|(at, _)| at + KEY.len());
    let (Some(start), None) = (found.next(), found.next()) else {
        return Err("policy-pack-program");
    };
    let rest = &bin[start..];
    let end = rest
        .iter()
        .position(|b| *b == b'\'')
        .ok_or("policy-pack-program")?;
    if rest.get(end + 1) != Some(&b'\n') {
        return Err("policy-pack-program");
    }
    Ok(&rest[..end])
}

// mask_allow_acl on macOS: an access control list whose text, as `ls -le`
// prints it from, holds "allow" anywhere, which covers every allow entry.
#[cfg(target_os = "macos")]
fn acl_lets_in(path: &Path) -> Step<bool> {
    const ACL_TYPE_EXTENDED: c_int = 0x100;
    const ENOENT: i32 = 2;
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| "policy-pack")?;
    let acl = unsafe { acl_get_link_np(c.as_ptr(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        // ENOENT: no list on a node that exists.
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(ENOENT) if fs::symlink_metadata(path).is_ok() => Ok(false),
            _ => Err("policy-pack"),
        };
    }
    let text = unsafe { acl_to_text(acl, std::ptr::null_mut()) };
    let found = if text.is_null() {
        Err("policy-pack")
    } else {
        let bytes = unsafe { std::ffi::CStr::from_ptr(text) }.to_bytes();
        Ok(holds(bytes, b"allow"))
    };
    unsafe {
        if !text.is_null() {
            acl_free(text.cast());
        }
        acl_free(acl);
    }
    found
}

#[cfg(not(target_os = "macos"))]
fn acl_lets_in(_: &Path) -> Step<bool> {
    Err("platform")
}

enum SourceError {
    /// The CLI may take the path another way: the call is left to it.
    Unknown,
    Unchecked,
    Inside,
    Acl,
    Owner,
    Shared,
    ParentOwner,
    ParentShared,
}

// The owner and mode `ls -ldn` and `stat -P` read, once no access control
// list lets others in.
fn pack_node(path: &Path) -> Result<fs::Metadata, SourceError> {
    if acl_lets_in(path).map_err(|_| SourceError::Unknown)? {
        return Err(SourceError::Acl);
    }
    fs::symlink_metadata(path).map_err(|_| SourceError::Unchecked)
}

fn shared(meta: &fs::Metadata) -> bool {
    meta.mode() & 0o022 != 0
}

fn sticky(meta: &fs::Metadata) -> bool {
    meta.mode() & 0o1000 != 0
}

// The *.json names policy_pack_check's glob lists in DIR, or None when DIR is
// not there and the nearest directory above can be searched. A name the
// glob could read otherwise in some locale defers.
fn pack_names(dir: &str) -> Step<Option<Vec<String>>> {
    match fs::symlink_metadata(dir) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            no_policy_pack_in(&[dir.to_string()])?;
            return Ok(None);
        }
        Err(_) => return Err("policy-pack"),
        Ok(_) => {}
    }
    let path = Path::new(dir);
    if !fs::metadata(path).is_ok_and(|meta| meta.is_dir()) || !accessible(path, 4 | 1) {
        return Err("policy-pack");
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(path).map_err(|_| "policy-pack")? {
        let name = entry.map_err(|_| "policy-pack")?.file_name();
        let name = name.as_bytes();
        if name.starts_with(b".") || !name.ends_with(b".json") {
            continue;
        }
        if !printable_ascii(name) {
            return Err("policy-pack");
        }
        names.push(String::from_utf8_lossy(name).into_owned());
    }
    names.sort();
    Ok(Some(names))
}

// ma_git_above: DIR or a directory above it holds a .git entry.
fn git_above(dir: &Path) -> Step<bool> {
    for up in dir.ancestors() {
        match fs::symlink_metadata(up.join(".git")) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err("policy-pack"),
        }
    }
    Ok(false)
}

// mask_allow_source's work tree of the hook workdir (JV_WORKDIR, else the
// working directory): the physical top `git rev-parse --show-toplevel` names
// there with the Git variables it drops unset, or None outside a work tree.
fn pack_work_tree(env: &Env, input: &[u8]) -> Step<Option<PathBuf>> {
    let value: Value = serde_json::from_slice(input).map_err(|_| "json")?;
    let tool_input = &value["tool_input"];
    let workdir = match jq_first([
        tool_input.get("workdir"),
        tool_input.get("cwd"),
        value.get("cwd"),
    ]) {
        None => ".",
        Some(Value::String(dir)) if dir.is_empty() => ".",
        Some(Value::String(dir)) => dir.as_str(),
        Some(_) => return Err("policy-pack-workdir"),
    };
    // `cd -- -` is the previous directory.
    if workdir == "-" || workdir.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("policy-pack-workdir");
    }
    let here = std::env::current_dir().map_err(|_| "policy-pack-workdir")?;
    let work = fs::canonicalize(here.join(workdir)).map_err(|_| "policy-pack-workdir")?;
    if !fs::metadata(&work).is_ok_and(|meta| meta.is_dir()) || !accessible(&work, 1) {
        return Err("policy-pack-workdir");
    }
    work_tree_at(env, &work)
}

fn work_tree_at(env: &Env, work: &Path) -> Step<Option<PathBuf>> {
    let git = path_lookup(&env.path, "git")?;
    let mut command = std::process::Command::new(git);
    command
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(work)
        .env("PWD", work)
        .env_remove("_");
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    ] {
        command.env_remove(name);
    }
    let (status, out) = git_command_output(command, 4096)?;
    let top = trim_newlines(&out);
    if status == Some(0) && !top.is_empty() {
        let top = fs::canonicalize(OsStr::from_bytes(top)).map_err(|_| "policy-pack")?;
        if !fs::metadata(&top).is_ok_and(|meta| meta.is_dir()) {
            return Err("policy-pack");
        }
        return Ok(Some(top));
    }
    if git_above(work)? {
        return Err("policy-pack");
    }
    Ok(None)
}

// The path `pwd -P` prints in DIR.
#[cfg(target_os = "macos")]
fn system_path(dir: &Path) -> Step<PathBuf> {
    use std::os::fd::AsRawFd;
    const F_GETPATH: c_int = 50;
    let file = fs::File::open(dir).map_err(|_| "path")?;
    // MAXPATHLEN
    let mut path = [0u8; 1024];
    if unsafe { fcntl(file.as_raw_fd(), F_GETPATH, path.as_mut_ptr()) } == -1 {
        return Err("path");
    }
    let path = path.split(|b| *b == 0).next().unwrap_or_default();
    Ok(OsStr::from_bytes(path).into())
}

#[cfg(not(target_os = "macos"))]
fn system_path(_: &Path) -> Step<PathBuf> {
    Err("platform")
}

// mask_allow_source: personal packs use tree-only, while mask allow rules
// must also live outside the physical working directory.
fn mask_allow_source(
    env: &Env,
    file: &Path,
    top: Option<&Path>,
    work: Option<&Path>,
) -> Result<PathBuf, SourceError> {
    use SourceError::*;
    let tool = path_lookup(&env.path, "realpath").map_err(|_| Unknown)?;
    let real = fs::canonicalize(file).map_err(|_| Unchecked)?;
    let dir = real.parent().ok_or(Unchecked)?;
    // `$(...)` drops newlines at the end of a path, and `pwd -P` may name a
    // directory another way than realpath does.
    for path in [Some(dir), top, work].into_iter().flatten() {
        if holds(path.as_os_str().as_bytes(), b"\n")
            || system_path(path).ok().as_deref() != Some(path)
        {
            return Err(Unknown);
        }
    }
    if holds(real.as_os_str().as_bytes(), b"\n") {
        return Err(Unknown);
    }
    // Another realpath than the system's keeps the case a name is given in.
    if tool != Path::new("/bin/realpath") {
        let mut command = std::process::Command::new(tool);
        command.arg("--").arg(file);
        let out = git_command_output(command, 4096).map_err(|_| Unknown)?.1;
        if trim_newlines(&out) != real.as_os_str().as_bytes() {
            return Err(Unknown);
        }
    }
    if !fs::symlink_metadata(&real).is_ok_and(|meta| meta.is_file()) {
        return Err(Unchecked);
    }
    if git_above(dir).map_err(|_| Unknown)?
        || work
            .into_iter()
            .chain(top)
            .any(|root| real.starts_with(root))
    {
        return Err(Inside);
    }
    let uid = unsafe { geteuid() };
    for node in [real.as_path(), dir] {
        let meta = pack_node(node)?;
        if meta.uid() != uid {
            return Err(Owner);
        }
        if shared(&meta) {
            return Err(Shared);
        }
    }
    for up in dir.ancestors().skip(1) {
        let meta = pack_node(up)?;
        if meta.uid() != uid && meta.uid() != 0 {
            return Err(ParentOwner);
        }
        if shared(&meta) && !sticky(&meta) {
            return Err(ParentShared);
        }
    }
    Ok(real)
}

// policy_org_source's po_check: the file and its directory (strict) belong to
// the organization owner and no one else can write them; a directory above
// belongs to it or root, and only a sticky one may be writable by others.
fn org_node_ok(path: &Path, strict: bool) -> Step<()> {
    let meta = pack_node(path).map_err(|_| "policy-pack")?;
    let ok = if strict {
        meta.uid() == POLICY_ORG_OWNER && !shared(&meta)
    } else {
        (meta.uid() == POLICY_ORG_OWNER || meta.uid() == 0) && (!shared(&meta) || sticky(&meta))
    };
    ok.then_some(()).ok_or("policy-pack")
}

// policy_org_source FILE: the physical path of an organization pack, after
// the checks of every directory on its physical path and on the path as
// named, each link's target in turn.
fn org_pack_source(file: &str) -> Step<String> {
    let (named, name) = file.rsplit_once('/').ok_or("policy-pack")?;
    let dir = fs::canonicalize(named).map_err(|_| "policy-pack")?;
    if !fs::metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
        return Err("policy-pack");
    }
    let real = dir.join(name);
    if !fs::symlink_metadata(&real).is_ok_and(|meta| meta.is_file()) {
        return Err("policy-pack");
    }
    for (depth, node) in real.ancestors().enumerate() {
        org_node_ok(node, depth < 2)?;
    }
    let mut hops = 0;
    let mut queue = std::collections::VecDeque::from([named.as_bytes().to_vec()]);
    while let Some(mut node) = queue.pop_front() {
        while !node.is_empty() {
            let path = Path::new(OsStr::from_bytes(&node));
            if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                hops += 1;
                let link = fs::read_link(path).map_err(|_| "policy-pack")?;
                let link = link.as_os_str().as_bytes();
                if hops > 16 || link.is_empty() || link.iter().any(|b| *b < 0x20 || *b == 0x7f) {
                    return Err("policy-pack");
                }
                if link.starts_with(b"/") {
                    queue.push_back(link.to_vec());
                } else {
                    let up = &node[..node.iter().rposition(|b| *b == b'/').unwrap_or(0)];
                    queue.push_back([up, b"/", link].concat());
                }
            } else {
                org_node_ok(path, false)?;
            }
            // ${node%/*}; every node here is absolute.
            match node.iter().rposition(|b| *b == b'/') {
                Some(cut) => node.truncate(cut),
                None => return Err("policy-pack"),
            }
        }
    }
    real.into_os_string()
        .into_string()
        .map_err(|_| "policy-pack")
}

// policy_pack_check's list: [layer, physical path] of each pack it would hand
// jq, in its order; every pack it would refuse defers.
fn policy_pack_files(env: &Env, input: &[u8]) -> Step<Vec<(&'static str, String)>> {
    if !env.home.is_empty() && !env.home.starts_with('/') {
        return Err("policy-pack");
    }
    let personal = (!env.home.is_empty()).then(|| format!("{}/{POLICY_PERSONAL_DIR}", env.home));
    let dirs = POLICY_ORG_DIRS
        .iter()
        .map(|dir| ("organization", dir.to_string()))
        .chain(personal.map(|dir| ("personal", dir)));
    let mut files = Vec::new();
    let mut tree = None;
    for (layer, dir) in dirs {
        let Some(names) = pack_names(&dir)? else {
            continue;
        };
        if names.len() > POLICY_MAX_FILES {
            return Err("policy-pack");
        }
        for name in names {
            let file = format!("{dir}/{name}");
            let source = if layer == "organization" {
                org_pack_source(&file)?
            } else {
                if tree.is_none() {
                    tree = Some(pack_work_tree(env, input)?);
                }
                mask_allow_source(
                    env,
                    Path::new(&file),
                    tree.as_ref().and_then(Option::as_deref),
                    None,
                )
                .map_err(|_| "policy-pack")?
                .into_os_string()
                .into_string()
                .map_err(|_| "policy-pack")?
            };
            if !accessible(Path::new(&source), 4)
                || !source
                    .bytes()
                    .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
            {
                return Err("policy-pack");
            }
            files.push((layer, source));
        }
    }
    Ok(files)
}

// The CLI's jq call over FILES for this PreToolUse input. Ok when it ends 0
// and prints only the personal exceptions of the event, which change nothing
// until a check finds something, except a secret one, which changes how a
// Write or Edit is scanned.
fn policy_packs_pass(
    jq: &Path,
    host: &str,
    event: &str,
    input: &[u8],
    files: &[(&str, String)],
    start: u64,
    scan: bool,
) -> Step<()> {
    if files.is_empty() {
        return Ok(());
    }
    let program = policy_pack_program(CLI_BIN)?;
    let list = Value::Array(
        files
            .iter()
            .map(|(layer, path)| Value::from(vec![*layer, path.as_str()]))
            .collect(),
    );
    // Claude Code names itself in AI_AGENT from 2.1.120 on.
    let agent_known = host == "claude"
        && std::env::var_os("AI_AGENT").is_some_and(|v| v.as_bytes().starts_with(b"claude-code_"));
    let mut command = std::process::Command::new(jq);
    command
        .args([
            "-nr",
            "--slurpfile",
            "evs",
            "/dev/stdin",
            "--argjson",
            "files",
        ])
        .arg(list.to_string())
        .args(["--arg", "event", event, "--arg", "host", host])
        .args(["--arg", "os", "Darwin", "--arg", "agent_known"])
        .arg(if agent_known { "1" } else { "0" })
        .args(["--arg", "run_id", "", "--arg", "time"])
        .arg(start.to_string())
        .arg(OsStr::from_bytes(program))
        .args(files.iter().map(|(_, path)| path))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut feeder = None;
    let mut reader = None;
    let input = input.to_vec();
    let status = run_child(&mut command, "policy-pack-jq", |child| {
        if let Some(mut stdin) = child.stdin.take() {
            feeder = Some(std::thread::spawn(move || stdin.write_all(&input).is_ok()));
        }
        if let Some(stdout) = child.stdout.take() {
            reader = Some(std::thread::spawn(move || {
                let mut out = Vec::new();
                stdout
                    .take(OUTPUT_LIMIT as u64 + 1)
                    .read_to_end(&mut out)
                    .map(|_| out)
            }));
        }
    })?;
    let fed = feeder.is_some_and(|f| f.join().unwrap_or(false));
    let out = reader
        .ok_or("policy-pack-jq")?
        .join()
        .map_err(|_| "policy-pack-jq")?
        .map_err(|_| "policy-pack-jq")?;
    if !fed || !status.success() || out.len() > OUTPUT_LIMIT {
        return Err("policy-pack-jq");
    }
    for line in out.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        match line.strip_prefix(b"X ") {
            Some(exception) => {
                let exception: Value =
                    serde_json::from_slice(exception).map_err(|_| "policy-pack-jq")?;
                if scan && exception["check"] == "secret" {
                    return Err("policy-pack-exception");
                }
            }
            None if line.starts_with(b"E ") => return Err("policy-pack-refused"),
            None => return Err("policy-pack-applied"),
        }
    }
    Ok(())
}

// ROOT_DIR as the CLI computes it from its own path, and the release it holds.
fn plugin_root(arg: &OsStr) -> Step<PathBuf> {
    let bin = Path::new(arg).join("bin/agent-guard");
    let bin = fs::canonicalize(bin).map_err(|_| "root")?;
    // The CLI loads bin/lib only when it runs as <its resolved dir>/agent-guard:
    // a link to a file of another name makes it refuse the call.
    if bin.file_name() != Some(OsStr::new("agent-guard")) {
        return Err("root-bin");
    }
    let root = bin
        .parent()
        .and_then(Path::parent)
        .ok_or("root")?
        .to_path_buf();
    if fs::read(&bin).map_err(|_| "root-bin")? != CLI_BIN {
        return Err("root-bin");
    }
    // The CLI reads bin/lib beside its resolved path, refusing a linked
    // directory or file; the core answers only beside the exact files.
    let lib = bin.with_file_name("lib");
    let before = fs::symlink_metadata(&lib).map_err(|_| "root-lib")?;
    if !before.is_dir()
        || !CLI_LIB
            .iter()
            .all(|(name, bytes)| lib_matches(&lib.join(name), bytes))
    {
        return Err("root-lib");
    }
    // A bin/lib swapped while it was read may have supplied other files.
    let after = fs::symlink_metadata(&lib).map_err(|_| "root-lib")?;
    if !after.is_dir() || (after.dev(), after.ino()) != (before.dev(), before.ino()) {
        return Err("root-lib");
    }
    for policy in ["config/gitleaks.toml", "config/deny-bash-patterns.txt"] {
        policy_usable(&root.join(policy))?;
    }
    Ok(root)
}

// [ -f ] && [ ! -L ] then source, checked on one opened file: no link is
// followed, and the type and the bytes come from the same file. Non-blocking,
// so a FIFO in its place is refused instead of holding the call.
fn lib_matches(path: &Path, bytes: &[u8]) -> bool {
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    let mut text = Vec::new();
    file.metadata().is_ok_and(|m| m.is_file())
        && file.read_to_end(&mut text).is_ok()
        && text == bytes
}

// policy_file_has_active_rule, read conservatively: a line counts only when
// its first non-blank byte is ASCII and not '#'.
fn policy_usable(path: &Path) -> Step<()> {
    let text = fs::read(path).map_err(|_| "policy")?;
    let active = text.split(|b| *b == b'\n').any(|line| {
        line.iter()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | 0x0b | 0x0c))
            .is_some_and(|b| b.is_ascii() && *b != b'#' && !b.is_ascii_control())
    });
    if active {
        Ok(())
    } else {
        Err("policy")
    }
}

fn deny_patterns(root: &Path) -> Step<Vec<Vec<u8>>> {
    let text = fs::read(root.join("config/deny-read-paths.txt")).map_err(|_| "deny-file")?;
    if text != DENY_READ_PATHS {
        return Err("deny-file");
    }
    let mut patterns = Vec::new();
    for line in text.split(|b| *b == b'\n') {
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        // Bracket expressions and escapes follow the shell and locale; the
        // matcher below handles only '*', '?' and literal bytes.
        if line.iter().any(|b| matches!(b, b'[' | b'\\')) || !printable_ascii(line) {
            return Err("deny-rule");
        }
        patterns.push(line.to_vec());
    }
    if patterns.is_empty() {
        return Err("deny-file");
    }
    Ok(patterns)
}

fn executable(path: &Path) -> bool {
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { access(c.as_ptr(), 1) == 0 }
}

// command -v: the first regular file on PATH. dash does not require it to be
// executable, so a first match that is not executable defers, and so does any
// relative or empty entry met before it.
fn path_lookup(path: &[u8], name: &str) -> Step<PathBuf> {
    for dir in path.split(|b| *b == b':') {
        if dir.first() != Some(&b'/') {
            return Err("path-relative");
        }
        let candidate = Path::new(OsStr::from_bytes(dir)).join(name);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() {
                return if executable(&candidate) {
                    Ok(candidate)
                } else {
                    Err("path-not-executable")
                };
            }
        }
    }
    Err("path-missing")
}

// The CLI validates the input with jq first, and a jq that cannot run blocks
// the call as an infrastructure failure; finding one on PATH is not enough.
fn jq_accepts(jq: &Path, input: &[u8]) -> Step<()> {
    let mut command = std::process::Command::new(jq);
    command
        .args(["-e", "type == \"object\""])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let input = input.to_vec();
    let mut feeder = None;
    let status = run_child(&mut command, "jq", |child| {
        if let Some(mut stdin) = child.stdin.take() {
            feeder = Some(std::thread::spawn(move || stdin.write_all(&input).is_ok()));
        }
    })?;
    let fed = feeder.is_some_and(|f| f.join().unwrap_or(false));
    if fed && status.success() {
        Ok(())
    } else {
        Err("jq")
    }
}

// The directory a git call runs in, entered as `CDPATH= cd -- DIR` enters it,
// and the directory the shell was in before.
struct RepoDir<'a> {
    dir: &'a Path,
    oldpwd: &'a Path,
}

// Whether a search found nothing. A finding and a search that did not finish
// both defer: the CLI searches again and reports.
fn clean(found: Result<Vec<secret_filter::Found>, secrets::Error>) -> Step<()> {
    match found {
        Ok(found) if found.is_empty() => Ok(()),
        Ok(_) => Err("scan-finding"),
        Err(_) => Err("scan-status"),
    }
}

// The repository's own content, whose .gitleaksignore in dir applies.
fn repo_clean(text: &[u8], dir: &Path) -> Step<()> {
    clean(
        IgnoreList::read(&[dir])
            .and_then(|ignored| SCANNER.find_in_repository(text, None, &ignored)),
    )
}

// hook_post_tool's changed-file backstops for a mutation tool:
// scan_working_tree_in, then scan_post_tool_write_target. Clean only when git
// answers as the CLI expects, no added line, untracked file or directly
// scanned target goes through the lockfile filter, and every scan the CLI
// would make is clean.
fn backstop_clean(env: &Env, backstop: &Backstop) -> Step<()> {
    // Each git call below is one the CLI makes, from the same directory with
    // the same arguments, so GIT_DIR and the like move both alike. The diff
    // and untracked-file producers' tools: a missing one is a scan that could
    // not run.
    for tool in ["head", "cat", "wc", "rm", "xargs", "sh"] {
        path_lookup(&env.path, tool)?;
    }
    let git = path_lookup(&env.path, "git")?;
    let workdir = Path::new(&backstop.workdir);
    if !fs::metadata(workdir).is_ok_and(|m| m.is_dir()) {
        return Err("workdir");
    }
    let here = shell_pwd()?;
    let from_workdir = RepoDir {
        dir: workdir,
        oldpwd: &here,
    };
    let top = repo_top(&git, &from_workdir)?;
    if let Some(top) = &top {
        working_tree_clean(&git, workdir, &here, top)?;
    }
    let Some(target) = &backstop.target else {
        return Ok(());
    };
    match target_covered(env, &git, &from_workdir, top.as_deref(), target)? {
        Some(real) => target_clean(env, &real),
        None => Ok(()),
    }
}

// inside_git_repo, then git_scan_prepare's repository root: None outside a
// repository, which leaves nothing to scan.
fn repo_top(git: &Path, at: &RepoDir) -> Step<Option<String>> {
    let (status, out) = git_output(
        git,
        at,
        &["rev-parse", "--is-inside-work-tree", "--show-toplevel"],
        4096,
    )?;
    if status == Some(0) {
        let top = out
            .strip_prefix(b"true\n")
            .and_then(|rest| rest.strip_suffix(b"\n"))
            .ok_or("git-repo")?;
        let top = std::str::from_utf8(top).map_err(|_| "git-repo")?;
        if !logical_dir(top) {
            return Err("git-repo");
        }
        return Ok(Some(top.to_string()));
    }
    // git says "not a repository" with a status up to 128; above it is a
    // signal, and inside .git the work-tree question is answered "false".
    match git_output(git, at, &["rev-parse", "--is-inside-work-tree"], 4096)? {
        (Some(1..=128), _) => Ok(None),
        _ => Err("git-repo"),
    }
}

// scan_working_tree from inside the repository at TOP: the lines the two
// diffs add, scanned from the working directory, then the untracked files,
// scanned from TOP.
fn working_tree_clean(git: &Path, workdir: &Path, here: &Path, top: &str) -> Step<()> {
    let top = Path::new(top);
    let from_workdir = RepoDir {
        dir: workdir,
        oldpwd: here,
    };
    let from_top = RepoDir {
        dir: top,
        oldpwd: workdir,
    };
    let tracked = tracked_text(git, &from_workdir, &from_top)?;
    if !tracked.is_empty() {
        repo_clean(&tracked, workdir)?;
    }
    let blob = untracked_blob(git, &from_top)?;
    if !blob.is_empty() {
        repo_clean(&blob, top)?;
    }
    Ok(())
}

// scan_working_tree's tracked text: the lines two diffs add, each as $( )
// leaves them, joined by a newline. With a HEAD both diffs are against it
// (the work tree, then the index); without one, the index, then the work
// tree against the index.
fn tracked_text(git: &Path, from_workdir: &RepoDir, from_top: &RepoDir) -> Step<Vec<u8>> {
    let top = from_top.dir;
    let head = match git_output(
        git,
        from_workdir,
        &[
            OsStr::new("-C"),
            top.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("HEAD"),
        ],
        4096,
    )? {
        (Some(0), _) => true,
        (Some(128), _) => false,
        _ => return Err("git-head"),
    };
    let (first, second): (&[&str], &[&str]) = if head {
        (
            &["--unified=0", "--no-ext-diff", "HEAD"],
            &["--cached", "--unified=0", "--no-ext-diff"],
        )
    } else {
        (
            &["--cached", "--unified=0", "--no-ext-diff"],
            &["--unified=0", "--no-ext-diff"],
        )
    };
    let mut parts = Vec::new();
    for extra in [first, second] {
        let mut args = vec![
            "-c",
            "diff.autoRefreshIndex=false",
            "diff",
            "--text",
            "--no-textconv",
            "--no-color",
        ];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "."]);
        let (status, diff) = git_output(git, from_top, &args, SCAN_COMPONENT_LIMIT)?;
        if status != Some(0) {
            return Err("git-diff");
        }
        // $( ) drops every trailing newline.
        let mut added = added_lines(&diff)?;
        while added.last() == Some(&b'\n') {
            added.pop();
        }
        parts.push(added);
    }
    Ok(match (parts[0].is_empty(), parts[1].is_empty()) {
        (true, _) => parts.swap_remove(1),
        (false, true) => parts.swap_remove(0),
        (false, false) => parts.join(&b'\n'),
    })
}

// The default SCAN_INPUT_MAX_BYTES, which only an AGENT_GUARD_ setting this
// core defers on can raise, and SCAN_COMPONENT_MAX_BYTES, a third of it.
const SCAN_INPUT_LIMIT: usize = 10_485_760;
const SCAN_COMPONENT_LIMIT: usize = SCAN_INPUT_LIMIT / 3;

// extract_added_records with filter_lockfile_records, for a diff naming no
// lockfile: each line added in a hunk, without its +, newline-terminated.
// awk may read a NUL as the end of its line.
fn added_lines(diff: &[u8]) -> Step<Vec<u8>> {
    if diff.contains(&0) {
        return Err("diff-bytes");
    }
    let mut added = Vec::new();
    if diff.is_empty() {
        return Ok(added);
    }
    let mut in_hunk = false;
    let mut path: &[u8] = b"";
    for line in diff
        .strip_suffix(b"\n")
        .unwrap_or(diff)
        .split(|b| *b == b'\n')
    {
        if line.starts_with(b"diff --git ") {
            in_hunk = false;
            path = b"";
        } else if !in_hunk && line.starts_with(b"+++ b/") {
            path = &line[6..];
        } else if line.starts_with(b"@@") {
            in_hunk = true;
        } else if in_hunk && line.starts_with(b"+") {
            // lockfile_kind: the part after the last slash.
            let name = path.rsplit(|b| *b == b'/').next().unwrap_or_default();
            if LOCKFILES.iter().any(|lock| lock.as_bytes() == name) {
                return Err("diff-lockfile");
            }
            added.extend_from_slice(&line[1..]);
            added.push(b'\n');
        }
    }
    Ok(added)
}

// scan_untracked_files's stream: for each untracked, not ignored name that
// is a regular file (a link followed), "### file: NAME", the file, and a
// newline, read from TOP. A lockfile, which goes through the CLI's own
// filter, is left to the CLI.
fn untracked_blob(git: &Path, at: &RepoDir) -> Step<Vec<u8>> {
    let top = at.dir.as_os_str();
    // It asks for the root again from there, and lists and reads from that.
    match git_output(git, at, &["rev-parse", "--show-toplevel"], 4096)? {
        (Some(0), out) if trim_newlines(&out) == top.as_bytes() => {}
        _ => return Err("git-untracked"),
    }
    let (status, list) = git_output(
        git,
        at,
        &[
            OsStr::new("-C"),
            top,
            OsStr::new("-c"),
            OsStr::new("core.quotePath=false"),
            OsStr::new("ls-files"),
            OsStr::new("--others"),
            OsStr::new("--exclude-standard"),
            OsStr::new("--full-name"),
            OsStr::new("-z"),
        ],
        SCAN_COMPONENT_LIMIT,
    )?;
    if status != Some(0) {
        return Err("git-untracked");
    }
    let mut blob = Vec::new();
    for name in list.split(|b| *b == 0).filter(|name| !name.is_empty()) {
        let file = at.dir.join(OsStr::from_bytes(name));
        let Ok(meta) = fs::metadata(&file) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        // case " $LOCKFILE_NAMES " in *" ${f##*/} "*), where LOCKFILE_NAMES
        // has a space before each name.
        let base = name.rsplit(|b| *b == b'/').next().unwrap_or_default();
        let names = format!("  {} ", LOCKFILES.join(" "));
        let word = [b" ".as_slice(), base, b" "].concat();
        if names.as_bytes().windows(word.len()).any(|w| w == word) {
            return Err("untracked-lockfile");
        }
        if blob.len() as u64 + meta.len() + name.len() as u64 + 12 > SCAN_COMPONENT_LIMIT as u64 {
            return Err("untracked-size");
        }
        blob.extend_from_slice(b"### file: ");
        blob.extend_from_slice(name);
        blob.push(b'\n');
        let read = fs::File::open(&file).and_then(|f| {
            f.take(SCAN_COMPONENT_LIMIT as u64 + 1)
                .read_to_end(&mut blob)
        });
        read.map_err(|_| "untracked-read")?;
        blob.push(b'\n');
        if blob.len() > SCAN_COMPONENT_LIMIT {
            return Err("untracked-size");
        }
    }
    Ok(blob)
}

// scan_write_target_path for the one file a file tool wrote, after a clean
// working-tree backstop: nothing to scan (None) when normalize_path and
// resolve_path leave no regular file, or when the backstop covered it
// (git_backstop_covers_path); otherwise the resolved file, which the CLI
// scans directly.
fn target_covered(
    env: &Env,
    git: &Path,
    at: &RepoDir,
    top: Option<&str>,
    target: &str,
) -> Step<Option<PathBuf>> {
    let home = if env.home.is_empty() { "/" } else { &env.home };
    let mut path = target.strip_prefix("file://").unwrap_or(target).to_string();
    if path == "~" {
        path = home.to_string();
    } else if let Some(rest) = path.strip_prefix("~/") {
        path = format!("{home}/{rest}");
    }
    while let Some(rest) = path.strip_prefix("./") {
        path = rest.to_string();
    }
    // [ -f ] in the working directory, which a resolved path names too.
    if path.is_empty() || !fs::metadata(at.dir.join(&path)).is_ok_and(|m| m.is_file()) {
        return Ok(None);
    }
    // realpath(1) as macOS ships it, which is realpath(3).
    if path_lookup(&env.path, "realpath")? != Path::new("/bin/realpath") {
        return Err("realpath");
    }
    path_lookup(&env.path, "dirname")?;
    let real = fs::canonicalize(at.dir.join(&path)).map_err(|_| "target-path")?;
    // A path with these characters is left to the CLI.
    let real_text = real.to_str().ok_or("target-path")?;
    if real_text
        .bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b'\\') || b < 0x20 || b == 0x7f)
    {
        return Err("target-path");
    }
    // Outside a repository the CLI has no root to compare and scans.
    let Some(top) = top else {
        return Ok(Some(real));
    };
    let dir = real.parent().ok_or("target-path")?.as_os_str();
    match git_output(
        git,
        at,
        &[
            OsStr::new("-C"),
            dir,
            OsStr::new("rev-parse"),
            OsStr::new("--show-toplevel"),
        ],
        4096,
    )? {
        (Some(0), out) if trim_newlines(&out) == top.as_bytes() => {}
        _ => return Ok(Some(real)),
    }
    let (status, state) = git_output(
        git,
        at,
        &[
            OsStr::new("--literal-pathspecs"),
            OsStr::new("-C"),
            dir,
            OsStr::new("ls-files"),
            OsStr::new("-v"),
            OsStr::new("--cached"),
            OsStr::new("--others"),
            OsStr::new("--exclude-standard"),
            OsStr::new("--"),
            real.as_os_str(),
        ],
        4096,
    )?;
    if status == Some(0) && (state.starts_with(b"H ") || state.starts_with(b"? ")) {
        Ok(None)
    } else {
        Ok(Some(real))
    }
}

// scan_write_target_path's direct scan of file REAL: within
// POST_TOOL_PATH_SCAN_MAX_BYTES, with no policy pack whose personal
// exceptions could take it and no lockfile for filter_lockfile_hashes to
// filter, the snapshot's bytes as input. A file that cannot be read defers, as
// wc -c and cat failing do.
fn target_clean(env: &Env, real: &Path) -> Step<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NONBLOCK)
        .open(real)
        .map_err(|_| "target-read")?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("target-read");
    }
    let mut snapshot = Vec::new();
    file.take(SCAN_INPUT_LIMIT as u64 + 1)
        .read_to_end(&mut snapshot)
        .map_err(|_| "target-read")?;
    if snapshot.len() > SCAN_INPUT_LIMIT {
        return Err("target-size");
    }
    policy_packs_absent(&env.home)?;
    // lockfile_whole_kind of the resolved path's last name.
    let name = real.file_name().unwrap_or_default();
    if LOCKFILES.iter().any(|lock| OsStr::new(lock) == name) {
        return Err("target-lockfile");
    }
    clean(SCANNER.find_in_input(&snapshot))
}

fn trim_newlines(mut text: &[u8]) -> &[u8] {
    while let Some(rest) = text.strip_suffix(b"\n") {
        text = rest;
    }
    text
}

// A git call as the CLI's shell makes it from AT. Output past CAP is not read
// (head closes the pipe there) and defers; what git prints on stderr is
// dropped.
fn git_output<S: AsRef<OsStr>>(
    git: &Path,
    at: &RepoDir,
    args: &[S],
    cap: usize,
) -> Step<(Option<i32>, Vec<u8>)> {
    let mut command = std::process::Command::new(git);
    command
        .args(args)
        .current_dir(at.dir)
        .env("PWD", at.dir)
        .env("OLDPWD", at.oldpwd)
        .env_remove("_");
    git_command_output(command, cap)
}

fn git_command_output(
    mut command: std::process::Command,
    cap: usize,
) -> Step<(Option<i32>, Vec<u8>)> {
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut reader = None;
    let status = run_child(&mut command, "git-start", |child| {
        if let Some(stdout) = child.stdout.take() {
            reader = Some(std::thread::spawn(move || {
                let mut out = Vec::new();
                stdout
                    .take(cap as u64 + 1)
                    .read_to_end(&mut out)
                    .map(|_| out)
            }));
        }
    })?;
    let out = reader
        .ok_or("git-output")?
        .join()
        .map_err(|_| "git-output")?
        .map_err(|_| "git-output")?;
    if out.len() > cap {
        return Err("git-size");
    }
    Ok((status.code(), out))
}

fn rundir() -> Step<PathBuf> {
    RUNDIR
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .ok_or("scan-dir")
}

// Runs a child in its own process group, which stop finds in CHILD and kills.
// reason is for one that cannot start; started runs once it exists.
fn run_child(
    command: &mut std::process::Command,
    reason: &'static str,
    started: impl FnOnce(&mut std::process::Child),
) -> Step<std::process::ExitStatus> {
    #[cfg(test)]
    assert!(RUNDIR_TEST.try_lock().is_err(), "RUNDIR_TEST is not held");
    let mut child = {
        let mut guard = CHILD.lock().map_err(|_| "scan")?;
        let mut child = command.process_group(0).spawn().map_err(|_| reason)?;
        *guard = Some(child.id() as c_int);
        started(&mut child);
        child
    };
    let status = loop {
        {
            // Reaped and forgotten under one lock: stop never signals a
            // process id the system may have given to another process.
            let mut guard = CHILD.lock().map_err(|_| "scan")?;
            if let Some(status) = child.try_wait().map_err(|_| "scan")? {
                *guard = None;
                break status;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    // At the time limit the launcher kills the child and sends this process
    // TERM: such an end says nothing about the text the child read.
    if status.signal() == Some(SIGKILL) {
        std::thread::sleep(Duration::from_millis(50));
    }
    if TERMINATED.load(Ordering::Relaxed) {
        stop(EXIT_TERMINATED);
    }
    Ok(status)
}

// Where the only copy of needle in text starts.
fn unique_at(text: &[u8], needle: &[u8]) -> Option<usize> {
    let mut found = text
        .windows(needle.len())
        .enumerate()
        .filter(|(_, window)| *window == needle)
        .map(|(at, _)| at);
    match (found.next(), found.next()) {
        (Some(at), None) => Some(at),
        _ => None,
    }
}

// The word sh reads from text, which starts inside a single quote and ends at
// the first newline outside one: quoted runs joined by '' and \'. Anything
// else outside the quotes is a word this reader does not take.
fn quoted_word_from(text: &[u8]) -> Option<Vec<u8>> {
    let mut word = Vec::new();
    let mut quoted = true;
    let mut rest = text.iter();
    while let Some(&b) = rest.next() {
        match (quoted, b) {
            (true, b'\'') => quoted = false,
            (true, _) => word.push(b),
            (false, b'\'') => quoted = true,
            (false, b'\\') => match rest.next() {
                Some(&b'\'') => word.push(b'\''),
                _ => return None,
            },
            (false, b'\n') => return Some(word),
            (false, _) => return None,
        }
    }
    None
}

// jq -c "$JQ_SHAPE_SAFE_WALK"'strip_binary_payloads', the program
// redact_tool_output_response runs, with the walk the CLI bin assigns.
fn strip_program_in(bin: &[u8]) -> Step<Vec<u8>> {
    const NAME: &[u8] = b"\nJQ_SHAPE_SAFE_WALK='";
    let mut program = unique_at(bin, NAME)
        .and_then(|at| quoted_word_from(&bin[at + NAME.len()..]))
        .ok_or("strip-program")?;
    program.extend_from_slice(b"strip_binary_payloads");
    Ok(program)
}

// A filter run on input from a private file in dir, as the CLI runs it on a
// temporary file or a pipe: its exit status and what it printed, of which
// more than cap bytes defers.
fn filter_output(
    command: &mut std::process::Command,
    dir: &Path,
    input: &[u8],
    cap: usize,
    reason: &'static str,
) -> Step<(Option<i32>, Vec<u8>)> {
    let mut stdin = private_file(dir, RUN_FILES[0])?;
    stdin.write_all(input).map_err(|_| "filter-file")?;
    std::io::Seek::rewind(&mut stdin).map_err(|_| "filter-file")?;
    let mut stdout = private_file(dir, RUN_FILES[1])?;
    command
        .current_dir(dir)
        .stdin(stdin)
        .stdout(stdout.try_clone().map_err(|_| "filter-file")?)
        .stderr(std::process::Stdio::null());
    let status = run_child(command, reason, |_| {})?;
    std::io::Seek::rewind(&mut stdout).map_err(|_| "filter-file")?;
    let mut out = Vec::new();
    stdout
        .take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| "filter-file")?;
    if out.len() > cap {
        return Err("filter-size");
    }
    Ok((status.code(), out))
}

// redact_tool_output_response's binary payload pass: resp is the compact
// response the CLI reads (jq -c '.tool_response // empty' in a command
// substitution), and jq strips the payloads from it. The response goes on as
// it was only when jq succeeds and prints it back unchanged; anything else is
// left to the CLI.
fn binary_payloads_absent(jq: &Path, dir: &Path, input: &[u8]) -> Step<()> {
    let program = strip_program_in(CLI_BIN)?;
    let mut read = std::process::Command::new(jq);
    read.args(["-c", ".tool_response // empty"]);
    let (status, out) = filter_output(&mut read, dir, input, OUTPUT_LIMIT + 1, "jq-start")?;
    let resp = trim_newlines(&out);
    if status != Some(0) || resp.is_empty() {
        return Err("binary-jq");
    }
    let mut strip = std::process::Command::new(jq);
    strip.arg("-c").arg(OsStr::from_bytes(&program));
    let (status, out) = filter_output(&mut strip, dir, resp, resp.len() + 1, "jq-start")?;
    if status != Some(0) {
        return Err("binary-jq");
    }
    if trim_newlines(&out) != resp {
        return Err("binary-payload");
    }
    Ok(())
}

// take_blocked_injection_notice: with a blocked-injection-* entry in the
// warning directory the CLI prints a notice with this prompt. Any such name,
// or a directory that cannot be listed, leaves the prompt to it.
fn injection_notices_absent(tmpdir: &str, uid: u32) -> Step<()> {
    let dir = format!("{tmpdir}/agent-guard-warnings-{uid}");
    let entries = match fs::read_dir(&dir) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("notice-dir"),
        Ok(entries) => entries,
    };
    for entry in entries {
        let entry = entry.map_err(|_| "notice-dir")?;
        if entry
            .file_name()
            .as_bytes()
            .starts_with(b"blocked-injection-")
        {
            return Err("notice-queue");
        }
    }
    Ok(())
}

// The directory sh starts in: the inherited PWD when it is absolute and names
// the working directory, else the working directory's physical path.
// The shell's directory as it exports it: an inherited PWD that names the
// working directory, else the physical one.
fn shell_pwd() -> Step<PathBuf> {
    let here = std::env::current_dir().map_err(|_| "scan-dir")?;
    let real = fs::canonicalize(&here).map_err(|_| "scan-dir")?;
    Ok(std::env::var_os("PWD")
        .map(PathBuf::from)
        .filter(|pwd| pwd.is_absolute() && fs::canonicalize(pwd).is_ok_and(|p| p == real))
        .unwrap_or(real))
}

// A new 0600 file in the run directory, unlinked at once: what it holds
// leaves with this process.
fn private_file(dir: &Path, name: &str) -> Step<fs::File> {
    let path = dir.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|_| "filter-file")?;
    fs::remove_file(&path).map_err(|_| "filter-file")?;
    Ok(file)
}

fn bsd_mode_owner_ok(meta: &fs::Metadata, uid: u32, mode: u32) -> bool {
    meta.uid() == uid && meta.mode() & 0o777 == mode
}

// audit_directory without create: plain_absolute_path, then private_dir_ok.
fn state_dir_ok(dir: &str, uid: u32) -> Step<()> {
    let rest = dir.strip_prefix('/').ok_or("state-path")?;
    let mut prefix = String::new();
    for part in rest.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("state-path");
        }
        prefix.push('/');
        prefix.push_str(part);
        match fs::symlink_metadata(&prefix) {
            Ok(meta) if meta.file_type().is_symlink() => return Err("state-path"),
            Ok(_) => {}
            // The CLI would create it: a state change this core does not make.
            Err(_) => return Err("state-missing"),
        }
    }
    let meta = fs::symlink_metadata(dir).map_err(|_| "state-missing")?;
    if !meta.is_dir() || !bsd_mode_owner_ok(&meta, uid, 0o700) {
        return Err("state-private");
    }
    Ok(())
}

// Whether audit_directory create would give the CLI this directory, and a file
// in it can be written.
fn state_dir_writable(dir: &str, uid: u32) -> bool {
    if !bash::scan::plain_absolute_path(dir) {
        return false;
    }
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    let Ok(suffix) = random_suffix() else {
        return false;
    };
    let path = format!("{dir}/tmp-write.{suffix}");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path);
    let written = file.is_ok_and(|mut file| file.write_all(b"x\n").is_ok());
    let _ = fs::remove_file(path);
    written && state_dir_ok(dir, uid).is_ok()
}

// event-<1..12 digits>-<6 alphanumerics>, the names audit_prune selects.
fn event_time(name: &str) -> Option<u64> {
    let mut fields = name.split('-');
    let (a, b, c) = (fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some() || a != "event" {
        return None;
    }
    if b.is_empty() || b.len() > 12 || !b.bytes().all(|x| x.is_ascii_digit()) {
        return None;
    }
    if c.len() != 6 || !c.bytes().all(|x| x.is_ascii_alphanumeric()) {
        return None;
    }
    b.parse().ok()
}

// audit_prune: once an event is past the retention or too many exist, a batch
// goes, so the calls after it find nothing due. Like the CLI's, it never fails
// the call. Calls that prune at once see the oldest events go and never one
// that is new to them, so neither removes a record the other keeps.
fn audit_prune(dir: &str, start: u64) {
    let cutoff = start.saturating_sub(AUDIT_RETENTION_SECONDS);
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut events: Vec<(String, u64)> = entries
        .take(AUDIT_LIST_LIMIT)
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            let time = event_time(&name)?;
            Some((name, time))
        })
        .collect();
    if events.len() <= AUDIT_KEEP && events.iter().all(|(_, time)| *time >= cutoff) {
        return;
    }
    events.sort_unstable_by(|a, b| b.cmp(a));
    let mut kept = 0;
    for (name, time) in events {
        if time >= cutoff + AUDIT_EARLY_SECONDS && kept < AUDIT_KEEP_AFTER_PRUNE {
            kept += 1;
            continue;
        }
        // Only an empty directory: a live probe's marker holds nothing.
        let run_id = name.trim_start_matches("event-");
        let _ = fs::remove_dir(format!("{dir}/live-probe-{run_id}"));
        let _ = fs::remove_file(format!("{dir}/{name}"));
    }
}

fn random_suffix() -> Step<String> {
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 6];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| "random")?;
    Ok(bytes
        .iter()
        .map(|b| ALNUM[*b as usize % ALNUM.len()] as char)
        .collect())
}

// The CLI's run directory: mktemp -d in TMPDIR. Where that fails it falls back
// to /tmp, which rundir_reap tracks under another key, so this defers instead.
// Returns the key rundir_reap uses: the run directory's parent, spelled as
// TMPDIR is.
fn make_rundir(tmpdir: &str, uid: u32) -> Step<String> {
    if !tmpdir.starts_with('/') {
        return Err("tmpdir-relative");
    }
    let mut guard = RUNDIR.lock().map_err(|_| "rundir")?;
    let dir = format!(
        "{tmpdir}/agent-guard-run.{}.{}",
        std::process::id(),
        random_suffix()?
    );
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|_| "rundir")?;
    *guard = Some(PathBuf::from(&dir));
    let meta = fs::symlink_metadata(&dir).map_err(|_| "rundir")?;
    if !meta.is_dir() || meta.uid() != uid {
        return Err("rundir");
    }
    Ok(tmpdir.to_string())
}

// Defers unless rundir_reap would return without a change: its marker line for
// this TMPDIR is under an hour old. A missing marker would be created.
fn rundir_reap_idle(state_dir: &str, key: &str, start: u64) -> Step<()> {
    let marker = format!("{state_dir}/rundir-reap");
    let meta = match fs::symlink_metadata(&marker) {
        Ok(meta) => meta,
        Err(_) => return Err("reap-marker-missing"),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        // rundir_reap leaves such a marker alone.
        return Ok(());
    }
    let text = fs::read(&marker).map_err(|_| "reap-marker")?;
    if text.contains(&0) {
        return Err("reap-marker");
    }
    let mut last = None;
    // read(1) in a loop drops a final line with no newline.
    let complete = match text.iter().rposition(|b| *b == b'\n') {
        Some(end) => &text[..end],
        None => &text[..0],
    };
    if !text.is_empty() && text.contains(&b'\n') {
        for line in complete.split(|b| *b == b'\n') {
            let (time, rest) = match line.iter().position(|b| *b == b' ') {
                Some(i) => (&line[..i], &line[i + 1..]),
                None => (line, line),
            };
            if time.is_empty()
                || time[0] == b'0'
                || time.len() > 12
                || !time.iter().all(u8::is_ascii_digit)
            {
                continue;
            }
            if rest == key.as_bytes() {
                last = std::str::from_utf8(time)
                    .ok()
                    .and_then(|t| t.parse::<u64>().ok());
            }
        }
    }
    match last {
        Some(t) if t <= start && start - t < RUNDIR_REAP_INTERVAL_SECONDS => Ok(()),
        _ => Err("reap-due"),
    }
}

// Shell case matching for '*', '?' and literal bytes.
fn glob(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, si));
            pi += 1;
        } else if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if let Some((sp, ss)) = star {
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

// A candidate or any directory above it matching a rule as "rule" or "*/rule".
fn path_matches(candidate: &[u8], patterns: &[Vec<u8>]) -> bool {
    let mut checks = vec![candidate];
    for (i, b) in candidate.iter().enumerate() {
        if *b == b'/' && i > 0 {
            checks.push(&candidate[..i]);
        }
    }
    patterns.iter().any(|p| {
        let mut nested = b"*/".to_vec();
        nested.extend_from_slice(p);
        checks.iter().any(|c| glob(p, c) || glob(&nested, c))
    })
}

fn normalize(value: &str, home: &str) -> String {
    let mut c = value.strip_prefix("file://").unwrap_or(value).to_string();
    let home = if home.is_empty() { "/" } else { home };
    if c == "~" {
        c = home.to_string();
    } else if let Some(rest) = c.strip_prefix("~/") {
        c = format!("{home}/{rest}");
    }
    while let Some(rest) = c.strip_prefix("./") {
        c = rest.to_string();
    }
    c
}

// matches_deny_path, over-approximated: the normalized path, its canonical
// form, and for a missing file the canonical parent joined with the name (GNU
// realpath resolves that far; BSD realpath keeps the input).
fn deny_read_clear(value: &str, home: &str, patterns: &[Vec<u8>]) -> Step<()> {
    let normalized = normalize(value, home);
    let mut candidates = vec![normalized.clone()];
    if !normalized.is_empty() {
        let path = Path::new(&normalized);
        match fs::symlink_metadata(path) {
            Ok(_) => {
                let real = fs::canonicalize(path).map_err(|_| "read-resolve")?;
                candidates.push(real.to_str().ok_or("read-resolve")?.to_string());
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                    let parent = if parent.as_os_str().is_empty() {
                        Path::new(".")
                    } else {
                        parent
                    };
                    if let Ok(real) = fs::canonicalize(parent) {
                        let joined = real.join(name);
                        candidates.push(joined.to_str().ok_or("read-resolve")?.to_string());
                    }
                }
            }
            Err(_) => return Err("read-resolve"),
        }
    }
    for c in &candidates {
        if !printable_ascii(c.as_bytes()) {
            return Err("read-bytes");
        }
        if path_matches(c.as_bytes(), patterns) {
            return Err("read-deny");
        }
    }
    Ok(())
}

// One field per audit_record argument of the CLI.
#[allow(clippy::too_many_arguments)]
fn audit_record(
    hook: Hook,
    run_id: &str,
    time: u64,
    phase: &str,
    outcome: &str,
    exit: &str,
    duration: u64,
    reason: Option<&str>,
) -> String {
    let Hook { host, command } = hook;
    let reason = reason.map_or("null".to_string(), |word| format!("\"{word}\""));
    format!(
        "{{\"schema\":1,\"run_id\":\"{run_id}\",\"time\":{time},\"version\":\"{CLI_VERSION}\",\"command\":\"{command}\",\"host\":\"{host}\",\"phase\":\"{phase}\",\"outcome\":\"{outcome}\",\"exit_code\":{exit},\"duration_seconds\":{duration},\"reason\":{reason}}}\n"
    )
}

// The one state change of an answered call: the audit event audit_begin and
// audit_finish would leave for this verdict. A failure removes the file and
// defers.
fn commit(state_dir: &str, uid: u32, start: u64, hook: Hook, verdict: &Verdict) -> Step<()> {
    let mut committed = COMMIT.lock().map_err(|_| "commit")?;
    let run_id = format!("{start}-{}", random_suffix()?);
    let path = format!("{state_dir}/event-{run_id}");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|_| "audit-create")?;
    let written = (|| -> Step<()> {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "audit-mode")?;
        let meta = fs::symlink_metadata(&path).map_err(|_| "audit-mode")?;
        if !meta.is_file() || !bsd_mode_owner_ok(&meta, uid, 0o600) {
            return Err("audit-mode");
        }
        let end = now()?.max(start);
        let (outcome, exit, reason) = verdict.audit();
        let mut text = audit_record(hook, &run_id, start, "started", "pending", "null", 0, None);
        text.push_str(&audit_record(
            hook,
            &run_id,
            end,
            "finished",
            outcome,
            &exit.to_string(),
            end - start,
            reason,
        ));
        // One write and no fsync, as the CLI appends its records: nothing
        // here waits on the disk once the file exists.
        file.write_all(text.as_bytes()).map_err(|_| "audit-write")
    })();
    if let Err(reason) = written {
        let _ = fs::remove_file(&path);
        return Err(reason);
    }
    *committed = true;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // A new private directory only this test created: a shared temporary
    // directory may already hold an entry under a predictable name.
    pub(crate) fn fresh_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("agent-guard-{tag}-{}-{nanos}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    // The CLI beside its own program, which scripts/build-hook-core.sh puts
    // there: some tests compare this core with it.
    pub(crate) fn built_cli() -> PathBuf {
        let plugin = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/agent-guard");
        assert!(
            fs::read_dir(plugin.join("libexec")).is_ok_and(|mut files| files.next().is_some()),
            "run scripts/build-hook-core.sh first"
        );
        fs::canonicalize(plugin.join("bin/agent-guard")).unwrap()
    }

    // A made-up secret of a kind that tests/helpers/sample-secret.sh knows. The
    // seed is printed, so a failed test shows it, and AGENT_GUARD_TEST_SEED
    // makes the same values again.
    pub(crate) fn sample_secret(kind: &str) -> String {
        let seed = std::env::var("AGENT_GUARD_TEST_SEED").unwrap_or_else(|_| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            now.subsec_nanos().to_string()
        });
        println!("{kind} made with seed {seed}");
        let output = std::process::Command::new("sh")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/helpers/sample-secret.sh"
            ))
            .args([kind, &seed])
            .output()
            .unwrap();
        assert!(output.status.success());
        let value = String::from_utf8(output.stdout).unwrap();
        value.trim_end().to_owned()
    }

    #[test]
    fn glob_matches_shell_case() {
        assert!(glob(b"*.env", b".env"));
        assert!(glob(b"*.env", b"a/b.env"));
        assert!(glob(b"id_?sa", b"id_rsa"));
        assert!(!glob(b"id_?sa", b"id_rrsa"));
        assert!(glob(b"*", b""));
        assert!(!glob(b".env", b"x.env"));
        assert!(glob(b"*/.env", b"/a/.env"));
    }

    #[test]
    fn ancestors_are_checked() {
        let p = vec![b".ssh".to_vec()];
        assert!(path_matches(b"/home/u/.ssh/config", &p));
        assert!(path_matches(b".ssh/x", &p));
        assert!(!path_matches(b"/home/u/ssh/config", &p));
    }

    #[test]
    fn bundled_rules_have_no_shell_specific_syntax() {
        for line in DENY_READ_PATHS.split(|b| *b == b'\n') {
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            assert!(!line.iter().any(|b| matches!(b, b'[' | b'\\')));
            assert!(printable_ascii(line));
        }
    }

    #[test]
    fn event_names() {
        assert_eq!(event_time("event-1796090452-AbC123"), Some(1796090452));
        assert_eq!(event_time("event-1796090452-AbC12"), None);
        assert_eq!(event_time("event-1-AbC123-x"), None);
        assert_eq!(event_time("hook-timing.log"), None);
    }

    #[test]
    fn prune_keeps_what_the_clis_audit_prune_keeps() {
        let part = |from: &str, to: &str| {
            let text = std::str::from_utf8(CLI_BIN).unwrap();
            let rest = &text[text.find(from).unwrap()..];
            rest[..rest.find(to).unwrap() + to.len()].to_string()
        };
        let cli = format!(
            "{}{}AG_AUDIT_START=$1\naudit_prune \"$2\"\n",
            part("\naudit_run_id_valid() {\n", "\n}\n"),
            part("\naudit_prune() (\n", "\n)\n")
        );
        let start = 1_796_000_000;
        let cutoff = start - AUDIT_RETENTION_SECONDS;
        let full = |time: u64, count: usize| -> Vec<String> {
            (0..count).map(|i| format!("event-{time}-{i:06}")).collect()
        };
        let one = |time: u64| vec![format!("event-{time}-AbC123")];
        for (names, gone) in [
            // A full directory with the oldest event the retention keeps.
            ([full(start, AUDIT_KEEP - 1), one(cutoff)].concat(), 0),
            ([full(start, AUDIT_KEEP), one(start - 1)].concat(), 101),
            // One past the retention takes the rest of its hour along.
            (
                [
                    one(cutoff - 1),
                    one(cutoff),
                    one(cutoff + AUDIT_EARLY_SECONDS - 1),
                    one(cutoff + AUDIT_EARLY_SECONDS),
                    one(start),
                ]
                .concat(),
                3,
            ),
            // Times of another length are sorted as text by both.
            ([full(start, AUDIT_KEEP), one(9_999_999_999)].concat(), 101),
        ] {
            let made = |tag: &str| {
                let dir = fresh_dir(tag);
                for name in &names {
                    fs::write(dir.join(name), b"").unwrap();
                }
                // Names audit_prune does not select, and live-probe markers.
                for other in ["event-1-AbC12", "hook-timing.log"] {
                    fs::write(dir.join(other), b"").unwrap();
                }
                let probe = |time: u64| dir.join(format!("live-probe-{time}-AbC123"));
                fs::create_dir(probe(cutoff - 1)).unwrap();
                fs::create_dir(probe(cutoff)).unwrap();
                fs::write(probe(cutoff).join("full"), b"").unwrap();
                dir
            };
            let left = |dir: &Path| -> BTreeSet<String> {
                let names = fs::read_dir(dir).unwrap();
                names
                    .map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect()
            };
            let (ours, theirs) = (made("prune-core"), made("prune-cli"));
            audit_prune(ours.to_str().unwrap(), start);
            let status = std::process::Command::new("sh")
                .args(["-c", &cli, "sh", &start.to_string()])
                .arg(&theirs)
                .status()
                .unwrap();
            assert!(status.success());
            assert_eq!(left(&ours), left(&theirs));
            let events = left(&ours)
                .iter()
                .filter(|n| event_time(n).is_some())
                .count();
            assert_eq!(names.len() - events, gone);
            for dir in [ours, theirs] {
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[test]
    fn calls_that_prune_at_once_keep_every_new_event() {
        let dir = fresh_dir("prune-race");
        let path = dir.to_str().unwrap();
        let start = 1_796_000_000;
        for i in 0..AUDIT_KEEP + 200 {
            fs::write(dir.join(format!("event-{start}-{i:06}")), b"").unwrap();
        }
        std::thread::scope(|scope| {
            for call in 0..8 {
                scope.spawn(move || {
                    for turn in 0..20 {
                        audit_prune(path, start);
                        let name = format!("{path}/event-{}-c{call}t{turn:03}", start + 1);
                        fs::write(name, b"").unwrap();
                    }
                });
            }
        });
        let names = fs::read_dir(&dir).unwrap();
        let names = names.map(|e| e.unwrap().file_name().into_string().unwrap());
        let (new, old): (Vec<_>, Vec<_>) = names.partition(|n| event_time(n) == Some(start + 1));
        assert_eq!(new.len(), 160);
        assert!(old.len() <= AUDIT_KEEP_AFTER_PRUNE, "{}", old.len());
        // The newest of the old ones are the ones that stay.
        assert!(old.iter().all(|n| n[..] > *format!("event-{start}-000299")));
        fs::remove_dir_all(&dir).unwrap();
    }

    // Writes an executable script once and starts it until it starts: on Linux a
    // child forked by another test thread holds the write descriptor until it
    // execs, and exec of the script fails with ETXTBSY meanwhile.
    pub(crate) fn script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        for _ in 0..400 {
            match std::process::Command::new(path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Err(error) if error.kind() == ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Ok(mut child) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                Err(_) => return,
            }
        }
        panic!("{} stayed busy", path.display());
    }

    // The CLI's function this core follows, as reviewed: a change to it, its
    // directories or where packs apply is a change to review here.
    const POLICY_PACKS_PRESENT_REVIEWED: &str = r##"policy_packs_present() {
  for ag_pp_dir in "$AG_POLICY_ORG_DIR_DARWIN" "$AG_POLICY_ORG_DIR" \
      ${HOME:+"$HOME/.config/agent-guard/policies"}; do
    if [ -e "$ag_pp_dir" ] || [ -L "$ag_pp_dir" ]; then
      { [ -d "$ag_pp_dir" ] && [ -r "$ag_pp_dir" ] && [ -x "$ag_pp_dir" ]; } || return 0
      for ag_pp_file in "$ag_pp_dir"/*.json; do
        if [ -e "$ag_pp_file" ] || [ -L "$ag_pp_file" ]; then return 0; fi
      done
    else
      # The nearest directory above that exists must be searchable, or it
      # hides whether the policy directory is there.
      ag_pp_up=${ag_pp_dir%/*}
      while [ -n "$ag_pp_up" ]; do
        if [ -d "$ag_pp_up" ]; then
          [ -x "$ag_pp_up" ] || return 0
          break
        fi
        # A relative path ends at its first name, which %/* would keep.
        case $ag_pp_up in */*) ag_pp_up=${ag_pp_up%/*} ;; *) break ;; esac
      done
    fi
  done
  return 1
}
"##;

    #[test]
    fn the_policy_pack_check_is_the_clis() {
        let texts: Vec<String> = std::iter::once(CLI_BIN)
            .chain(CLI_LIB.iter().map(|(_, bytes)| *bytes))
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .collect();
        let lines = || texts.iter().flat_map(|text| text.lines());
        let assigned = |name: &str| -> Vec<String> {
            let prefix = format!("{name}=");
            lines()
                .filter_map(|line| line.strip_prefix(&prefix))
                .map(|value| value.trim_matches('\'').to_owned())
                .collect()
        };
        assert_eq!(assigned("AG_POLICY_ORG_DIR_DARWIN"), [POLICY_ORG_DIRS[0]]);
        assert_eq!(assigned("AG_POLICY_ORG_DIR"), [POLICY_ORG_DIRS[1]]);
        let bodies: Vec<&str> = texts
            .iter()
            .filter_map(|text| {
                let start = text.find("\npolicy_packs_present() {\n")? + 1;
                let end = text[start..].find("\n}\n")? + start + 3;
                Some(&text[start..end])
            })
            .collect();
        assert_eq!(bodies, [POLICY_PACKS_PRESENT_REVIEWED]);
        assert!(POLICY_PACKS_PRESENT_REVIEWED
            .contains(&format!("{}{{HOME:+\"$HOME/{POLICY_PERSONAL_DIR}\"}}", '$')));
        // Packs decide PreToolUse through one call and PostToolUse through
        // another, which policy_packs_pass runs with that event. The third
        // only reads the personal exceptions for a file PostToolUse scans and
        // doctor, which the core never answers.
        let calls: Vec<&str> = lines()
            .filter(|line| line.contains("policy_pack_check \""))
            .map(str::trim)
            .collect();
        assert_eq!(
            calls,
            [
                "policy_pack_check \"$input\" PreToolUse",
                "POLICY_PACK_EXCEPTIONS=$(HOOK_EVENT=; { policy_pack_check \"$1\" \"$2\" && printf '%s' \"$POLICY_PACK_EXCEPTIONS\"; } 2>/dev/null )",
                "[ -z \"$input\" ] || policy_pack_check \"$input\" PostToolUse",
            ]
        );
    }

    #[test]
    fn a_policy_pack_or_a_doubt_about_one_defers() {
        let base = fresh_dir("policy");
        let dir = base.join("policies");
        let check = |dir: &Path| no_policy_pack_in(&[dir.display().to_string()]);
        // None there, under a directory that can be searched: judged as before.
        assert_eq!(check(&dir), Ok(()));
        assert_eq!(check(&base.join("a/b/policies")), Ok(()));
        fs::create_dir(&dir).unwrap();
        assert_eq!(check(&dir), Ok(()));
        fs::write(dir.join("README.md"), "").unwrap();
        assert_eq!(check(&dir), Ok(()));
        // A pack, also one the CLI's glob skips, and a link that leads nowhere.
        for name in ["x.json", ".x.json"] {
            fs::write(dir.join(name), "").unwrap();
            assert_eq!(check(&dir), Err("policy-pack"));
            fs::remove_file(dir.join(name)).unwrap();
        }
        std::os::unix::fs::symlink("missing.json", dir.join("x.json")).unwrap();
        assert_eq!(check(&dir), Err("policy-pack"));
        fs::remove_file(dir.join("x.json")).unwrap();
        // A policy path that is not a directory.
        fs::write(base.join("file"), "").unwrap();
        assert_eq!(check(&base.join("file")), Err("policy-pack"));
        std::os::unix::fs::symlink(base.join("missing"), base.join("link")).unwrap();
        assert_eq!(check(&base.join("link")), Err("policy-pack"));
        // A directory that cannot be listed or entered, or a parent that
        // cannot be searched; root passes these checks, so only as a user.
        if unsafe { geteuid() } != 0 {
            for mode in [0o300, 0o600] {
                fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
                assert_eq!(check(&dir), Err("policy-pack"), "mode {mode:o}");
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let closed = base.join("closed");
            fs::create_dir(&closed).unwrap();
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(check(&closed.join("policies")), Err("policy-pack"));
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
        }
        // A HOME the CLI would read from its working directory.
        assert_eq!(policy_packs_absent("relative"), Err("policy-pack"));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_pack_program_is_the_one_sh_assigns() {
        let work = fresh_dir("pack-program");
        let text = String::from_utf8_lossy(CLI_BIN);
        let start = text.find("\nPOLICY_PACK_JQ='").unwrap() + 1;
        let end = start + text[start..].find("\n'\n").unwrap() + 3;
        let body = format!("{}printf '%s' \"$POLICY_PACK_JQ\"", &text[start..end]);
        let assigned = cli_functions(&work, &["policy_pack_label"], &body, &[], b"");
        assert_eq!(policy_pack_program(CLI_BIN), Ok(assigned.as_slice()));
        assert!(policy_pack_program(b"POLICY_PACK_JQ='x'\n").is_err());
        // The arguments policy_packs_pass gives it, as the CLI passes them.
        assert!(text.contains(
            "  policy_pack_jq \"$pc_out\" -nr --slurpfile evs \"$pc_tmp\" --argjson files \"[$pc_files]\" \\
    --arg event \"$pc_hook\" --arg host \"${AGENT_GUARD_HOOK_HOST:-claude}\" --arg os \"$pc_os\" --arg agent_known \"$pc_agent_known\" \\
    --arg run_id \"${AG_AUDIT_ID:-}\" --arg time \"${AG_AUDIT_START:-0}\" \\
    \"$POLICY_PACK_JQ\" \"$@\"
"
        ));
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn only_packs_that_apply_no_rule_and_can_be_used_pass() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let jq = path_lookup(std::env::var("PATH").unwrap().as_bytes(), "jq").unwrap();
        let dir = fresh_dir("pack-verdict");
        let write = br#"{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"/w/notes.txt","content":"plain"}}"#;
        let read = br#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/w/notes.txt"}}"#;
        let verdict = |layer: &'static str, pack: &str, input: &[u8], scan: bool| {
            let path = dir.join("p.json");
            fs::write(&path, pack).unwrap();
            let event = if input.starts_with(br#"{"hook_event_name":"PostToolUse""#) {
                "PostToolUse"
            } else {
                "PreToolUse"
            };
            policy_packs_pass(
                &jq,
                "claude",
                event,
                input,
                &[(layer, path.display().to_string())],
                1,
                scan,
            )
        };
        let rule = |effect: &str, mode: &str| {
            format!(
                r#"{{"id":"p","version":1{mode},"rules":[{{"id":"r","events":["PreToolUse"],"when":{{"tool_name":"^Write$"}},"effect":"{effect}"}}]}}"#
            )
        };
        for effect in ["deny", "ask", "warn", "audit"] {
            for mode in ["", r#","mode":"count""#] {
                let pack = rule(effect, mode);
                assert_eq!(
                    verdict("personal", &pack, write, true),
                    Err("policy-pack-applied")
                );
                assert_eq!(
                    verdict("organization", &pack, write, true),
                    Err("policy-pack-applied")
                );
                assert_eq!(verdict("personal", &pack, read, false), Ok(()));
            }
        }
        assert_eq!(
            policy_packs_pass(&jq, "claude", "PreToolUse", write, &[], 1, true),
            Ok(())
        );
        // After a tool, a mask rule that applies is the CLI's to run, in
        // either mode; one for another tool, or a PreToolUse rule, is not.
        let bash_out = br#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":"CUST-123456"}}"#;
        let mask = |tool: &str, mode: &str| {
            format!(
                r#"{{"id":"p","version":1{mode},"rules":[{{"id":"m","events":["PostToolUse"],"when":{{"tool_name":"{tool}"}},"effect":"mask","match":"CUST-[0-9]{{6}}"}}]}}"#
            )
        };
        for mode in ["", r#","mode":"count""#] {
            assert_eq!(
                verdict("personal", &mask("^Bash$", mode), bash_out, true),
                Err("policy-pack-applied")
            );
            assert_eq!(
                verdict("organization", &mask("^Bash$", mode), bash_out, true),
                Err("policy-pack-applied")
            );
            assert_eq!(
                verdict("personal", &mask("^Read$", mode), bash_out, true),
                Ok(())
            );
        }
        assert_eq!(
            verdict("personal", &rule("deny", ""), bash_out, true),
            Ok(())
        );
        // A mask rule the CLI refuses stops a PreToolUse call and the output.
        let bad_mask = mask("^Bash$", "").replace("CUST-[0-9]{6}", "(");
        assert_eq!(
            verdict("personal", &bad_mask, bash_out, true),
            Err("policy-pack-refused")
        );
        assert_eq!(
            verdict("personal", &bad_mask, read, false),
            Err("policy-pack-refused")
        );
        let allow = |check: &str, scope: &str| {
            format!(
                r#"{{"id":"p","version":1,"rules":[{{"id":"a","events":["PreToolUse"],"effect":"allow","check":"{check}","scope":{{{scope}}}}}]}}"#
            )
        };
        let secret = |rule: &str| {
            allow(
                "secret",
                &format!(
                    r#""repository":{{"remote":"github.com/o/r"}},"path":"src/*.txt","finding":{{"rule":"{rule}","value":"v"}}"#
                ),
            )
        };
        let reads = allow(
            "read",
            r#""repository":{"root":"/w/repo"},"path":".env","deny_rule":".env""#,
        );
        // A secret exception changes how a Write or Edit is scanned.
        for rule in ["generic-api-key", "agent-guard-reference-id-concatenation"] {
            assert_eq!(
                verdict("personal", &secret(rule), write, true),
                Err("policy-pack-exception")
            );
            assert_eq!(verdict("personal", &secret(rule), read, false), Ok(()));
        }
        assert_eq!(verdict("personal", &reads, read, false), Ok(()));
        assert_eq!(verdict("personal", &reads, write, true), Ok(()));
        // Packs the CLI refuses: a provider rule allowed, an allow rule in an
        // organization pack, no JSON object, and JSON it cannot parse.
        assert_eq!(
            verdict("personal", &secret("github-pat"), read, false),
            Err("policy-pack-refused")
        );
        assert_eq!(
            verdict("organization", &reads, read, false),
            Err("policy-pack-refused")
        );
        assert_eq!(
            verdict("personal", "", read, false),
            Err("policy-pack-refused")
        );
        assert_eq!(verdict("personal", "{", read, false), Err("policy-pack-jq"));
        fs::remove_dir_all(&dir).unwrap();
    }

    // The test's own policy directories exist only where an organization
    // pack is installed; the CLI would read it as well.
    #[cfg(target_os = "macos")]
    fn org_packs_absent() -> bool {
        POLICY_ORG_DIRS
            .iter()
            .all(|dir| fs::symlink_metadata(dir).is_err())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_personal_pack_is_taken_where_mask_allow_source_takes_it() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        if !org_packs_absent() {
            return;
        }
        let base = fs::canonicalize(fresh_dir("pack-personal")).unwrap();
        let home = base.join("home");
        let policies = home.join(POLICY_PERSONAL_DIR);
        let repo = base.join("repo");
        fs::create_dir_all(&policies).unwrap();
        fs::create_dir_all(repo.join("sub")).unwrap();
        git_setup(&repo, &["init", "-q"]);
        let pack = policies.join("x.json");
        fs::write(&pack, "{}").unwrap();
        let env = Env {
            home: home.display().to_string(),
            path: std::env::var("PATH").unwrap().into_bytes(),
            state_dir: String::new(),
            tmpdir: String::new(),
        };
        let shell = |work: &Path| {
            cli_functions(
                &base,
                &["resolve_path", "mask_allow_source"],
                "if out=$(mask_allow_source \"$1\" \"$2\" 'personal pack x.json' tree-only); then printf '%s' \"$out\"; else printf no; fi",
                &[pack.as_os_str(), work.as_os_str()],
                b"",
            )
        };
        let core = |work: &Path| {
            let input = format!(r#"{{"tool_input":{{}},"cwd":"{}"}}"#, work.display());
            policy_pack_files(&env, input.as_bytes())
                .map(|files| files.into_iter().map(|(_, path)| path).collect::<Vec<_>>())
        };
        let agree = |work: &Path, what: &str| {
            let shell = String::from_utf8(shell(work)).unwrap();
            match core(work) {
                Ok(files) => assert_eq!(files, [shell], "{what}"),
                Err(reason) => {
                    assert_eq!((shell.as_str(), reason), ("no", "policy-pack"), "{what}")
                }
            }
        };
        for (file, dir, what) in [
            (0o600, 0o700, "private"),
            (0o644, 0o755, "readable by others"),
            (0o620, 0o700, "a file the group can write"),
            (0o600, 0o770, "a directory the group can write"),
        ] {
            fs::set_permissions(&pack, fs::Permissions::from_mode(file)).unwrap();
            fs::set_permissions(&policies, fs::Permissions::from_mode(dir)).unwrap();
            agree(&base, what);
            agree(&repo.join("sub"), what);
        }
        assert_eq!(core(&base), Err("policy-pack"));
        fs::set_permissions(&policies, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&pack, fs::Permissions::from_mode(0o620)).unwrap();
        assert_eq!(core(&base), Err("policy-pack"));
        fs::set_permissions(&pack, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(core(&base), Ok(vec![pack.display().to_string()]));
        // A link to a pack elsewhere is read where it leads.
        let elsewhere = base.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::rename(&pack, elsewhere.join("y.json")).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("y.json"), &pack).unwrap();
        agree(&base, "a link");
        assert_eq!(
            core(&base),
            Ok(vec![elsewhere.join("y.json").display().to_string()])
        );
        // Inside a work tree, or in the working directory's.
        fs::remove_file(&pack).unwrap();
        let inside = repo.join("y.json");
        fs::rename(elsewhere.join("y.json"), &inside).unwrap();
        std::os::unix::fs::symlink(&inside, &pack).unwrap();
        agree(&base, "a pack in a work tree");
        agree(&repo.join("sub"), "a pack in the workdir's work tree");
        assert_eq!(core(&base), Err("policy-pack"));
        fs::remove_file(&pack).unwrap();
        // A glob skips a dot name, and a name past .json.
        fs::write(policies.join(".x.json"), "").unwrap();
        fs::write(policies.join("x.json.bak"), "").unwrap();
        assert_eq!(core(&base), Ok(vec![]));
        // A workdir the CLI cannot enter.
        assert_eq!(
            {
                fs::write(policies.join("x.json"), "{}").unwrap();
                fs::set_permissions(policies.join("x.json"), fs::Permissions::from_mode(0o600))
                    .unwrap();
                core(&base.join("missing"))
            },
            Err("policy-pack-workdir")
        );
        fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_organization_pack_is_taken_where_policy_org_source_takes_it() {
        let work = fresh_dir("pack-org");
        let mine = work.join("x.json");
        fs::write(&mine, "{}").unwrap();
        let shell = |file: &Path| {
            cli_functions(
                &work,
                &["policy_pack_label", "mask_allow_acl", "file_stat", "policy_org_source"],
                "AG_POLICY_ORG_OWNER=0\nif out=$(policy_org_source \"$1\"); then printf '%s' \"$out\"; else printf no; fi",
                &[file.as_os_str()],
                b"",
            )
        };
        // Root's files through a relative link (/etc), on the sealed system
        // volume, and the user's own.
        for file in [
            Path::new("/etc/hosts"),
            Path::new("/private/etc/hosts"),
            Path::new("/usr/bin/true"),
            mine.as_path(),
        ] {
            let shell = String::from_utf8(shell(file)).unwrap();
            let core = org_pack_source(file.to_str().unwrap()).unwrap_or_else(|_| "no".into());
            assert_eq!(core, shell, "{}", file.display());
        }
        assert_eq!(
            org_pack_source("/etc/hosts").as_deref(),
            Ok("/private/etc/hosts")
        );
        assert_eq!(org_pack_source(mine.to_str().unwrap()), Err("policy-pack"));
        fs::remove_dir_all(&work).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_access_control_list_is_read_as_ls_shows_it() {
        let work = fresh_dir("pack-acl");
        let file = work.join("x");
        fs::write(&file, "").unwrap();
        assert_eq!(acl_lets_in(&file), Ok(false));
        let chmod = |entry: &str| {
            let status = std::process::Command::new("/bin/chmod")
                .args(["+a", entry])
                .arg(&file)
                .status()
                .unwrap();
            assert!(status.success());
        };
        chmod("everyone deny delete");
        assert_eq!(acl_lets_in(&file), Ok(false));
        chmod("everyone allow write");
        assert_eq!(acl_lets_in(&file), Ok(true));
        assert_eq!(acl_lets_in(&work.join("missing")), Err("policy-pack"));
        let status = std::process::Command::new("/bin/chmod")
            .arg("-N")
            .arg(&file)
            .status()
            .unwrap();
        assert!(status.success());
        fs::remove_dir_all(&work).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_personal_settings_file_the_cli_would_refuse_or_a_doubt_about_one_defers() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let home = fs::canonicalize(fresh_dir("settings-home")).unwrap();
        let pass = |home: &str, command| {
            let env = Env {
                home: home.into(),
                path: std::env::var("PATH").unwrap().into_bytes(),
                state_dir: String::new(),
                tmpdir: String::new(),
            };
            personal_settings_pass(&env, command)
        };
        let path = home.display().to_string();
        let before_tool = || pass(&path, "hook-pre-tool");
        let deferred = Err("personal-settings");
        assert_eq!(pass("", "hook-pre-tool"), Ok(()));
        assert_eq!(pass("relative", "hook-pre-tool"), deferred);
        let dir = home.join(".config/agent-guard");
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(before_tool(), Ok(()));
        let file = dir.join("settings");
        let mode = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap()
        };
        mode(&dir, 0o700);

        fs::write(&file, "AGENT_GUARD_MASK_MEASURE=on\n").unwrap();
        mode(&file, 0o600);
        assert_eq!(before_tool(), Ok(()));
        for command in ["hook-post-tool", "hook-user-prompt"] {
            assert_eq!(pass(&path, command), deferred, "{command}");
        }
        for (what, bits) in [(&file, 0o620), (&dir, 0o770), (&file, 0o000), (&dir, 0o600)] {
            let good = fs::metadata(what).unwrap().mode();
            mode(what, bits);
            assert_eq!(before_tool(), deferred, "{} {bits:o}", what.display());
            mode(what, good);
        }
        fs::create_dir(home.join(".git")).unwrap();
        assert_eq!(before_tool(), deferred, "in a repository");
        fs::remove_dir(home.join(".git")).unwrap();
        assert_eq!(before_tool(), Ok(()));
        for before in ["/System/Volumes/Data", "/.nofollow"] {
            let home = format!("{before}{path}");
            assert_eq!(pass(&home, "hook-pre-tool"), deferred, "{home}");
        }

        let long = format!("AGENT_GUARD_MASK_MEASURE=on\n#{}", "x".repeat(65_536));
        fs::write(&file, long).unwrap();
        assert_eq!(before_tool(), deferred, "a long file");
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("missing", &file).unwrap();
        assert_eq!(before_tool(), deferred, "a link that leads nowhere");

        fs::remove_dir_all(&home).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_path_is_taken_where_every_way_to_resolve_it_agrees() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let given = fresh_dir("Paths");
        let base = fs::canonicalize(&given).unwrap();
        let write = |path: &Path, text: &str, mode| {
            fs::write(path, text).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        let take = |file: &Path, top: Option<&Path>, path: &str| {
            let env = Env {
                home: String::new(),
                path: path.into(),
                state_dir: String::new(),
                tmpdir: String::new(),
            };
            mask_allow_source(&env, file, top, None)
        };
        const PATH: &str = "/usr/bin:/bin";
        fs::DirBuilder::new()
            .mode(0o700)
            .create(base.join("caf\u{e9}"))
            .unwrap();
        let file = base.join("caf\u{e9}/file");
        write(&file, "", 0o600);
        let lower = given.display().to_string().replace("Paths", "paths");
        for name in [
            file.clone(),
            given.join("caf\u{e9}/file"),
            given.join("cafe\u{301}/file"),
            Path::new(&lower).join("caf\u{e9}/file"),
        ] {
            let taken = take(&name, Some(Path::new("/private/tmp")), PATH);
            assert!(taken.is_ok_and(|real| real == file), "{name:?}");
        }
        for before in ["/System/Volumes/Data", "/.nofollow"] {
            let other = |path: &Path| PathBuf::from(format!("{before}{}", path.display()));
            for taken in [
                take(&other(&file), None, PATH),
                take(&file, Some(&other(&base)), PATH),
            ] {
                assert!(matches!(taken, Err(SourceError::Unknown)), "{before}");
            }
        }
        let link = base.join("link");
        write(&base.join("file\n"), "", 0o600);
        std::os::unix::fs::symlink("file\n", &link).unwrap();
        let taken = take(&link, None, PATH);
        assert!(matches!(taken, Err(SourceError::Unknown)));

        // The first realpath on PATH is the one the CLI asks.
        let path = format!("{}:{PATH}", base.display());
        for (answer, same) in [(&file, true), (&link, false)] {
            let script = format!("#!/bin/sh\necho '{}'\n", answer.display());
            write(&base.join("realpath"), &script, 0o700);
            match take(&file, None, &path) {
                Ok(real) => assert!(same && real == file),
                Err(error) => assert!(!same && matches!(error, SourceError::Unknown)),
            }
        }
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn only_a_file_that_sets_the_masking_record_alone_is_read() {
        for text in [
            "AGENT_GUARD_MASK_MEASURE=on",
            "AGENT_GUARD_MASK_MEASURE=off\n",
            "# 기록\n\n#\tAGENT_GUARD_BIN=/x\nAGENT_GUARD_MASK_MEASURE=on\n\n",
        ] {
            assert!(sets_only_mask_measure(text.as_bytes()), "{text:?}");
        }
        for text in [
            "",
            "# AGENT_GUARD_MASK_MEASURE=on\n",
            "AGENT_GUARD_MASK_MEASURE=\n",
            "AGENT_GUARD_MASK_MEASURE=ON\n",
            "AGENT_GUARD_MASK_MEASURE=on \n",
            "AGENT_GUARD_MASK_MEASURE=on\r\n",
            " AGENT_GUARD_MASK_MEASURE=on\n",
            "export AGENT_GUARD_MASK_MEASURE=on\n",
            "AGENT_GUARD_MASK_MEASURE=on\n \n",
            "AGENT_GUARD_MASK_MEASURE=on\nAGENT_GUARD_MASK_MEASURE=on\n",
            "AGENT_GUARD_MASK_MEASURE=on\nAGENT_GUARD_WRITE_SECRET_MODE=block\n",
            "AGENT_GUARD_INFRA_FAILURE_MODE=closed\nAGENT_GUARD_MASK_MEASURE=on\n",
            "#\0\nAGENT_GUARD_MASK_MEASURE=on\n",
        ] {
            assert!(!sets_only_mask_measure(text.as_bytes()), "{text:?}");
        }
        assert!(!sets_only_mask_measure(
            b"#\xff\nAGENT_GUARD_MASK_MEASURE=on\n"
        ));
    }

    #[test]
    fn a_jq_that_cannot_run_defers() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("hook-test");
        let broken = dir.join("jq");
        script(&broken, "#!/bin/sh\nexit 126\n");
        assert_eq!(jq_accepts(&broken, b"{}"), Err("jq"));
        let working = dir.join("ok");
        script(&working, "#!/bin/sh\ncat >/dev/null\n");
        assert_eq!(jq_accepts(&working, b"{}"), Ok(()));
        // Never reads an input larger than a pipe buffer.
        let unread = dir.join("unread");
        script(&unread, "#!/bin/sh\nexit 0\n");
        assert_eq!(jq_accepts(&unread, &vec![b' '; 300_000]), Err("jq"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn processor_time_past_the_limit_ends_the_process() {
        assert_eq!(overrun(u64::MAX / 1_000_000), None);
        assert_eq!(overrun(0), Some(EXIT_CPU_LIMIT));
    }

    // The test runs itself again as the process that uses up its time, since
    // stop ends the process.
    #[test]
    fn a_core_out_of_processor_time_ends_its_child_and_the_childs_child() {
        const AGAIN: &str = "AGENT_GUARD_TEST_CPU_LIMIT";
        let read = |path: &Path| fs::read_to_string(path).unwrap_or_default();
        if let Some(dir) = std::env::var_os(AGAIN).map(PathBuf::from) {
            let _one = RUNDIR_TEST.lock().unwrap();
            *RUNDIR.lock().unwrap() = Some(dir.join("run"));
            let pids = dir.join("pids");
            let mut child = std::process::Command::new("/bin/sh");
            child
                .args(["-c", "sleep 60 & echo $$ $! . >\"$0\"; wait"])
                .arg(&pids);
            std::thread::spawn(move || {
                while !read(&pids).ends_with(".\n") {
                    std::thread::sleep(Duration::from_millis(5));
                }
                watch(1);
                loop {
                    std::hint::spin_loop();
                }
            });
            let _ = run_child(&mut child, "start", |_| {});
            panic!("the child ended by itself");
        }
        let dir = std::env::temp_dir().join(format!("agent-guard-cpu-{}", std::process::id()));
        fs::create_dir_all(dir.join("run")).unwrap();
        fs::write(dir.join("run").join(RUN_FILES[0]), "text").unwrap();
        let again = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::a_core_out_of_processor_time_ends_its_child_and_the_childs_child",
            ])
            .env(AGAIN, &dir)
            .output()
            .unwrap();
        assert_eq!(again.status.code(), Some(EXIT_CPU_LIMIT), "{again:?}");
        assert!(!dir.join("run").exists());
        let pids = read(&dir.join("pids"));
        let pids: Vec<c_int> = pids.split(' ').filter_map(|pid| pid.parse().ok()).collect();
        assert_eq!(pids.len(), 2);
        // Killed, but gone only once the system has reaped them.
        let gone = |pid: &c_int| unsafe { kill(*pid, 0) } != 0;
        for _ in 0..500 {
            if pids.iter().all(gone) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(pids.iter().all(gone));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_trace_fifo_without_a_reader_does_not_block() {
        let dir = fresh_dir("trace");
        let fifo = dir.join("trace");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        std::env::set_var("AGENT_GUARD_NATIVE_TRACE", &fifo);
        let started = std::time::Instant::now();
        trace("allow");
        std::env::remove_var("AGENT_GUARD_NATIVE_TRACE");
        assert!(started.elapsed() < Duration::from_secs(1));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_the_embedded_cli_passes_the_root_check() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/agent-guard");
        let root = fresh_dir("root");
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("config")).unwrap();
        for policy in ["config/gitleaks.toml", "config/deny-bash-patterns.txt"] {
            fs::copy(repo.join(policy), root.join(policy)).unwrap();
        }
        fs::write(root.join("bin/agent-guard"), CLI_BIN).unwrap();
        assert_eq!(plugin_root(root.as_os_str()), Err("root-lib"));
        let lib = root.join("bin/lib");
        fs::create_dir(&lib).unwrap();
        for (name, bytes) in CLI_LIB {
            fs::write(lib.join(name), bytes).unwrap();
        }
        assert!(plugin_root(root.as_os_str()).is_ok());
        let (name, bytes) = CLI_LIB[0];
        // A changed, missing or linked lib file, or a linked bin/lib.
        let mut changed = b"# next release\n".to_vec();
        changed.extend_from_slice(bytes);
        fs::write(lib.join(name), changed).unwrap();
        assert_eq!(plugin_root(root.as_os_str()), Err("root-lib"));
        fs::remove_file(lib.join(name)).unwrap();
        assert_eq!(plugin_root(root.as_os_str()), Err("root-lib"));
        fs::write(root.join(name), bytes).unwrap();
        std::os::unix::fs::symlink(root.join(name), lib.join(name)).unwrap();
        assert_eq!(plugin_root(root.as_os_str()), Err("root-lib"));
        fs::remove_file(lib.join(name)).unwrap();
        fs::write(lib.join(name), bytes).unwrap();
        fs::rename(&lib, root.join("lib-real")).unwrap();
        std::os::unix::fs::symlink(root.join("lib-real"), &lib).unwrap();
        assert_eq!(plugin_root(root.as_os_str()), Err("root-lib"));
        fs::remove_file(&lib).unwrap();
        fs::rename(root.join("lib-real"), &lib).unwrap();
        assert!(plugin_root(root.as_os_str()).is_ok());
        // A FIFO in a lib file's place is refused without waiting for a writer.
        fs::remove_file(lib.join(name)).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(lib.join(name))
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(plugin_root(root.as_os_str()), Err("root-lib"));
        fs::remove_file(lib.join(name)).unwrap();
        fs::write(lib.join(name), bytes).unwrap();
        // bin/agent-guard linked to a file of another name: the CLI cannot tell
        // which file runs and refuses, so the core defers even with lib beside it.
        fs::rename(
            root.join("bin/agent-guard"),
            root.join("bin/agent-guard-real"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            root.join("bin/agent-guard-real"),
            root.join("bin/agent-guard"),
        )
        .unwrap();
        assert_eq!(plugin_root(root.as_os_str()), Err("root-bin"));
        fs::remove_file(root.join("bin/agent-guard")).unwrap();
        fs::rename(
            root.join("bin/agent-guard-real"),
            root.join("bin/agent-guard"),
        )
        .unwrap();
        assert!(plugin_root(root.as_os_str()).is_ok());
        // A later release whose pin was not updated: the core defers.
        let mut next = CLI_BIN.to_vec();
        next.extend_from_slice(b"# next release\n");
        fs::write(root.join("bin/agent-guard"), next).unwrap();
        assert_eq!(plugin_root(root.as_os_str()), Err("root-bin"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_lockfile_names_are_the_cli_table() {
        let (_, data) = CLI_LIB
            .iter()
            .find(|(name, _)| *name == "data-lockfiles.sh")
            .unwrap();
        let text = String::from_utf8_lossy(data);
        let table = text.split("LOCKFILE_TABLE='").nth(1).unwrap();
        let table = &table[..table.find('\'').unwrap()];
        let names: Vec<&str> = table
            .lines()
            .map(|row| row.split(' ').next().unwrap())
            .collect();
        assert_eq!(names, LOCKFILES);
    }

    #[test]
    fn scan_bytes_like_the_shell() {
        let bytes = |text: &str| scan_bytes(Some(text));
        assert_eq!(bytes("a\n\n\n"), Ok(Some(b"a\n".to_vec())));
        assert_eq!(bytes("a\r\n"), Ok(Some(b"a\r\n".to_vec())));
        assert_eq!(bytes("\n a \n"), Ok(Some(b"\n a \n".to_vec())));
        assert_eq!(bytes("\t\x1bx"), Ok(Some(b"\t\x1bx\n".to_vec())));
        assert_eq!(bytes(""), Ok(None));
        assert_eq!(bytes("\n\n"), Ok(None));
        assert_eq!(bytes("a\0b"), Err("text-bytes"));
        assert_eq!(scan_bytes(None), Ok(None));
    }

    #[test]
    fn alternatives_like_jq() {
        let value = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        let keys = ["file_path", "path"];
        let pick =
            |text: &str| jq_alternative(&value(text), &keys).map(|found| found.map(str::to_owned));
        assert_eq!(
            pick(r#"{"file_path":"a","path":"b"}"#),
            Ok(Some("a".into()))
        );
        assert_eq!(
            pick(r#"{"file_path":null,"path":"b"}"#),
            Ok(Some("b".into()))
        );
        assert_eq!(
            pick(r#"{"file_path":false,"path":"b"}"#),
            Ok(Some("b".into()))
        );
        assert_eq!(pick(r#"{"file_path":"","path":"b"}"#), Ok(Some("".into())));
        assert_eq!(pick(r#"{"file_path":1}"#), Err("tool-input"));
        assert_eq!(pick(r#"{"file_path":true}"#), Err("tool-input"));
        assert_eq!(pick(r#"{"file_path":["a"]}"#), Err("tool-input"));
        assert_eq!(pick(r#"{}"#), Ok(None));
    }

    #[test]
    fn calls_the_core_scans() {
        let call = |text: &str| parse_call(text.as_bytes());
        let scanned = |text: &str| match call(text) {
            Ok(Call::Scan(bytes)) => Ok(bytes),
            Ok(Call::Read(_)) => Err("read"),
            Ok(_) => Err("call"),
            Err(reason) => Err(reason),
        };
        assert_eq!(
            scanned(
                r#"{"tool_name":"Write","tool_input":{"file_path":"/r/a.md","content":"x\n"}}"#
            ),
            Ok(Some(b"x\n".to_vec()))
        );
        assert_eq!(
            scanned(
                r#"{"tool_name":"Edit","tool_input":{"file_path":"/r/a.md","new_string":"y"}}"#
            ),
            Ok(Some(b"y\n".to_vec()))
        );
        // Every lockfile name, also with the newlines a substitution removes;
        // an Edit is not filtered and is scanned as it is.
        for name in LOCKFILES {
            let write = format!(
                r#"{{"tool_name":"Write","tool_input":{{"file_path":"/r/{name}\n","content":"x"}}}}"#
            );
            assert_eq!(scanned(&write), Err("lockfile"));
            let edit = write
                .replace("Write", "Edit")
                .replace("content", "new_string");
            assert_eq!(scanned(&edit), Ok(Some(b"x\n".to_vec())));
        }
        assert_eq!(
            scanned(r#"{"tool_name":"Write","tool_input":{"path":"go.sum","content":"x"}}"#),
            Err("lockfile")
        );
        assert_eq!(
            scanned(
                r#"{"tool_name":"Write","tool_input":{"file_path":"/r/go.sum.txt","content":"x"}}"#
            ),
            Ok(Some(b"x\n".to_vec()))
        );
        // A JSON escape of NUL in the path.
        let nul = [
            r#"{"tool_name":"Write","tool_input":{"file_path":"/r/a"#,
            "\\",
            r#"u0000","content":"x"}}"#,
        ]
        .concat();
        assert_eq!(scanned(&nul), Err("path-bytes"));
        assert_eq!(
            scanned(r#"{"tool_name":"Write","tool_input":{"file_path":"/r/a","content":null}}"#),
            Ok(None)
        );
        assert_eq!(
            scanned(r#"{"tool_name":"Write","tool_input":{"content":3}}"#),
            Err("tool-input")
        );
        for tool in ["MultiEdit", "NotebookEdit", "apply_patch", "Grep"] {
            let text = format!(r#"{{"tool_name":"{tool}","tool_input":{{"new_string":"x"}}}}"#);
            assert_eq!(scanned(&text), Err("tool"));
        }
        assert_eq!(
            scanned(r#"{"tool_name":"Write","tool_input":"{\"content\":\"x\"}"}"#),
            Err("tool-input")
        );
    }

    #[test]
    fn bash_uses_the_raw_command_and_only_an_unambiguous_absolute_exception_directory() {
        for (inner, here) in [
            ("/a", true),
            ("/b", false),
            ("/a\n", false),
            ("", false),
            ("a", false),
        ] {
            let event = serde_json::json!({"tool_name":"Bash","cwd":"/a",
                "tool_input":{"command":"cd x\ngit commit -m 'hi'\n\n","workdir":inner}});
            let Call::Bash {
                text,
                workdir,
                workdir_here,
            } = parse_call(event.to_string().as_bytes()).unwrap()
            else {
                panic!()
            };
            assert_eq!(text, "cd x\ngit commit -m 'hi'");
            assert_eq!(workdir, inner.trim_end_matches('\n'));
            assert_eq!(workdir_here, here);
        }
    }

    #[test]
    fn a_bash_directory_with_a_dotdot_part_is_left_to_the_cli() {
        for (dir, left) in [
            ("/a/..", true),
            ("/a/../b", true),
            ("/a/..\n", true),
            ("..", true),
            ("../a", true),
            ("/a/b", false),
            ("/a/./b//", false),
            ("/a/..b/c../...", false),
        ] {
            for event in [
                serde_json::json!({"cwd": dir, "tool_input": {}}),
                serde_json::json!({"cwd": "/a", "tool_input": {"workdir": dir}}),
                serde_json::json!({"cwd": "/a", "tool_input": {"cwd": dir}}),
            ] {
                let mut event = event;
                event["tool_name"] = "Bash".into();
                event["tool_input"]["command"] = "ls".into();
                let call = parse_call(event.to_string().as_bytes());
                assert_eq!(
                    call.is_err_and(|why| why == "bash-workdir"),
                    left,
                    "{event}"
                );
            }
        }
    }

    // The differential runs this test in a fresh process for each host.
    // Codex PreToolUse remains unreachable through hook_of.
    #[test]
    #[ignore = "tests/helpers/bash-hosts.py supplies a synthetic event on stdin"]
    fn bash_host_fixture() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let host = match std::env::var("AGENT_GUARD_HOOK_HOST").as_deref() {
            Ok("claude") => "claude",
            Ok("codex") => "codex",
            _ => panic!("fixture host"),
        };
        let hook = Hook {
            host,
            command: "hook-pre-tool",
        };
        let plugin = std::env::var_os("FIXTURE_PLUGIN").unwrap();
        let verdict = run(hook, &plugin).expect("the core must answer");
        answer_trace(verdict.word());
        exit(verdict.exit());
    }

    #[test]
    fn only_a_claude_pre_tool_call_or_a_prompt_is_taken() {
        let of = |words: &[&str]| hook_of(&words.iter().map(OsString::from).collect::<Vec<_>>());
        let hook = |host, command| Ok(Hook { host, command });
        assert_eq!(
            of(&["core", "/r", "claude", "hook-pre-tool"]),
            hook("claude", "hook-pre-tool")
        );
        assert_eq!(
            of(&["core", "/r", "claude", "hook-user-prompt"]),
            hook("claude", "hook-user-prompt")
        );
        assert_eq!(
            of(&["core", "/r", "codex", "hook-user-prompt"]),
            hook("codex", "hook-user-prompt")
        );
        assert_eq!(
            of(&["core", "/r", "claude", "hook-post-tool"]),
            hook("claude", "hook-post-tool")
        );
        for (host, command) in [
            ("codex", "hook-pre-tool"),
            ("codex", "hook-post-tool"),
            ("claude", "hook-post-tool-failure"),
            ("claude", "hook-stop"),
            ("Claude", "hook-user-prompt"),
            ("other", "hook-user-prompt"),
        ] {
            assert_eq!(of(&["core", "/r", host, command]), Err("unsupported-call"));
        }
        assert_eq!(of(&["core", "/r", "claude"]), Err("unsupported-call"));
        assert_eq!(
            of(&["core", "/r", "claude", "hook-user-prompt", "x"]),
            Err("unsupported-call")
        );
    }

    #[test]
    fn prompts_like_jq_and_the_shell() {
        let prompt = |json: &str| match parse_prompt(json.as_bytes()) {
            Ok(Call::Prompt(text)) => Ok(text),
            Ok(_) => Err("call"),
            Err(reason) => Err(reason),
        };
        assert_eq!(prompt(r#"{"prompt":"a\n\n"}"#), Ok(b"a".to_vec()));
        assert_eq!(prompt(r#"{"prompt":"\n a\r\n"}"#), Ok(b"\n a\r".to_vec()));
        assert_eq!(
            prompt(r#"{"prompt":"a\tb\r\nc"}"#),
            Ok(b"a\tb\r\nc".to_vec())
        );
        assert_eq!(
            prompt("{\"prompt\":\"\u{d55c} \u{1f600}\"}"),
            Ok("\u{d55c} \u{1f600}".as_bytes().to_vec())
        );
        for empty in [
            r#"{"prompt":""}"#,
            r#"{"prompt":"\n\n"}"#,
            r#"{"prompt":null}"#,
            r#"{"prompt":false}"#,
            r#"{}"#,
        ] {
            assert_eq!(prompt(empty), Err("prompt-empty"), "{empty}");
        }
        for other in [
            r#"{"prompt":3}"#,
            r#"{"prompt":true}"#,
            r#"{"prompt":{}}"#,
            r#"{"prompt":["a"]}"#,
        ] {
            assert_eq!(prompt(other), Err("prompt-type"), "{other}");
        }
        for byte in ["0000", "0001", "001b", "001e", "001f", "007f"] {
            let json = ["{\"prompt\":\"a", "\\u", byte, "b\"}"].concat();
            assert_eq!(prompt(&json), Err("prompt-bytes"), "{json}");
        }
        assert_eq!(prompt("[]"), Err("json-object"));
        assert_eq!(prompt("{"), Err("json"));
    }

    #[test]
    fn mentions_are_read_as_the_cli_reads_them() {
        let prompt_sh = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../plugins/agent-guard/bin/lib/prompt.sh"
        );
        let shell = |text: &str| {
            let mut child = std::process::Command::new("sh")
                .args(["-c", ". \"$0\"; prompt_mention_paths /w/d", prompt_sh])
                .env("HOME", "/h")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(text.as_bytes()).unwrap();
            drop(stdin);
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            let out = String::from_utf8(out.stdout).unwrap();
            let paths: Vec<String> = out
                .lines()
                .map(|line| line.split_once('\t').unwrap().1)
                .map(|path| match path.strip_prefix('%') {
                    Some(path) => path
                        .replace("\\0012", "\n")
                        .replace("\\0011", "\t")
                        .replace("\\0134", "\\"),
                    None => path.to_string(),
                })
                .collect();
            let set: BTreeSet<String> = paths.iter().cloned().collect();
            assert_eq!(set.len(), paths.len(), "sh prints a path twice: {text:?}");
            set
        };
        // Every path Claude Code 2.1.355 attached for such a text is here. So
        // is the other reading of a name with a #, and the first word of a
        // quoted name with its quote.
        for (text, expected) in [
            ("no mention, user@example.com, (@a) `@b` x=@c", &[][..]),
            ("@a.txt and @sub/b.md.", &["/w/d/a.txt", "/w/d/sub/b.md"]),
            ("@a.txt#L2-3", &["/w/d/a.txt", "/w/d/a.txt#L2-3"]),
            ("@#c @x#y#z", &["/w/d/#c", "/w/d/x", "/w/d/x#y#z"]),
            ("@\"#\" @\"##\"", &["/w/d/#", "/w/d/##"]),
            (
                "@a.txt\u{b97c} \u{bd10}@b @\u{d55c}.txt?",
                &["/w/d/a.txt", "/w/d/\u{d55c}.txt"],
            ),
            ("see @\"sp ace\"#L1 now", &["/w/d/\"sp", "/w/d/sp ace"]),
            ("@\" a.txt\n\" \"@b\"", &["/w/d/a.txt"]),
            (
                "@\"\u{a0}a\u{b}\" @\"b\u{200b}\"",
                &["/w/d/a", "/w/d/\"b", "/w/d/b\u{200b}"],
            ),
            ("@\"two\n\\line\"", &["/w/d/\"two", "/w/d/two\n\\line"]),
            (
                "@\"a\tb\" @\"c\n\n\"",
                &["/w/d/\"a", "/w/d/a\tb", "/w/d/\"c", "/w/d/c"],
            ),
            ("x@\"a.txt\" (@\"b\") \"@\"c\"", &[]),
            ("@x@y.txt @@z", &["/w/d/x@y.txt", "/w/d/@z"]),
            (
                "1\u{a0}@a\u{3000}@b\u{2003}@c\u{feff}@d\u{b}@e\r\n@f\t@g",
                &[
                    "/w/d/a", "/w/d/b", "/w/d/c", "/w/d/d", "/w/d/e", "/w/d/f", "/w/d/g",
                ],
            ),
            ("1\u{85}@a 2\u{200b}@b 3\u{180e}@c", &[]),
            (
                "1\u{3002}@a 2\u{3001}@b 3\u{ff1f}@\"c c\" 4\u{ff01}@d 5\u{ff0c}@e \u{ff0c}@\"f\"",
                &["/w/d/a", "/w/d/b", "/w/d/\"c", "/w/d/c c", "/w/d/d"],
            ),
            (
                "@a\u{3002}@b x@y\u{3002}@c \u{3002}@",
                &["/w/d/a\u{3002}@b", "/w/d/c"],
            ),
            ("@ @. @/ @~ @\"\" @", &[]),
            (
                "@~/a @./b @../c @/d @no/../e @\"f/\" @\"g/.\" @//h @~/../i @../../../../j",
                &[
                    "/h/a", "/w/d/b", "/w/c", "/d", "/w/d/e", "/w/d/f", "/w/d/g", "/h", "/i", "/j",
                    "/w/d/\"f", "/w/d/\"g",
                ],
            ),
        ] {
            let expected: BTreeSet<String> = expected.iter().map(|p| p.to_string()).collect();
            assert_eq!(shell(text), expected, "sh: {text:?}");
            assert_eq!(
                mentioned_paths(text, "/w/d", "/h"),
                expected,
                "core: {text:?}"
            );
        }
        // A path of 4096 bytes, counted without the escapes of the shell, is
        // read; how long the name is says nothing.
        let longest = "\\".repeat(4096 - "/w/d/k".len()) + "k";
        for name in [
            " ".repeat(9000) + "k",
            "\n".repeat(9000) + "k" + &"\u{3000}".repeat(9000),
            "./".repeat(9000) + "k",
            "zz\n/../".repeat(9000) + "k",
            longest.clone(),
        ] {
            let text = format!("@\"{name}\"");
            let read = shell(&text);
            assert!(read
                .iter()
                .any(|p| p == "/w/d/k" || *p == format!("/w/d/{longest}")));
            let mut core = mentioned_paths(&text, "/w/d", "/h");
            core.retain(|p| p.len() <= 4096);
            assert_eq!(read, core);
        }
        assert!(shell(&format!("@\"\\{longest}\"")).is_empty());
        let pieces = [
            "@",
            "@",
            "@",
            "\"",
            "\"",
            "@\"",
            "#",
            "#L1",
            "/",
            "..",
            "/../",
            ".",
            "~",
            "~/",
            "a",
            "b_",
            "k.txt",
            " ",
            " ",
            "\n",
            "\t",
            "\u{b}",
            "\r",
            "\u{a0}",
            "\u{3000}",
            "\u{feff}",
            "\u{2009}",
            "\u{200b}",
            "\u{85}",
            "\u{3001}",
            "\u{3002}",
            "\u{ff01}",
            "\u{ff1f}",
            "\u{ff0c}",
            "\u{d55c}",
            "\u{e9}",
            "\\",
            "'",
            "\u{1f600}",
        ];
        let mut seed: u64 = 20261223;
        for _ in 0..100 {
            let mut text = String::new();
            for _ in 0..24 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                text.push_str(pieces[(seed % pieces.len() as u64) as usize]);
            }
            assert_eq!(
                mentioned_paths(&text, "/w/d", "/h"),
                shell(&text),
                "{text:?}"
            );
        }
    }

    #[test]
    fn only_files_that_exist_are_checked_and_only_so_many() {
        let dir = fresh_dir("mentions");
        let work = dir.to_str().unwrap();
        let files = |text: &str, cwd: &str| {
            mentioned_files(
                text.as_bytes(),
                format!("{{\"cwd\":{cwd}}}").as_bytes(),
                work,
            )
        };
        let here = format!("\"{work}\"");
        for i in 0..=MENTION_LIMIT {
            fs::write(dir.join(format!("f{i}")), "").unwrap();
        }
        assert_eq!(
            files("@f1 @\"f1\" @~/f1 @gone/../f2 @gone @f1/x", &here),
            Ok(vec![format!("{work}/f1"), format!("{work}/f2")])
        );
        let many = |n: usize| {
            (0..n)
                .map(|i| format!("@f{i} @g{i}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(
            files(&many(MENTION_LIMIT), &here).unwrap().len(),
            MENTION_LIMIT
        );
        assert_eq!(files(&many(MENTION_LIMIT + 1), &here), Err("mention-count"));
        for cwd in ["\"w\"", "\"\"", "null", "3", "[]"] {
            assert_eq!(files("@f1", cwd), Err("prompt-cwd"), "{cwd}");
            assert_eq!(files("a@b", cwd), Ok(Vec::new()), "{cwd}");
        }
        assert_eq!(mentioned_files(b"@f1", b"{}", work), Err("prompt-cwd"));
        let _ = fs::remove_dir_all(&dir);
    }

    const CLI: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/agent-guard/bin/agent-guard"
    );

    fn output_of(event: &str, live: &[u8]) -> Step<Option<Output>> {
        match parse_output(event.as_bytes(), live) {
            Ok(Call::Post(None, output)) => Ok(output),
            Ok(_) => Err("call"),
            Err(reason) => Err(reason),
        }
    }

    // The strings of the output that redact_tool_output reads in this event, and
    // nothing for no output.
    fn shell_output(event: &str) -> Option<Vec<u8>> {
        let mut child = std::process::Command::new("jq")
            .args([
                "-j",
                r#".tool_response // empty | "\u0001", ([.. | strings] | join("\n"))"#,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(event.as_bytes()).unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        output.stdout.strip_prefix(b"\x01").map(<[u8]>::to_vec)
    }

    #[test]
    fn tool_output_like_jq() {
        let event = |response: &str| {
            format!(
                r#"{{"tool_name":"Read","tool_input":{{"file_path":"/r/a"}},"tool_response":{response}}}"#
            )
        };
        for response in [
            r#"{"type":"text","file":{"filePath":"/r/a.txt","content":"line one\nline two\n","numLines":2,"startLine":1,"totalLines":2}}"#,
            r#""plain text""#,
            r#""""#,
            r#""\n\nlines\n\n""#,
            "3",
            "true",
            "[]",
            "{}",
            r#"[1, 2.50, 1e400, -0, "a"]"#,
            r#"{"b":"1","a":{"z":"2","y":["3",{"q":"4"}]},"b":"5"}"#,
            r#"{"x":"tab\there","y":"crlf\r\nend","q":"say \"hi\" \\ there","u":"Aé"}"#,
            "{\"k\u{d55c}\":\"\u{d55c}\u{ad6d}\u{c5b4} \u{1f600}\",\"e\":\"\\ud83d\\ude00\"}",
            r#"[[["deep"]],{"a":[{"b":[{"c":"leaf"}]}]}]"#,
            r#"{"filenames":["/r/a.txt","/r/b.txt"],"numFiles":2,"truncated":false}"#,
        ] {
            let input = event(response);
            assert_eq!(
                output_of(&input, b"LIVE"),
                Ok(Some(Output {
                    strings: shell_output(&input).unwrap(),
                    binary: false,
                })),
                "{response}"
            );
        }
        // No output to check: none in the shell either.
        for input in [
            event("null"),
            event("false"),
            r#"{"tool_name":"Read","tool_input":{}}"#.to_string(),
        ] {
            assert_eq!(shell_output(&input), None, "{input}");
            assert_eq!(output_of(&input, b"LIVE"), Ok(None), "{input}");
        }
    }

    #[test]
    fn tool_output_the_cli_could_rewrite_unscanned_defers() {
        let response = |r: &str| {
            output_of(
                &format!(r#"{{"tool_name":"Read","tool_input":{{}},"tool_response":{r}}}"#),
                b"LIVE_PROBE_9",
            )
        };
        for (r, reason) in [
            (r#""a\u0000b""#, "response-bytes"),
            (r#""a\u001b[0m""#, "response-bytes"),
            (r#"["\u001e"]"#, "response-bytes"),
            (r#"{"a":"\u001f"}"#, "response-bytes"),
            (r#""\u007f""#, "response-bytes"),
            (r#"{"k\u0001":"v"}"#, "response-bytes"),
            (r#"["x LIVE_PROBE_9 y"]"#, "live-probe"),
            (r#"{"LIVE_PROBE_9":1}"#, "live-probe"),
            (r#"{"base64":"x LIVE_PROBE_9"}"#, "live-probe"),
        ] {
            assert_eq!(response(r), Err(reason), "{r}");
        }
        // The CLI looks for a binary payload when a key or a value names one.
        for (r, binary) in [
            (r#"{"type":"image","source":{"base64":"AAAA"}}"#, true),
            (r#"{"mimeType":"image/png"}"#, true),
            (r#""the base64 encoder""#, true),
            (r#"["mimetype base 64"]"#, false),
            (r#""plain""#, false),
        ] {
            let marked = response(r).map(|o| o.map(|o| o.binary));
            assert_eq!(marked, Ok(Some(binary)), "{r}");
        }
        // The compact text up to OUTPUT_LIMIT bytes, a number counted at its
        // longest.
        let text = |n: usize| format!("\"{}\"", "x".repeat(n));
        assert!(response(&text(OUTPUT_LIMIT - 2)).is_ok());
        assert_eq!(response(&text(OUTPUT_LIMIT - 1)), Err("output-size"));
        let zeros = |n: usize| format!("[{}]", vec!["0"; n].join(","));
        let fits = (OUTPUT_LIMIT - 1) / (2 + NUMBER_GROWTH);
        assert!(response(&zeros(fits)).is_ok());
        assert_eq!(response(&zeros(fits + 1)), Err("output-size"));
    }

    // The backstop parse_output reads of a PostToolUse event.
    fn backstop_of_event(fields: &str) -> Step<Option<Backstop>> {
        match parse_output(
            format!(r#"{{{fields},"tool_response":"plain"}}"#).as_bytes(),
            b"LIVE",
        ) {
            Ok(Call::Post(backstop, Some(_))) => Ok(backstop),
            Ok(_) => Err("call"),
            Err(reason) => Err(reason),
        }
    }

    #[test]
    fn a_mutation_tool_reads_its_backstop() {
        let at = |workdir: &str, target: Option<&str>| {
            Ok(Some(Backstop {
                workdir: workdir.to_string(),
                target: target.map(str::to_string),
            }))
        };
        for tool in ["Bash", "mcp__server__tool", "mcp__a__b__c"] {
            assert_eq!(
                backstop_of_event(&format!(
                    r#""tool_name":"{tool}","cwd":"/r","tool_input":{{}}"#
                )),
                at("/r", None),
                "{tool}"
            );
        }
        assert_eq!(
            backstop_of_event(r#""tool_name":"apply_patch","cwd":"/r","tool_input":{}"#),
            Err("apply-patch")
        );
        for tool in [
            "mcp__figma__get_design_context",
            "mcp__claude_ai_Figma__x",
            "mcp__FIGMA__y",
        ] {
            assert_eq!(
                backstop_of_event(&format!(
                    r#""tool_name":"{tool}","cwd":"/r","tool_input":{{}}"#
                )),
                Err("figma"),
                "{tool}"
            );
        }
        // JV_TOOL's alternatives, as jq's // reads them.
        assert_eq!(
            backstop_of_event(r#""tool_name":null,"tool":"Bash","cwd":"/r","tool_input":{}"#),
            at("/r", None)
        );
        assert_eq!(
            backstop_of_event(
                r#""tool_name":false,"name":"Write","cwd":"/r","tool_input":{"file_path":"a"}"#
            ),
            at("/r", Some("a"))
        );
        assert_eq!(
            backstop_of_event(r#""tool_name":"","tool":"Bash","tool_input":{}"#),
            Ok(None)
        );
        // JV_WORKDIR: '.tool_input.workdir // .tool_input.cwd // .cwd'.
        let bash = |fields: &str| backstop_of_event(&format!(r#""tool_name":"Bash",{fields}"#));
        assert_eq!(
            bash(r#""cwd":"/c","tool_input":{"workdir":"/w","cwd":"/i"}"#),
            at("/w", None)
        );
        assert_eq!(
            bash(r#""cwd":"/c","tool_input":{"workdir":null,"cwd":"/i"}"#),
            at("/i", None)
        );
        assert_eq!(
            bash(r#""cwd":"/c","tool_input":{"workdir":false}"#),
            at("/c", None)
        );
        assert_eq!(bash(r#""cwd":"/","tool_input":{}"#), at("/", None));
        assert_eq!(
            bash(r#""cwd":"/a b/é","tool_input":{}"#),
            at("/a b/\u{e9}", None)
        );
        for cwd in [
            r#""""#,
            r#""r""#,
            r#""./r""#,
            r#""/r/""#,
            r#""//r""#,
            r#""/r//s""#,
            r#""/r/./s""#,
            r#""/r/..""#,
            r#""/r\n""#,
            r#""/r\u007f""#,
            "3",
            "{}",
        ] {
            assert_eq!(
                bash(&format!(r#""cwd":{cwd},"tool_input":{{}}"#)),
                Err("workdir"),
                "{cwd}"
            );
        }
        assert_eq!(bash(r#""tool_input":{}"#), Err("workdir"));
        // tool_write_path, and the path scan_post_tool_write_target checks
        // for control characters first.
        let file = |tool: &str, input: &str| {
            backstop_of_event(&format!(
                r#""tool_name":"{tool}","cwd":"/r","tool_input":{input}"#
            ))
        };
        for tool in ["Write", "Edit", "MultiEdit"] {
            assert_eq!(
                file(tool, r#"{"file_path":"a","path":"b"}"#),
                at("/r", Some("a"))
            );
            assert_eq!(
                file(tool, r#"{"file_path":null,"path":"b"}"#),
                at("/r", Some("b"))
            );
            assert_eq!(file(tool, r#"{"notebook_path":"n"}"#), at("/r", None));
            assert_eq!(file(tool, r#"{"file_path":""}"#), at("/r", None));
            assert_eq!(file(tool, r#"{"file_path":3}"#), Err("target"), "{tool}");
            assert_eq!(file(tool, r#"{"file_path":"a\u007f"}"#), Err("target"));
            assert_eq!(file(tool, r#"{"file_path":"a\tb"}"#), Err("target-bytes"));
            assert_eq!(
                file(tool, r#"{"file_path":"a","notebook_path":"\n"}"#),
                at("/r", Some("a"))
            );
        }
        assert_eq!(
            file("NotebookEdit", r#"{"notebook_path":"n","file_path":"f"}"#),
            at("/r", Some("n"))
        );
        assert_eq!(file("NotebookEdit", r#"{"path":"p"}"#), at("/r", None));
        // The check reads file_path before notebook_path.
        assert_eq!(
            file("NotebookEdit", r#"{"notebook_path":"n","file_path":"f\n"}"#),
            Err("target-bytes")
        );
        assert_eq!(
            file("NotebookEdit", r#"{"notebook_path":"n\n","file_path":"f"}"#),
            Err("target")
        );
        assert_eq!(file("Bash", r#"{"file_path":"a\n"}"#), at("/r", None));
    }

    #[test]
    fn only_a_tool_without_a_backstop_is_taken() {
        let call = |fields: &str| {
            output_of(&format!(r#"{{{fields},"tool_response":"plain"}}"#), b"LIVE").map(|_| ())
        };
        assert_eq!(
            call(r#""tool_name":"","tool":"Bash","tool_input":{}"#),
            Ok(())
        );
        assert_eq!(call(r#""tool_input":{}"#), Ok(()));
        assert_eq!(
            call(r#""tool_name":"Grep","tool_input":{}"#),
            Err("grep-exclusions")
        );
        for tool in ["Read", "Glob", "WebFetch", "Agent", "mcp_x", "bash"] {
            assert_eq!(
                call(&format!(r#""tool_name":"{tool}","tool_input":{{}}"#)),
                Ok(()),
                "{tool}"
            );
        }
        assert_eq!(call(r#""tool_name":3,"tool_input":{}"#), Err("tool"));
        assert_eq!(call(r#""tool_name":"Re\nad","tool_input":{}"#), Err("tool"));
        for input in [r#""{}""#, "[]", "null"] {
            assert_eq!(
                call(&format!(r#""tool_name":"Read","tool_input":{input}"#)),
                Err("tool-input")
            );
        }
        assert_eq!(call(r#""tool_name":"Read""#), Err("tool-input"));
        assert_eq!(output_of("[]", b"LIVE"), Err("json-object"));
        assert_eq!(output_of("{", b"LIVE"), Err("json"));
    }

    const EXTRACT_FUNCTIONS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/helpers/extract-functions.sh"
    );
    const LOCKFILE_DATA: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/agent-guard/bin/lib/data-lockfiles.sh"
    );

    // The shell the CLI hands itself to where installed, as on macOS.
    fn cli_shell() -> &'static str {
        if Path::new("/bin/dash").exists() {
            "/bin/dash"
        } else {
            "/bin/sh"
        }
    }

    // The CLI's own FUNCTIONS (tests/helpers/extract-functions.sh) and its
    // lockfile table, then BODY, run by the CLI's shell with ARGS as $1...:
    // its stdout.
    fn cli_functions(
        work: &Path,
        functions: &[&str],
        body: &str,
        args: &[&OsStr],
        stdin: &[u8],
    ) -> Vec<u8> {
        let fns = work.join("fn");
        let _ = fs::create_dir(&fns);
        let status = std::process::Command::new("/bin/sh")
            .arg(EXTRACT_FUNCTIONS)
            .arg(CLI)
            .arg(&fns)
            .args(functions)
            .status()
            .unwrap();
        assert!(status.success());
        let mut script = format!(
            "PROGRAM=agent-guard SCAN_STATUS_UNAVAILABLE=3 SCAN_COMPONENT_MAX_BYTES={SCAN_COMPONENT_LIMIT}\n. '{LOCKFILE_DATA}'\n"
        );
        for function in functions {
            script += &format!(". '{}/{function}.sh'\n", fns.display());
        }
        script += body;
        let mut child = std::process::Command::new(cli_shell())
            .arg("-c")
            .arg(script)
            .arg("sh")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{body}");
        output.stdout
    }

    fn git_bin() -> PathBuf {
        path_lookup(std::env::var("PATH").unwrap().as_bytes(), "git").unwrap()
    }

    // A git command that sets up a test repository, with no hook or signing
    // from the user's configuration.
    fn git_setup(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new(git_bin())
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args([
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(["-c", "core.hooksPath=/dev/null"])
            .args(args)
            .current_dir(dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "{args:?}");
    }

    #[test]
    fn added_lines_are_the_ones_the_cli_extracts() {
        let work = fresh_dir("added");
        let cli = |diff: &[u8]| {
            cli_functions(
                &work,
                &[
                    "lockfile_table_load",
                    "extract_added_records",
                    "filter_lockfile_records",
                ],
                "lockfile_table_load\nextract_added_records | filter_lockfile_records\n",
                &[],
                diff,
            )
        };
        for diff in [
            b"".as_slice(),
            b"diff --git a/a b/a\nindex 1..2 100644\n--- a/a\n+++ b/a\n@@ -0,0 +1,2 @@\n+one\n+\n+++ b/fake\n-gone\n\\ No newline at end of file\ndiff --git a/c d/c\n--- a/c\n+++ b/sub/c\n@@ -1 +1 @@\n+two\r\n+\xff\xfe high\n",
            b"+early\n+++ b/x\n@@\n+x\n",
            b"diff --cc f\n--- a/f\n+++ b/f\n@@@ -1,1 -1,1 +1,2 @@@\n++both\n +one\n",
            b"diff --git \"a/\\303\\251\" \"b/\\303\\251\"\n--- \"a/\\303\\251\"\n+++ \"b/\\303\\251\"\n@@ -0,0 +1 @@\n+q\n",
            b"@@\n+a\n+\n+\n\n",
            b"@@\n+a\n+b",
            b"diff --git a/x b/x\n--- a/x\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n",
            // Added content shaped like a header is content inside a hunk.
            b"diff --git a/a b/a\n+++ b/a\n@@\n+++ b/go.sum\n+tail\n",
            // A lockfile that adds nothing, and a header that resets the path.
            b"diff --git a/go.sum b/go.sum\n+++ b/go.sum\n@@\n-x\n",
            b"+++ b/go.sum\n@@\n-x\ndiff --git a/a b/a\n@@\n+y\n",
            b"+++ b/go.sum.bak\n@@\n+z\n+++ b/Cargo.lock/x\n@@\n+w\n",
        ] {
            assert_eq!(
                added_lines(diff),
                Ok(cli(diff)),
                "{}",
                String::from_utf8_lossy(diff)
            );
        }
        for lockfile in LOCKFILES {
            for path in [lockfile.to_string(), format!("x/{lockfile}")] {
                let diff = format!("diff --git a/{path} b/{path}\n+++ b/{path}\n@@\n+v\n");
                assert_eq!(added_lines(diff.as_bytes()), Err("diff-lockfile"), "{path}");
                // The CLI's filter takes that path: a lowercase kind rewrites,
                // an uppercase one keeps the line.
                assert!(!cli(diff.as_bytes()).is_empty());
            }
        }
        assert_eq!(added_lines(b"@@\n+a\0b\n"), Err("diff-bytes"));
        fs::remove_dir_all(&work).unwrap();
    }

    // scan_working_tree_in's tracked text in the CLI, with the scans stubbed:
    // what it gives scan_text_direct, or nothing.
    fn cli_tracked(work: &Path, workdir: &Path) -> Option<Vec<u8>> {
        let out = work.join("tracked");
        let _ = fs::remove_file(&out);
        let status = cli_functions(
            work,
            &[
                "lockfile_table_load",
                "scan_working_tree_in",
                "inside_git_repo",
                "scan_working_tree",
                "repo_diff_added",
                "git_diff_paths_run",
                "extract_git_diff_added",
                "scan_file_bytes",
                "extract_added_lines",
                "extract_added_records",
                "filter_lockfile_records",
                "merge_raw_begin",
                "read_merge_parents",
                "merge_new_lines",
                "narrow_merge_added",
                "merge_scan_status",
            ],
            r#"git_scan_prepare() { repo_root=$(git rev-parse --show-toplevel); }
mktemp_file() { mktemp "${TMPDIR:-/tmp}/agent-guard-unit.XXXXXX"; }
producer_signal_mark() { :; }
rundir_temp_file() { return 1; }
info() { :; }
scan_text_direct() { printf '%s\n' "$2" >"$OUT"; }
scan_untracked_files() { :; }
lockfile_table_load
OUT=$2
scan_working_tree_in "$1"
printf '%s' "$?"
"#,
            &[workdir.as_os_str(), out.as_os_str()],
            b"",
        );
        assert_eq!(status, b"0");
        fs::read(&out).ok()
    }

    #[test]
    fn tracked_text_is_the_one_the_cli_scans() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let git = git_bin();
        let work = fresh_dir("tracked");
        let here = std::env::current_dir().unwrap();
        let tracked = |workdir: &Path| -> Step<Vec<u8>> {
            let from_workdir = RepoDir {
                dir: workdir,
                oldpwd: &here,
            };
            let top = repo_top(&git, &from_workdir)?.ok_or("no-repo")?;
            assert_eq!(
                Path::new(&top),
                fs::canonicalize(workdir)
                    .unwrap()
                    .ancestors()
                    .find(|a| a.join(".git").exists())
                    .unwrap()
            );
            let from_top = RepoDir {
                dir: Path::new(&top),
                oldpwd: workdir,
            };
            tracked_text(&git, &from_workdir, &from_top)
        };
        let check = |workdir: &Path| {
            let expected = cli_tracked(&work, workdir);
            let text = tracked(workdir).unwrap();
            match expected {
                None => assert!(text.is_empty(), "{}", String::from_utf8_lossy(&text)),
                Some(cli) => assert_eq!([text.as_slice(), b"\n"].concat(), cli),
            }
        };

        // With a HEAD: a work-tree edit, a staged file, and one staged then
        // edited again, from a subdirectory.
        let repo = work.join("head");
        fs::create_dir_all(repo.join("sub")).unwrap();
        git_setup(&repo, &["init", "-q"]);
        fs::write(repo.join("t.txt"), "a\nb\n").unwrap();
        fs::write(repo.join("sub/both.txt"), "base\n").unwrap();
        git_setup(&repo, &["add", "."]);
        git_setup(&repo, &["commit", "-q", "-m", "init"]);
        check(&repo.join("sub"));
        fs::write(repo.join("t.txt"), "a\nb\nc\n\n\n").unwrap();
        fs::write(repo.join("sub/s.txt"), "staged \u{e9}\n").unwrap();
        fs::write(repo.join("sub/both.txt"), "base\nfirst\n").unwrap();
        git_setup(&repo, &["add", "sub"]);
        fs::write(repo.join("sub/both.txt"), "base\nfirst\nsecond\n").unwrap();
        check(&repo.join("sub"));
        check(&repo);
        // Staged alone, and on disk alone.
        git_setup(&repo, &["checkout", "--", "t.txt", "sub/both.txt"]);
        check(&repo);
        git_setup(&repo, &["reset", "-q"]);
        check(&repo);

        // Without a HEAD: the index, then the work tree against it.
        let fresh = work.join("fresh");
        fs::create_dir(&fresh).unwrap();
        git_setup(&fresh, &["init", "-q"]);
        check(&fresh);
        fs::write(fresh.join("n.txt"), "one\n").unwrap();
        git_setup(&fresh, &["add", "n.txt"]);
        check(&fresh);
        fs::write(fresh.join("n.txt"), "one\ntwo\n").unwrap();
        check(&fresh);

        // A lockfile's added lines go through the CLI's filter.
        fs::write(fresh.join("go.sum"), "m v h1:x\n").unwrap();
        git_setup(&fresh, &["add", "go.sum"]);
        assert_eq!(tracked(&fresh), Err("diff-lockfile"));

        // Outside a repository there is nothing to scan.
        let outside = work.join("outside");
        fs::create_dir(&outside).unwrap();
        assert_eq!(cli_tracked(&work, &outside), None);
        assert_eq!(
            repo_top(
                &git,
                &RepoDir {
                    dir: &outside,
                    oldpwd: &here
                }
            ),
            Ok(None)
        );
        // Inside .git the work-tree question is answered "false".
        assert_eq!(
            repo_top(
                &git,
                &RepoDir {
                    dir: &repo.join(".git"),
                    oldpwd: &here
                }
            ),
            Err("git-repo")
        );
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn untracked_blob_is_the_one_the_cli_scans() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let git = git_bin();
        let work = fresh_dir("untracked");
        let repo = work.join("repo");
        fs::create_dir_all(repo.join("sub dir")).unwrap();
        git_setup(&repo, &["init", "-q"]);
        let top = fs::canonicalize(&repo).unwrap();
        let cli = || {
            let out = work.join("blob");
            let _ = fs::remove_file(&out);
            let status = cli_functions(
                &work,
                &[
                    "lockfile_table_load",
                    "scan_untracked_files",
                    "scan_file_bytes",
                ],
                r#"need_cmd() { :; }
need_secrets_program() { :; }
die() { exit 9; }
info() { :; }
mktemp_file() { mktemp "${TMPDIR:-/tmp}/agent-guard-unit.XXXXXX"; }
secrets_find() { cat "$3" >"$OUT"; }
lockfile_table_load
SELF_BIN=/nonexistent OUT=$2
cd "$1" && scan_untracked_files
printf '%s' "$?"
"#,
                &[top.as_os_str(), out.as_os_str()],
                b"",
            );
            assert_eq!(status, b"0");
            fs::read(&out).unwrap_or_default()
        };
        let rust = || {
            untracked_blob(
                &git,
                &RepoDir {
                    dir: &top,
                    oldpwd: &work,
                },
            )
        };
        assert_eq!(rust(), Ok(cli()));
        assert_eq!(cli(), b"");
        fs::write(repo.join("a.txt"), "x").unwrap();
        fs::write(repo.join("sub dir/b \u{e9}.txt"), "line\n").unwrap();
        fs::write(repo.join("empty"), "").unwrap();
        fs::write(repo.join("bytes"), (0..=255u8).collect::<Vec<u8>>()).unwrap();
        fs::write(repo.join(".gitignore"), "ignored.txt\n").unwrap();
        fs::write(repo.join("ignored.txt"), "hidden\n").unwrap();
        fs::write(repo.join("tracked.txt"), "t\n").unwrap();
        git_setup(&repo, &["add", "tracked.txt"]);
        std::os::unix::fs::symlink("a.txt", repo.join("link")).unwrap();
        std::os::unix::fs::symlink("nowhere", repo.join("dangling")).unwrap();
        std::os::unix::fs::symlink("sub dir", repo.join("dirlink")).unwrap();
        let nested = repo.join("nested");
        fs::create_dir(&nested).unwrap();
        git_setup(&nested, &["init", "-q"]);
        fs::write(nested.join("inner"), "i\n").unwrap();
        let fifo = std::process::Command::new("mkfifo")
            .arg(repo.join("fifo"))
            .status()
            .unwrap();
        assert!(fifo.success());
        let blob = cli();
        assert!(blob.windows(10).any(|w| w == b"\n### file:"));
        assert_eq!(rust(), Ok(blob));

        for lockfile in LOCKFILES {
            let path = repo.join("sub dir").join(lockfile);
            fs::write(&path, "x\n").unwrap();
            assert_eq!(rust(), Err("untracked-lockfile"), "{lockfile}");
            fs::remove_file(&path).unwrap();
        }
        // The CLI's case pattern matches neighbours in its list too.
        fs::write(repo.join("go.sum package-lock.json"), "x\n").unwrap();
        assert_eq!(rust(), Err("untracked-lockfile"));
        fs::remove_file(repo.join("go.sum package-lock.json")).unwrap();
        fs::write(repo.join("go.sum yarn.lock"), "x\n").unwrap();
        assert_eq!(rust(), Ok(cli()));
        fs::remove_file(repo.join("go.sum yarn.lock")).unwrap();
        let long = "n".repeat(150);
        fs::create_dir(repo.join(&long)).unwrap();
        fs::write(repo.join(&long).join(&long), "x\n").unwrap();
        let blob = cli();
        let name = format!("{long}/{long}");
        assert!(blob.windows(name.len()).any(|w| w == name.as_bytes()));
        assert_eq!(rust(), Ok(blob));
        fs::remove_dir_all(repo.join(&long)).unwrap();
        assert!(rust().is_ok());
        fs::remove_dir_all(&work).unwrap();
    }

    // post_tool_scan_target in the CLI with the direct scan stubbed: "clean"
    // when it returns 0 without scanning, "scan" when it would scan, or the
    // status it returns.
    #[cfg(target_os = "macos")]
    fn cli_target(work: &Path, home: &Path, target: &str, workdir: &Path) -> String {
        let out = cli_functions(
            work,
            &[
                "post_tool_scan_target",
                "scan_write_target_path",
                "git_backstop_covers_path",
                "normalize_path",
                "resolve_path",
            ],
            r#"info() { :; }
personal_exceptions_load() { return 1; }
mktemp_file() { mktemp "${TMPDIR:-/tmp}/agent-guard-unit.XXXXXX"; }
scan_command_output() { echo scan; return 0; }
POST_TOOL_PATH_SCAN_MAX_BYTES=10485760
HOME=$3
said=$(post_tool_scan_target "$1" "$2" 1 exceptions)
status=$?
if [ -n "$said" ]; then printf '%s' "$said"; elif [ "$status" -eq 0 ]; then printf clean; else printf '%s' "$status"; fi
"#,
            &[OsStr::new(target), workdir.as_os_str(), home.as_os_str()],
            b"",
        );
        String::from_utf8(out).unwrap()
    }

    // The CLI keeps one byte past its limit to tell an output that passed it
    // (a scan that could not run) from one that fits.
    #[test]
    fn a_git_output_past_its_cap_defers() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let here = std::env::current_dir().unwrap();
        let at = RepoDir {
            dir: &here,
            oldpwd: &here,
        };
        let (status, out) = git_output(&git_bin(), &at, &["version"], 4096).unwrap();
        assert_eq!(status, Some(0));
        assert_eq!(
            git_output(&git_bin(), &at, &["version"], out.len()),
            Ok((Some(0), out.clone()))
        );
        assert_eq!(
            git_output(&git_bin(), &at, &["version"], out.len() - 1),
            Err("git-size")
        );
    }

    // The core takes realpath(1) only as macOS ships it.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_covered_target_is_the_one_the_cli_leaves_unscanned() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let git = git_bin();
        let work = fresh_dir("target");
        let repo = work.join("repo");
        fs::create_dir_all(repo.join("sub")).unwrap();
        git_setup(&repo, &["init", "-q"]);
        fs::write(repo.join(".gitignore"), "ignored*\n").unwrap();
        for name in ["tracked", "skipped", "unchanged", "sub/deep"] {
            fs::write(repo.join(name), "t\n").unwrap();
        }
        git_setup(&repo, &["add", "."]);
        git_setup(&repo, &["commit", "-q", "-m", "init"]);
        git_setup(&repo, &["update-index", "--skip-worktree", "skipped"]);
        git_setup(&repo, &["update-index", "--assume-unchanged", "unchanged"]);
        fs::write(repo.join("untracked"), "u\n").unwrap();
        fs::write(repo.join("ignored.txt"), "i\n").unwrap();
        std::os::unix::fs::symlink("ignored.txt", repo.join("link-to-ignored")).unwrap();
        std::os::unix::fs::symlink("tracked", repo.join("link-to-tracked")).unwrap();
        let nested = repo.join("nested");
        fs::create_dir(&nested).unwrap();
        git_setup(&nested, &["init", "-q"]);
        fs::write(nested.join("inner"), "n\n").unwrap();
        let outside = work.join("outside.txt");
        fs::write(&outside, "o\n").unwrap();
        let here = std::env::current_dir().unwrap();
        let home = work.clone();
        let env = Env {
            home: home.to_str().unwrap().to_string(),
            path: std::env::var("PATH").unwrap().into_bytes(),
            state_dir: String::new(),
            tmpdir: String::new(),
        };
        let top = fs::canonicalize(&repo).unwrap();
        let top = top.to_str().unwrap();
        let rust = |target: &str, workdir: &Path| {
            let at = RepoDir {
                dir: workdir,
                oldpwd: &here,
            };
            target_covered(&env, &git, &at, Some(top), target)
        };
        let abs = |name: &str| repo.join(name).to_str().unwrap().to_string();
        for (target, workdir, cli) in [
            (abs("tracked"), &repo, "clean"),
            ("tracked".to_string(), &repo, "clean"),
            ("./sub/deep".to_string(), &repo, "clean"),
            ("../tracked".to_string(), &repo.join("sub"), "clean"),
            (format!("file://{}", abs("untracked")), &repo, "clean"),
            ("~/repo/tracked".to_string(), &repo, "clean"),
            (abs("link-to-tracked"), &repo, "clean"),
            (abs("missing"), &repo, "clean"),
            (abs("sub"), &repo, "clean"),
            (abs("ignored.txt"), &repo, "scan"),
            (format!("file://{}", abs("ignored.txt")), &repo, "scan"),
            ("~/repo/ignored.txt".to_string(), &repo, "scan"),
            ("./ignored.txt".to_string(), &repo, "scan"),
            (abs("link-to-ignored"), &repo, "scan"),
            (abs("skipped"), &repo, "scan"),
            (abs("unchanged"), &repo, "scan"),
            (abs("nested/inner"), &repo, "scan"),
            (outside.to_str().unwrap().to_string(), &repo, "scan"),
        ] {
            assert_eq!(cli_target(&work, &home, &target, workdir), cli, "{target}");
            let expected = if cli == "clean" {
                None
            } else {
                let path = target.strip_prefix("file://").unwrap_or(&target);
                let path = path
                    .strip_prefix("~/")
                    .map_or(workdir.join(path), |p| home.join(p));
                Some(fs::canonicalize(path).unwrap())
            };
            assert_eq!(rust(&target, workdir), Ok(expected), "{target}");
        }
        // Outside a repository nothing is covered.
        let at = RepoDir {
            dir: &work,
            oldpwd: &here,
        };
        assert_eq!(
            target_covered(&env, &git, &at, None, outside.to_str().unwrap()),
            Ok(Some(fs::canonicalize(&outside).unwrap()))
        );
        assert_eq!(target_covered(&env, &git, &at, None, "missing"), Ok(None));
        // A path with these characters is left to the CLI.
        fs::write(repo.join("star*"), "s\n").unwrap();
        assert_eq!(rust(&abs("star*"), &repo), Err("target-path"));
        fs::remove_dir_all(&work).unwrap();
    }

    // The direct scan's own checks, each before a scan starts: a regular file
    // it can read, POST_TOOL_PATH_SCAN_MAX_BYTES, no policy pack whose
    // personal exceptions could take the file, and no lockfile to filter.
    #[test]
    fn a_direct_scan_defers_before_scanning() {
        let work = fresh_dir("direct");
        let home = work.join("home");
        fs::create_dir(&home).unwrap();
        let env = Env {
            home: home.to_str().unwrap().to_string(),
            path: Vec::new(),
            state_dir: String::new(),
            tmpdir: String::new(),
        };
        let direct = |path: &Path| target_clean(&env, path);
        let plain = work.join("plain");
        fs::write(&plain, "plain\n").unwrap();
        let fifo = work.join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        std::os::unix::fs::symlink(&plain, work.join("link")).unwrap();
        // A link is read as the file the CLI resolved it to, never followed.
        let locked = work.join("locked");
        fs::write(&locked, "plain\n").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let link = work.join("link");
        let missing = work.join("missing");
        for path in [&fifo, &work, &link, &missing, &locked] {
            assert_eq!(direct(path), Err("target-read"), "{}", path.display());
        }
        let lock = work.join("go.sum");
        let file = fs::File::create(&lock).unwrap();
        file.set_len(SCAN_INPUT_LIMIT as u64 + 1).unwrap();
        assert_eq!(direct(&lock), Err("target-size"));
        file.set_len(SCAN_INPUT_LIMIT as u64).unwrap();
        assert_eq!(direct(&lock), Err("target-lockfile"));
        let packs = home.join(POLICY_PERSONAL_DIR);
        fs::create_dir_all(&packs).unwrap();
        fs::write(packs.join("x.json"), "{}").unwrap();
        assert_eq!(direct(&lock), Err("policy-pack"));
        assert_eq!(direct(&plain), Err("policy-pack"));
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn the_live_probe_is_the_word_sh_assigns() {
        let dir = fresh_dir("live");
        let line = dir.join("line");
        for var in ["LIVE_POST_TOOL_PROBE", "LIVE_PRE_TOOL_PROBE"] {
            let out = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    "sed -n \"/^$3=/p\" \"$1\" >\"$2\" && . \"$2\" && eval \"printf %s \\\"\\$$3\\\"\"",
                    "sh",
                    CLI,
                ])
                .arg(&line)
                .arg(var)
                .output()
                .unwrap();
            assert!(out.status.success() && !out.stdout.is_empty());
            let name = format!("\n{var}=");
            assert_eq!(
                live_probe_in(CLI_BIN, name.as_bytes()),
                Ok(out.stdout.as_slice())
            );
        }
        fs::remove_dir_all(&dir).unwrap();
        fn post(bin: &[u8]) -> Step<&[u8]> {
            live_probe_in(bin, b"\nLIVE_POST_TOOL_PROBE=")
        }
        assert_eq!(
            post(b"a\nLIVE_POST_TOOL_PROBE=AB_1\nb"),
            Ok(b"AB_1".as_slice())
        );
        for bin in [
            b"a\nLIVE_POST_TOOL_PROBE='AB'\n".as_slice(),
            b"a\nLIVE_POST_TOOL_PROBE=ab\n",
            b"a\nLIVE_POST_TOOL_PROBE=\n",
            b"a\nLIVE_POST_TOOL_PROBE=A B\n",
            b"a\nLIVE_POST_TOOL_PROBE=A\nLIVE_POST_TOOL_PROBE=A\n",
            b"a\n",
        ] {
            assert_eq!(post(bin), Err("live-probe-literal"));
        }
    }

    // An executable sh script in dir, through script.
    fn sh_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        script(&path, &format!("#!/bin/sh\n{body}"));
        path
    }

    // The CLI's JQ_SHAPE_SAFE_WALK assignment, as sed finds it, in a file
    // in dir that sh can source.
    fn shell_walk(dir: &Path) -> PathBuf {
        let walk = dir.join("walk.sh");
        let status = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                r#"sed -n "/^JQ_SHAPE_SAFE_WALK='/,/^'\$/p" "$1" >"$2""#,
                "sh",
                CLI,
            ])
            .arg(&walk)
            .status()
            .unwrap();
        assert!(status.success());
        walk
    }

    #[test]
    fn the_strip_program_is_the_one_sh_passes() {
        let dir = fresh_dir("strip-program");
        let walk = shell_walk(&dir);
        let out = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                r#". "$1" && printf '%s' "$JQ_SHAPE_SAFE_WALK"'strip_binary_payloads'"#,
                "sh",
            ])
            .arg(&walk)
            .output()
            .unwrap();
        assert!(out.status.success());
        let program = strip_program_in(CLI_BIN).unwrap();
        assert_eq!(out.stdout, program);
        assert!(program.starts_with(b"def ") && program.len() > 1000);
        fs::remove_dir_all(&dir).unwrap();
        let line = "\nJQ_SHAPE_SAFE_WALK='def a: .;\n'\n";
        assert_eq!(
            strip_program_in(line.as_bytes()),
            Ok(b"def a: .;\nstrip_binary_payloads".to_vec())
        );
        for bin in [
            line.repeat(2),
            "\nJQ_SHAPE_SAFE_WALK=x\n".into(),
            "\n".into(),
        ] {
            assert_eq!(strip_program_in(bin.as_bytes()), Err("strip-program"));
        }
    }

    #[test]
    fn a_binary_payload_is_found_as_the_cli_finds_it() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("binary");
        let walk = shell_walk(&dir);
        let masking = std::str::from_utf8(
            CLI_LIB
                .iter()
                .find(|(name, _)| *name == "masking.sh")
                .unwrap()
                .1,
        )
        .unwrap();
        // redact_tool_output_response's pass, as the CLI holds it.
        let start = masking
            .find("  case \"$resp\" in\n    *base64*|*mimeType*)\n")
            .unwrap();
        let end = start + masking[start..].find("\n  esac\n").unwrap() + "\n  esac\n".len();
        let pass = &masking[start..end];
        assert!(pass.contains("strip_binary_payloads"));
        let script = format!(
            "resp=$(jq -c '.tool_response // empty') || exit 1\nresp_full=''\nconservative_done=0\n. \"$1\"\nrewrite_response_conservatively() {{ SAFE_REWRITE=rewritten; }}\n{pass}if [ \"$conservative_done\" -eq 1 ]; then echo rewritten; elif [ -n \"$resp_full\" ]; then echo stripped; else echo same; fi\n"
        );
        let jq = path_lookup(std::env::var("PATH").unwrap().as_bytes(), "jq").unwrap();
        let png = r#""media_type":"image/png""#;
        let mut seen = Vec::new();
        for response in [
            r#""the base64 encoder""#.to_string(),
            r#"{"mimeType":"text/plain","text":"plain"}"#.to_string(),
            r#"{"base64":"plain"}"#.to_string(),
            r#"{"base64":"AAAA","mediaType":"text/plain"}"#.to_string(),
            format!(r#"[{{"type":"image","source":{{"type":"base64",{png},"data":""}}}}]"#),
            r#"{"n":[1.50,1e400,-0,100000000000000000000],"t":"base64 é"}"#.to_string(),
            r#""{\"type\":\"image\",\"data\":\"AAAA\",\"mimeType\":\"image/png\"}""#.to_string(),
            format!(r#"[{{"type":"image","source":{{"type":"base64",{png},"data":"AAAA"}}}}]"#),
            format!(r#"{{"type":"document","source":{{"type":"base64",{png},"data":"AAAA"}}}}"#),
            r#"{"content":[{"type":"image","data":"AAAA","mimeType":"image/png"}]}"#.to_string(),
            r#"{"type":"pdf","file":{"base64":"AAAA"}}"#.to_string(),
            r#"{"type":"image","file":{"base64":"AAAA","type":"image/png"}}"#.to_string(),
            r#"{"parts":[{"base64":"AAAA","mediaType":"application/pdf"}]}"#.to_string(),
        ] {
            let event =
                format!(r#"{{"tool_name":"Read","tool_input":{{}},"tool_response":{response}}}"#);
            let mut child = std::process::Command::new(cli_shell())
                .arg("-c")
                .arg(&script)
                .arg("sh")
                .arg(&walk)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(event.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "{response}");
            let shell = String::from_utf8(out.stdout).unwrap();
            let core = match binary_payloads_absent(&jq, &dir, event.as_bytes()) {
                Ok(()) => "same\n",
                Err("binary-payload") => "stripped\n",
                Err("binary-jq") => "rewritten\n",
                Err(other) => other,
            };
            assert_eq!(core, shell, "{response}");
            seen.push(shell);
        }
        // Both answers occur: a check that never strips proves nothing.
        assert!(seen.iter().any(|s| s == "same\n") && seen.iter().any(|s| s == "stripped\n"));
        // jq that cannot run the program, or prints nothing, is left to the CLI.
        let fake = sh_script(&dir, "jq", "exit 3");
        let event = r#"{"tool_name":"Read","tool_input":{},"tool_response":"base64"}"#;
        assert_eq!(
            binary_payloads_absent(&fake, &dir, event.as_bytes()),
            Err("binary-jq")
        );
        // Each jq echoes its input, failing on the read of the response or
        // on the strip, or prints nothing.
        for body in [
            "cat; [ \"$2\" != '.tool_response // empty' ] || exit 3",
            "cat; [ \"$2\" = '.tool_response // empty' ] || exit 3",
            "cat >/dev/null",
        ] {
            let fake = sh_script(&dir, "jq-fake", body);
            assert_eq!(
                binary_payloads_absent(&fake, &dir, event.as_bytes()),
                Err("binary-jq"),
                "{body}"
            );
        }
        let echo = sh_script(&dir, "jq-echo", "cat");
        assert_eq!(
            binary_payloads_absent(&echo, &dir, event.as_bytes()),
            Ok(())
        );
        // Output past the cap is never read as the whole output.
        for (cap, out) in [
            (4, Ok((Some(0), b"abc\n".to_vec()))),
            (3, Err("filter-size")),
        ] {
            let mut echo = std::process::Command::new("/bin/echo");
            echo.arg("abc");
            assert_eq!(filter_output(&mut echo, &dir, b"", cap, "s"), out);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_quoted_word_is_read_as_sh_reads_it() {
        let word = |text: &str| quoted_word_from(text.as_bytes());
        assert_eq!(word("\n  a\n  '\n"), Some(b"\n  a\n  ".to_vec()));
        assert_eq!(
            word("\n  x = \"'\\''\"\n'\n"),
            Some(b"\n  x = \"'\"\n".to_vec())
        );
        assert_eq!(word("\n  a''b\n'\n"), Some(b"\n  ab\n".to_vec()));
        // Anything else outside the quotes, or no closing quote.
        assert_eq!(word("\n  a\n' x\n"), None);
        assert_eq!(word("\n  a\n'\\x\n"), None);
        assert_eq!(word("\n  a\n'\"b\"\n"), None);
        assert_eq!(word("\nno end"), None);
    }

    #[test]
    fn a_queued_injection_notice_defers() {
        let base = fresh_dir("notice");
        let tmp = base.to_str().unwrap();
        assert_eq!(injection_notices_absent(tmp, 501), Ok(()));
        let dir = base.join("agent-guard-warnings-501");
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::write(dir.join("open-warning-x"), b"").unwrap();
        fs::write(dir.join("x-blocked-injection-x"), b"").unwrap();
        assert_eq!(injection_notices_absent(tmp, 501), Ok(()));
        // Another user's directory is not this one's.
        fs::write(dir.join("blocked-injection-abc"), b"").unwrap();
        assert_eq!(injection_notices_absent(tmp, 502), Ok(()));
        assert_eq!(injection_notices_absent(tmp, 501), Err("notice-queue"));
        fs::remove_file(dir.join("blocked-injection-abc")).unwrap();
        // A link the CLI's test -e would skip still defers.
        std::os::unix::fs::symlink("missing", dir.join("blocked-injection-l")).unwrap();
        assert_eq!(injection_notices_absent(tmp, 501), Err("notice-queue"));
        fs::remove_file(dir.join("blocked-injection-l")).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = injection_notices_absent(tmp, 501);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        if unsafe { geteuid() } != 0 {
            assert_eq!(unreadable, Err("notice-dir"));
        }
        fs::remove_dir_all(&dir).unwrap();
        fs::write(&dir, b"").unwrap();
        assert_eq!(injection_notices_absent(tmp, 501), Err("notice-dir"));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn audit_records_name_the_host_and_hook() {
        let hook = Hook {
            host: "codex",
            command: "hook-user-prompt",
        };
        assert_eq!(
            audit_record(hook, "1-AbC123", 1, "finished", "pass", "0", 0, None),
            format!("{{\"schema\":1,\"run_id\":\"1-AbC123\",\"time\":1,\"version\":\"{CLI_VERSION}\",\"command\":\"hook-user-prompt\",\"host\":\"codex\",\"phase\":\"finished\",\"outcome\":\"pass\",\"exit_code\":0,\"duration_seconds\":0,\"reason\":null}}\n")
        );
        assert!(audit_record(
            hook,
            "1-AbC123",
            1,
            "finished",
            "blocked",
            "2",
            0,
            Some("secret-rule")
        )
        .ends_with("\"exit_code\":2,\"duration_seconds\":0,\"reason\":\"secret-rule\"}\n"));
    }

    #[test]
    fn the_deny_object_gate_is_the_clis() {
        let work = fresh_dir("block-json");
        let functions = [
            "claude_block_json_supported",
            "semver_at_least",
            "semver_fields",
        ];
        let body = "AGENT_GUARD_HOOK_HOST=claude AI_AGENT=$1\nif claude_block_json_supported; then echo yes; else echo no; fi\n";
        let mut taken = 0;
        for ai_agent in [
            "claude-code_2-1-289_harness",
            "claude-code_2-1-214_h",
            "claude-code_2-1-214",
            "claude-code_2-1-213_h",
            "claude-code_2-1_h",
            "claude-code_2-1-214-5_h",
            "claude-code_2-1-215-_h",
            "claude-code_2-1-215--_h",
            "claude-code_-2-1-215_h",
            "claude-code_2--215_h",
            "claude-code_2-1-214000_h",
            "claude-code_02-01-0214_h",
            "claude-code_2-1-99999_h",
            "claude-code_3-0-0_h",
            "claude-code_a-1-300_h",
            "claude-code__h",
            "claude-code_",
            "codex_2-1-300_h",
            "",
        ] {
            let shell = cli_functions(&work, &functions, body, &[OsStr::new(ai_agent)], b"");
            let core = verdict::block_json_supported("claude", ai_agent.as_bytes());
            assert_eq!(core, shell == b"yes\n", "{ai_agent:?}");
            taken += usize::from(core);
        }
        // Some of those are taken, some not: a gate that agreed by refusing
        // everything would pass above.
        assert_eq!(taken, 7);
        assert!(!verdict::block_json_supported(
            "codex",
            b"claude-code_2-1-300_h"
        ));
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn the_shells_directory_is_the_inherited_name_of_this_one() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("pwd");
        let here = fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        let link = dir.join("here");
        std::os::unix::fs::symlink(&here, &link).unwrap();
        let inherited = std::env::var_os("PWD");
        std::env::set_var("PWD", &link);
        assert_eq!(shell_pwd(), Ok(link.clone()));
        std::env::set_var("PWD", &dir);
        assert_eq!(shell_pwd(), Ok(here.clone()));
        std::env::set_var("PWD", "relative");
        assert_eq!(shell_pwd(), Ok(here.clone()));
        match inherited {
            Some(value) => std::env::set_var("PWD", value),
            None => std::env::remove_var("PWD"),
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_embedded_lib_is_the_list_the_cli_sources() {
        let listed = CLI_BIN
            .split(|b| *b == b'\n')
            .find_map(|line| line.strip_prefix(b"AG_LIB_FILES='"))
            .and_then(|rest| rest.strip_suffix(b"'"))
            .map(|names| String::from_utf8_lossy(names).into_owned());
        let embedded: Vec<&str> = CLI_LIB.iter().map(|(name, _)| *name).collect();
        assert_eq!(listed, Some(embedded.join(" ")));
    }

    #[test]
    fn the_embedded_cli_is_the_release_named_in_audit_records() {
        let version = CLI_BIN
            .split(|b| *b == b'\n')
            .find_map(|line| line.strip_prefix(b"VERSION="));
        assert_eq!(version, Some(CLI_VERSION.as_bytes()));
    }

    #[test]
    fn the_release_is_read_from_the_first_unindented_version_line() {
        let bin = b"#!/bin/sh\n  VERSION=0\nMY_VERSION=1\nVERSION=1.2.3\nVERSION=9\n";
        assert_eq!(release_named_in(bin), "1.2.3");
        assert_eq!(release_named_in(b"VERSION=4.5.6"), "4.5.6");
    }

    #[test]
    #[should_panic(expected = "not digits and dots")]
    fn a_quoted_release_is_refused() {
        release_named_in(b"VERSION=\"1.2.3\"\n");
    }

    #[test]
    #[should_panic(expected = "is empty")]
    fn an_empty_release_is_refused() {
        release_named_in(b"VERSION=\nVERSION=1.2.3\n");
    }

    #[test]
    #[should_panic(expected = "no VERSION= line")]
    fn a_cli_without_a_release_is_refused() {
        release_named_in(b"#!/bin/sh\nAG_LIB_VERSION=1.2.3\n");
    }

    #[test]
    fn normalize_like_the_cli() {
        assert_eq!(normalize("file://./././a", "/h"), "a");
        assert_eq!(normalize("~", ""), "/");
        assert_eq!(normalize("~/x", "/h"), "/h/x");
        assert_eq!(normalize("~x", "/h"), "~x");
    }
}
