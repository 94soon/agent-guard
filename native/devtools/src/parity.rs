use crate::common::*;
use crate::hooks::{hook_command, hook_event, Sandbox};
use secret_filter_fake::{fake, seed};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;

// What two runs of one build may differ in, and what is therefore left out of
// the comparison. Everything else is compared byte for byte.
const UNSTABLE: &[&str] = &[
    "audit events: run_id, time and duration_seconds, and the event file's name",
    "the CLI's cache files in the state directory (deny-path-regex): content, and in their names every run of digits and every run of 8 or more hexadecimal characters (times, file identities, hashes)",
    "inside the repository's .git: content of the logs and the objects (the logs hold times; an object is named by its content), and the index beyond what git ls-files --stage -v lists (file times and sizes)",
    "the warning directory: the user number in its name, and a line of digits only in a marker (the time it was written)",
    "each side's own plugin root in output, its logical and physical spellings each read as a placeholder",
];

struct Side {
    cli: String,
    root: String,
    shell: Option<String>,
    // AGENT_GUARD_* settings only this side runs with (--baseline-env,
    // --candidate-env), such as an experimental path under comparison.
    env: Vec<(String, String)>,
}
/// One thing a step changed: a label safe to publish, the name compared, the
/// permission bits, and the bytes compared (empty where only the name is).
type Change = (&'static str, String, u32, Vec<u8>);
/// An entry of the sandbox: its permission bits and what it holds.
type Entry = (u32, Vec<u8>);
struct Outcome {
    status: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    state: Vec<Change>,
    // The lines the native hook core traced for this step (AGENT_GUARD_NATIVE_TRACE).
    native: Vec<String>,
}

/// Replace the corpus placeholders. The text of a case is never echoed.
fn expand(value: &Value, vars: &[(&str, String)]) -> Result<Value> {
    Ok(match value {
        Value::String(text) => {
            let mut text = text.clone();
            for (name, replacement) in vars {
                text = text.replace(name, replacement);
            }
            ensure(!text.contains("{{"), "unknown placeholder")?;
            Value::String(text)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| expand(item, vars))
                .collect::<Result<_>>()?,
        ),
        Value::Object(fields) => {
            let mut out = Map::new();
            for (key, item) in fields {
                out.insert(key.clone(), expand(item, vars)?);
            }
            Value::Object(out)
        }
        other => other.clone(),
    })
}

/// A file name without the parts that change from run to run.
fn stable_name(path: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if !run.is_empty() && (run.len() >= 8 || run.chars().all(|c| c.is_ascii_digit())) {
            out.push('#');
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in path.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// Every entry of the sandbox: the repository, home, state and temporary
/// directories and anything left beside them. A directory is an entry of its
/// own (named with a trailing slash): an empty one can be state, and so can its
/// permissions. Anything that cannot be read fails the comparison; only an
/// entry that vanished meanwhile is skipped.
fn tree(base: &Path) -> Result<BTreeMap<String, Entry>> {
    use std::os::unix::fs::PermissionsExt;
    fn gone<T>(result: std::io::Result<T>) -> Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("cannot read the state a step left: {error}").into()),
        }
    }
    fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Entry>) -> Result<()> {
        let Some(entries) = gone(std::fs::read_dir(dir))? else {
            return Ok(());
        };
        for entry in entries {
            let Some(entry) = gone(entry)? else { continue };
            let file_name = entry.file_name();
            let file_name = file_name.to_string_lossy();
            let name = if prefix.is_empty() {
                file_name.to_string()
            } else {
                format!("{prefix}/{file_name}")
            };
            let Some(meta) = gone(std::fs::symlink_metadata(entry.path()))? else {
                continue;
            };
            // With the type bits: a socket, a FIFO and a file differ.
            let mode = meta.permissions().mode();
            let kind = meta.file_type();
            if kind.is_dir() {
                out.insert(format!("{name}/"), (mode, Vec::new()));
                walk(&entry.path(), &name, out)?;
            } else if kind.is_file() {
                if let Some(bytes) = gone(std::fs::read(entry.path()))? {
                    out.insert(name, (mode, bytes));
                }
            } else if kind.is_symlink() {
                if let Some(target) = gone(std::fs::read_link(entry.path()))? {
                    out.insert(
                        name,
                        (0, format!("link to {}", target.display()).into_bytes()),
                    );
                }
            } else {
                out.insert(name, (mode, b"not a regular file".to_vec()));
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(base, "", &mut out)?;
    Ok(out)
}

/// An audit record's line with the value of `run_id`, `time` and
/// `duration_seconds` written as `0` and every other byte as it was: the text
/// is compared, not what a parser makes of it (key order, spacing, escapes).
fn blank_run_values(line: &[u8]) -> Vec<u8> {
    let mut out = line.to_vec();
    for key in ["run_id", "time", "duration_seconds"] {
        let name = format!("\"{key}\":").into_bytes();
        let Some(at) = out.windows(name.len()).position(|w| w == name) else {
            continue;
        };
        let start = at + name.len();
        let end = if out.get(start) == Some(&b'"') {
            let mut i = start + 1;
            while i < out.len() && out[i] != b'"' {
                i += if out[i] == b'\\' { 2 } else { 1 };
            }
            (i + 1).min(out.len())
        } else {
            out[start..]
                .iter()
                .position(|b| *b == b',' || *b == b'}')
                .map_or(out.len(), |n| start + n)
        };
        out.splice(start..end, *b"0");
    }
    out
}

/// How one path is compared, and the label the report may show for it.
fn change(path: &str, entry: &Entry) -> Change {
    // The logs hold times; an object is named by its content.
    const GIT_VOLATILE: [&str; 2] = ["repo/.git/logs/", "repo/.git/objects/"];
    let (mode, bytes) = (entry.0, entry.1.as_slice());
    let directory = path.ends_with('/');
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let warning = path
        .strip_prefix("t/agent-guard-warnings-")
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
    // An audit event, and each policy pack audit record, as written but for
    // the values of its time and the run it names.
    let timeless = || -> Vec<u8> {
        let lines: Vec<Vec<u8>> = bytes
            .split(|byte| *byte == b'\n')
            .map(|line| match parse(line) {
                Ok(Value::Object(_)) => blank_run_values(line),
                _ => line.to_vec(),
            })
            .collect();
        lines.join(&b'\n')
    };
    let (label, name, bytes): (&'static str, String, Vec<u8>) =
        if path.starts_with("s/") && name.starts_with("event-") {
            ("audit-event", format!("{dir}/event"), timeless())
        } else if path == "s/agent-guard/policy-audit.jsonl" {
            ("policy-audit", path.to_owned(), timeless())
        } else if path.starts_with("s/agent-guard/deny-path-regex-") {
            ("cache", stable_name(path), Vec::new())
        } else if let Some(rest) = warning {
            // The warning directory is named for the user, and a marker in it
            // holds the time it was written on a line of its own.
            let lines: Vec<&[u8]> = bytes
                .split(|byte| *byte == b'\n')
                .map(|line| {
                    if !line.is_empty() && line.iter().all(u8::is_ascii_digit) {
                        b"#".as_slice()
                    } else {
                        line
                    }
                })
                .collect();
            let marker = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            let label = if directory {
                "temporary-directory"
            } else {
                "temporary-file"
            };
            (
                label,
                format!("t/agent-guard-warnings-#{marker}"),
                lines.join(&b'\n'),
            )
        } else if path == "s/agent-guard/rundir-reap" {
            // A line per temp directory, led by the time it was last reaped.
            let lines: Vec<Vec<u8>> = bytes
                .split(|byte| *byte == b'\n')
                .map(|line| {
                    let digits = line.iter().take_while(|byte| byte.is_ascii_digit()).count();
                    if digits == 0 {
                        line.to_vec()
                    } else {
                        [b"#".as_slice(), &line[digits..]].concat()
                    }
                })
                .collect();
            ("state-file", path.to_owned(), lines.join(&b'\n'))
        } else if path.starts_with("repo/.git/") {
            let volatile = GIT_VOLATILE.iter().any(|prefix| path.starts_with(prefix));
            (
                "git-internal",
                path.to_owned(),
                if volatile { Vec::new() } else { bytes.to_vec() },
            )
        } else {
            // Everything else is compared as it is, name and content.
            let label = match (path.split('/').next().unwrap_or_default(), directory) {
                ("s", true) => "state-directory",
                ("s", false) => "state-file",
                ("t", true) => "temporary-directory",
                ("t", false) => "temporary-file",
                ("repo", _) => "repository-file",
                ("home", _) => "home-file",
                _ => "sandbox-file",
            };
            (label, path.to_owned(), bytes.to_vec())
        };
    (label, name, mode, bytes)
}

/// An AGENT_GUARD_* setting a case or a side may run with. No path but one
/// that names nothing: a path could move the CLI's writes out of the sandbox
/// both sides are rebuilt from.
fn setting_ok(key: &str, value: &str) -> bool {
    key.starts_with("AGENT_GUARD_")
        && (!value.contains('/')
            || value.starts_with("/nonexistent/") && !value.split('/').any(|part| part == ".."))
}

/// The sandbox as a step leaves it. The index is read as Git lists it: its
/// bytes hold file times, its entries (mode, object, stage, flags) do not.
fn snapshot(sandbox: &Sandbox) -> Result<BTreeMap<String, Entry>> {
    let mut entries = tree(&sandbox.base)?;
    if let Some(index) = entries.get_mut("repo/.git/index") {
        let command = ["git", "-C", &sandbox.repo, "ls-files", "--stage", "-v"].map(String::from);
        let mut env = sandbox.env();
        env.insert("GIT_OPTIONAL_LOCKS".into(), "0".into());
        let (_, out) = invoke_isolated(&command, b"", &env, None, 30.0)?;
        index.1 = [format!("{}\n", out.status).into_bytes(), out.stdout].concat();
    }
    Ok(entries)
}

/// Remove whatever a side left in the sandbox.
fn clear(base: &Path) -> Result<()> {
    for entry in std::fs::read_dir(base)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_tree(&entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Whether the core traced the line the corpus marks for a step. `untraced`
/// marks a call the launcher must not offer the core.
fn traced(expected: &str, native: &[String]) -> bool {
    native == [expected] || expected == "untraced" && native.is_empty()
}

/// What one step changed, in a fixed order.
fn transition(before: &BTreeMap<String, Entry>, after: &BTreeMap<String, Entry>) -> Vec<Change> {
    let mut out: Vec<Change> = after
        .iter()
        .filter(|(path, entry)| before.get(*path) != Some(entry))
        .map(|(path, entry)| change(path, entry))
        .collect();
    for (path, _) in before.iter().filter(|(path, _)| !after.contains_key(*path)) {
        out.push(("removed", change(path, &(0, Vec::new())).1, 0, Vec::new()));
    }
    out.sort();
    out
}

/// What a host reads from a plugin manifest. The command of an event that a
/// step ran is left out: it was compared by running it. Every other command
/// is compared as text, so a change this corpus did not exercise still shows.
fn dispatch(root: &str, host: &str, ran: &[(String, String)]) -> Result<Value> {
    let file = if host == "codex" {
        "hooks.json"
    } else {
        "hooks/hooks.json"
    };
    let mut manifest = read_json(Path::new(root).join(file))?;
    let events = manifest["hooks"]
        .as_object_mut()
        .ok_or("invalid plugin manifest")?;
    for (event, groups) in events {
        let groups = groups.as_array_mut().ok_or("invalid plugin manifest")?;
        // Only the first command of an event is run here.
        ensure(
            groups.len() == 1
                && groups[0]["hooks"]
                    .as_array()
                    .is_some_and(|hooks| hooks.len() == 1),
            format!("the {host} manifest has more than one command for {event}"),
        )?;
        if ran.iter().any(|(h, e)| h == host && e == event) {
            groups[0]["hooks"][0]
                .as_object_mut()
                .ok_or("invalid plugin manifest")?
                .remove("command");
        }
    }
    Ok(manifest)
}

/// A fixed word for what the host is told: never a value from the output.
fn decision(status: i32, stdout: &[u8]) -> String {
    if status < 0 {
        return format!("signal-{}", -status);
    }
    if status == 2 {
        return "block".into();
    }
    if status != 0 {
        return format!("exit-{status}");
    }
    if stdout.is_empty() {
        return "allow".into();
    }
    let Ok(value) = parse(stdout) else {
        return "text".into();
    };
    let specific = &value["hookSpecificOutput"];
    let mut labels = Vec::new();
    if value["decision"] == "block" {
        labels.push("block");
    }
    match specific["permissionDecision"].as_str() {
        Some("allow") => labels.push("permission-allow"),
        Some("deny") => labels.push("permission-deny"),
        Some("ask") => labels.push("permission-ask"),
        Some(_) => labels.push("permission-other"),
        None => {}
    }
    if value["continue"] == false {
        labels.push("stop");
    }
    for (key, label) in [
        ("updatedToolOutput", "rewrite-output"),
        ("updatedInput", "rewrite-input"),
        ("additionalContext", "context"),
    ] {
        if !specific[key].is_null() {
            labels.push(label);
        }
    }
    if !value["systemMessage"].is_null() {
        labels.push("message");
    }
    if labels.is_empty() {
        "json".into()
    } else {
        labels.join("+")
    }
}

/// A side's plugin root as a placeholder, its physical spelling first when it
/// differs; every < already there, in the text and in the roots alike, is
/// doubled, so no text reads as one.
fn own_root(bytes: &[u8], root: &str, physical: &str) -> Vec<u8> {
    let double = |bytes: &[u8]| replace(bytes, b"<", b"<<");
    let bytes = double(bytes);
    let bytes = if physical.is_empty() || physical == root {
        bytes
    } else {
        replace(&bytes, &double(physical.as_bytes()), b"<cli-root-p>")
    };
    replace(&bytes, &double(root.as_bytes()), b"<cli-root>")
}

/// What an answered call counts under (--native-allow): its tool before the
/// tool runs, PostToolUse:<tool> after it, and its event when it names no tool
/// (a prompt).
fn allow_key(input: &Value) -> String {
    match (
        input["hook_event_name"].as_str(),
        input["tool_name"].as_str(),
    ) {
        (Some("PostToolUse"), Some(tool)) => format!("PostToolUse:{tool}"),
        (_, Some(tool)) => tool.to_owned(),
        (Some(event), None) => event.to_owned(),
        (None, None) => "other".to_owned(),
    }
}

fn replace(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// Equality, sizes and the first differing offset: never the bytes.
fn compared(a: &[u8], b: &[u8]) -> Value {
    let first = a
        .iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .or((a.len() != b.len()).then(|| a.len().min(b.len())));
    json!({"equal": a == b, "bytes": [a.len(), b.len()], "first_difference": first})
}

const CORPUS: &str = "tests/fixtures/cli-differential.json";

/// The report of a comparison that could not start or finish says so; an
/// earlier report at the same path never outlives a failed run.
pub fn differential(args: &Args) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let out_path = std::path::PathBuf::from(args.get("--out")?);
    // The report never replaces a file the comparison reads.
    let identity = |path: &Path| std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
    if let Some(out) = identity(&out_path) {
        let mut inputs: Vec<String> = [
            "--baseline",
            "--candidate",
            "--corpus",
            "--baseline-shell",
            "--candidate-shell",
        ]
        .iter()
        .filter_map(|option| args.get(option).ok())
        .collect();
        inputs.extend(
            root()
                .ok()
                .map(|root| root.join(CORPUS).display().to_string()),
        );
        // The code modules either CLI sources are read too.
        for option in ["--baseline", "--candidate"] {
            if let Some(sources) = args
                .get(option)
                .ok()
                .and_then(|cli| cli_sources(Path::new(&cli)).ok())
            {
                inputs.extend(sources.iter().map(|path| path.display().to_string()));
            }
        }
        ensure(
            !inputs
                .iter()
                .any(|input| identity(Path::new(input)) == Some(out)),
            "--out names a file the comparison reads",
        )?;
    }
    match std::fs::remove_file(&out_path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let result = compare(args, &out_path);
    if let (Err(error), false) = (&result, out_path.exists()) {
        write_json(
            &out_path,
            &json!({"tool": "cli-differential", "complete": false, "aborted": {"case": null, "error": error.to_string()}}),
        )?;
    }
    result
}

/// The commands a report may name; any other first argument is "other".
const COMMANDS: [&str; 12] = [
    "hook-pre-tool",
    "hook-post-tool",
    "hook-post-tool-failure",
    "hook-stop",
    "hook-user-prompt",
    "hook-session-start",
    "scan-staged",
    "scan-working-tree",
    "scan-path",
    "exec",
    "pii-filter",
    "version",
];

fn compare(args: &Args, out_path: &Path) -> Result<()> {
    let timeout: f64 = args.opt("--timeout", "60").parse()?;
    ensure(
        timeout.is_finite() && timeout > 0.0,
        "timeout must be positive",
    )?;
    let entry = args.opt("--entry", "direct");
    ensure(
        ["direct", "manifest"].contains(&entry.as_str()),
        "entry must be direct or manifest",
    )?;
    let manifest = entry == "manifest";
    let side = |name: &str| -> Result<Side> {
        let cli = absolute(args.get(&format!("--{name}"))?)?;
        let root = Path::new(&cli)
            .parent()
            .and_then(Path::parent)
            .ok_or("the CLI has no plugin root")?
            .display()
            .to_string();
        let shell = args.get(&format!("--{name}-shell")).ok();
        ensure(
            !manifest || shell.is_none(),
            "a manifest command chooses its own shell",
        )?;
        let mut env = Vec::new();
        for setting in args.all(&format!("--{name}-env")) {
            let (key, value) = setting
                .split_once('=')
                .filter(|(key, value)| setting_ok(key, value))
                .ok_or(
                    "a side setting is AGENT_GUARD_NAME=VALUE, with no path but /nonexistent/",
                )?;
            ensure(
                key != "AGENT_GUARD_NATIVE_TRACE",
                "the native trace is the harness's own file (--candidate-native)",
            )?;
            env.push((key.to_owned(), value.to_owned()));
        }
        Ok(Side {
            cli,
            root,
            shell,
            env,
        })
    };
    let mut sides = [side("baseline")?, side("candidate")?];
    // --candidate-native: the candidate runs the native hook core, which traces
    // each call into a file only this run owns, outside the compared sandbox.
    let native = args.flag("--candidate-native");
    let trace_dir = tempfile::tempdir()?;
    if native {
        sides[1]
            .env
            .push(("AGENT_GUARD_NATIVE_HOOKS".into(), "on".into()));
        sides[1].env.push((
            "AGENT_GUARD_NATIVE_TRACE".into(),
            trace_dir.path().join("trace").display().to_string(),
        ));
    }
    // Every other side runs the CLI alone, since the launcher offers a call
    // to an installed core by default; a side's own setting comes later.
    for (index, side) in sides.iter_mut().enumerate() {
        if !(native && index == 1) {
            side.env
                .insert(0, ("AGENT_GUARD_NATIVE_HOOKS".into(), "off".into()));
        }
    }
    let corpus_path = match args.get("--corpus") {
        Ok(path) => path,
        Err(_) => root()?.join(CORPUS).display().to_string(),
    };
    let corpus = read_json(&corpus_path)?;
    let selected = args.all("--case");
    // The locale every hook runs in; without the option they get none. One
    // this system lacks would leave both sides in the C locale without a
    // word, so the name has to be one that `locale -a` lists.
    let locale = match args.get("--locale") {
        Ok(name) => {
            ensure(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_.@-".contains(c)),
                "locale must be a locale name",
            )?;
            // The name this system lists is the one a hook gets: another
            // spelling can pass here and still not be a locale to the C library.
            let plain = |name: &str| name.to_ascii_lowercase().replace('-', "");
            let installed = version(&["locale", "-a"])?
                .lines()
                .find(|listed| plain(listed) == plain(&name))
                .map(str::to_owned)
                .ok_or(format!("this system has no locale {name}"))?;
            Some(installed)
        }
        Err(_) => None,
    };

    let sandbox = Sandbox::new()?;
    eprintln!("sandbox {}", sandbox.base.display());
    let hex = format!("{:x}", Sha256::digest("synthetic value"));
    let filler = |length: usize| -> String {
        "plain words of a long note
"
        .chars()
        .cycle()
        .take(length)
        .collect()
    };
    let vars = [
        ("{{REPO}}", sandbox.repo.clone()),
        ("{{KEY_BLOCK}}", fake("private-key", seed()).text),
        ("{{TOKEN}}", fake("github-pat", seed()).value().to_owned()),
        ("{{JWT}}", fake("jwt", seed()).value().to_owned()),
        ("{{BEARER}}", fake("bearer-token", seed()).text),
        // Letters and digits that only a name in front of them gives away.
        ("{{VALUE}}", fake("token", seed()).value().to_owned()),
        ("{{HEX}}", hex[..40].to_owned()),
        // Long plain texts of an exact length, for the size limits of a hook input.
        ("{{TEXT_65536}}", filler(65536)),
        ("{{TEXT_65537}}", filler(65537)),
        ("{{TEXT_250000}}", filler(250_000)),
        ("{{TEXT_270000}}", filler(270_000)),
    ];
    // The whole corpus is checked before anything runs.
    let mut cases = Vec::new();
    for case in corpus.as_array().ok_or("the corpus is not an array")? {
        let name = case["name"].as_str().ok_or("a case has no name")?;
        let invalid = |what: &str| format!("case {name}: {what}");
        let case = expand(case, &vars).map_err(|error| invalid(&error.to_string()))?;
        ensure(
            ["claude", "codex"].contains(&case["host"].as_str().unwrap_or("claude")),
            invalid("unknown host"),
        )?;
        let steps = case["steps"].as_array().filter(|steps| !steps.is_empty());
        for step in steps.ok_or_else(|| invalid("no steps"))? {
            let args = step["args"].as_array().filter(|args| !args.is_empty());
            ensure(
                args.is_some_and(|args| args.iter().all(Value::is_string))
                    && (step["stdin"].is_string() != step.get("input").is_some()),
                invalid("a step needs args and either input or stdin"),
            )?;
            ensure(
                step.get("deny").is_none_or(|deny| {
                    deny.is_boolean()
                        || deny.as_str().is_some_and(|reason| {
                            !reason.is_empty() && reason.bytes().all(|b| b.is_ascii_graphic())
                        })
                }),
                invalid("deny is true, false or the reason the native core defers"),
            )?;
            ensure(
                step.get("native").is_none_or(|native| {
                    native.as_str().is_some_and(|line| {
                        !line.is_empty() && line.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                    })
                }),
                invalid("native is the line the native core traces: allow, block, notice or defer REASON"),
            )?;
        }
        for (field, key_ok) in [("env", true), ("settings", true), ("files", false)] {
            let fields = case.get(field).map(|v| v.as_object().ok_or(()));
            let ok = match fields {
                None => true,
                Some(Err(())) => false,
                Some(Ok(fields)) => fields.iter().all(|(key, value)| {
                    value.is_string()
                        && if key_ok {
                            let value = value.as_str().unwrap_or_default();
                            setting_ok(key, value)
                        } else {
                            !key.starts_with('/') && !key.split('/').any(|part| part == "..")
                        }
                }),
            };
            ensure(ok, invalid(&format!("invalid {field}")))?;
        }
        if selected.is_empty() || selected.iter().any(|s| s == name) {
            cases.push(case);
        }
    }
    for name in &selected {
        ensure(
            cases.iter().any(|case| case["name"] == name.as_str()),
            format!("unknown case: {name}"),
        )?;
    }
    ensure(!cases.is_empty(), "the corpus has no case")?;
    let run_case = |case: &Value, side: &Side| -> Result<Vec<Outcome>> {
        clear(&sandbox.base)?;
        sandbox.reset()?;
        let repo = Path::new(&sandbox.repo);
        if let Some(files) = case["files"].as_object() {
            for (path, content) in files {
                let path = repo.join(path);
                std::fs::create_dir_all(path.parent().ok_or("invalid file path")?)?;
                std::fs::write(path, content.as_str().unwrap_or_default())?;
            }
        }
        if case["stage"] == true {
            sandbox.git(&["add", "-A"])?;
        }
        let host = case["host"].as_str().unwrap_or("claude");
        let mut outcomes = Vec::new();
        for step in case["steps"].as_array().unwrap() {
            let args: Vec<String> = step["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|arg| arg.as_str().unwrap().to_owned())
                .collect();
            let mut env = sandbox.env();
            // No locale of the caller's reaches a hook: the option sets the only one.
            env.retain(|name, _| name != "LANG" && !name.starts_with("LC_"));
            if let Some(locale) = &locale {
                env.insert("LC_ALL".into(), locale.clone());
            }
            env.insert(
                "XDG_STATE_HOME".into(),
                sandbox.base.join("s").display().to_string(),
            );
            // settings are the personal settings file's, and the environment's
            // too for a CLI from before the file; env is the environment alone.
            for field in ["settings", "env"] {
                if let Some(extra) = case[field].as_object() {
                    for (name, value) in extra {
                        env.insert(name.clone(), value.as_str().unwrap_or_default().to_owned());
                    }
                }
            }
            for (name, value) in &side.env {
                env.insert(name.clone(), value.clone());
            }
            // A case without settings keeps the file a step of its own wrote.
            if let Some(settings) = case["settings"].as_object() {
                let mut personal = env.clone();
                personal.retain(|name, _| settings.contains_key(name));
                personal_settings(&mut personal, &sandbox.base.join("home"))?;
            }
            let trace = side
                .env
                .iter()
                .find(|(name, _)| name == "AGENT_GUARD_NATIVE_TRACE")
                .map(|(_, path)| std::path::PathBuf::from(path));
            if let Some(trace) = &trace {
                match std::fs::remove_file(trace) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                        return Err(error.into())
                    }
                    _ => {}
                }
            }
            let mut command = if args.len() == 1 && args[0].starts_with("hook-") {
                hook_command(&side.cli, manifest, host, &args[0], &mut env)?
            } else {
                env.insert("AGENT_GUARD_HOOK_HOST".into(), host.into());
                let mut command = vec![side.cli.clone()];
                command.extend(args);
                command
            };
            if let Some(shell) = &side.shell {
                command.insert(0, shell.clone());
            }
            let input = match step["stdin"].as_str() {
                Some(text) => text.as_bytes().to_vec(),
                None => serde_json::to_vec(&step["input"])?,
            };
            let before = snapshot(&sandbox)?;
            let (_, out) = invoke_isolated(&command, &input, &env, Some(repo), timeout)?;
            let state = transition(&before, &snapshot(&sandbox)?);
            let physical = std::fs::canonicalize(&side.root)
                .map(|path| path.display().to_string())
                .unwrap_or_default();
            let own = |bytes: &[u8]| own_root(bytes, &side.root, &physical);
            let native = match &trace {
                Some(trace) => std::fs::read_to_string(trace)
                    .unwrap_or_default()
                    .lines()
                    // The answer line ends with the core's build (core-<short commit>).
                    .map(|line| match line.rsplit_once(" core-") {
                        Some((answer, _)) => answer.to_owned(),
                        None => line.to_owned(),
                    })
                    .collect(),
                None => Vec::new(),
            };
            outcomes.push(Outcome {
                // A signal is its negative number: never a status a program exits with.
                status: out
                    .status
                    .code()
                    .unwrap_or_else(|| -out.status.signal().unwrap_or(0)),
                stdout: own(&out.stdout),
                stderr: own(&out.stderr),
                state,
                native,
            });
        }
        Ok(outcomes)
    };

    let mut rows = Vec::new();
    let mut different = Vec::new();
    // Steps the candidate's native core answered, and the reasons it deferred.
    let mut native_allow = 0;
    let mut native_block = 0;
    let mut native_notice = 0;
    let mut native_defer: BTreeMap<String, usize> = BTreeMap::new();
    // Steps the baseline blocked on a deny-read-paths match, and what the
    // candidate's native core did with each: every one must be deferred.
    let mut deny_steps = 0;
    let mut deny_deferred = 0;
    let mut deny_decided = 0;
    let mut deny_untraced = 0;
    // Steps the corpus marks "deny": the baseline must block each on a deny
    // match, so a rule or fixture that stops matching fails instead of
    // dropping out of the counts above.
    let mut expected_deny = 0;
    let mut deny_missed = 0;
    let mut deny_unchecked = 0;
    let mut deny_reasons: BTreeMap<String, usize> = BTreeMap::new();
    // Steps the corpus marks "native" with the line the core must trace, and
    // those where it traced another.
    let mut native_expected = 0;
    let mut native_unexpected = 0;
    // Calls the core answered, by tool, and those the baseline did not pass
    // cleanly (any status but 0, or any output): an answer is only ever a
    // silent pass.
    let mut allow_by_tool: BTreeMap<String, usize> = BTreeMap::new();
    let mut allowed_unclean = 0;
    // A step that cannot run ends the comparison; the report then says it is
    // incomplete instead of leaving an earlier result in place.
    let mut aborted = Value::Null;
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let both = run_case(case, &sides[0])
            .and_then(|baseline| Ok((baseline, run_case(case, &sides[1])?)));
        let (baseline, candidate) = match both {
            Ok(both) => both,
            Err(error) => {
                eprintln!("ABORTED {name}");
                aborted = json!({"case": name, "error": error.to_string()});
                break;
            }
        };
        let mut steps = Vec::new();
        let (mut equal, mut moved) = (true, false);
        for (index, (a, b)) in baseline.iter().zip(&candidate).enumerate() {
            let decisions = [decision(a.status, &a.stdout), decision(b.status, &b.stdout)];
            let decided = &b.native;
            let same = a.status == b.status
                && a.stdout == b.stdout
                && a.stderr == b.stderr
                && a.state == b.state;
            let reviewed = !same && reviewed(a, b, moved);
            moved |= reviewed;
            equal &= same || reviewed;
            let matched = a.status == 2 && DENY_MATCH.iter().any(|mark| contains(&a.stderr, mark));
            // true: the native core reaches its protected-path check and
            // defers there (read-deny); a string names an earlier reason.
            let expected = match &case["steps"][index]["deny"] {
                Value::Bool(true) => Some("read-deny"),
                Value::String(reason) => Some(reason.as_str()),
                _ => None,
            };
            if let Some(reason) = expected {
                expected_deny += 1;
                deny_missed += usize::from(!matched);
                if native {
                    if *decided == [format!("defer {reason}")] {
                        *deny_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                    } else {
                        deny_unchecked += 1;
                    }
                }
            }
            if matched {
                deny_steps += 1;
                if decided.is_empty() {
                    deny_untraced += 1;
                } else if decided.iter().all(|line| line.starts_with("defer ")) {
                    deny_deferred += 1;
                } else {
                    deny_decided += 1;
                }
            }
            if let Some(line) = case["steps"][index]["native"].as_str() {
                native_expected += 1;
                native_unexpected += usize::from(!traced(line, decided));
            }
            if decided.iter().any(|line| line == "allow") {
                let input = &case["steps"][index]["input"];
                *allow_by_tool.entry(allow_key(input)).or_insert(0) += 1;
                allowed_unclean += usize::from(
                    !reviewed && (a.status != 0 || !a.stdout.is_empty() || !a.stderr.is_empty()),
                );
            }
            for line in decided {
                match line.strip_prefix("defer ") {
                    Some(reason) => *native_defer.entry(reason.to_owned()).or_insert(0) += 1,
                    None if line == "allow" => native_allow += 1,
                    None if line == "block" => native_block += 1,
                    None if line == "notice" => native_notice += 1,
                    None => *native_defer.entry(format!("unknown: {line}")).or_insert(0) += 1,
                }
            }
            // The changes one side made and the other did not.
            let only = |own: &Outcome, other: &Outcome| -> Vec<Change> {
                own.state
                    .iter()
                    .filter(|c| !other.state.contains(c))
                    .cloned()
                    .collect()
            };
            let only = [only(a, b), only(b, a)];
            if args.flag("--names") {
                // Names can hold a session identifier: standard error only,
                // and only when asked, for a synthetic corpus.
                for (side, changes) in ["baseline", "candidate"].iter().zip(&only) {
                    for (label, name, _, _) in changes {
                        eprintln!("  only {side}: {label} {name}");
                    }
                }
            }
            let count = |changes: &[Change]| {
                let mut counts = BTreeMap::new();
                for (label, _, _, _) in changes {
                    *counts.entry(*label).or_insert(0) += 1;
                }
                json!(counts)
            };
            steps.push(json!({
                "command": COMMANDS
                    .iter()
                    .find(|known| case["steps"][index]["args"][0] == **known)
                    .unwrap_or(&"other"),
                "equal": same,
                "reviewed": reviewed,
                "status": [a.status, b.status],
                "decision": decisions,
                "stdout": compared(&a.stdout, &b.stdout),
                "stderr": compared(&a.stderr, &b.stderr),
                "state": {
                    "equal": a.state == b.state,
                    "changes": {"baseline": count(&a.state), "candidate": count(&b.state)},
                    // Each side's changes the other lacks.
                    "differing": {"baseline": count(&only[0]), "candidate": count(&only[1])},
                },
                "native": [a.native, b.native],
            }));
        }
        eprintln!("{} {name}", if equal { "same" } else { "DIFFERENT" });
        if !equal {
            different.push(name);
        }
        rows.push(json!({"name": name, "host": case["host"].as_str().unwrap_or("claude"), "equal": equal, "steps": steps}));
    }
    // Manifest commands a step ran were compared by running them; the rest
    // of each manifest, the other commands included, is compared as text.
    let mut commands_run = Vec::new();
    if manifest && aborted.is_null() {
        let mut ran: Vec<(String, String)> = Vec::new();
        for case in &cases {
            let host = case["host"].as_str().unwrap_or("claude");
            for step in case["steps"].as_array().unwrap() {
                let args = step["args"].as_array().unwrap();
                if let (1, Some(event)) = (args.len(), args[0].as_str().and_then(hook_event)) {
                    if !ran.iter().any(|(h, e)| h == host && e == event) {
                        ran.push((host.to_owned(), event.to_owned()));
                    }
                }
            }
        }
        for (host, name) in [
            ("claude", "manifest-dispatch-claude"),
            ("codex", "manifest-dispatch-codex"),
        ] {
            if dispatch(&sides[0].root, host, &ran)? != dispatch(&sides[1].root, host, &ran)? {
                eprintln!("DIFFERENT {name}");
                different.push(name);
            }
        }
        commands_run = ran
            .iter()
            .map(|(host, event)| format!("{host} {event}"))
            .collect();
        commands_run.sort();
    }
    let describe = |side: &Side| -> Result<Value> {
        let settings: Vec<&String> = side.env.iter().map(|(name, _)| name).collect();
        // A module that cannot be read is named in the report, not a lost report.
        let sha256 =
            cli_digest(Path::new(&side.cli)).unwrap_or_else(|error| format!("unreadable: {error}"));
        Ok(json!({"sha256": sha256, "shell": side.shell, "settings": settings}))
    };
    let report = json!({
        "tool": "cli-differential",
        "platform": version(&["uname", "-a"])?,
        "entry": entry,
        "locale": locale,
        "baseline": describe(&sides[0])?,
        "candidate": describe(&sides[1])?,
        "corpus_sha256": hash(&corpus_path)?,
        "compared": "exit status, decision, standard output and standard error byte for byte, audit events and the files each step left",
        "not_compared": UNSTABLE,
        "manifest_commands_run": commands_run,
        "case_count": rows.len(),
        "complete": aborted.is_null(),
        "aborted": aborted,
        "differences": different.len(),
        "different_cases": different,
        "native": {"allow": native_allow, "block": native_block, "notice": native_notice, "allow_by_tool": allow_by_tool, "allowed_unclean": allowed_unclean, "defer": native_defer},
        "native_expected": {"steps": native_expected, "unexpected": native_unexpected},
        "native_on_deny_matches": {"steps": deny_steps, "deferred": deny_deferred, "decided": deny_decided, "untraced": deny_untraced},
        "expected_deny": {"steps": expected_deny, "missed": deny_missed, "not_deferred_as_expected": deny_unchecked, "native_reasons": deny_reasons},
    });
    // The report is stored first: a closed standard output must not lose it.
    let mut full = report.clone();
    full["cases"] = json!(rows);
    write_json(out_path, &full)?;
    {
        use std::io::Write;
        let mut text = serde_json::to_string_pretty(&report)?;
        text.push('\n');
        let _ = std::io::stdout().write_all(text.as_bytes());
    }
    ensure(
        report["complete"] == true,
        "the comparison did not finish; see aborted",
    )?;
    ensure(
        report["differences"] == 0,
        "the two builds differ; see different_cases",
    )?;
    ensure(
        deny_missed == 0,
        "a step the corpus marks deny was not blocked on a deny match by the baseline",
    )?;
    if native {
        ensure(
            deny_unchecked == 0,
            "the native core did not defer a step the corpus marks deny for the reason it names",
        )?;
        ensure(
            deny_decided == 0,
            "the native core answered a call the baseline blocked on a deny-read-paths match",
        )?;
        // A core that never ran (missing, wrong checksum, no trace) would
        // pass every comparison above by falling back each time.
        ensure(
            native_allow > 0,
            "the native core answered no call; it may not have run",
        )?;
        ensure(
            deny_untraced == 0,
            "a call the baseline blocked on a deny match left no native trace",
        )?;
        ensure(
            allowed_unclean == 0,
            "the native core answered a call the baseline did not pass silently",
        )?;
        ensure(
            native_unexpected == 0,
            "the native core traced another line than a step marks native",
        )?;
        // Each tool named must have been answered at least once: a corpus
        // where only Read is answered must not pass for Write.
        for tool in args.all("--native-allow") {
            ensure(
                allow_by_tool.get(&tool).is_some_and(|n| *n > 0),
                format!("the native core answered no {tool} call"),
            )?;
        }
    }
    Ok(())
}

/// What the CLI prints when a deny-read-paths match blocks a call; the tests
/// of the read path expect the first.
const DENY_MATCH: [&[u8]; 2] = [
    b"agent-guard: blocked sensitive file access: ",
    b"agent-guard: deny-read-paths scan failed",
];

/// The Bash checks that the shell engine makes on the text of a command and the
/// native core on its tree.
const TREE_REASONS: [&[u8]; 3] = [
    b"reason=bash_protected_path_text_match;",
    b"reason=bash_protected_path_unresolved_operand;",
    b"reason=bash_personal_config_write;",
];

/// Whether the core may end this call in another way than the CLI: it may pass
/// what the CLI blocks for one of these reasons, block it in other words, or
/// block what the CLI passes with a notice that it cannot tell. tests/verdict
/// and the core's own tests say which commands those are. A session gets the
/// notice once, so after such a difference (MOVED) it may come with a later
/// call on one side. A folder search the CLI passes may run without the
/// protected files, or block (tests/helpers/folder-search.py).
fn reviewed(baseline: &Outcome, candidate: &Outcome, moved: bool) -> bool {
    let gives = |o: &Outcome| {
        TREE_REASONS
            .iter()
            .any(|reason| contains(&o.stderr, reason))
    };
    let notice = b"continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open";
    let cannot_tell = |o: &Outcome| contains(&o.stderr, notice);
    let silent = |o: &Outcome| o.stdout.is_empty() && o.stderr.is_empty();
    let answered =
        !candidate.native.is_empty() && !candidate.native.iter().any(|l| l.starts_with("defer "));
    let search = match candidate.status {
        0 => contains(&candidate.stdout, b"\"updatedInput\":"),
        _ => candidate
            .stderr
            .starts_with(b"agent-guard: blocked folder search "),
    };
    answered
        && match (baseline.status, candidate.status) {
            (0, 0 | 2) if search => true,
            (2, 0 | 2) => gives(baseline),
            (0, 2) => cannot_tell(baseline) && gives(candidate),
            (0, 0) => {
                moved
                    && (cannot_tell(baseline) && silent(candidate)
                        || silent(baseline) && cannot_tell(candidate))
            }
            _ => false,
        }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_text_match_the_core_answered_may_end_in_another_way() {
        let outcome = |status, stderr: &str, native: &[&str]| Outcome {
            status,
            stdout: vec![],
            stderr: stderr.into(),
            state: vec![],
            native: native.iter().map(|l| l.to_string()).collect(),
        };
        let path = "agent-guard: reason=bash_protected_path_text_match; x";
        let notice = "agent-guard: x; continuing because AGENT_GUARD_INFRA_FAILURE_MODE=open (x).";
        for (row, (cli, core, moved, expected)) in [
            ((2, path), (0, "", "allow"), false, true),
            ((2, path), (2, path, "block"), false, true),
            ((2, path), (0, "", "defer late"), false, false),
            ((2, path), (1, "", "allow"), false, false),
            ((2, "agent-guard: blocked"), (0, "", "allow"), false, false),
            ((0, notice), (2, path, "block"), false, true),
            ((0, notice), (2, "x", "block"), false, false),
            ((0, ""), (2, path, "block"), true, false),
            ((0, ""), (0, notice, "notice"), true, true),
            ((0, ""), (0, notice, "notice"), false, false),
            ((0, notice), (0, "", "allow"), true, true),
            ((0, notice), (0, "", "allow"), false, false),
        ]
        .into_iter()
        .enumerate()
        {
            let cli = outcome(cli.0, cli.1, &[]);
            let core = outcome(core.0, core.1, &[core.2]);
            assert_eq!(reviewed(&cli, &core, moved), expected, "row {row}");
        }
        let mut core = outcome(0, "", &["rewrite"]);
        core.stdout = br#"{"hookSpecificOutput":{"updatedInput":{}}}"#.to_vec();
        assert!(reviewed(&outcome(0, "", &[]), &core, false));
        core = outcome(2, "agent-guard: blocked folder search that x", &["block"]);
        assert!(reviewed(&outcome(0, "", &[]), &core, false));
        assert!(!reviewed(&outcome(2, "x", &[]), &core, false));
        // Nor may a call the core never saw.
        assert!(!reviewed(
            &outcome(2, path, &[]),
            &outcome(0, "", &[]),
            false
        ));
    }
    #[test]
    fn a_marked_step_traces_exactly_its_line() {
        for (expected, native, ok) in [
            ("allow", &["allow"][..], true),
            ("defer scan-finding", &["defer scan-finding"], true),
            ("untraced", &[], true),
            ("allow", &[], false),
            ("untraced", &["defer tool"], false),
            ("allow", &["defer scan-status"], false),
            ("allow", &["defer scan-status", "allow"], false),
        ] {
            let native: Vec<String> = native.iter().map(|line| line.to_string()).collect();
            assert_eq!(traced(expected, &native), ok, "{expected} {native:?}");
        }
    }
    #[test]
    fn settings_name_no_path_outside_the_sandbox() {
        assert!(setting_ok("AGENT_GUARD_NATIVE_HOOKS", "on"));
        assert!(setting_ok("AGENT_GUARD_X", "/nonexistent/a"));
        assert!(!setting_ok("AGENT_GUARD_X", "/tmp/a"));
        assert!(!setting_ok("AGENT_GUARD_X", "/nonexistent/../tmp"));
        assert!(!setting_ok("AGENT_GUARD_X", "rel/a"));
        assert!(!setting_ok("HOME", "x"));
    }

    #[test]
    fn only_the_plugin_root_reads_as_a_placeholder() {
        let root = "/r/plugin";
        let own = |text: &str| own_root(text.as_bytes(), root, "/p/plugin");
        assert_eq!(own("/r/plugin/config"), b"<cli-root>/config");
        assert_eq!(own("/p/plugin/config"), b"<cli-root-p>/config");
        assert_ne!(own("<cli-root>/config"), own("/r/plugin/config"));
        assert_ne!(own("<</r/plugin"), own("<<cli-root>"));
        let own = |text: &str| own_root(text.as_bytes(), "/r<<copy/plugin", "");
        assert_eq!(own("/r<<copy/plugin/config"), b"<cli-root>/config");
        assert_ne!(own("/r<copy/plugin/config"), b"<cli-root>/config");
    }

    #[test]
    fn answered_calls_count_by_tool_and_event() {
        let key = |v: Value| allow_key(&v);
        assert_eq!(
            key(json!({"hook_event_name": "PreToolUse", "tool_name": "Read"})),
            "Read"
        );
        assert_eq!(key(json!({"tool_name": "Write"})), "Write");
        assert_eq!(
            key(json!({"hook_event_name": "PostToolUse", "tool_name": "Read"})),
            "PostToolUse:Read"
        );
        assert_eq!(
            key(json!({"hook_event_name": "UserPromptSubmit"})),
            "UserPromptSubmit"
        );
        assert_eq!(key(json!({})), "other");
    }

    #[test]
    fn a_snapshot_keeps_each_entry_type() {
        let base = tempfile::tempdir().unwrap();
        std::fs::write(base.path().join("file"), b"not a regular file").unwrap();
        let fifo = std::ffi::CString::new(base.path().join("fifo").display().to_string()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let _socket = std::os::unix::net::UnixListener::bind(base.path().join("socket")).unwrap();
        let entries = tree(base.path()).unwrap();
        let kind = |name: &str| entries[name].0 & 0o170000;
        assert_eq!(kind("file"), 0o100000);
        assert_eq!(kind("socket"), 0o140000);
        assert_eq!(kind("fifo"), 0o010000);
    }
    #[test]
    fn names_lose_only_what_changes_between_runs() {
        for (path, stable) in [
            (
                "s/agent-guard/deny-path-regex-literal-3.13.9:16777230:1795711893.046232510:L::",
                "s/agent-guard/deny-path-regex-literal-#.#.#:#:#.#:L::",
            ),
            (
                "t/agent-guard-warnings-501/infrastructure-parity",
                "t/agent-guard-warnings-#/infrastructure-parity",
            ),
            ("t/feed/decade", "t/feed/decade"),
        ] {
            assert_eq!(stable_name(path), stable);
        }
    }
    #[test]
    fn decisions_are_fixed_words() {
        for (status, stdout, word) in [
            (2, "", "block"),
            (0, "", "allow"),
            (7, "partial", "exit-7"),
            (0, "plain text", "text"),
            (
                0,
                r#"{"decision":"block","hookSpecificOutput":{"additionalContext":"x"}}"#,
                "block+context",
            ),
            (
                0,
                r#"{"hookSpecificOutput":{"permissionDecision":"deny"}}"#,
                "permission-deny",
            ),
            (
                0,
                r#"{"hookSpecificOutput":{"permissionDecision":"a value"}}"#,
                "permission-other",
            ),
            (
                0,
                r#"{"hookSpecificOutput":{"updatedToolOutput":{"stdout":"x"}}}"#,
                "rewrite-output",
            ),
            (0, r#"{"systemMessage":"x"}"#, "message"),
            (0, "{}", "json"),
        ] {
            assert_eq!(decision(status, stdout.as_bytes()), word);
        }
    }
    #[test]
    fn a_step_is_what_it_changed_without_times_and_identities() {
        let files = |rows: &[(&str, &str)]| -> BTreeMap<String, Entry> {
            rows.iter()
                .map(|(path, text)| (path.to_string(), (0o600, text.as_bytes().to_vec())))
                .collect()
        };
        let event = |id: &str, time: u32, outcome: &str| {
            format!(
                r#"{{"schema":1,"run_id":"{id}","time":{time},"command":"hook-pre-tool","outcome":"{outcome}","duration_seconds":{}}}"#,
                time % 3
            )
        };
        let cache = "s/agent-guard/deny-path-regex-literal";
        let before = files(&[(cache, "old"), ("t/gone", "x")]);
        let step = |id: &str, time: u32, outcome: &str, marker: &str, notice: &str| {
            transition(
                &before,
                &files(&[
                    (cache, "new"),
                    (
                        &format!("s/agent-guard/event-{time}-{id}"),
                        &event(id, time, outcome),
                    ),
                    ("t/agent-guard-warnings-501/infrastructure-s1", marker),
                    ("t/agent-guard-warnings-501/blocked-injection-1", notice),
                ]),
            )
        };
        let a = step(
            "1795713608-FzTsrM",
            1795713608,
            "blocked",
            "1795713608
",
            "notice text
",
        );
        assert_eq!(
            a,
            step(
                "1795713609-2dTrm2",
                1795713609,
                "blocked",
                "1795713609
",
                "notice text
"
            )
        );
        assert_ne!(
            a,
            step(
                "1795713608-FzTsrM",
                1795713608,
                "pass",
                "1795713608
",
                "notice text
"
            )
        );
        assert_ne!(
            a,
            step(
                "1795713608-FzTsrM",
                1795713608,
                "blocked",
                "1795713608
",
                "other text
"
            )
        );
        let names: Vec<_> = a
            .iter()
            .map(|(label, name, _, _)| (*label, name.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("audit-event", "s/agent-guard/event"),
                ("cache", cache),
                ("removed", "t/gone"),
                (
                    "temporary-file",
                    "t/agent-guard-warnings-#/blocked-injection-1"
                ),
                (
                    "temporary-file",
                    "t/agent-guard-warnings-#/infrastructure-s1"
                ),
            ]
        );
    }

    #[test]
    fn a_policy_audit_record_is_compared_without_its_time_and_run() {
        let record = |id: &str, time: u32, decision: &str| {
            format!(
                r#"{{"schema":1,"time":{time},"run_id":"{id}","pack":"p","rule":"r","decision":"{decision}"}}"#
            )
        };
        let log = |id: &str, time: u32, decision: &str| {
            change(
                "s/agent-guard/policy-audit.jsonl",
                &(0o600, record(id, time, decision).into_bytes()),
            )
        };
        let a = log("1795713608-FzTsrM", 1795713608, "audit");
        assert_eq!(a, log("1795713609-2dTrm2", 1795713609, "audit"));
        assert_ne!(a, log("1795713608-FzTsrM", 1795713608, "deny"));
        assert_eq!(
            (a.0, a.1.as_str()),
            ("policy-audit", "s/agent-guard/policy-audit.jsonl")
        );
    }

    #[test]
    fn an_audit_record_is_compared_as_written_but_for_its_run_values() {
        let line =
            br#"{"schema":1,"time":17,"run_id":"1-a\"b","reason":null,"duration_seconds":0.5}"#;
        assert_eq!(
            blank_run_values(line),
            br#"{"schema":1,"time":0,"run_id":0,"reason":null,"duration_seconds":0}"#.to_vec()
        );
        // A re-serialized record (key order, spacing) is not the same text.
        let spaced =
            br#"{"schema":1, "time":17,"run_id":"1-a\"b","reason":null,"duration_seconds":0.5}"#;
        assert_ne!(blank_run_values(spaced), blank_run_values(line));
    }

    #[test]
    fn what_is_compared_depends_on_where_a_file_is() {
        let entry = |mode: u32, text: &str| (mode, text.as_bytes().to_vec());
        // Content counts everywhere but in caches and where Git keeps times.
        for (path, compared) in [
            ("s/agent-guard/deny-path-regex-literal-3.13.9:1:2", false),
            ("s/agent-guard/pending-notice", true),
            ("t/agent-guard-warnings-501/blocked-injection-1", true),
            ("home/left-behind", true),
            ("repo/notes.md", true),
            // The index arrives here as Git lists it, without file times.
            ("repo/.git/index", true),
            ("left-behind", true),
            ("repo/.git/logs/HEAD", false),
            ("repo/.git/objects/ab/cdef", false),
            ("repo/.git/HEAD", true),
            ("repo/.git/config", true),
            ("repo/.git/refs/heads/main", true),
        ] {
            assert_eq!(
                change(path, &entry(0o600, "one")) != change(path, &entry(0o600, "two")),
                compared,
                "{path}"
            );
            // Permission bits count everywhere, caches included.
            assert_ne!(
                change(path, &entry(0o600, "one")),
                change(path, &entry(0o644, "one")),
                "{path}"
            );
        }
        assert_eq!(
            change("t/left-empty/", &entry(0o700, "")).0,
            "temporary-directory"
        );
        assert_eq!(change("home/x", &entry(0o600, "")).0, "home-file");
    }
    #[test]
    fn the_reap_marker_loses_only_its_times() {
        let marker = |text: &str| {
            change(
                "s/agent-guard/rundir-reap",
                &(0o600, text.as_bytes().to_vec()),
            )
        };
        assert_eq!(
            marker("1795700000 /sandbox/t\n1795700001 /tmp\n"),
            marker("1795700042 /sandbox/t\n1795700043 /tmp\n")
        );
        assert_ne!(
            marker("1795700000 /sandbox/t\n"),
            marker("1795700000 /tmp\n")
        );
        assert_ne!(
            marker("1795700000 /sandbox/t\n"),
            marker("1795700000 /sandbox/t\n1795700000 /tmp\n")
        );
        assert_eq!(marker("1795700000 /sandbox/t\n").0, "state-file");
    }
    #[test]
    fn a_signal_is_not_an_exit_status() {
        assert_eq!(decision(-15, b""), "signal-15");
        assert_ne!(decision(-15, b""), decision(-9, b""));
        assert_eq!(decision(143, b""), "exit-143");
    }
}
