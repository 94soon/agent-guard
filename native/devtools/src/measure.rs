use crate::common::*;
use secret_filter_fake::{fake, seed};
use serde_json::{json, Value};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

/// What the children of this process used, all of them together.
fn children_usage() -> Result<Value> {
    let mut u = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    ensure(
        unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, u.as_mut_ptr()) } == 0,
        "getrusage failed",
    )?;
    let u = unsafe { u.assume_init() };
    let seconds = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    // macOS counts bytes, Linux KiB.
    let unit = if cfg!(target_os = "macos") { 1024 } else { 1 };
    Ok(json!({
        "user_cpu_seconds": seconds(u.ru_utime),
        "system_cpu_seconds": seconds(u.ru_stime),
        "max_child_peak_rss_kib": u.ru_maxrss / unit,
    }))
}

/// Runs one command and writes its time and resources to a file. It is a
/// process of its own, so the usage of its children is that of the command.
pub fn resource_sample(args: &Args) -> Result<()> {
    ensure(
        args.values.len() >= 2,
        "resource-sample destination command [args...]",
    )?;
    let start = Instant::now();
    let status = Command::new(&args.values[1])
        .args(&args.values[2..])
        .status()?;
    let mut row = children_usage()?;
    row["wall_seconds"] = json!(start.elapsed().as_secs_f64());
    write_json(&args.values[0], &row)?;
    std::process::exit(
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)),
    );
}

/// One call to time: its name, the arguments of the CLI, what it reads on
/// standard input, and the text of the file `exec` prints.
struct Case {
    name: &'static str,
    args: &'static [&'static str],
    input: Value,
    file: String,
}

/// Every case but the clean ones holds `secret`, which the answer must mask.
fn cases(secret: &str) -> Vec<Case> {
    let hook = |name, response: String| Case {
        name,
        args: &["hook-post-tool"],
        input: json!({"tool_name": "mcp__latency__read", "tool_response": response}),
        file: String::new(),
    };
    let exec = |name, file: String| Case {
        name,
        args: &["exec", "--", "cat"],
        input: Value::Null,
        file,
    };
    let clean = "ordinary status: build passed";
    vec![
        exec("exec-clean", clean.into()),
        exec(
            "exec-multiline",
            format!("{}\n API_KEY={secret}", "a".repeat(260_000)),
        ),
        exec(
            "exec-long-quoted-secret",
            format!(
                " API_KEY='{}{secret}\n{}'",
                "a".repeat(30_000),
                "b".repeat(30_000)
            ),
        ),
        Case {
            name: "pre-unknown-tool",
            args: &["hook-pre-tool"],
            input: json!({"tool_name": "future_tool", "tool_input": {}}),
            file: String::new(),
        },
        hook("small-clean", clean.into()),
        hook(
            "dense-controls",
            format!("{} API_KEY={secret}", "a\u{1f}".repeat(40_000)),
        ),
    ]
}

/// Whether the answer is right for the case. How much of a text around the
/// secret an answer replaces differs between versions and is not checked here.
fn right_answer(case: &Case, secret: &str, output: &[u8]) -> bool {
    let input = case.input.to_string() + &case.file;
    let output = String::from_utf8_lossy(output);
    if input.contains(secret) {
        output.contains("[REDACTED]") && !output.contains(secret)
    } else {
        output.trim_end_matches('\n') == case.file
    }
}

/// Times the cases with two versions of the CLI in alternating order. A
/// baseline from before the CLI searched for secrets itself needs `--scanner`,
/// a program named `gitleaks`.
pub fn latency(args: &Args) -> Result<()> {
    let runs = args.positive("--runs", 5)?;
    let timeout: f64 = args.opt("--timeout", "30").parse()?;
    let secret = fake("token", seed());
    let mut cases = cases(secret.value());
    let selected = args.all("--case");
    for name in &selected {
        ensure(
            cases.iter().any(|case| case.name == name),
            format!("unknown case: {name}"),
        )?;
    }
    if !selected.is_empty() {
        cases.retain(|case| selected.iter().any(|name| name == case.name));
    }

    let mut path = std::env::var("PATH")?;
    if let Ok(scanner) = args.get("--scanner") {
        let scanner = absolute(scanner)?;
        let folder = scanner
            .strip_suffix("/gitleaks")
            .ok_or("the scanner must be named gitleaks to be found on PATH")?;
        path = format!("{folder}:{path}");
    }
    let mut binaries = Vec::new();
    if let Ok(baseline) = args.get("--baseline") {
        binaries.push(("baseline", absolute(baseline)?));
    }
    binaries.push(("candidate", absolute(args.opt("--binary", cli()?))?));

    let mut hashes = json!({});
    for (label, binary) in &binaries {
        hashes[label] = json!(cli_digest(Path::new(binary))?);
    }
    let mut report = json!({
        "platform": version(&["uname", "-a"])?,
        "jq_version": version(&["jq", "--version"])?,
        "runs": runs,
        "host": "claude",
        "binary_sha256": hashes,
        "resources": "CPU includes waited-for descendants; RSS is the largest single child, not the sum of the tree",
        "cases": [],
    });
    let directory = tempfile::tempdir()?;
    let home = directory.path().join("home");
    std::fs::create_dir(&home)?;
    let file = directory.path().join("output");
    let sample_path = directory.path().join("sample.json");
    for case in &cases {
        std::fs::write(&file, &case.file)?;
        let input = serde_json::to_vec(&case.input)?;
        let mut samples = json!({"baseline": [], "candidate": []});
        for run in 0..runs {
            let mut order: Vec<_> = binaries.iter().collect();
            if run % 2 == 1 {
                order.reverse();
            }
            for (label, binary) in order {
                let mut command = vec![
                    std::env::current_exe()?.display().to_string(),
                    "resource-sample".into(),
                    sample_path.display().to_string(),
                    binary.clone(),
                ];
                command.extend(case.args.iter().map(|arg| arg.to_string()));
                if case.args[0] == "exec" {
                    command.push(file.display().to_string());
                }
                let state = directory
                    .path()
                    .join(format!("{}-{label}-{run}", case.name));
                let mut env = Env::from([
                    ("PATH".into(), path.clone()),
                    ("HOME".into(), home.display().to_string()),
                    ("XDG_STATE_HOME".into(), state.display().to_string()),
                    ("AGENT_GUARD_HOOK_HOST".into(), "claude".into()),
                    ("AGENT_GUARD_LOG_MODE".into(), "off".into()),
                    ("AGENT_GUARD_RELEASE_CHECK".into(), "off".into()),
                ]);
                if *label == "baseline" {
                    // v3.7.0 and later masked with their own program only on request.
                    env.insert("AGENT_GUARD_EXPERIMENTAL_REDACTOR".into(), "rust".into());
                }
                let (_, output) = checked(&command, &input, &env, Some(directory.path()), timeout)?;
                ensure(
                    right_answer(case, secret.value(), &output),
                    format!("{label}: wrong answer for {}", case.name),
                )?;
                let sample = read_json(&sample_path)?;
                let seconds = number(&sample["wall_seconds"]);
                eprintln!("{label} {} {seconds:.3}s", case.name);
                samples[label].as_array_mut().unwrap().push(sample);
            }
        }
        let mut row =
            json!({"name": case.name, "verified": true, "seconds": {}, "resource_usage": {}});
        for (label, _) in &binaries {
            let samples = samples[label].as_array().unwrap();
            for key in samples[0].as_object().unwrap().keys() {
                let numbers: Vec<_> = samples.iter().map(|sample| number(&sample[key])).collect();
                let summary = json!({"median": median(numbers.clone()), "samples": numbers});
                if key == "wall_seconds" {
                    row["seconds"][label] = summary;
                } else {
                    row["resource_usage"][label][key] = summary;
                }
            }
        }
        report["cases"].as_array_mut().unwrap().push(row);
    }
    emit(&report)
}
