//! A masked view is only for a confirmed protected target of a single
//! literal cat. Only a successful scan can publish the rendered bytes.

use super::allow::{matches_deny, normalize};
use super::protected::{masked_block, View};
use crate::*;
use std::process::Command;

mod rules;

const FILE_LIMIT: u64 = 65536;
const VIEW_LIMIT: usize = 6144;

fn operand(command: &str) -> Option<&str> {
    let blank = [' ', '\t'];
    let rest = command
        .trim_matches(blank)
        .strip_prefix("cat")?
        .strip_prefix(blank)?
        .trim_start_matches(blank);
    let after = rest.strip_prefix("--").and_then(|s| s.strip_prefix(blank));
    let file = after.unwrap_or(rest).trim_start_matches(blank);
    if file.is_empty()
        || file == "-"
        || after.is_none() && file.starts_with('-')
        || file.starts_with('~') && file != "~" && !file.starts_with("~/")
        || !file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/~+@-".contains(&b))
    {
        return None;
    }
    Some(file)
}

fn target(command: &str, cwd: &Path, home: &[u8]) -> Option<PathBuf> {
    let name = normalize(operand(command)?.as_bytes(), home);
    let path = cwd.join(OsStr::from_bytes(&name));
    let resolved = fs::canonicalize(&path).ok();
    if !matches_deny(&name)
        && !resolved
            .as_ref()
            .is_some_and(|p| matches_deny(p.as_os_str().as_bytes()))
    {
        return None;
    }
    Some(resolved.unwrap_or(path))
}

fn format(file: &Path) -> Option<&'static str> {
    let name = file.file_name()?.to_str()?;
    Some(match name {
        _ if name.ends_with(".json") => "json",
        _ if name.ends_with(".yaml") || name.ends_with(".yml") => "yaml",
        ".npmrc" => "npmrc",
        ".pypirc" => "ini",
        "credentials" | "config" if file.parent()?.file_name()? == ".aws" => "ini",
        _ if [".ini", ".cfg", ".cnf", ".conf"]
            .iter()
            .any(|s| name.ends_with(s)) =>
        {
            "ini"
        }
        _ if name.ends_with(".envrc") => return None,
        ".flaskenv" | ".dev.vars" => "dotenv",
        _ if name.ends_with(".env")
            || name.starts_with(".env.")
            || name.starts_with(".flaskenv.")
            || name.starts_with(".dev.vars.") =>
        {
            "dotenv"
        }
        _ => return None,
    })
}

// Use the CLI's exact format parsers, from the reviewed embedded bytes.
// No shell or untrusted source is involved in building a program.
pub(super) fn program(names: &[&str]) -> Step<OsString> {
    use std::os::unix::ffi::OsStringExt;
    let mut bytes = Vec::new();
    for name in names {
        let key = format!("\n{name}='");
        let part = unique_at(CLI_BIN, key.as_bytes())
            .and_then(|i| quoted_word_from(&CLI_BIN[i + key.len()..]))
            .ok_or("mask-program")?;
        bytes.extend(part);
    }
    Ok(OsString::from_vec(bytes))
}

struct Render<'a> {
    mode: &'a str,
    marker: &'a str,
    open: &'a str,
    close: &'a str,
    want: &'a [u8],
}

const MASK: Render<'static> = Render {
    mode: "text",
    marker: "[MASKED]",
    open: "",
    close: "",
    want: b"",
};

fn render(
    dir: &Path,
    path: &[u8],
    kind: &str,
    input: &[u8],
    options: Render<'_>,
) -> Step<Option<Vec<u8>>> {
    let Render {
        mode,
        marker,
        open,
        close,
        want,
    } = options;
    let _want = if want.is_empty() || kind == "json" {
        None
    } else {
        Some(rules::Scratch::create(dir, SCAN_FILES[2], want)?)
    };
    let mut cmd = if kind == "json" {
        let mut jq = Command::new(path_lookup(path, "jq")?);
        jq.args([
            if mode == "paths" { "-rs" } else { "-s" },
            "--arg",
            "mode",
            mode,
            "--arg",
            "marker",
            marker,
            "--arg",
            "reveal",
        ])
        .arg(OsStr::from_bytes(trim_newlines(want)))
        .args(["--arg", "open", open, "--arg", "close", close])
        .arg(program(&["JQ_WALK", "MASK_FILE_JQ"])?);
        jq
    } else {
        let mut awk = Command::new(path_lookup(path, "awk")?);
        let parser = match kind {
            "dotenv" => "MASK_FILE_AWK_DOTENV",
            "yaml" => "MASK_FILE_AWK_YAML",
            _ => "MASK_FILE_AWK_INI",
        };
        let colon = if kind == "npmrc" {
            "colon_keys=1"
        } else {
            "colon_keys=0"
        };
        awk.env("LC_ALL", "C")
            .args([
                "-v",
                &format!("mode={mode}"),
                "-v",
                &format!("marker={marker}"),
                "-v",
                colon,
                "-v",
                &format!(
                    "want_file={}",
                    if want.is_empty() { "" } else { SCAN_FILES[2] }
                ),
                "-v",
                &format!("show_open={open}"),
                "-v",
                &format!("show_close={close}"),
            ])
            .arg(program(&["MASK_FILE_AWK_LIB", parser])?);
        awk
    };
    let (status, output) = filter_output(&mut cmd, dir, input, OUTPUT_LIMIT, "mask-start")?;
    Ok((status == Some(0)).then_some(output))
}

fn read_file(file: &Path) -> Option<Vec<u8>> {
    if !fs::symlink_metadata(file).ok()?.is_file() {
        return None;
    }
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NONBLOCK)
        .open(file)
        .ok()?;
    let meta = handle.metadata().ok()?;
    if !meta.is_file() || meta.len() > FILE_LIMIT {
        return None;
    }
    let mut bytes = Vec::new();
    handle.take(FILE_LIMIT + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= FILE_LIMIT).then_some(bytes)
}

fn view(
    file: &Path,
    env: &Env,
    dir: &Path,
    cwd: &Path,
    extra: Option<&Path>,
    warning: &mut String,
    mut scan: impl FnMut(&[u8]) -> Step<()>,
) -> Step<View> {
    let Some(kind) = format(file) else {
        return Ok(View::Unsupported);
    };
    let Some(input) = read_file(file) else {
        return Ok(View::Unsupported);
    };
    let Some(mut output) = render(dir, &env.path, kind, &input, MASK)? else {
        return Ok(View::Unsupported);
    };
    if output.len() > VIEW_LIMIT {
        return Ok(View::TooLarge);
    }
    let policy = rules::Rules {
        dir,
        env,
        file,
        kind,
    };
    let mut deny = Vec::new();
    if let Some(why) = policy.deny(extra, &mut output, &mut deny)? {
        return Ok(View::RuleError(why));
    }
    if output.len() > VIEW_LIMIT {
        return Ok(View::TooLarge);
    }
    if let Some(mut shown) = policy.allow(cwd, &deny, &output, warning)? {
        let why = if shown.len() > VIEW_LIMIT {
            "is too large"
        } else {
            shown.push(b'\n');
            if scan(&shown).is_ok() {
                shown.pop();
                return Ok(View::Masked(
                    String::from_utf8(shown).map_err(|_| "mask-bytes")?,
                ));
            }
            "contains secret-like text or could not be scanned"
        };
        *warning=format!("agent-guard: the view showing the mask-allow-keys.txt values {why}; every value stays masked\n");
    }
    if !output.is_empty() {
        output.push(b'\n');
        match scan(&output) {
            Ok(()) => (),
            Err("scan-finding") => return Ok(View::Sensitive),
            Err("scan-status" | "scan-output") => return Ok(View::Unavailable),
            Err(e) => return Err(e),
        }
        output.pop();
    }
    Ok(View::Masked(
        String::from_utf8(output).map_err(|_| "mask-bytes")?,
    ))
}

pub(super) fn block(
    command: &str,
    cwd: &Path,
    env: &Env,
    root: &Path,
    gitleaks: &str,
    version: &str,
) -> Step<Option<String>> {
    let Some(file) = target(command, cwd, env.home.as_bytes()) else {
        return Ok(None);
    };
    let name = file.to_str().ok_or("mask-path")?;
    if name.contains('\n') {
        return Err("mask-path");
    }
    let extra = std::env::var_os("AGENT_GUARD_MASK_DENY_VALUES")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut warning = String::new();
    let result = view(
        &file,
        env,
        &rundir()?,
        cwd,
        extra.as_deref(),
        &mut warning,
        |bytes| {
            let here = shell_pwd()?;
            scan_clean(env, root, gitleaks, version, bytes, ScanFrom::Hook(&here))
        },
    )?;
    Ok(Some(masked_block(name, result, &warning)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{cases, Outcome};
    use crate::tests::fresh_dir;

    #[test]
    fn cat_targets_match_the_shell() {
        for case in cases("cat_mask_target") {
            let path = target(&case.input, Path::new("/fixture"), b"/h");
            let got = Outcome {
                status: i32::from(path.is_none()),
                stdout: path.unwrap_or_default().as_os_str().as_bytes().to_vec(),
                stderr: vec![],
                globals: vec![],
            };
            for (locale, expected) in case.outcomes {
                assert_eq!(got, expected, "{locale} {:?}", case.input);
            }
        }
    }

    fn environment(dir: &Path) -> Env {
        Env {
            home: dir.to_str().unwrap().to_owned(),
            path: b"/usr/bin:/bin".to_vec(),
            state_dir: String::new(),
            tmpdir: String::new(),
            gitleaks_dir: String::new(),
        }
    }

    #[test]
    fn masked_views_match_each_shell_scan_status() {
        let _lock = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("views");
        let env = environment(&dir);
        for case in cases("masked_view") {
            let (name, input) = case.input.split_once('\n').unwrap();
            let path = dir.join(name);
            fs::write(&path, input).unwrap();
            let mut warning = String::new();
            let result = view(&path, &env, &dir, &dir, None, &mut warning, |_| match case
                .mode
                .as_str()
            {
                "0" => Ok(()),
                "1" => Err("scan-finding"),
                _ => Err("scan-status"),
            })
            .unwrap();
            let (status, stdout) = match result {
                View::Masked(v) => (0, v.into_bytes()),
                View::Unsupported => (10, vec![]),
                View::TooLarge => (11, vec![]),
                View::Sensitive => (12, vec![]),
                View::Unavailable => (13, vec![]),
                View::RuleError(s) => (14, s.into_bytes()),
            };
            let got = Outcome {
                status,
                stdout,
                stderr: warning.into_bytes(),
                globals: vec![],
            };
            for (locale, expected) in case.outcomes {
                assert_eq!(got, expected, "{locale} {name}, scan {}", case.mode);
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_a_clean_rendered_view_can_be_shown() {
        let _lock = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fs::canonicalize(fresh_dir("masked")).unwrap();
        let env = environment(&dir);
        for (name, input) in [
            ("a.env", "PORT=1234\n"),
            ("a.ini", "PORT=1234\n"),
            ("a.yaml", "PORT: 1234\n"),
            (".npmrc", "PORT=1234\n"),
            ("a.json", r#"{"PORT":1234}"#),
        ] {
            let path = dir.join(name);
            fs::write(&path, input).unwrap();
            let result = view(&path, &env, &dir, &dir, None, &mut String::new(), |bytes| {
                assert!(!holds(bytes, b"1234"));
                assert!(holds(bytes, b"[MASKED]"));
                Ok(())
            })
            .unwrap();
            assert!(
                matches!(result,View::Masked(ref s) if s.contains("[MASKED]")),
                "{name}"
            );
        }
        let path = dir.join("a.env");
        for reason in ["scan-finding", "scan-status"] {
            let result = view(&path, &env, &dir, &dir, None, &mut String::new(), |_| {
                Err(reason)
            })
            .unwrap();
            assert!(matches!(
                (reason, result),
                ("scan-finding", View::Sensitive) | ("scan-status", View::Unavailable)
            ));
        }
        for (size, supported) in [(7000, true), (65537, false)] {
            fs::write(&path, format!("{}=x\n", "A".repeat(size))).unwrap();
            let result = view(&path, &env, &dir, &dir, None, &mut String::new(), |_| {
                panic!("unexpected scan")
            })
            .unwrap();
            assert!(matches!(
                (supported, result),
                (true, View::TooLarge) | (false, View::Unsupported)
            ));
        }
        let work = dir.join("project");
        let config = dir.join(".config/agent-guard");
        fs::create_dir(&work).unwrap();
        fs::create_dir_all(&config).unwrap();
        let deny = config.join("mask-deny-values.txt");
        fs::write(&path, "# example 1234\nPORT=1234\n").unwrap();
        let missing = view(
            &path,
            &env,
            &dir,
            &work,
            Some(&deny),
            &mut String::new(),
            |_| panic!("a missing required rule must block before scan"),
        )
        .unwrap();
        assert!(
            matches!(missing, View::RuleError(s) if s == "the file AGENT_GUARD_MASK_DENY_VALUES names could not be read")
        );
        fs::write(&deny, "^PORT\n").unwrap();
        let denied = view(&path, &env, &dir, &work, None, &mut String::new(), |_| {
            panic!("refused rule must block before scan")
        })
        .unwrap();
        assert!(
            matches!(denied,View::RuleError(ref s) if s=="mask-deny-values.txt line 1: the rule matches a key or other text outside values and comments")
        );
        fs::write(&deny, "1234\n").unwrap();
        let clean = view(&path, &env, &dir, &work, None, &mut String::new(), |b| {
            assert!(!holds(b, b"1234"));
            Ok(())
        })
        .unwrap();
        assert!(matches!(clean,View::Masked(ref s) if s=="# example [MASKED]\nPORT=[MASKED]\n"));
        #[cfg(target_os = "macos")]
        {
            // Allow rules depend on the host ACL and the work tree.
            let allow = config.join("mask-allow-keys.txt");
            fs::write(&allow, "^PORT$\n").unwrap();
            fs::write(&path, "PORT=1234\nOTHER=4567\n").unwrap();
            let clean = view(&path, &env, &dir, &work, None, &mut String::new(), |b| {
                assert!(!holds(b, b"1234"));
                Ok(())
            })
            .unwrap();
            assert!(matches!(clean,View::Masked(ref s) if !s.contains("1234")));
            fs::write(&deny, b"").unwrap();
            let mut warning = String::new();
            let untrusted = view(&path, &env, &dir, &dir, None, &mut warning, |b| {
                assert!(!holds(b, b"1234"));
                Ok(())
            })
            .unwrap();
            assert!(matches!(untrusted, View::Masked(s) if s == "PORT=[MASKED]\nOTHER=[MASKED]\n"));
            assert_eq!(warning, "agent-guard: mask-allow-keys.txt is inside the repository or the working directory; every value stays masked\n");
            let shown = view(&path, &env, &dir, &work, None, &mut String::new(), |_| {
                Ok(())
            })
            .unwrap();
            assert!(matches!(shown,View::Masked(ref s) if s=="PORT=1234\nOTHER=[MASKED]\n"));
            let mut warning = String::new();
            let mut scans = 0;
            let fallback = view(&path, &env, &dir, &work, None, &mut warning, |bytes| {
                scans += 1;
                if holds(bytes, b"1234") {
                    Err("scan-finding")
                } else {
                    Ok(())
                }
            })
            .unwrap();
            assert_eq!(scans, 2);
            assert!(warning.contains("every value stays masked"));
            assert!(matches!(fallback,View::Masked(ref s) if !s.contains("1234")));
            // The CLI answers for a path it may take another way.
            let target = config.join("allow\n");
            fs::rename(&allow, &target).unwrap();
            std::os::unix::fs::symlink(&target, &allow).unwrap();
            let left = view(&path, &env, &dir, &work, None, &mut String::new(), |_| {
                Ok(())
            });
            assert!(matches!(left, Err("mask-policy")));
        }
        for name in SCAN_FILES {
            assert!(!dir.join(name).exists());
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
