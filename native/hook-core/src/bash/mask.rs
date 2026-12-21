//! A masked view is only for a confirmed protected target of a single
//! literal cat. Only a successful scan can publish the rendered bytes.

use super::allow::{matches_deny, normalize};
use super::protected::{masked_block, View};
use crate::*;
use std::process::Command;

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

fn render(dir: &Path, path: &[u8], kind: &str, input: &[u8]) -> Step<Option<Vec<u8>>> {
    let mut cmd = if kind == "json" {
        let mut jq = Command::new(path_lookup(path, "jq")?);
        jq.args([
            "-s", "--arg", "mode", "text", "--arg", "marker", "[MASKED]", "--arg", "reveal", "",
            "--arg", "open", "", "--arg", "close", "",
        ])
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
                "mode=text",
                "-v",
                "marker=[MASKED]",
                "-v",
                colon,
                "-v",
                "want_file=",
                "-v",
                "show_open=",
                "-v",
                "show_close=",
            ])
            .arg(program(&["MASK_FILE_AWK_LIB", parser])?);
        awk
    };
    let (status, output) = filter_output(
        &mut cmd,
        dir,
        input,
        OUTPUT_LIMIT,
        ["mask-start", "mask-timeout"],
    )?;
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

fn view(file: &Path, env: &Env, dir: &Path, scan: impl FnOnce(&[u8]) -> Step<()>) -> Step<View> {
    let Some(kind) = format(file) else {
        return Ok(View::Unsupported);
    };
    let Some(input) = read_file(file) else {
        return Ok(View::Unsupported);
    };
    let Some(mut output) = render(dir, &env.path, kind, &input)? else {
        return Ok(View::Unsupported);
    };
    if output.len() > VIEW_LIMIT {
        return Ok(View::TooLarge);
    }
    // As with personal settings, a custom policy needs the complete rule
    // engine. Never display a partial view without those rules.
    for name in ["mask-deny-values.txt", "mask-allow-keys.txt"] {
        let rule = Path::new(&env.home).join(".config/agent-guard").join(name);
        if !matches!(fs::symlink_metadata(rule), Err(e) if e.kind() == ErrorKind::NotFound) {
            return Err("mask-policy");
        }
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
    let result = view(&file, env, &rundir()?, |bytes| {
        let here = shell_pwd()?;
        scan_clean(env, root, gitleaks, version, bytes, ScanFrom::Hook(&here))
    })?;
    Ok(Some(masked_block(name, result)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{cases, Outcome};
    use crate::tests::{fresh_dir, RUNDIR_TEST};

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

    #[test]
    fn only_a_clean_rendered_view_can_be_shown() {
        let _lock = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("masked");
        let env = Env {
            home: dir.to_str().unwrap().to_owned(),
            path: std::env::var_os("PATH").unwrap().as_bytes().to_vec(),
            state_dir: String::new(),
            tmpdir: String::new(),
            gitleaks_dir: String::new(),
        };
        for (name, input) in [
            ("a.env", "PORT=1234\n"),
            ("a.ini", "PORT=1234\n"),
            ("a.yaml", "PORT: 1234\n"),
            (".npmrc", "PORT=1234\n"),
            ("a.json", r#"{"PORT":1234}"#),
        ] {
            let path = dir.join(name);
            fs::write(&path, input).unwrap();
            let result = view(&path, &env, &dir, |bytes| {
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
            let result = view(&path, &env, &dir, |_| Err(reason)).unwrap();
            assert!(matches!(
                (reason, result),
                ("scan-finding", View::Sensitive) | ("scan-status", View::Unavailable)
            ));
        }
        for (size, supported) in [(7000, true), (65537, false)] {
            fs::write(&path, format!("{}=x\n", "A".repeat(size))).unwrap();
            let result = view(&path, &env, &dir, |_| panic!("unexpected scan")).unwrap();
            assert!(matches!(
                (supported, result),
                (true, View::TooLarge) | (false, View::Unsupported)
            ));
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
