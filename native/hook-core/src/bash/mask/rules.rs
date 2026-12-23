//! User mask rules. The two named inputs are private and live only for
//! a single filter call. The original and revealed bytes use unlinked files.
use super::*;
use std::fmt::Write as _;

const POLICY: &str = "mask-policy";
const DENY: &str = "mask-deny-values.txt";
const ALLOW: &str = "mask-allow-keys.txt";

pub(super) struct Scratch(PathBuf);

impl Scratch {
    pub(super) fn create(dir: &Path, name: &str, bytes: &[u8]) -> Step<Self> {
        let path = dir.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| POLICY)?;
        let scratch = Self(path);
        file.write_all(bytes).map_err(|_| POLICY)?;
        Ok(scratch)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn collect(path: &Path, label: &str, list: &mut Vec<u8>) -> Step<bool> {
    // An allow source is already resolved and checked. Never follow a
    // replacement link after that check.
    let file = if label == ALLOW {
        path.to_owned()
    } else if let Ok(real) = fs::canonicalize(path) {
        real
    } else {
        return Ok(false);
    };
    if !fs::symlink_metadata(&file).is_ok_and(|m| m.is_file()) {
        return Ok(false);
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NONBLOCK)
        .open(file)
    else {
        return Ok(false);
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    file.take(INPUT_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| POLICY)?;
    if bytes.len() > INPUT_LIMIT || bytes.contains(&0) {
        return Err(POLICY);
    }
    let mut count = 0;
    for (i, s) in bytes.split(|&c| c == b'\n').enumerate() {
        let s = s.strip_suffix(b"\r").unwrap_or(s);
        if matches!(s.iter().find(|c| !b" \t".contains(c)), None | Some(b'#')) {
            continue;
        }
        list.extend(format!("{label}\t{}\t", i + 1).as_bytes());
        list.extend(s);
        list.push(b'\n');
        count += 1;
        if count > 64 {
            break;
        }
    }
    Ok(true)
}

fn token() -> Step<String> {
    let mut buf = [0; 12];
    fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut buf))
        .map_err(|_| "random")?;
    let mut token = String::new();
    for b in buf {
        write!(token, "{b:02x}").unwrap();
    }
    Ok(token)
}

fn culprit(bytes: &[u8]) -> Step<String> {
    let (label, line) = std::str::from_utf8(bytes)
        .map_err(|_| POLICY)?
        .lines()
        .rev()
        .find_map(|line| line.split_once('\t'))
        .ok_or(POLICY)?;
    if !matches!(label, DENY | ALLOW | "AGENT_GUARD_MASK_DENY_VALUES")
        || !line.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(POLICY);
    }
    Ok(format!("{label} line {line}"))
}

pub(super) struct Rules<'a> {
    pub dir: &'a Path,
    pub env: &'a Env,
    pub file: &'a Path,
    pub kind: &'a str,
}

impl Rules<'_> {
    fn run(
        &self,
        script: &str,
        vars: &[(&str, &str)],
        files: &[&str],
        input: &[u8],
    ) -> Step<(Option<i32>, Vec<u8>)> {
        let mut cmd = Command::new(path_lookup(&self.env.path, "awk")?);
        cmd.env_clear().env("LC_ALL", "C");
        for (key, value) in vars {
            cmd.arg("-v").arg(format!("{key}={value}"));
        }
        cmd.arg(program(&["MASK_RULES_AWK_LIB", script])?)
            .args(files);
        if !files.is_empty() {
            cmd.arg("-");
        }
        filter_output(
            &mut cmd,
            self.dir,
            input,
            OUTPUT_LIMIT,
            ["mask-start", "mask-timeout"],
        )
    }

    fn check(&self, rules: &[u8]) -> Step<Option<String>> {
        let (code, reason) = self.run(
            "MASK_RULES_AWK_SHAPE",
            &[("max", "64"), ("max_bytes", "256")],
            &[],
            rules,
        )?;
        if code != Some(0) {
            return Err(POLICY);
        }
        if !reason.is_empty() {
            return Ok(Some(String::from_utf8(reason).map_err(|_| POLICY)?));
        }
        let (status, out) = self.run("MASK_RULES_AWK_COMPILE", &[], &[], rules)?;
        let why = match (
            status,
            out.strip_suffix(b"\n")
                .unwrap_or(&out)
                .rsplit(|&b| b == b'\n')
                .next(),
        ) {
            (Some(0), Some(b"ok")) => return Ok(None),
            (Some(0), Some(b"empty")) => "the rule matches empty text",
            _ => "the rule is not a valid extended regular expression",
        };
        Ok(Some(format!("{}: {why}", culprit(&out)?)))
    }

    fn rerender(&self, options: Render<'_>) -> Step<Vec<u8>> {
        let input = read_file(self.file).ok_or(POLICY)?;
        render(self.dir, &self.env.path, self.kind, &input, options)?.ok_or(POLICY)
    }

    pub(super) fn deny(
        &self,
        extra: Option<&Path>,
        view: &mut Vec<u8>,
        list: &mut Vec<u8>,
    ) -> Step<Option<String>> {
        let user = Path::new(&self.env.home)
            .join(".config/agent-guard")
            .join(DENY);
        if !matches!(fs::symlink_metadata(&user),Err(e) if e.kind()==ErrorKind::NotFound)
            && !collect(&user, DENY, list)?
        {
            return Ok(Some("mask-deny-values.txt could not be read".into()));
        }
        if let Some(path) = extra {
            if !collect(path, "AGENT_GUARD_MASK_DENY_VALUES", list)? {
                return Ok(Some(
                    "the file AGENT_GUARD_MASK_DENY_VALUES names could not be read".into(),
                ));
            }
        }
        if list.is_empty() {
            return Ok(None);
        }
        if let Some(why) = self.check(list)? {
            return Ok(Some(why));
        }
        let marker = format!("[MASKED:{}]", token()?);
        let marked = self.rerender(Render {
            marker: &marker,
            ..MASK
        })?;
        let _rules = Scratch::create(self.dir, SCAN_FILES[2], list)?;
        let log = Scratch::create(self.dir, SCAN_FILES[3], b"")?;
        let (status, out) = self.run(
            "MASK_RULES_AWK_APPLY",
            &[
                ("format", self.kind),
                ("marker", &marker),
                ("progress", SCAN_FILES[3]),
            ],
            &[SCAN_FILES[2]],
            &marked,
        )?;
        match status {
            Some(0) => {
                *view = out;
                Ok(None)
            }
            Some(3) => {
                let label = culprit(&fs::read(&log.0).map_err(|_| POLICY)?)?;
                Ok(Some(format!(
                    "{label}: the rule matches a key or other text outside values and comments"
                )))
            }
            _ => Err(POLICY),
        }
    }

    pub(super) fn allow(
        &self,
        cwd: &Path,
        deny: &[u8],
        masked: &[u8],
        warning: &mut String,
    ) -> Step<Option<Vec<u8>>> {
        let user = Path::new(&self.env.home)
            .join(".config/agent-guard")
            .join(ALLOW);
        if matches!(fs::symlink_metadata(&user),Err(e) if e.kind()==ErrorKind::NotFound) {
            return Ok(None);
        }
        let top = work_tree_at(self.env, cwd)?;
        let real = match mask_allow_source(&user, top.as_deref(), Some(cwd)) {
            Ok(real) => real,
            Err(error) => {
                use SourceError::*;
                let why = match error {
                    Unchecked => "mask-allow-keys.txt could not be checked",
                    Inside => "mask-allow-keys.txt is inside the repository or the working directory",
                    Acl => "an access control list on mask-allow-keys.txt or a directory above it lets others write",
                    Owner => "mask-allow-keys.txt or its directory is not owned by the current user",
                    Shared => "mask-allow-keys.txt or its directory is writable by group or others",
                    ParentOwner => "a directory above mask-allow-keys.txt belongs to another user",
                    ParentShared => "a directory above mask-allow-keys.txt is writable by group or others",
                };
                *warning = format!("agent-guard: {why}; every value stays masked\n");
                return Ok(None);
            }
        };
        let mut rules = Vec::new();
        if !collect(&real, ALLOW, &mut rules)? {
            *warning =
                "agent-guard: mask-allow-keys.txt could not be read; every value stays masked\n"
                    .into();
            return Ok(None);
        }
        if rules.is_empty() {
            return Ok(None);
        }
        if let Some(reason) = self.check(&rules)? {
            *warning = format!("agent-guard: {reason}; every value stays masked\n");
            return Ok(None);
        }
        let paths = self.rerender(Render {
            mode: "paths",
            ..MASK
        })?;
        let want = {
            let _rules = Scratch::create(self.dir, SCAN_FILES[2], &rules)?;
            let (status, want) = self.run(
                "MASK_ALLOW_AWK_SELECT",
                &[
                    ("rules_file", SCAN_FILES[2]),
                    ("probe", "AGENT_GUARD_PROBE_KEY_7F3A"),
                ],
                &[SCAN_FILES[2]],
                &paths,
            )?;
            if status == Some(3) {
                let reason = std::str::from_utf8(&want).map_err(|_| POLICY)?;
                *warning = format!("agent-guard: {reason}; every value stays masked\n");
                return Ok(None);
            }
            if status != Some(0) {
                return Err(POLICY);
            }
            if want.is_empty() {
                return Ok(None);
            }
            want
        };
        let random = token()?;
        let marker = format!("[MASKED:{random}]");
        let open = format!("[SHOW:{random}:");
        let close = format!(":{random}:SHOW]");
        let shown = self.rerender(Render {
            mode: "reveal",
            marker: &marker,
            open: &open,
            close: &close,
            want: &want,
        })?;
        let _rules = Scratch::create(self.dir, SCAN_FILES[2], deny)?;
        let _masked = Scratch::create(self.dir, SCAN_FILES[3], masked)?;
        let (status, out) = self.run(
            "MASK_ALLOW_AWK_MERGE",
            &[
                ("rules_file", SCAN_FILES[2]),
                ("view_file", SCAN_FILES[3]),
                ("marker", &marker),
                ("show_open", &open),
                ("show_close", &close),
                ("json", if self.kind == "json" { "1" } else { "0" }),
            ],
            &SCAN_FILES[2..],
            &shown,
        )?;
        if status != Some(0) {
            return Err(POLICY);
        }
        Ok((out != masked).then_some(out))
    }
}
