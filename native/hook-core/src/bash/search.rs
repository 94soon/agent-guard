//! Coordinate the search and program operand readers. The shared awk
//! grammar reports byte ranges only. Rust checks the filesystem and Git
//! before replacing any operand and rerunning the protected-path passes.

use super::{allow, cwd, deny_path};
use crate::*;
use std::process::Command;

mod program;

pub(super) struct Search<'a> {
    pub cwd: &'a Path,
    pub dir: &'a Path,
    pub home: &'a [u8],
    pub path: &'a [u8],
    pub gh_cache: bool,
}

const SOURCE: &str = include_str!("../../../../plugins/agent-guard/bin/lib/bash-paths.sh");
const INVALID: &str = "bash-path-program";

// Take the single-quoted awk argument from a named function in the
// reviewed source. Reject a changed closing quote or a second definition.
fn parser(function: &str, marker: &str) -> Step<&'static str> {
    let name = format!("\n{function}() ");
    let start = unique_at(SOURCE.as_bytes(), name.as_bytes()).ok_or(INVALID)?;
    let body = SOURCE[start..]
        .split_once("\n}\n")
        .map_or(&SOURCE[start..], |(s, _)| s);
    let (_, tail) = body.split_once(marker).ok_or(INVALID)?;
    let (program, rest) = tail.split_once('\'').ok_or(INVALID)?;
    if !rest.is_empty() && !rest.starts_with(['\n', ')', ' ']) {
        return Err(INVALID);
    }
    Ok(program)
}

fn data(name: &str, lib: &str) -> Step<OsString> {
    use std::os::unix::ffi::OsStringExt;
    let source = CLI_LIB.iter().find(|(n, _)| *n == lib).ok_or(INVALID)?.1;
    let key = format!("\n{name}='");
    let at = unique_at(source, key.as_bytes()).ok_or(INVALID)? + key.len();
    quoted_word_from(&source[at..])
        .map(OsString::from_vec)
        .ok_or(INVALID)
}

impl Search<'_> {
    fn plain_home(&self) -> bool {
        self.home.starts_with(b"/")
            && self
                .home
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"_./@%+,:-".contains(b))
            && !self.home.split(|b| *b == b'/').any(|v| v == b"..")
    }

    fn awk(
        &self,
        program: &OsStr,
        vars: &[(&str, &[u8])],
        env: &[(&str, &[u8])],
        input: &[u8],
    ) -> Step<Option<Vec<u8>>> {
        let mut cmd = Command::new(path_lookup(self.path, "awk")?);
        cmd.env_clear().env("LC_ALL", "C");
        for (key, value) in vars {
            cmd.arg("-v")
                .arg(OsStr::from_bytes(&[key.as_bytes(), b"=", *value].concat()));
        }
        for (key, value) in env {
            cmd.env(key, OsStr::from_bytes(value));
        }
        cmd.arg(program);
        let (status, out) = filter_output(
            &mut cmd,
            self.dir,
            input,
            OUTPUT_LIMIT,
            ["bash-path-start", "bash-path-timeout"],
        )?;
        match status {
            Some(0) => Ok(Some(trim_newlines(&out).to_vec())),
            Some(1) => Ok(None),
            _ => Err(INVALID),
        }
    }

    pub(super) fn spans(&self, text: &[u8], mode: &[u8]) -> Step<Vec<u8>> {
        let mut program = super::mask::program(&["AWK_INERT_COMMAND"])?;
        program.push(parser("search_operand_spans", "\"$AWK_INERT_COMMAND\"'")?);
        let names = data("INERT_SEGMENT_COMMANDS_ERE", "data-inert-commands.sh")?;
        let shell = data("SHELL_SET_VARIABLES_ERE", "data-shell-names.sh")?;
        let plain = self.plain_home();
        let grep = std::env::var_os("GREP_OPTIONS").unwrap_or_default();
        let rg = std::env::var_os("RIPGREP_CONFIG_PATH").unwrap_or_default();
        let vars: [(&str, &[u8]); 8] = [
            ("grep_env", grep.as_bytes()),
            ("rg_env", rg.as_bytes()),
            (
                "cd_ok",
                if self.path.split(|&b| b == b':').all(|p| p.starts_with(b"/")) {
                    b"1"
                } else {
                    b""
                },
            ),
            ("home_ok", if plain { b"1" } else { b"" }),
            ("gh_cache", if self.gh_cache { b"1" } else { b"" }),
            ("mode", mode),
            ("inert_names", names.as_bytes()),
            ("shellset", shell.as_bytes()),
        ];
        Ok(self
            .awk(&program, &vars, &[], &[text, b"\n"].concat())?
            .unwrap_or_default())
    }
}

fn number(n: &[u8]) -> Step<usize> {
    std::str::from_utf8(n)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .ok_or(INVALID)
}

fn exists(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path),Err(e) if e.kind()==ErrorKind::NotFound)
}

fn base_dir(text: &[u8]) -> Option<Vec<u8>> {
    if cwd::may_rebase(text, false) {
        cwd::rebase_target(text, false)
    } else {
        Some(Vec::new())
    }
}

impl Search<'_> {
    pub(super) fn strip_operands(&self, text: &[u8], tracked: bool) -> Step<Vec<u8>> {
        let rows = self.spans(text, if tracked { b"tracked" } else { b"" })?;
        if rows.is_empty() {
            return Ok(text.to_vec());
        }
        let base = base_dir(text);
        let mut ranges = Vec::new();
        for row in rows.split(|&c| c == b'\n') {
            let path = row.starts_with(b"O ") || row.starts_with(b"T ");
            let mut fields = row[if path { 2 } else { 0 }..].splitn(3, |&c| c == b' ');
            let start = number(fields.next().ok_or(INVALID)?)? - 1;
            let end = number(fields.next().ok_or(INVALID)?)?;
            if start >= end || end > text.len() {
                return Err(INVALID);
            }
            if path {
                let name = fields.next().ok_or(INVALID)?;
                let mut targets = vec![name.to_vec()];
                if !name.starts_with(b"/") {
                    let Some(base) = &base else { continue };
                    if !base.is_empty() {
                        targets.push([base.as_slice(), b"/", name].concat());
                    }
                }
                let mut found = false;
                let mut other = false;
                for t in targets {
                    if tracked && self.tracked(&t)? {
                        found = true;
                    } else if exists(&self.cwd.join(OsStr::from_bytes(&t))) {
                        other = true;
                    }
                }
                if other || tracked && !found {
                    continue;
                }
            } else if tracked {
                return Err(INVALID);
            }
            ranges.push((start, end));
        }
        let mut out = Vec::new();
        let mut at = 0;
        for (a, b) in ranges {
            out.extend(text.get(at..a).ok_or(INVALID)?);
            out.push(b'_');
            at = b;
        }
        out.extend(&text[at..]);
        Ok(out)
    }
}

impl Search<'_> {
    fn tracked(&self, name: &[u8]) -> Step<bool> {
        if name.is_empty() || name.contains(&b'\n') {
            return Ok(false);
        }
        let disk = self.cwd.join(OsStr::from_bytes(name));
        if !fs::symlink_metadata(&disk).is_ok_and(|m| m.is_file()) {
            return Ok(false);
        }
        let Ok(real) = fs::canonicalize(&disk) else {
            return Ok(false);
        };
        let written = if name.starts_with(b"/") {
            name.to_vec()
        } else {
            [
                self.cwd.as_os_str().as_bytes(),
                b"/",
                name.strip_prefix(b"./").unwrap_or(name),
            ]
            .concat()
        };
        if real.as_os_str().as_bytes() != written {
            return Ok(false);
        }
        for entry in deny_path::entries(DENY_READ_PATHS).filter(|e| e.contains(&b'/')) {
            let tail = [b"*/", entry].concat();
            let inner = [tail.as_slice(), b"/*"].concat();
            if allow::glob(entry, &written)
                || [&written[..], &[b"/", name].concat()]
                    .iter()
                    .any(|path| allow::glob(&tail, path) || allow::glob(&inner, path))
            {
                return Ok(false);
            }
        }
        let git = path_lookup(self.path, "git")?;
        let run = |dir: &Path, args: &[&str], path: Option<&Path>| -> Step<Option<Vec<u8>>> {
            let mut cmd = Command::new(&git);
            cmd.current_dir(dir)
                .args(args)
                .env("PWD", dir)
                .env("GIT_OPTIONAL_LOCKS", "0")
                .env("GIT_NO_LAZY_FETCH", "1")
                .env("GIT_NO_REPLACE_OBJECTS", "1");
            for key in [
                "GIT_DIR",
                "GIT_WORK_TREE",
                "GIT_COMMON_DIR",
                "GIT_INDEX_FILE",
                "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_NAMESPACE",
                "GIT_CEILING_DIRECTORIES",
                "GIT_DISCOVERY_ACROSS_FILESYSTEM",
                "GIT_CONFIG",
                "GIT_REPLACE_REF_BASE",
            ] {
                cmd.env_remove(key);
            }
            if let Some(path) = path {
                cmd.arg(path);
            }
            let (status, out) = crate::git_command_output(cmd, INPUT_LIMIT)?;
            Ok((status == Some(0)).then(|| trim_newlines(&out).to_vec()))
        };
        let Some(top) = run(self.cwd, &["rev-parse", "--show-toplevel"], None)? else {
            return Ok(false);
        };
        let Ok(top) = fs::canonicalize(OsStr::from_bytes(&top)) else {
            return Ok(false);
        };
        if !self.cwd.starts_with(&top) {
            return Ok(false);
        }
        let Ok(rel) = real.strip_prefix(&top) else {
            return Ok(false);
        };
        if run(
            &top,
            &[
                "-c",
                "core.fsmonitor=false",
                "--literal-pathspecs",
                "ls-files",
                "--error-unmatch",
                "--",
            ],
            Some(rel),
        )?
        .is_none()
        {
            return Ok(false);
        }
        let Some(tree) = run(
            &top,
            &[
                "--literal-pathspecs",
                "ls-tree",
                "--full-tree",
                "HEAD",
                "--",
            ],
            Some(rel),
        )?
        else {
            return Ok(false);
        };
        let Some(blob) = tree
            .strip_prefix(b"100644 blob ")
            .or_else(|| tree.strip_prefix(b"100755 blob "))
        else {
            return Ok(false);
        };
        let mut parts = blob.splitn(2, |&b| b == b'\t');
        let id = parts.next().unwrap();
        if tree.contains(&b'\n') || parts.next() != Some(rel.as_os_str().as_bytes()) {
            return Ok(false);
        }
        Ok(run(&top, &["hash-object", "--no-filters", "--"], Some(&real))?.as_deref() == Some(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{cases, Outcome};
    use crate::tests::fresh_dir;

    fn search(dir: &Path) -> Search<'_> {
        Search {
            cwd: dir,
            dir,
            home: b"/h",
            path: b"/usr/bin:/bin",
            gh_cache: true,
        }
    }

    #[test]
    fn operand_spans_match_the_shell() {
        let dir = fresh_dir("spans");
        let s = search(&dir);
        for name in [
            "bash_strip_non_read_operands",
            "bash_strip_tracked_file_operands",
            "bash_strip_program_text",
            "bash_strip_empty_calls",
        ] {
            for case in cases(name) {
                let input = case.input.as_bytes();
                let stdout = match name {
                    "bash_strip_non_read_operands" => s.strip_operands(input, false),
                    "bash_strip_tracked_file_operands" => s.strip_operands(input, true),
                    "bash_strip_program_text" => s.strip_program(input),
                    _ => s.empty_calls(input),
                }
                .unwrap_or_else(|e| panic!("{name} {:?}: {e}", case.input));
                let got = Outcome {
                    status: 0,
                    stdout,
                    stderr: vec![],
                    globals: vec![],
                };
                for (locale, expected) in case.outcomes {
                    assert_eq!(got, expected, "{locale} {name} {:?}", case.input);
                }
            }
        }
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn only_an_unchanged_regular_file_from_head_qualifies() {
        let dir = fs::canonicalize(fresh_dir("tracked")).unwrap();
        let s = search(&dir);
        let git = |args: &[&str]| {
            assert!(Command::new("git")
                .current_dir(&dir)
                .env_clear()
                .env("HOME", &dir)
                .env("PATH", "/usr/bin:/bin")
                .args([
                    "-c",
                    "user.email=53788601+JeongJaeSoon@users.noreply.github.com",
                    "-c",
                    "user.name=Test"
                ])
                .args(args)
                .status()
                .unwrap()
                .success())
        };
        git(&["init", "-q"]);
        fs::write(dir.join("example.txt"), b"original").unwrap();
        git(&["add", "example.txt"]);
        git(&["commit", "-qm", "fixture"]);
        assert!(s.tracked(b"./example.txt").unwrap());
        assert_eq!(
            s.strip_operands(b"cat example.txt", true).unwrap(),
            b"cat _"
        );
        std::os::unix::fs::symlink("example.txt", dir.join("link")).unwrap();
        assert!(!s.tracked(b"link").unwrap());
        fs::write(dir.join("example.txt"), b"changed").unwrap();
        git(&["add", "example.txt"]);
        assert!(!s.tracked(b"example.txt").unwrap());
        fs::remove_dir_all(dir).unwrap();
    }
}
