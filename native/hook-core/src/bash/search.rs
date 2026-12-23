//! Coordinate the search and program operand readers. The shared awk
//! grammar reports byte ranges only. Rust checks the filesystem and Git
//! before replacing any operand and rerunning the protected-path passes.

use super::{allow, cwd, deny_path, message, text::captured};
use crate::*;
use std::process::Command;

mod members;
mod pipeline;
mod program;

pub(super) struct Search<'a> {
    pub cwd: &'a Path,
    pub dir: &'a Path,
    pub shell: super::text::Shell<'a>,
    pub gh_cache: Option<bool>,
}

const SOURCE: &str = include_str!("../../../../plugins/agent-guard/bin/lib/bash-paths.sh");
const INVALID: &str = "bash-path-program";

// Take the single-quoted awk argument from a named function in the
// reviewed source. Reject a changed closing quote or a second definition.
fn parser(function: &str, marker: &str) -> Step<&'static str> {
    let name = format!("\n{function}() ");
    let (_, tail) = SOURCE.split_once(&name).ok_or(INVALID)?;
    if tail.contains(&name) {
        return Err(INVALID);
    }
    let body = tail.split_once("\n}\n").map_or(tail, |(s, _)| s);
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
    fn awk(
        &self,
        program: &OsStr,
        vars: &[(&str, &[u8])],
        env: &[(&str, &[u8])],
        input: &[u8],
    ) -> Step<Option<Vec<u8>>> {
        Ok(self
            .raw_awk(program, vars, env, input)?
            .map(|bytes| trim_newlines(&bytes).to_vec()))
    }

    fn raw_awk(
        &self,
        program: &OsStr,
        vars: &[(&str, &[u8])],
        env: &[(&str, &[u8])],
        input: &[u8],
    ) -> Step<Option<Vec<u8>>> {
        let mut cmd = Command::new(path_lookup(self.shell.path, "awk")?);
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
            Some(0) => Ok(Some(out)),
            Some(1) => Ok(None),
            _ => Err(INVALID),
        }
    }

    // message_value_records in gate mode accepts the marked command only
    // when every mark is a command name, never an operand or a data word.
    pub(super) fn gate_names(&self, marked: &[u8], mark: &[u8]) -> Step<bool> {
        use super::heredoc::{rewrite, Rewrite};
        let mut program = super::mask::program(&[
            "AWK_PLAIN_WORD",
            "AWK_RECORD_SEPARATOR",
            "AWK_INERT_COMMAND",
        ])?;
        program.push(parser("message_value_records", "$AWK_INERT_COMMAND\"'")?);
        let inert = data("INERT_SEGMENT_COMMANDS_ERE", "data-inert-commands.sh")?;
        let builtins = data("SHELL_BUILTIN_NAMES_ERE", "data-shell-names.sh")?;
        let vars: [(&str, &[u8]); 5] = [
            ("mode", b"gate"),
            (
                "cd_ok",
                if self.shell.path_entries_absolute() {
                    b"1"
                } else {
                    b""
                },
            ),
            ("inert_names", inert.as_bytes()),
            ("builtin_names", builtins.as_bytes()),
            ("writer_mark", message::WRITER_MARK),
        ];
        let env: [(&str, &[u8]); 3] = [
            ("MV_CLI_WORD", mark),
            ("MV_CLI_TEXT", marked),
            (
                "MV_CLI_GLOB",
                if message::has_glob(marked, true) {
                    b"1"
                } else {
                    b""
                },
            ),
        ];
        let accepted = |text: &[u8]| {
            let mut records = super::text::records_of(text, false);
            records.push(b'\n');
            self.awk(&program, &vars, &env, &records)
                .map(|out| out.is_some())
        };
        if accepted(marked)? {
            return Ok(true);
        }
        if let Some((view, _)) = rewrite(marked, Rewrite::Gate) {
            let view = trim_newlines(&view);
            if let Some(at) = view.iter().position(|b| *b == b'\n') {
                return accepted(&view[at + 1..]);
            }
        }
        Ok(false)
    }

    // Quoting may hide "cache" until the word reader runs. When the
    // initial scan left gcb_memo unset, check this pipeline's own text.
    fn cache_builtin(&self, text: &[u8]) -> bool {
        self.gh_cache
            .unwrap_or_else(|| gh_cache_builtin(text, self.shell.home, |key| std::env::var_os(key)))
    }

    fn mover_segments(&self, text: &[u8]) -> Step<Option<Vec<u8>>> {
        if text.contains(&b'\n')
            || holds(text, b"<<")
            || !(holds(text, b"&&") || text.contains(&b';'))
            || !["cp ", "mv ", "mkdir "]
                .iter()
                .any(|m| holds(text, m.as_bytes()))
            || !self.shell.path_entries_absolute()
            || self
                .shell
                .path
                .split(|&c| c == b':')
                .any(|path| Path::new(OsStr::from_bytes(path)).starts_with(self.cwd))
        {
            return Ok(None);
        }
        let Some(words) = crate::bash::words::shell_command_words(text) else {
            return Ok(None);
        };
        let script = parser("bash_file_mover_segments", "LC_ALL=C awk '")?;
        self.awk(
            script.as_ref(),
            &[],
            &[],
            &[trim_newlines(&words), b"\n"].concat(),
        )
    }

    pub(super) fn data_operands(&self, text: &[u8]) -> Step<Vec<u8>> {
        let movers = self.mover_segments(text)?;
        let hidden = movers.as_deref().and_then(|rows| swap(text, rows, true));
        let stripped = captured(message::strip_message_values(
            self.shell,
            hidden.as_deref().unwrap_or(text),
        ));
        let out = self.strip_operands(&stripped, false)?;
        Ok(match (hidden, movers) {
            (Some(_), Some(rows)) => swap(&out, &rows, false).unwrap_or_else(|| text.to_vec()),
            _ => out,
        })
    }

    pub(super) fn spans(&self, text: &[u8], mode: &[u8]) -> Step<Vec<u8>> {
        static SPANS: std::sync::OnceLock<Step<OsString>> = std::sync::OnceLock::new();
        let program = SPANS
            .get_or_init(|| {
                let mut program = super::mask::program(&["AWK_INERT_COMMAND"])?;
                program.push(parser("search_operand_spans", "\"$AWK_INERT_COMMAND\"'")?);
                Ok(program)
            })
            .as_ref()
            .map_err(|e| *e)?;
        let names = data("INERT_SEGMENT_COMMANDS_ERE", "data-inert-commands.sh")?;
        let shell = data("SHELL_SET_VARIABLES_ERE", "data-shell-names.sh")?;
        let plain = self.shell.home_is_plain_path();
        let grep = std::env::var_os("GREP_OPTIONS").unwrap_or_default();
        let rg = std::env::var_os("RIPGREP_CONFIG_PATH").unwrap_or_default();
        let vars: [(&str, &[u8]); 8] = [
            ("grep_env", grep.as_bytes()),
            ("rg_env", rg.as_bytes()),
            (
                "cd_ok",
                if self.shell.path_entries_absolute() {
                    b"1"
                } else {
                    b""
                },
            ),
            ("home_ok", if plain { b"1" } else { b"" }),
            (
                "gh_cache",
                if allow::glob(b"*gh*cache*", text) && self.cache_builtin(text) {
                    b"1"
                } else {
                    b""
                },
            ),
            ("mode", mode),
            ("inert_names", names.as_bytes()),
            ("shellset", shell.as_bytes()),
        ];
        Ok(self
            .awk(program, &vars, &[], &[text, b"\n"].concat())?
            .unwrap_or_default())
    }
}

fn swap(text: &[u8], rows: &[u8], hide: bool) -> Option<Vec<u8>> {
    let mut out = text.to_vec();
    for (i, row) in rows
        .split(|&c| c == b'\n')
        .filter(|r| !r.is_empty())
        .enumerate()
    {
        let mark = format!("true agent-guard-file-mover-{}", i + 1);
        let (from, to) = if hide {
            (row, mark.as_bytes())
        } else {
            (mark.as_bytes(), row)
        };
        let pos = out.windows(from.len()).position(|s| s == from)?;
        out.splice(pos..pos + from.len(), to.iter().copied());
    }
    Some(out)
}

fn number(n: &[u8]) -> Step<usize> {
    std::str::from_utf8(n)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .ok_or(INVALID)
}

// `[ -e path ] || [ -L path ]`, except that an error which does not say the
// file is absent (permission, a link loop) counts as a file.
fn exists(path: &Path) -> bool {
    !matches!(
        fs::symlink_metadata(path),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
    )
}

pub(super) fn gh_cache_builtin(
    text: &[u8],
    home: &[u8],
    env: impl Fn(&str) -> Option<OsString>,
) -> bool {
    if !home.starts_with(b"/")
        || [
            "HOME",
            "APPDATA",
            "GH_CONFIG_DIR",
            "alias",
            "extension",
            " ext ",
            "gh-cache",
        ]
        .iter()
        .any(|s| holds(text, s.as_bytes()))
    {
        return false;
    }
    let home = Path::new(OsStr::from_bytes(home));
    let get = |key: &str| env(key).filter(|s| !s.is_empty()).map(PathBuf::from);
    let data = get("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
    let config = get("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
    let gh = get("GH_CONFIG_DIR").unwrap_or_else(|| config.join("gh"));
    if !data.is_absolute() || !config.is_absolute() || !gh.is_absolute() {
        return false;
    }
    let extensions = [data.join("gh"), home.join(".local/share/gh")];
    if extensions
        .into_iter()
        .chain(get("LOCALAPPDATA").map(|p| p.join("GitHub CLI")))
        .any(|p| exists(&p.join("extensions/gh-cache")))
    {
        return false;
    }
    let configs = [gh, home.join(".config/gh")];
    for dir in configs
        .into_iter()
        .chain(get("APPDATA").map(|p| p.join("GitHub CLI")))
    {
        let config = dir.join("config.yml");
        if !exists(&config) {
            continue;
        }
        if !config.is_file() {
            return false;
        }
        let mut bytes = Vec::new();
        let Ok(file) = fs::File::open(&config) else {
            return false;
        };
        if file
            .take(INPUT_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > INPUT_LIMIT
            || bytes
                .iter()
                .any(|c| !matches!(c, b'\t' | b'\n' | b' '..=b'~') || *c == b'\\')
            || holds(&bytes, b"cache")
            || holds(&bytes, b"!!")
            || holds(&bytes, b"!<")
            || bytes
                .split(|&c| c == b'\n')
                .any(|line| line.starts_with(b"%"))
        {
            return false;
        }
    }
    true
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
        // Without quoting or escapes a command name that can produce a
        // non-read span must be present verbatim.
        if !tracked
            && !text.iter().any(|c| b"'\"\\".contains(c))
            && !text.split(|c| b" \t\n;&|".contains(c)).any(|word| {
                matches!(
                    word,
                    b"grep" | b"fgrep" | b"egrep" | b"rg" | b"find" | b"gh" | b"openssl"
                )
            })
        {
            return Ok(text.to_vec());
        }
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
        // The shell compares with `pwd -P`: the workdir may be reached by a link.
        let Ok(here) = fs::canonicalize(self.cwd) else {
            return Ok(false);
        };
        let disk = here.join(OsStr::from_bytes(name));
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
                here.as_os_str().as_bytes(),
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
        let git = path_lookup(self.shell.path, "git")?;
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
        let Some(top) = run(&here, &["rev-parse", "--show-toplevel"], None)? else {
            return Ok(false);
        };
        let Ok(top) = fs::canonicalize(OsStr::from_bytes(&top)) else {
            return Ok(false);
        };
        if !here.starts_with(&top) {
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
            shell: crate::bash::text::Shell {
                home: b"/h",
                path: b"/usr/bin:/bin",
            },
            gh_cache: Some(true),
        }
    }

    #[test]
    fn file_movers_are_restored_before_the_scan() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("movers");
        let s = search(&dir);
        for case in cases("bash_file_mover_segments") {
            let input = case.input.as_bytes();
            let rows = s.mover_segments(input).unwrap();
            let status = if rows.is_some() { 0 } else { 1 };
            let mut stdout = rows.unwrap_or_default();
            if status == 0 {
                let hidden = swap(input, &stdout, true).unwrap();
                assert_eq!(swap(&hidden, &stdout, false).unwrap(), input);
                stdout.push(b'\n');
            }
            let got = Outcome {
                status,
                stdout,
                stderr: vec![],
                globals: vec![],
            };
            for (locale, expected) in case.outcomes {
                assert_eq!(got, expected, "{locale} {:?}", case.input);
            }
        }
        assert_eq!(
            s.data_operands(b"cp a b; grep .key file").unwrap(),
            b"cp a b; grep _ file"
        );
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn operand_spans_match_the_shell() {
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("spans");
        let mut s = search(&dir);
        for name in [
            "bash_strip_non_read_operands",
            "bash_strip_tracked_file_operands",
            "bash_strip_program_text",
            "bash_strip_empty_calls",
            "bash_neutralize_jq_env_members",
            "bash_neutralize_runtime_globals",
            "bash_neutralize_jq_field_names",
            "shell_neutralize_quoted_brackets_for_policy",
        ] {
            for case in cases(name) {
                let input = case.input.as_bytes();
                s.gh_cache = allow::glob(b"*gh*cache*", input)
                    .then(|| gh_cache_builtin(input, s.shell.home, |_| None));
                let stdout = match name {
                    "bash_strip_non_read_operands" => s.strip_operands(input, false),
                    "bash_strip_tracked_file_operands" => s.strip_operands(input, true),
                    "bash_strip_program_text" => s.strip_program(input),
                    "bash_strip_empty_calls" => s.empty_calls(input),
                    "bash_neutralize_jq_env_members" => s.jq_members(input),
                    "bash_neutralize_runtime_globals" => s.runtime_globals(input),
                    "bash_neutralize_jq_field_names" => s.fields(input),
                    _ => s.brackets(input, b"").map(|mut v| {
                        v.push(b'\n');
                        v
                    }),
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
        let _one = RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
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
        // A workdir reached by a link is the directory it leads to; a path
        // written through the link is not where the file is.
        let linked = dir.join("workdir");
        std::os::unix::fs::symlink(&dir, &linked).unwrap();
        let physical = dir.join("example.txt");
        let through = linked.join("example.txt");
        let l = search(&linked);
        assert!(l.tracked(b"./example.txt").unwrap());
        assert!(l.tracked(physical.as_os_str().as_bytes()).unwrap());
        assert!(!l.tracked(through.as_os_str().as_bytes()).unwrap());
        assert!(!search(&dir.join("gone")).tracked(b"example.txt").unwrap());
        fs::write(&physical, b"changed").unwrap();
        git(&["add", "example.txt"]);
        assert!(!s.tracked(b"example.txt").unwrap());
        assert!(!l.tracked(b"example.txt").unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_an_error_that_says_absent_is_no_file() {
        let dir = fresh_dir("exists");
        fs::write(dir.join("file"), b"").unwrap();
        std::os::unix::fs::symlink("loop", dir.join("loop")).unwrap();
        std::os::unix::fs::symlink("gone", dir.join("dangling")).unwrap();
        for (name, expected) in [
            ("file", true),
            ("dangling", true),
            ("loop/x", true),
            ("gone", false),
            ("file/", false),
            ("file/x", false),
        ] {
            assert_eq!(exists(&dir.join(name)), expected, "{name}");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
