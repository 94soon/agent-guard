//! Step 5 reads the command in order. A later interpretation may add a
//! match, but only the event-workdir exceptions can remove a pending block.
use super::{
    allow, braces, code,
    deny_path::{self, Mode},
    exceptions, heredoc, message, operand,
    patterns::Step3,
    protected::Finding,
    quote,
    search::{self, Search},
    text::{captured, has, records_of},
};
use crate::{path_lookup, Step, DENY_READ_PATHS};
use std::{path::Path, process::Command};

pub(super) struct Paths<'a> {
    pub step: &'a Step3<'a>,
    pub cwd: &'a Path,
    pub dir: &'a Path,
    pub state: &'a Path,
    pub id: &'a str,
    pub workdir_here: bool,
    pub tracked: bool,
}

struct Hit {
    message: String,
    regex: Vec<u8>,
}

type Match = Step<Option<Hit>>;

impl Paths<'_> {
    fn search(&self, text: &[u8]) -> Search<'_> {
        let shell = self.step.shell;
        Search {
            cwd: self.cwd,
            dir: self.dir,
            shell,
            gh_cache: allow::glob(b"*gh*cache*", text)
                .then(|| search::gh_cache_builtin(text, shell.home, |key| std::env::var_os(key))),
        }
    }

    pub(super) fn finding(&self, text: &[u8]) -> Step<Finding> {
        let result = self.report(text).and_then(|hit| {
            if let Some(report) = hit {
                return Ok(Finding::Text(report));
            }
            Ok(match operand::scan(text, &mut |word| self.report(word))? {
                operand::Read::Clear => Finding::Clear,
                operand::Read::Unknown => Finding::Unknown(String::new()),
                operand::Read::Protected(report) => Finding::Resolved(report),
            })
        });
        match result {
            Err(deny_path::SCAN) => Ok(Finding::ScanFailed("Bash scan")),
            Err("bash-brace-scan") => Ok(Finding::ScanFailed("brace expansion")),
            other => other,
        }
    }

    fn report(&self, text: &[u8]) -> Step<Option<String>> {
        let Some(mut hit) = self.scan(text)? else {
            return Ok(None);
        };
        if self.workdir_here && !message::reads_as_written(text) {
            let search = self.search(text);
            let mut view = text.to_vec();
            if self.tracked {
                let next = captured(search.strip_operands(&view, true)?);
                if !next.is_empty() {
                    view = next;
                }
            }
            let next = captured(search.strip_program(&view)?);
            if !next.is_empty() {
                view = next;
            }
            let next = captured(search.empty_calls(&view)?);
            if !next.is_empty() {
                view = next;
            }
            if view != text {
                let Some(remaining) = self.scan(&view)? else {
                    return Ok(None);
                };
                hit = remaining;
            }
        }
        self.describe(text, hit).map(Some)
    }

    fn describe(&self, text: &[u8], mut hit: Hit) -> Step<String> {
        let location = if hit.regex.is_empty() {
            Some(None)
        } else {
            self.step.match_words(text, &hit.regex)?
        };
        match location {
            Some(Some(words)) => hit.message.push_str(&format!(" at {words} of the command (counted over the full command text; operators such as && and ; count as words)")),
            Some(None) => hit.message.push_str("; no word number: the match was not found in the command as written, only in the check's reading of it with quotes and escapes removed, where it need not fall on one word"),
            None => hit.message.push_str("; no word number: the grep that looks for its place in the command failed"),
        }
        Ok(hit.message)
    }

    fn scan(&self, text: &[u8]) -> Match {
        if let Some(hit) = self.scan_text(text)? {
            return Ok(Some(hit));
        }
        if !allow::glob(b"*{*,*}*", text) && !allow::glob(b"*{*..*}*", text) {
            return Ok(None);
        }
        let code = if text.iter().any(|c| b"'\"".contains(c)) {
            code::shell_code_texts(text, false, 0).map(captured)
        } else {
            None
        };
        for source in std::iter::once(text).chain(code.as_deref().filter(|s| !s.is_empty())) {
            let expanded =
                match braces::expand(source) {
                    Ok(v) => captured(v),
                    Err(braces::Failure::TooLarge) => return Ok(Some(Hit {
                        message:
                            "brace expansion makes more words than the deny-read path check reads"
                                .into(),
                        regex: vec![],
                    })),
                    Err(braces::Failure::Scan) => return Err("bash-brace-scan"),
                };
            if expanded != source {
                if let Some(mut hit) = self.scan_text(&expanded)? {
                    hit.message.push_str(" after brace expansion");
                    return Ok(Some(hit));
                }
            }
        }
        Ok(None)
    }

    fn check(&self, text: &[u8], mode: Mode) -> Match {
        let cache = deny_path::cache(self.state, self.id, mode);
        let tool = |name: &str| Ok(Command::new(path_lookup(self.step.shell.path, name)?));
        let found =
            deny_path::matching_entry(&tool, DENY_READ_PATHS, text, mode, cache.as_deref())?;
        // Only public policy text can reach the report.
        Ok(found.map(|(entry, regex)| Hit {
            message: format!(
                "matched deny-read-paths entry '{}'",
                String::from_utf8_lossy(&entry)
            ),
            regex,
        }))
    }

    fn expanded(&self, text: &[u8], literal: &[u8]) -> Match {
        if deny_path::sx_reads_as_literal(DENY_READ_PATHS, text) {
            if text == literal {
                return Ok(None);
            }
            return self.check(text, Mode::Literal);
        }
        self.check(text, Mode::ShellExpanded)
    }

    fn dequoted(&self, cmd: &[u8], neutral: &[u8], words: bool, plain: &[u8]) -> Match {
        if let Some(hit) = self.check(plain, Mode::Literal)? {
            return Ok(Some(hit));
        }
        let mut sx = Vec::new();
        if neutral.contains(&b'\\') {
            sx = captured(quote::escaped_globs(neutral, words).unwrap_or_default());
        }
        if sx.is_empty() && neutral != cmd {
            sx = captured(quote::dequote(neutral, words));
        }
        self.expanded(if sx.is_empty() { plain } else { &sx }, plain)
    }

    fn scan_text(&self, text: &[u8]) -> Match {
        let search = self.search(text);
        let shell = self.step.shell;
        let line = if has(text, "\\\n") {
            captured(quote::join_lines(text))
        } else {
            text.to_vec()
        };
        let mut cmd = line.clone();
        let mut before = Vec::new();
        if !message::reads_as_written(&line) {
            let docs = heredoc::Heredocs {
                shell,
                input: self.step.input,
            };
            cmd = captured(docs.strip_bodies(&cmd));
            cmd = captured(exceptions::echo_text(&cmd));
            cmd = captured(exceptions::request_sentence_end(&cmd));
            cmd = captured(search.data_operands(&cmd)?);
            let fields = captured(search.fields(&cmd)?);
            let members = captured(search.jq_members(&fields)?);
            if fields != cmd || members != fields {
                before = cmd;
            }
            cmd = captured(search.runtime_globals(&members)?);
            cmd = captured(exceptions::prose(&cmd, self.cwd, shell));
            cmd = captured(exceptions::exclusions(&cmd, false));
        }
        cmd = captured(allow::strip_allowed_tokens(&cmd, self.cwd, shell));
        if let Some(hit) = self.check(&cmd, Mode::Literal)? {
            return Ok(Some(hit));
        }
        let neutral = search.brackets(&cmd, &before)?;
        if let Some(hit) = self.expanded(&neutral, &cmd)? {
            return Ok(Some(hit));
        }
        let plain = captured(quote::dequote(&cmd, false));
        if plain == cmd {
            return Ok(None);
        }
        if let Some(hit) = self.dequoted(&cmd, &neutral, false, &plain)? {
            let records = records_of(&line, false);
            if records.is_empty() || !heredoc::consumers_inert(shell, &records, false) {
                return Ok(Some(hit));
            }
            let separated = captured(quote::dequote(&cmd, true));
            if let Some(hit) = self.dequoted(&cmd, &neutral, true, &separated)? {
                return Ok(Some(hit));
            }
        }
        if !has(&cmd, "$'") {
            return Ok(None);
        }
        let decoded = captured(quote::decode_ansi(&cmd));
        if let Some(hit) = self.check(&decoded, Mode::Literal)? {
            return Ok(Some(hit));
        }
        self.expanded(&decoded, &decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bash::text::Shell,
        golden::{cases, Outcome},
        tests::fresh_dir,
    };

    #[test]
    fn path_passes_and_diagnostics_follow_the_shell() {
        let _one = crate::RUNDIR_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("path-scan");
        // The shell oracle's exception_workdir returns its private cwd,
        // including when a here-document writer asks where its target is.
        let input = serde_json::json!({"cwd":dir}).to_string();
        let step = Step3 {
            shell: Shell {
                path: b"/usr/bin:/bin",
                home: b"/h",
            },
            input: input.as_bytes(),
            role: b"",
            compose_project: b"",
            root: &dir,
            host: "claude",
            grep: "/usr/bin/grep".into(),
        };
        let mut scan = Paths {
            step: &step,
            cwd: &dir,
            dir: &dir,
            state: &dir,
            id: "test",
            workdir_here: false,
            tracked: true,
        };
        let mut mismatches = Vec::new();
        for (i, case) in cases("bash_path_scan")
            .into_iter()
            .chain(cases("bash_fixture_paths"))
            .enumerate()
        {
            scan.workdir_here = case.mode == "here";
            let (status, report) = match scan.finding(case.input.as_bytes()).unwrap() {
                Finding::Text(report) => (0, report),
                Finding::Clear => (1, String::new()),
                Finding::Unknown(report) => (3, report),
                Finding::Resolved(report) => (4, report),
                _ => panic!("unexpected scan failure: {:?}", case.input),
            };
            let mut stdout = report.into_bytes();
            if !stdout.is_empty() {
                stdout.push(b'\n');
            }
            let got = Outcome {
                status,
                stdout,
                stderr: vec![],
                globals: vec![],
            };
            for (locale, expected) in case.outcomes {
                if got != expected {
                    mismatches.push((i + 1, locale, got.status, expected.status));
                    break;
                }
            }
        }
        // step.grep runs only for the place of the match here.
        let grep = dir.join("dead-grep");
        crate::tests::script(&grep, "#!/bin/sh\nkill -SEGV $$\n");
        let dead = Step3 { grep, ..step };
        scan.step = &dead;
        assert!(matches!(
            scan.finding(b"cat .env").unwrap(),
            Finding::Text(report) if report == "matched deny-read-paths entry '.env*'; no word number: the grep that looks for its place in the command failed"
        ));
        std::fs::remove_dir_all(dir).unwrap();
        assert!(mismatches.is_empty(), "{mismatches:?}");
    }
}
