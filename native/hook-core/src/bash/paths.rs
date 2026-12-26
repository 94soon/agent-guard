//! Step 5 of the Bash check: whether the command may open a protected file, as
//! tree::judge says, and what the message tells about the name that blocks it.
use super::{
    allow,
    deny_path::{self, Mode},
    exceptions, message, operand,
    patterns::Step3,
    protected::Finding,
    search::{self, Search},
    text::captured,
    tree::judge::{self, Advice, Hit, Names, World},
};
use crate::Step;
use std::{cell::RefCell, path::Path};

pub(super) struct Paths<'a> {
    pub step: &'a Step3<'a>,
    pub cwd: &'a Path,
    pub dir: &'a Path,
    pub workdir_here: bool,
    pub tracked: bool,
    pub names: RefCell<Names>,
}

// bash_parity.py looks for the first line's opening words.
const UNREAD: &str = "\nagent-guard: the guard could not read this command to its end, and a protected name in what it could not read blocks the command: a quote, a bracket or a compound command such as `if` does not end, or the syntax is not one the guard follows";

// A rewrite of the text, which gives nothing when it could not be made.
fn kept(next: Vec<u8>, view: Vec<u8>) -> Vec<u8> {
    let next = captured(next);
    if next.is_empty() {
        view
    } else {
        next
    }
}

impl Paths<'_> {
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
            other => other,
        }
    }

    fn judge(&self, text: &[u8]) -> Option<Hit> {
        let world = World::new(self.step.shell, self.cwd);
        judge::judge(text, &world, &mut self.names.borrow_mut())
    }

    // The protected name that blocks `text`, unless all it names is a file
    // git keeps as it is, or a member of an object in program text.
    fn report(&self, text: &[u8]) -> Step<Option<String>> {
        let Some(mut hit) = self.judge(text) else {
            return Ok(None);
        };
        let view = self.view(text)?;
        if view != text {
            let Some(remaining) = self.judge(&view) else {
                return Ok(None);
            };
            hit = remaining;
        }
        self.message(text, &hit).map(Some)
    }

    // The command without the names that a language, or git, says are no
    // protected file.
    fn view(&self, text: &[u8]) -> Step<Vec<u8>> {
        let shell = self.step.shell;
        let search = Search {
            cwd: self.cwd,
            dir: self.dir,
            shell,
            gh_cache: allow::glob(b"*gh*cache*", text)
                .then(|| search::gh_cache_builtin(text, shell.home, |key| std::env::var_os(key))),
        };
        let mut view = captured(search.runtime_globals(&search.jq_members(text)?)?);
        view = captured(exceptions::request_sentence_end(&view));
        view = captured(exceptions::prose(&view, self.cwd, shell));
        if self.workdir_here && !message::reads_as_written(text) {
            if self.tracked {
                view = kept(search.strip_tracked(&view)?, view);
            }
            view = kept(search.strip_program(&view)?, view);
            view = kept(search.empty_calls(&view)?, view);
        }
        search.brackets(&view, b"")
    }

    // Only public policy text and fixed advice can reach the report.
    fn message(&self, text: &[u8], hit: &Hit) -> Step<String> {
        let unread = if hit.unread { UNREAD } else { "" };
        let Some(entry) = Names::entry(&hit.text) else {
            return Ok(format!(
                "a word of the command can stand for a protected file{unread}"
            ));
        };
        let mut message = format!(
            "matched deny-read-paths entry '{}'",
            String::from_utf8_lossy(entry)
        );
        let (mut words, mut failed) = (None, false);
        for mode in [Mode::Literal, Mode::ShellExpanded] {
            if words.is_none() {
                let regex = deny_path::command_regex(entry, mode)?;
                match self.step.match_words(text, &regex)? {
                    Some(place) => words = place,
                    None => failed = true,
                }
            }
        }
        match words {
            Some(words) => message.push_str(&format!(" at {words} of the command (counted over the full command text; operators such as && and ; count as words)")),
            None if failed => message.push_str("; no word number: the search for its place in the command failed"),
            None => message.push_str("; no word number: the match was not found in the command as written, only in the check's reading of it with quotes and escapes removed, where it need not fall on one word"),
        }
        message.push_str(unread);
        match hit.advice {
            Some(Advice::CopyNew) => message.push_str("\nagent-guard: to create the file from another one, use `cp -n`, which leaves a file that is there as it is"),
            Some(Advice::WriteTool) => {
                let tool = if self.step.host == "codex" { "apply_patch" } else { "the Write tool" };
                message.push_str(&format!("\nagent-guard: to write the file, use {tool} in place of a redirection"));
            }
            None => {}
        }
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bash::text::Shell, golden::cases, tests::fresh_dir};
    use std::collections::BTreeSet;

    // What the shell engine's text scan blocks and the tree passes: names that
    // are text. Each ran in the sandbox of tests/verdict and opened nothing the
    // same command without the name would not open.
    const PASSES: &str = include_str!("tree/passes.jsonl");

    #[test]
    fn the_tree_blocks_what_the_shell_blocks_but_for_the_reviewed_text() {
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
            workdir_here: false,
            tracked: true,
            names: Default::default(),
        };
        let (mut passes, mut blocks) = (BTreeSet::new(), Vec::new());
        for case in cases("bash_path_scan")
            .into_iter()
            .chain(cases("bash_fixture_paths"))
        {
            scan.workdir_here = case.mode == "here";
            let blocked = match scan.finding(case.input.as_bytes()).unwrap() {
                Finding::Text(report) | Finding::Resolved(report) => {
                    assert!(report.starts_with("matched deny"), "{}", case.input);
                    true
                }
                Finding::Clear | Finding::Unknown(_) => false,
                _ => panic!("unexpected scan failure: {:?}", case.input),
            };
            let expected = matches!(case.outcomes[0].1.status, 0 | 4);
            if expected && !blocked {
                passes.insert(serde_json::to_string(&case.input).unwrap());
            } else if blocked && !expected {
                blocks.push(case.input);
            }
        }
        // step.grep runs only for the place of the match here.
        let grep = dir.join("dead-grep");
        crate::tests::script(&grep, "#!/bin/sh\nkill -SEGV $$\n");
        let dead = Step3 { grep, ..step };
        scan.step = &dead;
        assert!(matches!(
            scan.finding(b"cat .env").unwrap(),
            Finding::Text(report) if report == "matched deny-read-paths entry '.env*'; no word number: the search for its place in the command failed"
        ));
        std::fs::remove_dir_all(dir).unwrap();
        if let Some(path) = std::env::var_os("TREE_PASSES_OUT") {
            let lines: Vec<_> = passes.iter().map(|line| format!("{line}\n")).collect();
            std::fs::write(path, lines.concat()).unwrap();
        }
        assert!(blocks.is_empty(), "{blocks:?}");
        let reviewed: BTreeSet<String> = PASSES.lines().map(String::from).collect();
        assert_eq!(passes, reviewed);
    }
}
