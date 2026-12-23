//! A member expression cannot stand in for a named file where either
//! working directory has a file with the same spelling.
use super::*;

const RUNTIMES: [&[u8]; 4] = [b"process.env", b"import.meta.env", b"Bun.env", b"Deno.env"];

impl Search<'_> {
    fn conflict(&self, base: &[u8], runtime: bool) -> bool {
        if base.iter().any(u8::is_ascii_whitespace) {
            return true;
        }
        [b".".as_slice(), base]
            .into_iter()
            .filter(|b| !b.is_empty())
            .any(|b| {
                let dir = self.cwd.join(OsStr::from_bytes(b));
                let Ok(mut files) = fs::read_dir(&dir) else {
                    return true;
                };
                if runtime
                    && RUNTIMES
                        .iter()
                        .any(|n| exists(&dir.join(OsStr::from_bytes(n))))
                {
                    return true;
                }
                files.any(|entry| {
                    let Ok(entry) = entry else { return true };
                    let name = entry.file_name();
                    let bytes = name.as_bytes();
                    if runtime {
                        RUNTIMES.iter().any(|n| {
                            bytes
                                .strip_prefix(*n)
                                .is_some_and(|tail| tail.starts_with(b"."))
                        })
                    } else {
                        bytes
                            .get(..4)
                            .is_some_and(|v| v.eq_ignore_ascii_case(b"env."))
                    }
                })
            })
    }

    pub(in crate::bash) fn runtime_globals(&self, text: &[u8]) -> Step<Vec<u8>> {
        if !RUNTIMES.iter().any(|n| holds(text, n)) {
            return Ok(text.to_vec());
        }
        let Some(base) = base_dir(text) else {
            return Ok(text.to_vec());
        };
        if self.conflict(&base, true) {
            return Ok(text.to_vec());
        }
        let script = parser(
            "bash_neutralize_runtime_globals",
            "RG_HEREDOC=$rg_heredoc LC_ALL=C awk '",
        )?;
        let heredoc = if holds(text, b"<<") {
            b"1".as_slice()
        } else {
            b""
        };
        Ok(self
            .awk(
                script.as_ref(),
                &[],
                &[("RG_CMD", text), ("RG_HEREDOC", heredoc)],
                b"",
            )?
            .unwrap_or_else(|| text.to_vec()))
    }

    pub(in crate::bash) fn jq_members(&self, text: &[u8]) -> Step<Vec<u8>> {
        if !holds(text, b"jq")
            || !text
                .windows(5)
                .any(|w| w.starts_with(b"env.") && (w[4].is_ascii_alphabetic() || w[4] == b'_'))
            || holds(text, b"<<")
            || text.contains(&b'\x60')
            || holds(text, b"$'")
        {
            return Ok(text.to_vec());
        }
        let script = parser(
            "bash_neutralize_jq_env_members",
            "JE_CMD=$je_cmd LC_ALL=C awk '",
        )?;
        let Some(rows) = self.awk(script.as_ref(), &[], &[("JE_CMD", text)], b"")? else {
            return Ok(text.to_vec());
        };
        let mut spans = Vec::new();
        let mut base = Vec::new();
        for row in rows.split(|&c| c == b'\n') {
            if row == b"F 0 1" {
                let Some(target) = cwd::rebase_target(text, false) else {
                    return Ok(text.to_vec());
                };
                base = target;
            }
            if let Some(span) = row.strip_prefix(b"S ") {
                let mut fields = span.split(|&b| b == b' ');
                spans.push((
                    number(fields.next().unwrap())? - 1,
                    number(fields.next().ok_or(INVALID)?)?,
                ));
            }
        }
        if spans.is_empty() || self.conflict(&base, false) {
            return Ok(text.to_vec());
        }
        spans.sort_unstable();
        let filter = parser("jq_filter_without_field_names", "envonly=\"${2-}\" '")?;
        let mut out = text.to_vec();
        for (a, b) in spans.into_iter().rev() {
            let old = out.get(a..b).ok_or(INVALID)?;
            if let Some(new) = self.raw_awk(
                filter.as_ref(),
                &[("envonly", b"env")],
                &[("JQ_FILTER", old)],
                b"",
            )? {
                out.splice(a..b, new);
            }
        }
        Ok(out)
    }

    pub(in crate::bash) fn brackets(&self, text: &[u8], before: &[u8]) -> Step<Vec<u8>> {
        let wanted = holds(text, b"[\"")
            || holds(text, b"['")
            || text.contains(&b'\'')
                && text.iter().any(|c| b"[*?".contains(c))
                && ["python", "node", "bun", "jq", "awk"]
                    .iter()
                    .any(|s| holds(text, s.as_bytes()));
        if !wanted || text.contains(&b'\n') {
            return Ok(text.to_vec());
        }
        let name = "shell_neutralize_quoted_brackets_for_policy";
        let bail = parser(name, "nq_bail='")?;
        let dot = parser(name, "nq_dot='")?;
        let both = format!("{bail}|{dot}");
        let tool = |name: &str| Ok(Command::new(path_lookup(self.shell.path, name)?));
        if deny_path::finds(&tool, both.as_bytes(), text)?
            && (before.is_empty()
                || deny_path::finds(&tool, bail.as_bytes(), text)?
                || deny_path::finds(&tool, both.as_bytes(), before)?)
        {
            return Ok(text.to_vec());
        }
        Ok(self
            .awk(
                parser(name, "LC_ALL=C awk '")?.as_ref(),
                &[],
                &[],
                &[text, b"\n"].concat(),
            )?
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| text.to_vec()))
    }
}
