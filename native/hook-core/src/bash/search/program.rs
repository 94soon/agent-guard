//! Work backwards through a pending block so offsets still refer to the
//! original bytes after a replacement.
use super::*;
use crate::bash::operand::quoted;

impl Search<'_> {
    fn present(&self, base: &[u8], name: &[u8]) -> bool {
        [b".".as_slice(), base]
            .into_iter()
            .filter(|dir| !dir.is_empty())
            .any(|dir| {
                exists(
                    &self
                        .cwd
                        .join(OsStr::from_bytes(&[dir, b"/", name].concat())),
                )
            })
    }

    fn suffixes(&self, base: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in deny_path::entries(DENY_READ_PATHS) {
            let Some(ext) = entry.strip_prefix(b"*.") else {
                continue;
            };
            let suffix = &entry[1..];
            if !ext.is_empty()
                && ext.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                && !deny_path::entries(DENY_READ_PATHS)
                    .any(|e| e != entry && allow::glob(e, suffix))
                && !self.present(base, suffix)
            {
                out.push(b' ');
                out.extend(suffix);
            }
        }
        out
    }

    fn residual(&self, kind: &[u8], value: &[u8], suffixes: &[u8]) -> Step<Vec<u8>> {
        if kind == b"jq" {
            let text = jq::without_field_names(value, false);
            let text = jq::without_suffixes(trim_newlines(&text), suffixes);
            return Ok(trim_newlines(&text).to_vec());
        }
        let filter = match kind {
            b"sed" => Some(("sed_script_without_regex", "SED_SCRIPT", "LC_ALL=C awk '")),
            b"pls" => Some(("perl_script_without_regex", "PERL_SCRIPT", "LC_ALL=C awk '")),
            b"awk" => Some(("awk_program_without_regex", "AWK_PROGRAM", "LC_ALL=C awk '")),
            _ => None,
        };
        let mut text = value.to_vec();
        if let Some((function, key, marker)) = filter {
            match self.awk(
                parser(function, marker)?.as_ref(),
                &[],
                &[(key, value)],
                b"",
            )? {
                Some(t)
                    if kind != b"awk"
                        || ![
                            "getline", "system", "ARGV", "ARGC", "SYMTAB", "FUNCTAB", "ENVIRON",
                            "FILENAME", "close", "|", "@", "\x60",
                        ]
                        .iter()
                        .any(|w| holds(&t, w.as_bytes())) =>
                {
                    text = t
                }
                _ if kind != b"awk" => return Ok(value.to_vec()),
                _ => {}
            }
        }
        let script = parser("program_text_residual", "suffixes=\"$3\" '")?;
        Ok(self
            .awk(
                script.as_ref(),
                &[("kind", kind), ("suffixes", suffixes)],
                &[("PT_TEXT", &text)],
                b"",
            )?
            .unwrap_or_else(|| value.to_vec()))
    }

    fn literals(
        &self,
        kind: &[u8],
        text: &[u8],
        base: &[u8],
        original: &[u8],
    ) -> Step<Option<Vec<u8>>> {
        let is_safe = |name: &[u8]| {
            if !allow::has_env_exception(name) {
                return false;
            }
            let path = allow::normalize(name, self.shell.home);
            allow::is_safe(&path, self.cwd, self.shell.path)
                && (base.is_empty()
                    || path.starts_with(b"/")
                    || allow::is_safe(
                        &allow::normalize(&[base, b"/", &path].concat(), self.shell.home),
                        self.cwd,
                        self.shell.path,
                    ))
        };
        if kind == b"jq" {
            let out = jq::without_literals(text, original, is_safe);
            return Ok(out.map(|out| trim_newlines(&out).to_vec()));
        }
        if !matches!(kind, b"awk" | b"py" | b"js") {
            return Ok(None);
        }
        let script = parser("program_text_literals", "pel_walk='")?;
        let walk = |put: &[u8], keep: &[u8]| {
            self.awk(
                script.as_ref(),
                &[("kind", kind)],
                &[
                    ("PT_TEXT", text),
                    ("PT_ORIG", original),
                    ("PEL_PUT", put),
                    ("PEL_KEEP", keep),
                ],
                b"",
            )
        };
        let Some(names) = walk(b"", b"")? else {
            return Ok(None);
        };
        let mut keep = Vec::new();
        let mut glob = false;
        for row in names.split(|&b| b == b'\n') {
            if row == b"G" {
                glob = true;
                continue;
            }
            let Some(name) = row.strip_prefix(b"N ") else {
                continue;
            };
            if is_safe(name) {
                keep.extend(name);
                keep.push(b'\n');
            }
        }
        if glob || !keep.is_empty() {
            walk(b"1", &keep)
        } else {
            Ok(None)
        }
    }

    pub(in crate::bash) fn strip_program(&self, text: &[u8]) -> Step<Vec<u8>> {
        let rows = self.spans(text, b"program")?;
        if rows.is_empty() {
            return Ok(text.to_vec());
        }
        let mut spans = Vec::new();
        for row in rows.split(|&b| b == b'\n') {
            let (kind, location) = if let Some(prog) = row.strip_prefix(b"P ") {
                let mut parts = prog.splitn(2, |&b| b == b' ');
                (parts.next().unwrap(), parts.next().ok_or(INVALID)?)
            } else if let Some(v) = row.strip_prefix(b"V ") {
                (b"V".as_slice(), v)
            } else if row.first().is_some_and(u8::is_ascii_digit) {
                (b"pat".as_slice(), row)
            } else {
                continue;
            };
            let mut fields = location.splitn(3, |&b| b == b' ');
            let start = number(fields.next().unwrap())? - 1;
            let end = number(fields.next().ok_or(INVALID)?)?;
            spans.push((start, end, kind, fields.next()));
        }
        spans.sort_unstable_by_key(|s| std::cmp::Reverse(s.0));
        let mut shape = text.to_vec();
        let mut last = text.len();
        for &(a, b, _, _) in &spans {
            if a >= b || b > last {
                return Err(INVALID);
            }
            shape.splice(a..b, [b'_']);
            last = a;
        }
        if self.shell.home_is_plain_path() && shape.contains(&b'~') {
            let script = parser("bash_strip_program_text", "PT_HOME=$pt_home LC_ALL=C awk '")?;
            // The spans are already applied. Supply the initial string to END.
            let init = format!("BEGIN {{ s=ENVIRON[\"PT_CMD\"] }}\n{script}");
            shape = self
                .awk(
                    init.as_ref(),
                    &[],
                    &[("PT_CMD", &shape), ("PT_HOME", self.shell.home)],
                    b"",
                )?
                .ok_or(INVALID)?;
        }
        let Some(base) = base_dir(&shape) else {
            return Ok(text.to_vec());
        };
        let suffixes = self.suffixes(&base);
        let mut out = text.to_vec();
        for (a, b, kind, value) in spans {
            let new = match (kind, value) {
                (b"pat", _) => vec![b'_'],
                (b"V", Some(v)) => v.to_vec(),
                (_, None) => continue,
                (_, Some(v)) => {
                    if self.present(&base, v)
                        || v.starts_with(b"/") && exists(Path::new(OsStr::from_bytes(v)))
                    {
                        continue;
                    }
                    let residual = self.residual(kind, v, &suffixes)?;
                    let new = self
                        .literals(kind, &residual, &base, v)?
                        .unwrap_or(residual);
                    if new == v {
                        continue;
                    }
                    quoted(&new)
                }
            };
            if !new.is_empty() || a > 0 || b < out.len() {
                out.splice(a..b, new);
            }
        }
        Ok(out)
    }

    pub(in crate::bash) fn empty_calls(&self, text: &[u8]) -> Step<Vec<u8>> {
        if !holds(text, b"()") {
            return Ok(text.to_vec());
        }
        let Some(base) = base_dir(text) else {
            return Ok(text.to_vec());
        };
        let script = parser("bash_strip_empty_calls", "ec_awk='")?;
        let pass = |mode: &[u8], keep: &[u8]| {
            self.awk(
                script.as_ref(),
                &[("mode", mode)],
                &[("EC_CMD", text), ("EC_KEEP", keep)],
                b"",
            )
        };
        let Some(names) = pass(b"names", b"")? else {
            return Ok(text.to_vec());
        };
        let mut keep = Vec::new();
        for name in names.split(|&b| b == b'\n') {
            if !name.is_empty() && self.present(&base, name) {
                keep.extend(name);
                keep.push(b'\n');
            }
        }
        Ok(pass(b"rewrite", &keep)?.unwrap_or_else(|| text.to_vec()))
    }
}
