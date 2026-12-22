//! jq, gojq, sed and gh programs are data only in a known argument
//! position. Re-tokenize each rewrite to prove it changes just that record.
use super::*;
use crate::bash::{git_gate::words::glob, words::git_command_records};

fn records(text: &[u8]) -> Vec<Vec<u8>> {
    git_command_records(text, false)
        .split(|&c| c == b'\n')
        .filter(|r| !r.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

fn sed_word(w: &[u8]) -> bool {
    w.split(|b| !b.is_ascii_alphanumeric() && *b != b'_')
        .any(|s| s == b"sed")
}

fn gh_query(w: &[u8]) -> bool {
    glob(b"*gh* -q*", w) || glob(b"*gh* -t*", w) || glob(b"*gh*--template*", w)
}

fn names_gh(w: &[u8]) -> bool {
    let mut name = w.rsplit(|c| matches!(c, b'/' | b'=')).next().unwrap();
    while name.len() > 1 && b"0123456789<>|&".contains(&name[0]) {
        name = &name[1..];
    }
    !name.iter().any(u8::is_ascii_whitespace)
        && (name.eq_ignore_ascii_case(b"gh")
            || name.iter().any(|b| b"#^".contains(b))
            || name.iter().any(|b| b"*?[".contains(b))
                && [b"gh", b"GH", b"Gh", b"gH"].iter().any(|s| glob(name, *s)))
}

#[derive(Default)]
struct Query {
    sub: Vec<u8>,
    count: usize,
    previous: Vec<u8>,
    end: bool,
    next: bool,
    program: bool,
    filters: Vec<(usize, bool)>,
}

#[derive(Default)]
struct Filters {
    local: Vec<(usize, bool)>,
    gh: Vec<(usize, bool)>,
    pending: Vec<(usize, bool)>,
    gh_bad: bool,
    sink: Sink,
}

#[derive(Default, PartialEq)]
enum Sink {
    #[default]
    None,
    Want,
    Print,
    Sort,
    Loop,
}

#[derive(Default, PartialEq, Clone, Copy)]
enum Stage {
    #[default]
    Start,
    Options,
    Operand,
    After,
    Gh,
    Other,
}
use Stage::*;

#[derive(Default)]
struct Segment<'a> {
    stage: Stage,
    name: &'a [u8],
    command: bool,
    need: usize,
    bad: bool,
    expression: bool,
    at: usize,
    query: Query,
}

impl Segment<'_> {
    fn end(&mut self, f: &mut Filters, pipe: bool) {
        if self.stage == After && !self.bad {
            f.local.push((self.at, self.name == b"sed"));
        }
        if matches!(f.sink, Sink::Print | Sink::Sort) {
            if !pipe {
                f.gh.append(&mut f.pending);
            }
            f.sink = Sink::None;
        }
        if self.stage == Gh && !self.bad {
            if pipe {
                f.pending.append(&mut self.query.filters);
            } else {
                f.gh.append(&mut self.query.filters);
            }
        }
        if pipe && f.sink == Sink::None && !f.pending.is_empty() {
            f.sink = Sink::Want;
        }
        *self = Self::default();
    }

    fn output(&mut self, f: &mut Filters) {
        if self.stage == Gh {
            self.bad = true;
        }
        if f.sink != Sink::None {
            f.pending.clear();
        }
    }

    fn gh_option(&mut self, w: &[u8], i: usize, cache: impl FnOnce() -> bool) -> Option<bool> {
        let q = &mut self.query;
        if std::mem::take(&mut q.next) && !w.iter().any(|c| b"<>".contains(c)) {
            q.filters.push((i, false));
            return Some(true);
        }
        q.count += 1;
        if q.count == 1 {
            q.sub.extend(w);
        } else if q.count == 2 && q.sub != b"api" {
            q.sub.push(b' ');
            q.sub.extend(w);
        }
        q.end |= w == b"--";
        if matches!(w, b"--jq" | b"-q" | b"--template" | b"-t")
            || glob(b"--jq=?*", w)
            || glob(b"--template=?*", w)
        {
            self.bad |= std::mem::replace(&mut q.program, true);
            let ok = !q.end
                && match q.sub.as_slice() {
                    b"api" | b"run view" | b"run list" | b"pr view" | b"pr list" | b"pr checks"
                    | b"pr status" | b"issue view" | b"issue list" | b"issue status"
                    | b"release view" | b"release list" | b"repo view" | b"repo list" => true,
                    b"cache list" => cache(),
                    _ => false,
                }
                && (!q.previous.starts_with(b"-")
                    || matches!(
                        q.previous.as_slice(),
                        b"--paginate"
                            | b"--slurp"
                            | b"--include"
                            | b"-i"
                            | b"--silent"
                            | b"--verbose"
                    ));
            if ok {
                if !w.contains(&b'=') {
                    q.next = true;
                } else if !w.iter().any(|b| b"<>".contains(b)) {
                    q.filters.push((i, true));
                }
                return Some(true);
            }
            if w == b"--jq" || w.starts_with(b"--jq=") {
                return None;
            }
        }
        q.previous = w.to_vec();
        Some(false)
    }

    fn option(&mut self, w: &[u8], i: usize) {
        if self.need > 0 {
            self.need -= 1;
            return;
        }
        let after = self.stage == After;
        let sed = self.name == b"sed";
        if self.stage != Operand && !self.expression {
            if w == b"--" {
                if !after {
                    self.stage = Operand;
                }
                return;
            }
            if sed {
                if matches!(
                    w,
                    b"--quiet"
                        | b"--silent"
                        | b"--regexp-extended"
                        | b"--separate"
                        | b"--unbuffered"
                        | b"--null-data"
                        | b"--posix"
                ) {
                    return;
                }
                if !after && w == b"--expression" {
                    self.expression = true;
                    return;
                }
            } else {
                if self.name == b"gojq" && matches!(w, b"--yaml-input" | b"--yaml-output") {
                    return;
                }
                if matches!(
                    w,
                    b"--null-input"
                        | b"--raw-input"
                        | b"--slurp"
                        | b"--compact-output"
                        | b"--raw-output"
                        | b"--raw-output0"
                        | b"--join-output"
                        | b"--ascii-output"
                        | b"--sort-keys"
                        | b"--color-output"
                        | b"--monochrome-output"
                        | b"--tab"
                        | b"--unbuffered"
                        | b"--stream"
                        | b"--stream-errors"
                        | b"--seq"
                        | b"--exit-status"
                        | b"--args"
                        | b"--jsonargs"
                ) {
                    return;
                }
                if !after {
                    match w {
                        b"--indent" | b"-L" => {
                            self.need = 1;
                            return;
                        }
                        b"--arg" | b"--argjson" | b"--slurpfile" | b"--rawfile" => {
                            self.need = 2;
                            return;
                        }
                        _ if w.starts_with(b"-L") => return,
                        _ => {}
                    }
                }
            }
            if w.starts_with(b"-") && w.len() > 1 {
                let mut flags = &w[1..];
                if sed && !after && flags.ends_with(b"e") {
                    self.expression = true;
                    flags = &flags[..flags.len() - 1];
                }
                let allowed = if sed {
                    b"nErsuz".as_slice()
                } else {
                    b"nRscrjaSCMe"
                };
                if !flags.iter().all(|c| allowed.contains(c)) {
                    self.bad = true;
                    if !after {
                        self.stage = Other;
                    }
                }
                return;
            }
        }
        if after {
            return;
        }
        if !self.expression
            && (matches!(w.first(), Some(b'<' | b'>'))
                || w.first().is_some_and(u8::is_ascii_digit) && w.iter().any(|c| b"<>".contains(c)))
        {
            self.bad = true;
            self.stage = Other;
            return;
        }
        // A later sed -e or -f can make this script word a file operand.
        self.expression = false;
        self.stage = After;
        self.at = i;
    }
}

impl Search<'_> {
    fn filters(
        &self,
        original: &[u8],
        rs: &[Vec<u8>],
        vars: Option<&[u8]>,
    ) -> Step<Option<Filters>> {
        let all = vars.is_some();
        let vars = vars.unwrap_or_default();
        let sed = rs.iter().any(|r| r == b"0sed");
        let names_tool = |w: &[u8]| holds(w, b"jq") || sed && sed_word(w);
        let mut f = Filters::default();
        let mut seg = Segment::default();
        let mut prev: &[u8] = b"";
        let mut err = false;
        let mut closer = false;
        let mut loop_end = 0;
        let mut crossed = false;
        let mut broke = false;
        for (i, rec) in rs.iter().enumerate() {
            let r = rec.as_slice();
            let before = std::mem::replace(&mut prev, r);
            if before == b"3(" && r == b"3)" {
                return Ok(None);
            }
            if std::mem::take(&mut err) && r != b"3&" {
                seg.output(&mut f);
            }
            if loop_end == 1 && r != b"0done" {
                loop_end = 2;
            } else if loop_end == 2 {
                f.gh_bad = true;
            }
            if r[0] == b'3' && f.sink != Sink::None {
                f.pending.clear();
                f.sink = Sink::None;
            }
            if closer
                && !matches!(
                    r,
                    b"0;" | b"0&&" | b"0||" | b"3)" | b"0done" | b"0fi" | b"0esac"
                )
            {
                f.gh_bad = true;
            }
            closer = matches!(r, b"3)" | b"0done" | b"0fi" | b"0esac");
            if r == b"0exec"
                || r == b"3("
                    && before.starts_with(b"0")
                    && before.last().is_some_and(|c| b"<>=".contains(c))
            {
                f.gh_bad = true;
            }
            let w = &r[1..];
            match r {
                b"0eval" | b"0trap" | b"0function" | b"3{" | b"3}" => return Ok(None),
                b"3&" => {
                    if matches!(seg.stage, After | Gh | Other)
                        && before.last().is_some_and(|c| b"<>".contains(c))
                        || seg.stage == Start && before == b"0|"
                    {
                        continue;
                    }
                    seg.bad = true;
                    broke = true;
                    break;
                }
                b"0;" | b"0&&" | b"0||" => {
                    seg.end(&mut f, false);
                    if !all {
                        break;
                    }
                    crossed = true;
                    continue;
                }
                b"0|" => {
                    seg.end(&mut f, true);
                    continue;
                }
                _ if r[0] == b'3' => {
                    if r == b"3(" && matches!(seg.stage, Options | Operand | After) {
                        seg.bad = true;
                    }
                    seg.end(&mut f, false);
                    continue;
                }
                _ if r[0] == b'0' => {}
                _ if matches!(r[0], b'4' | b'1') => {
                    let test = |fn_name, key| -> Step<bool> {
                        let script = parser(fn_name, "LC_ALL=C awk '")?;
                        Ok(self
                            .awk(script.as_ref(), &[], &[(key, w), ("JQ_V", vars)], b"")?
                            .is_some())
                    };
                    if all
                        && seg.stage == After
                        && matches!(seg.name, b"jq" | b"gojq")
                        && w.contains(&b'$')
                        && test("  jq_var_operand", "JQ_W")?
                    {
                        continue;
                    }
                    let option = r[0] == b'4' && seg.stage == Options && seg.need > 0;
                    if !(option
                        || seg.stage == Other
                            && seg.name == b"echo"
                            && (all
                                && !before.iter().chain(r).any(|c| b"<>".contains(c))
                                && test("  jq_loop_echo_ok", "JQ_W")?
                                || f.sink == Sink::Loop && test("  jq_body_echo_ok", "JQ_DV")?))
                    {
                        return Ok(None);
                    }
                }
                _ => return Ok(None),
            }
            let head = w.split(|c| b"<>".contains(c)).next().unwrap();
            if matches!(head, b"eval" | b"trap" | b"function")
                || matches!(seg.stage, Start | Other) && matches!(head, b"." | b"source")
            {
                return Ok(None);
            }
            let wild = w.iter().any(|c| b"*?[#^".contains(c));
            if seg.stage == Start {
                if f.sink == Sink::Want {
                    f.sink = match r {
                        b"0wc" | b"0head" | b"0tail" | b"0tr" | b"0cut" | b"0nl" | b"0grep"
                        | b"0egrep" | b"0fgrep" | b"0column" | b"0cat" | b"0jq" => Sink::Print,
                        b"0sort" => Sink::Sort,
                        b"0while" if all => Sink::Loop,
                        _ => {
                            f.pending.clear();
                            Sink::None
                        }
                    };
                } else if f.sink == Sink::Loop {
                    match r {
                        b"0read" | b"0echo" | b"0printf" | b"0do" => {}
                        b"0done" => {
                            f.sink = Sink::Print;
                            loop_end = 1;
                        }
                        _ => {
                            f.pending.clear();
                            f.sink = Sink::None;
                        }
                    }
                }
                if wild {
                    return Ok(None);
                }
                if all && !seg.command {
                    if matches!(
                        r,
                        b"0do"
                            | b"0then"
                            | b"0else"
                            | b"0elif"
                            | b"0if"
                            | b"0while"
                            | b"0until"
                            | b"0!"
                    ) {
                        crossed = true;
                        continue;
                    }
                    if !w
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || b"_./+:=,-".contains(c))
                    {
                        return Ok(None);
                    }
                }
                if !seg.command && r == b"0command" {
                    seg.command = true;
                    continue;
                }
                let tool = cwd::base(w);
                let path = tool == w
                    || !seg.command
                        && [
                            b"/usr/bin/".as_slice(),
                            b"/usr/local/bin/",
                            b"/opt/homebrew/bin/",
                            b"/bin/",
                        ]
                        .iter()
                        .any(|d| w.strip_prefix(*d) == Some(tool))
                        && w != b"/bin/gojq";
                if r == b"0gh" {
                    seg.stage = Gh;
                } else if r[0] == b'0' && path && matches!(tool, b"jq" | b"gojq" | b"sed") {
                    seg.name = tool;
                    seg.stage = Options;
                } else {
                    seg.name = w;
                    seg.stage = Other;
                }
                if (seg.stage != Gh || seg.command) && names_gh(w) {
                    f.gh_bad = true;
                }
                if seg.stage == Options && tool == b"sed" && crossed {
                    seg.stage = Other;
                    continue;
                }
                if seg.stage != Options && names_tool(w) {
                    return Ok(None);
                }
                continue;
            }
            if seg.stage == Gh {
                match seg.gh_option(w, i, || self.cache_builtin(original)) {
                    None => return Ok(None),
                    Some(true) => continue,
                    _ => {}
                }
            }
            if names_tool(w) {
                return Ok(None);
            }
            f.gh_bad |= names_gh(w);
            if w == b"2>" {
                err = true;
            } else if w.contains(&b'>') {
                seg.output(&mut f);
            }
            if matches!(f.sink, Sink::Print | Sink::Sort)
                && (w.starts_with(b"--") || f.sink == Sink::Sort && glob(b"-*o*", w))
            {
                f.pending.clear();
            }
            if (matches!(seg.stage, Options | Operand) && seg.need > 0
                || matches!(seg.stage, After | Gh))
                && (wild || glob(b"*<*>*", w) || w.starts_with(b"~"))
            {
                seg.bad = true;
            }
            if matches!(seg.stage, Options | Operand | After) {
                seg.option(w, i);
            }
        }
        seg.end(&mut f, false);
        if f.gh_bad || all && broke {
            f.gh.clear();
        }
        Ok(Some(f))
    }

    fn placeholder(&self, text: &[u8]) -> Step<Vec<u8>> {
        let script = parser("gh_placeholder_view", "LC_ALL=C awk '")?;
        Ok(self
            .raw_awk(script.as_ref(), &[], &[("GPV_CMD", text)], b"")?
            .unwrap_or_else(|| text.to_vec()))
    }

    fn pipeline(&self, original: &[u8], vars: Option<&[u8]>) -> Step<Vec<u8>> {
        let mut text = original.to_vec();
        let view = if glob(b"*gh*{*", original) {
            self.placeholder(original)?
        } else {
            original.to_vec()
        };
        let mut rs = records(&view);
        let Some(filters) = self.filters(original, &rs, vars)? else {
            return Ok(text);
        };
        let updates = filters
            .local
            .into_iter()
            .map(|(i, sed)| (i, sed, false))
            .chain(filters.gh.into_iter().map(|(i, glued)| (i, false, glued)));
        for (i, sed, glued) in updates {
            let word = &rs[i][1..];
            let (pre, old) = if glued {
                word.split_at(word.iter().position(|&c| c == b'=').ok_or(INVALID)? + 1)
            } else {
                (b"".as_slice(), word)
            };
            let (script, key) = if sed {
                (
                    parser("sed_script_without_regex", "LC_ALL=C awk '")?,
                    "SED_SCRIPT",
                )
            } else {
                (
                    parser("jq_filter_without_field_names", "envonly=\"${2-}\" '")?,
                    "JQ_FILTER",
                )
            };
            let Some(new) = self.awk(script.as_ref(), &[], &[(key, old)], b"")? else {
                continue;
            };
            if old == new {
                continue;
            }
            let replace = [b"0".as_slice(), pre, &new].concat();
            for quote in [b"'".as_slice(), b"\"", b""] {
                if match quote {
                    b"'" => old.contains(&b'\''),
                    b"\"" => old.iter().any(|c| b"\"\\$\x60".contains(c)),
                    _ => !old
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.".contains(c)),
                } {
                    continue;
                }
                let from = [pre, quote, old, quote].concat();
                if from.is_empty() {
                    continue;
                }
                let Some(at) = text.windows(from.len()).position(|w| w == from) else {
                    continue;
                };
                let candidate = [
                    &text[..at],
                    pre,
                    quote,
                    &new,
                    quote,
                    &text[at + from.len()..],
                ]
                .concat();
                let candidate = trim_newlines(&candidate);
                let got = if view != original {
                    records(&self.placeholder(candidate)?)
                } else {
                    records(candidate)
                };
                if got.len() == rs.len()
                    && got[i] == replace
                    && got[..i] == rs[..i]
                    && got[i + 1..] == rs[i + 1..]
                {
                    rs = got;
                    text = candidate.to_vec();
                    break;
                }
            }
        }
        Ok(text)
    }

    fn fields_text(&self, original: &[u8]) -> Step<Vec<u8>> {
        if !(holds(original, b"jq") || sed_word(original) || gh_query(original))
            || ["PATH", "path=", "path+=", "path["]
                .iter()
                .any(|w| holds(original, w.as_bytes()))
            || message::command_sources_script(original)
        {
            return Ok(original.to_vec());
        }
        let mut text = original.to_vec();
        let trusted = self.spans(original, b"trusted")?;
        let mut positions = trusted
            .split(u8::is_ascii_whitespace)
            .filter(|s| !s.is_empty())
            .map(number)
            .collect::<Step<Vec<_>>>()?;
        positions.sort_unstable();
        for at in positions.into_iter().rev().filter(|&n| n > 1) {
            let tail = self.pipeline(text.get(at - 1..).ok_or(INVALID)?, None)?;
            text.truncate(at - 1);
            text.extend(trim_newlines(&tail));
        }
        if (holds(&text, b"jq") || gh_query(&text))
            && [";", "&&", "||", "\n", "do", "then", "else"]
                .iter()
                .any(|s| holds(&text, s.as_bytes()))
            && !holds(&text, b"<<")
            && self.shell.path_entries_absolute()
        {
            let script = parser("bash_jq_any_segment_vars", "JQ_RAW=$1 LC_ALL=C awk '")?;
            let mut rs = trim_newlines(&git_command_records(&text, false)).to_vec();
            rs.push(b'\n');
            if let Some(vars) = self.awk(script.as_ref(), &[], &[("JQ_RAW", &text)], &rs)? {
                let all = self.pipeline(&text, Some(&vars))?;
                if all != text {
                    return Ok(all);
                }
            }
        }
        self.pipeline(&text, None)
    }

    pub(in crate::bash) fn fields(&self, text: &[u8]) -> Step<Vec<u8>> {
        if !text.contains(&b'\n') || !(holds(text, b"jq") || holds(text, b"sed") || gh_query(text))
        {
            return self.fields_text(text);
        }
        let script = parser("single_quote_newline_view", "LC_ALL=C awk '")?;
        let Some(view) = self.raw_awk(script.as_ref(), &[], &[("SQV_CMD", text)], b"")? else {
            return self.fields_text(text);
        };
        if view.is_empty() || view == text {
            return self.fields_text(text);
        }
        let mut got = records(&view);
        for r in &mut got {
            if r.contains(&0x1c) {
                r[0] = b'4';
                for c in r {
                    if *c == 0x1c {
                        *c = b' ';
                    }
                }
            }
        }
        if got != records(text) {
            return self.fields_text(text);
        }
        let mut out = self.fields_text(&view)?;
        if out.is_empty() || out == view {
            return Ok(text.to_vec());
        }
        for c in &mut out {
            if *c == 0x1c {
                *c = b'\n';
            }
        }
        Ok(out)
    }
}
