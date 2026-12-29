//! Answers the hooks of Claude Code and Codex.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::SystemTime;

use guard::mask::{self, KnownValues, Sources};
use guard::secrets::{Error, Scanner};
use guard::{Block, Guard, Host, Lists, Patterns, Reason, World};
use serde_json::Value;

use crate::answer::{self, Answer, unfinished};
use crate::deadline::Run;
use crate::event::{Event, Input};
use crate::injected::{self, Injected};
use crate::install::Install;
use crate::settings::{self, Settings};
use crate::state::{Outcome, Record, State};
use crate::{rules, shell, view};

/// The kind of note that tells what was left out of a folder search.
const SEARCH_NOTE: &str = "search";

/// Answers one event. The program ends with the status `pass` where the event may
/// go on.
pub fn run(host: &str, command: &str, pass: u8) -> ExitCode {
    let host = match host {
        "claude" => Host::Claude,
        "codex" => Host::Codex,
        _ => return ExitCode::from(pass),
    };
    // A later version of a host may have events that this one does not know.
    let Some(event) = Event::of(command) else {
        return ExitCode::from(pass);
    };
    let run = Run::begin(host, event, pass);
    let hook = Hook::new(run).unwrap_or_else(|why| run.give_up(&why));
    let answer = hook.answer();
    let answer = answer.unwrap_or_else(|block| Answer::blocked(host, event, &block));
    run.answer(&answer)
}

/// One event with what it is judged by.
struct Hook {
    host: Host,
    event: Event,
    /// What the host sent, as it came.
    text: &'static [u8],
    input: Input,
    settings: Settings,
    guard: Guard,
    state: State,
    home: PathBuf,
    path: Vec<u8>,
}

impl Hook {
    fn new(run: Run) -> Result<Self, String> {
        let variable = |name: &str| std::env::var_os(name).unwrap_or_default();
        let home = PathBuf::from(variable("HOME"));
        let state = State::of_user();
        let settings = Settings::of_user(&home);
        if !settings
            .as_ref()
            .is_ok_and(|s| s.is_off(settings::LOG_MODE))
        {
            run.log_to(state.clone());
        }
        let text = run.input()?;
        let input = Input::read(text, run.event)?;
        let settings =
            settings.map_err(|why| format!("the personal settings cannot be used: {why}"))?;
        if let Some(why) = left_behind(run.event, &settings, &home) {
            return Err(why);
        }
        let mut guard = guard(run.host, &home, &settings)?;
        if matches!(run.event, Event::PreTool | Event::PostTool) {
            for mut added in rules::of_user(&home)? {
                // Each use of an exception has to be in the log.
                if settings.is_off(settings::LOG_MODE) {
                    added.allows.clear();
                }
                // The others judged the call before it ran.
                if run.event == Event::PostTool {
                    added.rules.clear();
                }
                guard.add(added);
            }
        }
        Ok(Hook {
            host: run.host,
            event: run.event,
            text,
            input,
            guard,
            settings,
            state,
            home,
            path: variable("PATH").into_vec(),
        })
    }

    fn answer(mut self) -> Result<Answer, Block> {
        match self.event {
            Event::PreTool => self.before_tool(),
            Event::PostTool => Ok(self.after_tool()),
            Event::PostToolFailure => Ok(self.after_failure()),
            Event::Prompt => self.prompt(),
            Event::Stop => self.stop(),
            Event::SessionStart => Ok(self.session_start()),
        }
    }

    fn world(&self) -> World<'_> {
        World {
            home: self.home.as_os_str().as_bytes(),
            cwd: self.input.folder.as_os_str().as_bytes(),
            path: &self.path,
            variable: &|name| std::env::var_os(OsStr::from_bytes(name)).map(OsString::into_vec),
        }
    }

    fn unfinished(&self, why: &str) -> Answer {
        unfinished(self.host, self.event, why, self.text)
    }

    fn before_tool(&self) -> Result<Answer, Block> {
        let (guard, world) = (&self.guard, self.world());
        let (command, input) = (self.input.command(), &self.input.tool_input);
        if self.input.is_unknown_command() {
            let why = "the shell got no command as text, so nothing could read it";
            return Err(Block::check_failed(why));
        }
        let checked = match command {
            Some(command) => guard.check_command(command, &world),
            None => guard.check_call(&self.input.tool, input, &world),
        };
        let checked = match checked {
            Err(block) if block.reason == Reason::SecretValue && command.is_none() => {
                match self.allow_by_exception(&world) {
                    true => Ok(None),
                    false => Err(block),
                }
            }
            checked => checked,
        };
        let shows_keys = self.settings.word(settings::DENY_READ_MODE) == "mask";
        let checked = checked.map_err(|mut block| {
            if shows_keys {
                let rules = view::rules(&self.home, &self.settings);
                let call = (&*self.input.tool, command, input);
                guard.add_view(&mut block, call, rules, &world);
            }
            block
        });
        let change = checked?;
        let added = guard.added((&self.input.tool, command, input), &world);
        let may_ask = answer::may_ask(self.host, self.input.text("permission_mode"));
        let apply = |mut answer: Answer| {
            answer.apply(self.host, &added, may_ask);
            answer
        };
        let Some(change) = change else {
            return Ok(apply(Answer::default()));
        };
        // Another hook can put the old command back, so the hook after the tool
        // looks whether the names were left out.
        let id = self.input.text("tool_use_id");
        if !id.is_empty() {
            let kept = self.state.keep(SEARCH_NOTE, id, &change.added.join("\n"));
            kept.map_err(|e| {
                Block::check_failed(format!(
                    "what this search leaves out cannot be kept for the check after it: {e}"
                ))
            })?;
        }
        let mut input = input.clone();
        input[self.input.command.unwrap_or("glob")] = change.text.as_str().into();
        Ok(apply(Answer::changed(self.host, &input, &change)))
    }

    /// Whether exceptions let the secrets in this edit pass. They do so only when
    /// the log holds it.
    fn allow_by_exception(&self, world: &World<'_>) -> bool {
        let used = (self.guard).exceptions(&self.input.tool, &self.input.tool_input, world);
        let Some(used) = used else {
            return false;
        };
        let used: Vec<String> = used.iter().map(|id| format!("allow:{id}")).collect();
        let recorded = self.state.record(&Record {
            host: self.host.name(),
            command: self.event.command(),
            outcome: Outcome::Pass,
            rule: Some(Reason::SecretValue.code()),
            added: &used,
            only_variables: false,
            exit_code: 0,
            start: SystemTime::now(),
        });
        recorded.is_ok()
    }

    fn after_tool(&mut self) -> Answer {
        let result = self.input.take("tool_response");
        let this = &*self;
        // Most of the time goes into waiting for git.
        let (mut answer, changes) = thread::scope(|scope| {
            let changes = scope.spawn(|| this.check_changes_of_call());
            let answer = this.check_result(result);
            (answer, changes.join().expect("a panic ends the program"))
        });
        if let Err(block) = changes {
            answer.stderr = format!("{block}\n{}", answer.stderr);
            answer.code = 2;
            answer.outcome = match block.reason {
                Reason::SecretValue => Outcome::Blocked,
                _ => Outcome::Degraded,
            };
            answer.rule = Some(block.reason.code());
        }
        answer
    }

    fn check_changes_of_call(&self) -> Result<(), Block> {
        let (guard, tool, input) = (&self.guard, &self.input.tool, &self.input.tool_input);
        if !guard.may_change_files(tool, self.input.command(), &self.world()) {
            return Ok(());
        }
        thread::scope(|scope| {
            let written = scope.spawn(|| guard.check_written(tool, input, &self.world()));
            let changes = self.check_changes(Some((tool, input)));
            let written = written.join().expect("a panic ends the program");
            match changes {
                Err(block) if block.reason == Reason::SecretValue => Err(block),
                changes => written.and(changes),
            }
        })
    }

    fn check_changes(&self, call: Option<(&str, &Value)>) -> Result<(), Block> {
        let checked = self.state.checked(&self.input.folder);
        let changes = (self.guard).check_changes(call, &self.world(), &checked.memory);
        checked.save();
        changes
    }

    fn check_result(&self, mut result: Value) -> Answer {
        match self.ran_as_told() {
            false => {
                let outcome = mask::withhold(&mut result);
                let why = "agent-guard: withheld the output of this search, because it ran \
                           without what leaves the protected files out. Another hook may have \
                           changed the call";
                Answer {
                    code: 2,
                    outcome: Outcome::Blocked,
                    rule: Some(Reason::ProtectedFile.code()),
                    ..Answer::replaced(self.host, &result, outcome, Some(why))
                }
            }
            true if self.settings.word(settings::OUTPUT_REDACT) == "off" => Answer::default(),
            true => match self.mask(&mut result) {
                Ok((mask::Outcome::Unchanged, _)) => Answer::default(),
                Ok((outcome, sources)) => Answer {
                    only_variables: sources.only_variables,
                    ..Answer::replaced(self.host, &result, outcome, None)
                },
                Err(e) => self.unfinished(&e.to_string()),
            },
        }
    }

    fn mask(&self, result: &mut Value) -> Result<(mask::Outcome, Sources), Error> {
        let values = known_values(&self.guard, &self.settings, &self.input.folder);
        let (tool, input) = (&self.input.tool, &self.input.tool_input);
        self.guard.mask_result(tool, input, result, values)
    }

    /// Whether a search ran with all that was put into it before.
    fn ran_as_told(&self) -> bool {
        let added = match self.state.take(SEARCH_NOTE, self.input.text("tool_use_id")) {
            Ok(None) => return true,
            Ok(Some(added)) => added,
            Err(_) => return false,
        };
        let ran = self
            .input
            .command()
            .or(self.input.tool_input["glob"].as_str());
        let mut rest = ran.unwrap_or_default();
        !added.is_empty()
            && added.lines().all(|word| {
                let at = rest.find(word);
                at.inspect(|at| rest = &rest[at + word.len()..]).is_some()
            })
    }

    fn after_failure(&mut self) -> Answer {
        if self.settings.word(settings::OUTPUT_REDACT) == "off" {
            return Answer::default();
        }
        let mut error = self.input.take("error");
        match self.mask(&mut error) {
            Ok((mask::Outcome::Unchanged, _)) => Answer::default(),
            Ok((_, sources)) => Answer {
                outcome: Outcome::Warned,
                rule: Some(Reason::SecretValue.code()),
                only_variables: sources.only_variables,
                ..Answer::told(
                    self.event,
                    &format!(
                        "agent-guard: the output of this failed call holds {}, and Claude Code \
                         lets no hook mask it. Do not repeat or use what is secret there, also \
                         not in a later call. Tell the user what was shown, and to change the key.",
                        in_words(&sources)
                    ),
                )
            },
            Err(e) => self.unfinished(&e.to_string()),
        }
    }

    fn prompt(&mut self) -> Result<Answer, Block> {
        let guard = &self.guard;
        if self.input.is_unknown_prompt() {
            let why = "the prompt is no text, so nothing could read it";
            return Err(Block::check_failed(why));
        }
        let text = self.input.text("prompt");
        let session = self.input.text("session_id");
        let mode = self.settings.word(settings::PROMPT_GUARD_MODE);
        let checked = match mode {
            "off" => Ok(()),
            _ => guard.check_prompt(text),
        };
        let mut world = self.world();
        // The folder of the hook need not be that of the session.
        if self.input.text("cwd").is_empty() {
            world.cwd = b"";
        }
        let blocked = match guard.check_mentions(text, &world) {
            Err(block) => Some(block),
            Ok(()) if mode == "warn" => None,
            Ok(()) => checked.clone().err(),
        };
        if let Some(mut block) = blocked {
            // The names in the frame are said again, so they must hold no secret.
            let is_clean = |i: &Injected| guard.check_prompt(&i.told_to_agent()).is_ok();
            if let Some(injected) = Injected::read(text).filter(is_clean) {
                let old = self.state.take(injected::NOTE, session);
                let note = old.ok().flatten().unwrap_or_default() + &injected.told_to_agent();
                // The next prompt says nothing of it then.
                if self.state.keep(injected::NOTE, session, &note).is_ok() {
                    block.text += &injected.told_to_user();
                }
            }
            return Ok(Answer::blocked(self.host, self.event, &block));
        }
        let note = self.state.take(injected::NOTE, session);
        let note = note.ok().flatten().unwrap_or_default();
        let Err(block) = checked else {
            return Ok(Answer::told(self.event, note.trim_end()));
        };
        let what = match block.reason {
            Reason::SecretValue => "this prompt holds a secret value and went through",
            _ => "this prompt was not checked for secret values and went through",
        };
        let text = format!("agent-guard: {what}, because AGENT_GUARD_PROMPT_GUARD_MODE is warn.");
        Ok(Answer {
            outcome: Outcome::Warned,
            rule: Some(block.reason.code()),
            ..Answer::shown(self.host, self.event, &text, Some(&(note + &text)))
        })
    }

    fn stop(&mut self) -> Result<Answer, Block> {
        // The session goes on after a block, and this is its next end.
        if self.input.is_set("stop_hook_active") {
            return Ok(Answer::default());
        }
        match self.check_changes(None) {
            // The work of the session does not wait for a check that fails.
            Err(block) if block.reason != Reason::SecretValue => {
                let text = format!("agent-guard: {}", block.text.replace('\n', " "));
                Ok(Answer {
                    outcome: Outcome::Degraded,
                    rule: Some(block.reason.code()),
                    ..Answer::shown(self.host, self.event, &text, None)
                })
            }
            checked => checked.map(|()| Answer::default()),
        }
    }

    fn session_start(&self) -> Answer {
        let mut said = Vec::new();
        let names = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|n| format!("AGENT_GUARD_{n}")).collect();
            names.join(", ")
        };
        if !self.settings.ignored.is_empty() {
            said.push(format!(
                "{} in the environment would make a check looser and does not count. Put it in \
                 ~/{}/settings, if you want it.",
                names(&self.settings.ignored),
                settings::FOLDER
            ));
        }
        if !self.settings.retired.is_empty() {
            said.push(format!(
                "{} does nothing since version 4.0. You can remove it.",
                names(&self.settings.retired)
            ));
        }
        let blocks = left_behind(Event::PreTool, &self.settings, &self.home);
        match blocks.map_or_else(|| rules::of_user(&self.home), Err) {
            Err(why) => said.push(format!("Every call is blocked until this is fixed: {why}.")),
            Ok([company, _]) if !company.allows.is_empty() => {
                let ids: Vec<&str> = company.allows.iter().map(|allow| &*allow.id).collect();
                said.push(format!(
                    "Your company lets some values pass in files, by the exceptions {}.",
                    ids.join(", ")
                ));
            }
            Ok(_) => {}
        }
        // What the shell loads finds the program through the link.
        _ = Install::find().and_then(|install| install.select());
        if self.host == Host::Claude {
            said.extend(self.shell_notice());
        }
        if said.is_empty() {
            return Answer::default();
        }
        let text = format!("agent-guard: {}", said.join(" "));
        let for_agent = (self.host == Host::Codex).then_some(&*text);
        Answer {
            outcome: Outcome::Warned,
            ..Answer::shown(self.host, self.event, &text, for_agent)
        }
    }

    /// What to say if the shell of the user does not mask the commands that no
    /// hook sees.
    fn shell_notice(&self) -> Option<String> {
        let states = shell::rc_files(&self.home)
            .into_iter()
            .map(|rc| shell::state(&self.home, &rc));
        let is_loaded = std::env::var_os("AGENT_GUARD_SHELL_INIT_VERSION").is_some();
        let why = match states.max()? {
            // The user can load it from another file.
            shell::State::Missing if !is_loaded => "is not set up",
            shell::State::Broken => "is set up but cannot load",
            _ => return None,
        };
        Some(format!(
            "The shell integration {why}, so the output of a command after `!` is not masked. Run \
             /agent-guard:setup-shell, and start the shell and Claude Code again. To go without \
             it, run setup-shell --no-command-wrapping."
        ))
    }
}

/// Why an event does not pass although nothing is wrong with it: an older release
/// had a check on that this version does not have. It must not go in silence.
pub fn left_behind(event: Event, settings: &Settings, home: &Path) -> Option<String> {
    let folder = settings::FOLDER;
    let has_checked = |events: &[Event]| events.contains(&event);
    if settings.checked_personal_data
        && has_checked(&[Event::PreTool, Event::PostTool, Event::Prompt])
    {
        return Some(format!(
            "AGENT_GUARD_PII_HOOK_MODE asks for the check of personal data, which left in version \
             4.0. A rule with class = \"personal\" in ~/{folder}/secrets.toml masks such data. Put \
             the rules you need there and remove the setting"
        ));
    }
    let pack = rules::old_pack(home).filter(|_| has_checked(&[Event::PreTool, Event::PostTool]))?;
    Some(format!(
        "{} is a policy pack, which version 4.0 does not read. `agent-guard rules check` tells \
         what each of its rules becomes. Move those that can be moved, drop the others, and remove \
         the pack: calls go on when it is gone",
        pack.display()
    ))
}

/// Names the secrets of an output without their values.
fn in_words(sources: &Sources) -> String {
    let variables = sources.variables.iter();
    let mut words: Vec<String> = variables
        .map(|name| format!("the value of the variable {name}"))
        .collect();
    if !sources.rules.is_empty() {
        words.push(format!("a secret value ({})", sources.rules.join(", ")));
    }
    match words.is_empty() {
        // A NUL can hide one from every rule.
        true => "text that could not be checked".to_owned(),
        false => words.join(" and "),
    }
}

/// The values that are masked wherever they stand: those of the variables of this
/// process, and those in the `.env` files around `folder` if the user lets
/// agent-guard read these files.
pub fn known_values(guard: &Guard, settings: &Settings, folder: &Path) -> KnownValues {
    if settings.word(settings::KNOWN_VALUE_REDACT) != "on" {
        return KnownValues::default();
    }
    let mut known = KnownValues::of_variables(std::env::vars_os());
    if settings.word(settings::DENY_READ_MODE) == "mask" {
        known.extend(guard.known_values(folder));
    }
    known
}

/// What the settings say a call is judged by.
pub fn guard(host: Host, home: &Path, settings: &Settings) -> Result<Guard, String> {
    let read = |name: &str| {
        let Some(path) = settings.path(name) else {
            return Ok(None);
        };
        let text = fs::read_to_string(path);
        text.map(Some)
            .map_err(|e| format!("the file in AGENT_GUARD_{name} cannot be read: {e}"))
    };
    let mut lists =
        read(settings::DENY_READ_PATHS)?.map_or_else(Lists::default, |t| Lists::new(&t));
    if lists.is_empty() {
        return Err(
            "the file in AGENT_GUARD_DENY_READ_PATHS names no file, so nothing would be protected"
                .to_owned(),
        );
    }
    lists.allows_committed = settings.word(settings::TRACKED_FILE_EXCEPTION) == "on";
    lists.in_any_case = settings.word(settings::DENY_ANY_CASE) == "on";
    lists.also_unnamed = settings.word(settings::DENY_GLOB_READS) == "on";
    let patterns = read(settings::DENY_BASH_PATTERNS)?.unwrap_or_default();
    let mut guard = Guard::new(host);
    guard.lists = lists;
    guard.patterns = Patterns::read(&patterns).map_err(|line| {
        format!("line {line} of the file in AGENT_GUARD_DENY_BASH_PATTERNS is no expression")
    })?;
    guard.scanner = scanner(home, settings, false)?;
    Ok(guard)
}

/// The rules for secret values. `trusted` tells whether the working folder may
/// choose them.
pub fn scanner(home: &Path, settings: &Settings, trusted: bool) -> Result<Scanner, String> {
    let mut scanner = match settings.path(settings::GITLEAKS_CONFIG) {
        Some(file) => Scanner::with_config(file, trusted).map_err(|e| e.to_string())?,
        None => Scanner::default(),
    };
    let most = settings.at_least(settings::SCAN_INPUT_MAX_BYTES, scanner.most_new_bytes);
    scanner.most_new_bytes = most;
    rules::add_to(&mut scanner, home)?;
    Ok(scanner)
}
