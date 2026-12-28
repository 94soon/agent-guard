//! Asks Codex whether it runs the hooks of agent-guard.
//!
//! Codex skips a hook without a word when its text is not the one that the user
//! trusted, as after an update. No code of agent-guard runs then, so only Codex
//! can tell.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const PLUGIN: &str = "agent-guard@agent-guard";
const EVENTS: [&str; 5] = [
    "postToolUse",
    "preToolUse",
    "sessionStart",
    "stop",
    "userPromptSubmit",
];
const LIMIT: Duration = Duration::from_secs(10);

/// What Codex does with the hooks.
#[derive(Debug, PartialEq)]
pub enum Hooks {
    Trusted,
    /// It skips these until the user trusts them again.
    Untrusted(String),
    /// The user turned these off.
    Off(String),
    /// The plugin is not installed there.
    Absent,
    /// It gave no clear answer.
    Unknown(String),
}

/// The hooks that a new Codex would run in `folder`.
pub fn hooks(folder: &Path) -> Hooks {
    ask(folder).map_or_else(Hooks::Unknown, |reply| read(&reply))
}

/// The group of the server that runs now, or 0.
static GROUP: AtomicI32 = AtomicI32::new(0);

/// Lets a signal that ends this program end the server too: it has a group of its
/// own, so that the programs it starts can be ended with it.
fn end_server_on_signals() {
    extern "C" fn end(signal: libc::c_int) {
        let group = GROUP.load(Ordering::SeqCst);
        // SAFETY: a handler may make these calls, and no call takes a pointer.
        unsafe {
            if group > 0 {
                libc::kill(-group, libc::SIGKILL);
            }
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
        }
    }
    let end = end as extern "C" fn(libc::c_int);
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
        // SAFETY: the handler calls nothing that a handler may not call.
        unsafe {
            // `nohup` leaves a signal ignored, and it stays so.
            if libc::signal(signal, end as libc::sighandler_t) == libc::SIG_IGN {
                libc::signal(signal, libc::SIG_IGN);
            }
        }
    }
}

fn ask(folder: &Path) -> Result<Value, String> {
    end_server_on_signals();
    let child = Command::new("codex")
        .arg("app-server")
        // The folder it starts in could choose another configuration.
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();
    let mut server = Server::new(child.map_err(|e| e.to_string())?);
    server.call(
        1,
        "initialize",
        json!({
            "clientInfo": {
                "name": "agent-guard",
                "title": "agent-guard",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "capabilities": {},
        }),
    )?;
    server.send(&json!({"jsonrpc": "2.0", "method": "initialized"}))?;
    server.call(2, "hooks/list", json!({"cwds": [folder]}))
}

struct Server {
    child: Child,
    lines: Receiver<Value>,
    end: Instant,
}

impl Server {
    fn new(mut child: Child) -> Self {
        GROUP.store(child.id() as i32, Ordering::SeqCst);
        let out = BufReader::new(child.stdout.take().unwrap());
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            let lines = out.lines().map_while(Result::ok);
            let messages = lines.filter_map(|line| line.parse().ok());
            for message in messages {
                if sender.send(message).is_err() {
                    break;
                }
            }
        });
        Server {
            child,
            lines,
            end: Instant::now() + LIMIT,
        }
    }

    fn send(&mut self, message: &Value) -> Result<(), String> {
        let input = self.child.stdin.as_mut().unwrap();
        writeln!(input, "{message}").map_err(|e| e.to_string())
    }

    fn call(&mut self, id: u64, method: &str, parameters: Value) -> Result<Value, String> {
        let call = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": parameters});
        self.send(&call)?;
        loop {
            let left = self.end.saturating_duration_since(Instant::now());
            let message = self.lines.recv_timeout(left);
            let mut message = message.map_err(|_| format!("it did not answer {method}"))?;
            if message["id"] == id {
                return match message["result"].take() {
                    Value::Null => Err(format!("it refused {method}")),
                    result => Ok(result),
                };
            }
        }
    }
}

impl Drop for Server {
    /// Ends the server and the programs that it started.
    fn drop(&mut self) {
        // SAFETY: the call takes no pointers. The group is the one of the child,
        // which nobody waited for yet, so the number is still its own.
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
        GROUP.store(0, Ordering::SeqCst);
        _ = self.child.wait();
    }
}

fn read(reply: &Value) -> Hooks {
    let unknown = |why: &str| Hooks::Unknown(why.to_owned());
    let folders = reply["data"].as_array().map(Vec::as_slice);
    let Some([folder]) = folders else {
        return unknown("its answer has another form");
    };
    let (Some(hooks), Some(errors)) = (folder["hooks"].as_array(), folder["errors"].as_array())
    else {
        return unknown("its answer has another form");
    };
    let mut names = Vec::new();
    let (mut untrusted, mut off, mut other) = (Vec::new(), Vec::new(), false);
    for hook in hooks.iter().filter(|hook| hook["pluginId"] == PLUGIN) {
        let name = hook["eventName"].as_str().unwrap_or("?");
        names.push(name);
        match hook["trustStatus"].as_str() {
            Some("trusted" | "managed") => {}
            Some("modified" | "untrusted") => untrusted.push(name),
            _ => other = true,
        }
        match hook["enabled"].as_bool() {
            Some(true) => {}
            Some(false) => off.push(name),
            None => other = true,
        }
    }
    names.sort_unstable();
    if !untrusted.is_empty() {
        Hooks::Untrusted(untrusted.join(", "))
    } else if other {
        unknown("it says something about a hook that this version does not know")
    } else if !off.is_empty() {
        Hooks::Off(off.join(", "))
    } else if !errors.is_empty() {
        unknown("it reports errors in the configuration of hooks")
    } else if names.is_empty() {
        Hooks::Absent
    } else if names != EVENTS {
        unknown("it does not list every hook once")
    } else {
        Hooks::Trusted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(change: impl Fn(usize, &mut Value)) -> Value {
        let hook = |(at, name)| {
            let mut hook = json!({
                "pluginId": PLUGIN, "eventName": name, "trustStatus": "trusted", "enabled": true,
            });
            change(at, &mut hook);
            hook
        };
        let hooks: Vec<Value> = EVENTS.into_iter().enumerate().map(hook).collect();
        json!({"data": [{"hooks": hooks, "errors": []}]})
    }

    #[test]
    fn a_hook_that_codex_skips_is_named() {
        assert_eq!(read(&reply(|_, _| ())), Hooks::Trusted);
        let set = |field: &'static str, value: Value| {
            read(&reply(|at, hook| {
                if at == 1 {
                    hook[field] = value.clone();
                }
            }))
        };
        let name = "preToolUse".to_owned();
        assert_eq!(set("trustStatus", "managed".into()), Hooks::Trusted);
        assert_eq!(
            set("trustStatus", "modified".into()),
            Hooks::Untrusted(name.clone())
        );
        assert_eq!(set("enabled", false.into()), Hooks::Off(name));
        for unclear in [
            set("trustStatus", "new".into()),
            set("enabled", Value::Null),
            set("pluginId", "other".into()),
            read(&json!({})),
        ] {
            assert!(matches!(unclear, Hooks::Unknown(_)), "{unclear:?}");
        }
        let absent = reply(|_, hook| hook["pluginId"] = "other".into());
        assert_eq!(read(&absent), Hooks::Absent);
        let mut errors = reply(|_, _| ());
        errors["data"][0]["errors"] = json!(["a"]);
        assert!(matches!(read(&errors), Hooks::Unknown(_)));
    }
}
