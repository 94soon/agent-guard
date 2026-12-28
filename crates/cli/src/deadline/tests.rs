use std::path::Path;
use std::process::Command;

use serde_json::Value;

use super::*;

const PLUGIN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../plugins/agent-guard");

#[test]
fn a_check_is_given_up_before_the_host_stops_the_hook() {
    for manifest in ["hooks/hooks.json", "hooks.json"] {
        let manifest = std::fs::read_to_string(Path::new(PLUGIN).join(manifest)).unwrap();
        let manifest: Value = manifest.parse().unwrap();
        for (name, groups) in manifest["hooks"].as_object().unwrap() {
            for hook in groups[0]["hooks"].as_array().unwrap() {
                let command = hook["command"].as_str().unwrap();
                let word = command.split(' ').find(|word| word.starts_with("hook-"));
                let event = Event::of(word.unwrap()).unwrap();
                assert_eq!(event.name(), name);
                let timeout = hook["timeout"].as_u64().unwrap();
                // The start and the answer take their time too.
                let limit = event.limit() + Duration::from_secs(2);
                assert!(limit <= Duration::from_secs(timeout), "{name}");
            }
        }
    }
}

#[test]
#[ignore = "the test below starts it in a process of its own"]
fn fails() {
    Run::begin(Host::Claude, Event::PreTool, 0);
    panic!("a value that no message may show");
}

#[test]
fn a_program_that_fails_blocks_the_call() {
    let mut program = Command::new(std::env::current_exe().unwrap());
    let program = program.args(["--ignored", "--exact", "deadline::tests::fails"]);
    let output = program.output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("reason=check_failed"), "{said}");
    assert!(!said.contains("a value"), "{said}");
}
