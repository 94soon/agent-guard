"""Writes a cli-differential corpus of Bash PreToolUse calls:

    python3 -I native/hook-core/bash_corpus.py OUT STRIDE GENERATED

The commands are bash_parity.seeds (every STRIDE-th of them) and GENERATED
variations of them with the fixed seed; the rows of tests/fixtures that run in
Codex's shape too run as a Codex call as well, and a few plain commands run
twice, so the native core has a call to answer. Each case starts with a clean
Read, so the state a warm session has exists, and holds up to CASE_SIZE
calls, so a sandbox serves many. agent-guard-devtools cli-differential
compares the CLI alone with the launcher's native path over it: exit status,
standard output and error, the audit events and the state files each call
leaves.
"""
import glob
import json
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
sys.path.insert(0, here)
import bash_parity  # noqa: E402

CASE_SIZE = 20


def step(command):
    return {"args": ["hook-pre-tool"], "input": {"hook_event_name": "PreToolUse", "session_id": "parity",
                                                   "cwd": "{{REPO}}", "tool_name": "Bash",
                                                   "tool_input": {"command": command}}}


def codex_commands():
    out = set()
    for name in sorted(glob.glob(os.path.join(root, "tests", "fixtures", "*.json"))):
        try:
            rows = json.load(open(name, encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(rows, list):
            out.update(r["command"] for r in rows
                       if isinstance(r, dict) and r.get("both_hosts") is True and isinstance(r.get("command"), str))
    return sorted(out)


def cases(prefix, commands, host):
    # A clean Read leaves the state a warm session has; a glob command builds
    # the deny-path regex caches the core waits for.
    read = {"hook_event_name": "PreToolUse", "session_id": "parity", "cwd": "{{REPO}}", "tool_name": "Read",
            "tool_input": {"file_path": "{{REPO}}/README.md"}}
    warm = [{"args": ["hook-pre-tool"], "input": read}, step("ls *.md")]
    for start in range(0, len(commands), CASE_SIZE):
        case = {"name": "%s-%04d" % (prefix, start // CASE_SIZE),
                "steps": warm + [step(c) for c in commands[start:start + CASE_SIZE]]}
        if host != "claude":
            case["host"] = host
        yield case


out, stride, generated = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
seeds = bash_parity.seeds(root)
# Twice each: the second call is one the core answers, with the CLI's scan cached.
corpus = list(cases("bash-plain", bash_parity.PLAIN * 2, "claude"))
corpus += cases("bash-seed", seeds[::stride], "claude")
corpus += cases("bash-codex", codex_commands()[::stride], "codex")
corpus += cases("bash-generated", bash_parity.generate(seeds, generated), "claude")
with open(out, "w", encoding="utf-8") as f:
    json.dump(corpus, f, ensure_ascii=False, indent=1)
print("%d cases, %d calls" % (len(corpus), sum(len(c["steps"]) - 2 for c in corpus)), file=sys.stderr)
