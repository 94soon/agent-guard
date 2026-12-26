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


def warmup():
    # A clean Read leaves the state a warm session has. A glob command that the
    # core leaves to the CLI, for its directory, then makes on both sides the
    # caches only the CLI keeps.
    read = {"hook_event_name": "PreToolUse", "session_id": "parity", "cwd": "{{REPO}}", "tool_name": "Read",
            "tool_input": {"file_path": "{{REPO}}/README.md"}}
    first = step("ls *.md")
    first["input"]["tool_input"]["workdir"] = "{{REPO}}/src/.."
    return [{"args": ["hook-pre-tool"], "input": read}, first]


def cases(prefix, commands, host):
    warm = warmup()
    for start in range(0, len(commands), CASE_SIZE):
        case = {"name": "%s-%04d" % (prefix, start // CASE_SIZE),
                "steps": warm + [step(c) for c in commands[start:start + CASE_SIZE]]}
        if host != "claude":
            case["host"] = host
        yield case


def long_bodies(kb):
    # A body with quotes and without, and a protected name in none of it or at
    # its front, middle or end. The core must answer each one itself.
    for line in ("alpha beta gamma delta\n", 'k: "alpha", m: \'beta\', n: "gamma",\n'):
        lines = [line] * (kb * 1024 // len(line))
        for at in (None, 0, len(lines) // 2, len(lines)):
            body = lines if at is None else lines[:at] + ['k: "config/.env",\n'] + lines[at:]
            yield dict(step("cat > out.js <<'EOF'\n%sEOF\nnode check.js\n" % "".join(body)),
                       native="allow" if at is None else "block")


out, stride, generated = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
seeds = bash_parity.seeds(root)
# Exercise the first scan and a cached answer, and the first warning and its suppression.
corpus = list(cases("bash-plain", bash_parity.PLAIN * 2, "claude"))
checks = [
    ('cat "$TARGET"', "notice"),
    ('cat "$TARGET"', "notice"),
    ('git -C "$REPO" commit -m x', "notice"),
    ('echo "$API_TOKEN" | env tee out', "block"),
    ("eval 'x' \x1c", "block"),
    ("x　'y'　z", "allow"),
    ("eval\u00a0'x' \x1c", "allow"),
]
corpus.append({"name": "bash-verdict", "steps": warmup() + [dict(step(c), native=v) for c, v in checks]})
corpus += [{"name": "bash-long-%03d" % kb, "steps": warmup() + list(long_bodies(kb))} for kb in (15, 30, 60, 120)]
corpus += cases("bash-request", bash_parity.REQUESTS, "claude")
corpus += cases("bash-seed", seeds[::stride], "claude")
corpus += cases("bash-codex", codex_commands()[::stride] + bash_parity.REQUESTS, "codex")
corpus += cases("bash-generated", bash_parity.generate(seeds, generated), "claude")
with open(out, "w", encoding="utf-8") as f:
    json.dump(corpus, f, ensure_ascii=False, indent=1)
print("%d cases, %d calls" % (len(corpus), sum(len(c["steps"]) - 2 for c in corpus)), file=sys.stderr)
