"""Compare Bash refusals and notices through the CLI and the test-only core on both hosts."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

plugin, binary = sys.argv[1:3]
commands = [
    'echo "$API_TOKEN" > out',
    'echo "$API_TOKEN" | env tee out',
    'cat > out <<EOF\n$API_TOKEN\nEOF',
    "sh -c 'echo $API_TOKEN > out'",
    "eval 'echo $API_TOKEN >> out'",
    'echo "$Z_TOKEN $A_PASSWORD $B_SECRET" > out',
]
cases = [(cmd, 2, b"reason=bash_secret_env_value_file_write;", {}) for cmd in commands] + [
    ("eval 'x' \x1c", 2, b"secret variable write check failed", {}),
    ("cat demo.env", 2, b"bash_protected_path_text_match", {"AGENT_GUARD_DENY_READ_MODE": "mask"}),
    ("cat demo.env", 2, b"masked view follows", {"FIXTURE_TRUSTED_SETTING": "AGENT_GUARD_DENY_READ_MODE=mask"}),
    ('cat "$TARGET"', 2, b"bash_protected_path_unresolved_operand", {"AGENT_GUARD_INFRA_FAILURE_MODE": "closed"}),
    ('cat "$TARGET"', 0, b"the default for this check", {"AGENT_GUARD_INFRA_FAILURE_MODE": "open"}),
    ('cat "$TARGET"', 0, b"=open.", {"FIXTURE_TRUSTED_SETTING": "AGENT_GUARD_INFRA_FAILURE_MODE=open"}),
]


def snapshot(state):
    files = {}
    events = []
    for path in sorted(state.rglob("*")):
        if path.name.startswith("event-"):
            for line in path.read_bytes().splitlines():
                event = json.loads(line)
                for field in ("time", "run_id", "duration_seconds"):
                    del event[field]
                events.append(event)
        else:
            data = path.read_bytes() if path.is_file() else None
            if path.parent.name == "gitleaks-clean" and re.fullmatch("[a-f0-9]{64}", path.name):
                # The last line is the scan time, in seconds.
                data = re.sub(rb"\n[0-9]+\n\Z", b"\n#\n", data)
            files[path.relative_to(state)] = (path.stat().st_mode, data)
    return files, events


def compare(base, host):
    state, saved = base / "s", base / "warm"
    for part in (state, base / "tmp", base / "home"):
        part.mkdir(mode=0o700)
    env = dict(HOME=str(base / "home"), TMPDIR=str(base / "tmp"), PATH=os.environ["PATH"],
               XDG_STATE_HOME=str(state), AGENT_GUARD_HOOK_HOST=host, AI_AGENT="claude-code_2-1-300_harness")
    cli = ["sh", plugin + "/hooks/launch.sh", host, "hook-pre-tool", plugin]
    core = [binary, "--quiet", "--ignored", "--exact", "tests::bash_host_fixture", "--nocapture"]

    def run(args, command, **extra):
        shutil.rmtree(base / "tmp")
        (base / "tmp").mkdir(mode=0o700)
        data = json.dumps(dict(session_id="host", hook_event_name="PreToolUse", cwd=str(base),
                               tool_name="Bash", tool_input=dict(command=command))).encode()
        return subprocess.run(args, cwd=base, env=dict(env, **extra), input=data, capture_output=True, timeout=30)

    run(cli, "ls", AGENT_GUARD_NATIVE_HOOKS="off").check_returncode()
    for event in state.rglob("event-*"):
        event.unlink()
    state.rename(saved)
    (base / "demo.env").write_text("PORT=1234\n")
    config = base / "home/.config/agent-guard/settings"
    config.parent.mkdir(mode=0o700, parents=True)
    for i, (command, status, detail, settings) in enumerate(cases):
        shutil.copytree(saved, state)
        trusted = settings.get("FIXTURE_TRUSTED_SETTING")
        if trusted:
            config.write_text(trusted + "\n")
            config.chmod(0o600)
        ref = run(cli, command, AGENT_GUARD_NATIVE_HOOKS="off", **settings)
        if trusted:
            config.unlink()
        expected = snapshot(state)
        shutil.rmtree(state)
        shutil.copytree(saved, state)
        candidate = "true" if "--control" in sys.argv else command
        got = run(core, candidate, AGENT_GUARD_NATIVE_HOOKS="ab", FIXTURE_PLUGIN=plugin, **settings)
        # libtest prints this header before entering the single ignored test.
        output = got.stdout.removeprefix(b"\nrunning 1 test\n")
        assert ref.returncode == status and detail in ref.stderr, (host, i, "shell verdict", ref.returncode)
        assert got.returncode == status, (host, i, "wrong core status", got.returncode)
        printed = re.search(rb"reason=(\w+);", ref.stderr) if status else None
        if detail == b"bash_protected_path_text_match":
            # The core says it in its own words.
            assert printed and printed[0] in got.stderr, (host, i, "output")
        else:
            assert (ref.stdout, ref.stderr) == (output, got.stderr), (host, i, "output")
        assert expected == snapshot(state), (host, i, "state")
        want = ("blocked" if status else "degraded", printed and printed[1].decode())
        recorded = [(event["outcome"], event["reason"]) for event in expected[1]]
        assert len(recorded) == 2 and recorded[1] == want, (host, i, "record", recorded, want)
        shutil.rmtree(state)
    print(f"ok - {host} Bash: core_answered={len(cases)} differences=0")


for host in ("claude", "codex"):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="agh.") as directory:
        compare(Path(directory).resolve(), host)
