"""Compare the secret-write step through the CLI and the test-only core on both hosts."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

plugin, binary = sys.argv[1:3]
commands = [
    'echo "$API_TOKEN" > out',
    'cat > out <<EOF\n$API_TOKEN\nEOF',
    "sh -c 'echo $API_TOKEN > out'",
    "eval 'echo $API_TOKEN >> out'",
    'echo "$Z_TOKEN $A_PASSWORD $B_SECRET" > out',
    "eval 'x' \x1c",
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
            files[path.relative_to(state)] = (path.stat().st_mode, path.read_bytes() if path.is_file() else None)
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
        data = json.dumps(dict(session_id="host", hook_event_name="PreToolUse", cwd=str(base),
                               tool_name="Bash", tool_input=dict(command=command))).encode()
        return subprocess.run(args, cwd=base, env=dict(env, **extra), input=data, capture_output=True, timeout=30)

    run(cli, "ls", AGENT_GUARD_NATIVE_HOOKS="off").check_returncode()
    for event in state.rglob("event-*"):
        event.unlink()
    state.rename(saved)
    for i, command in enumerate(commands):
        shutil.copytree(saved, state)
        ref = run(cli, command, AGENT_GUARD_NATIVE_HOOKS="off")
        expected = snapshot(state)
        shutil.rmtree(state)
        shutil.copytree(saved, state)
        candidate = "true" if "--control" in sys.argv else command
        got = run(core, candidate, AGENT_GUARD_NATIVE_HOOKS="ab", FIXTURE_PLUGIN=plugin)
        # libtest prints this header before entering the single ignored test.
        output = got.stdout.removeprefix(b"\nrunning 1 test\n")
        detail = b"secret variable write check failed" if "\x1c" in command else b"reason=bash_secret_env_value_file_write;"
        assert ref.returncode == 2 and detail in ref.stderr, (host, i, "shell refusal")
        assert got.returncode == 2, (host, i, "core did not block", got.returncode)
        assert (ref.stdout, ref.stderr) == (output, got.stderr), (host, i, "output")
        assert expected == snapshot(state), (host, i, "state")
        assert len(expected[1]) == 2 and expected[1][-1]["outcome"] == "blocked" and expected[1][-1]["reason"] is None
        shutil.rmtree(state)
    print(f"ok - {host} secret write: core_answered={len(commands)} differences=0")


for host in ("claude", "codex"):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="agh.") as directory:
        compare(Path(directory).resolve(), host)
