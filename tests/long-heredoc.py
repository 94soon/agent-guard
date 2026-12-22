"""The Bash check on a command that writes a long here-document body.

Verdicts: a protected name or a secret value is found wherever it stands in
the body. Cost: the check starts the same processes for a body four times as
long, and the CPU time of the steps that read every word grows with the length
of the text, not with its square. Neither reads the wall clock.
"""

import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CLI = Path(os.environ.get("AGENT_GUARD_TEST_BINARY", ROOT / "plugins/agent-guard/bin/agent-guard"))
LINE = 'k: "alpha", m: \'beta\', n: "gamma",\n'
WORD = '{"k":"alpha",'
# Behind an unquoted delimiter each `...` is code the shell runs; behind a
# quoted one it is text.
CODE = 'const f = (a) => a[0] ? `x${a}` : "\\n"; /* v * 2 */\n'
QUOTED = CODE.replace("const f", "const g")
failed = 0


def report(good, label):
    global failed
    failed += not good
    print(("ok" if good else "not ok") + " - long heredoc: " + label, flush=True)


def command(body):
    # The command after the body may read the file, so the body stays in the scan.
    delimiter = "EOF" if CODE in body else "'EOF'"
    return f"cat > out.js <<{delimiter}\n" + body + "\nEOF\nnode check.js\n"


def hook(case, body, path=None, mode="open"):
    env = {"PATH": path or os.environ["PATH"], "HOME": str(case / "home"), "TMPDIR": "/tmp",
           "AGENT_GUARD_INFRA_FAILURE_MODE": mode,
           "AGENT_GUARD_HOOK_HOST": "claude", "AGENT_GUARD_LOG_MODE": "off", "AGENT_GUARD_RELEASE_CHECK": "off",
           "XDG_STATE_HOME": str(case / "state")}
    data = json.dumps({"tool_name": "Bash", "tool_input": {"command": command(body)}, "cwd": str(case)})
    done = subprocess.run([str(CLI), "hook-pre-tool"], input=data.encode(), capture_output=True, env=env)
    return done.returncode, done.stderr.decode()


def verdicts(case):
    lines = 150
    path = "reason=bash_protected_path_text_match"
    unresolved = "reason=bash_protected_path_unresolved_operand"
    for shape, line, plants in (
        ("text", LINE, (("cat .env", path), ('"id_rsa": "~/.ssh/id_rsa"', path),
                        ('t: "AGENT_GUARD_TEST_SECRET"', "shell command contains secret-like values"))),
        ("code", CODE, (("`cat .env`", path), ('`cat "$f"`', unresolved))),
    ):
        status, err = hook(case, line * lines)
        report(status == 0 and unresolved not in err, f"a body of {shape} passes (exit {status})")
        for planted, reason in plants:
            for place, at in (("start", 0), ("middle", lines // 2), ("end", lines)):
                # Only the closed policy blocks a name known at run time.
                status, err = hook(case, line * at + planted + "\n" + line * (lines - at),
                                   mode="closed" if reason == unresolved else "open")
                report(status == 2 and reason in err,
                       f"{planted} at the {place} of a body of {shape} blocks (exit {status})")


def processes(case):
    """Every tool the check runs by name, counted through a shim directory."""
    shims, log = case / "shims", case / "log"
    shims.mkdir()
    for tool in ("awk", "cat", "cut", "grep", "head", "jq", "sed", "sort", "tr", "wc"):
        shim = shims / tool
        shim.write_text(f'#!/bin/sh\necho {tool} >>"{log}"\nexec "{shutil.which(tool)}" "$@"\n')
        shim.chmod(0o755)
    for shape, line in (("text", LINE), ("code", CODE), ("quoted code", QUOTED)):
        counts = []
        # The first call builds the caches of the state directory.
        for lines in (40, 40, 160):
            log.write_text("")
            hook(case, line * lines, f"{shims}:{os.environ['PATH']}")
            counts.append(len(log.read_text().split()))
        report(0 < counts[1] == counts[2],
               f"four times the lines of {shape} start no more processes ({counts[1]}, {counts[2]})")


def growth(case):
    functions = case / "functions"
    functions.mkdir()
    subprocess.run(["sh", str(ROOT / "tests/helpers/extract-functions.sh"), str(CLI), str(functions),
                    "producer_signal_mark", "text_pipe"], check=True)
    driver = f"""for f in "$1"/*.sh "$2"/*.sh; do . "$f"; done
eval "$(sed -n "/^AWK_RECORD_SEPARATOR=/,/'\\$/p" "$2/../agent-guard")"
PRODUCER_SIGNAL_FILE= GREP_TEXT_FILE= DENY_READ_PATHS_CUSTOM=0 text=$(cat)
eval "$3" >/dev/null"""
    shell = shutil.which("dash") or "sh"

    def cpu(call, text):
        best = None
        for _ in range(3):
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            try:
                subprocess.run([shell, "-c", driver, shell, str(functions), str(CLI.parent / "lib"), call],
                               input=text.encode(), check=True, timeout=40)
            except subprocess.TimeoutExpired:
                return float("inf")
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            used = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
            best = used if best is None else min(best, used)
        return best

    every, both = {"lines": LINE}, {"lines": LINE, "one word": WORD}
    for name, shapes in (("shell_command_words", both), ("shell_dequote_for_policy", both),
                         ("bash_strip_exclusion_operands", both), ("bash_join_quoted_words", every),
                         ("bash_shell_code_texts", every), ("bash_strip_allowed_tokens", every),
                         ("is_git_commit_or_push", {"code": CODE})):
        for shape, part in shapes.items():
            base, small, large = (cpu(name + ' "$text" || [ "$?" -eq 1 ]', command(part * (size // len(part))))
                                  for size in (1, 30000, 120000))
            # The cost of an empty body is process starts. Four times the
            # length is 4 for a linear step and 16 for a quadratic one.
            ratio = (large - base) / max(small - base, 0.02)
            report(ratio < 8, f"{name} on {shape}: {base:.3f}s, {small:.3f}s, {large:.3f}s, "
                              f"growth {ratio:.1f} for 4 times the length")


with tempfile.TemporaryDirectory(prefix="ag-lh.", dir="/tmp") as directory:
    case = Path(directory).resolve()
    settings = case / "home" / ".config" / "agent-guard"
    settings.mkdir(parents=True)
    settings.chmod(0o700)
    (case / "state").mkdir(mode=0o700)
    (settings / "settings").write_text("AGENT_GUARD_GITLEAKS_BIN=" + str(ROOT / "tests/fixtures/mock-gitleaks") + "\n")
    (settings / "settings").chmod(0o600)
    verdicts(case)
    processes(case)
    growth(case)
raise SystemExit(1 if failed else 0)
