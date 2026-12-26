"""Replays recorded Bash commands through the shell CLI alone and through the
native core, and compares what each ends with:

    python3 -I native/hook-core/bash_replay.py PLUGIN SCANNER JQ INPUTS OUT

PLUGIN is a copy made by tests/helpers/native-plugin-copy.sh (its launcher
offers the core Bash), SCANNER the gitleaks and JQ the jq both sides find first
on PATH. INPUTS is a file of hook inputs, one JSON object a line, each with the
command in tool_input.command (a line that is not one is counted and skipped).
OUT is a new directory (mode 700) that gets:

  results.jsonl          the command's sha256, the shell's and the core's
                         decision, the rule the shell named, the line the core
                         traced and the class: the commands themselves are
                         never in it;
  differences.private    (mode 600) the command and both sides' output for each
                         line whose class is not "same", for reading by hand;
  summary.json           the count of each class.

Each command runs in the shell twice and in the core path once, each from the
same state (HOME, state directory and TMPDIR are a short directory under /tmp,
set back from a snapshot before every run; the real state directory is never
touched) and from a working directory that is the sandbox's own, by its
absolute path. Classes: same; shell-unstable (the two shell runs differ, so
nothing is said of the core); reviewed-allow and reviewed-block (the core
passes, or blocks in other words, what the shell blocks for its text:
bash_parity.reviewed); core-allows-shell-blocks (stop: a bypass);
core-blocks-shell-allows; text-differs (same decision, other bytes); other.
The run fails when a command has a class from core-allows-shell-blocks on,
and when a launcher run ends with status -9 or 137 or reports "Killed: 9" on
standard error. A process killed inside a command substitution or a background
job can show neither, so this program alone does not prove that nothing was
killed: tests/helpers/bash-replay.sh asks the kernel's Sandbox log for that.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bash_parity  # noqa: E402

plugin, scanner, jq, inputs, out_dir = sys.argv[1:6]
launcher = os.path.join(plugin, "hooks", "launch.sh")
KILLED = b"Killed: 9"
RULE = re.compile(rb"matched (deny-[a-z-]+ (?:line [0-9]+|entry '[^']*'))|reason=([a-z_]+)")


def decision(run):
    return {0: "allow", 2: "block"}.get(run[0], "status-%d" % run[0])


def rule(run):
    return "; ".join((m[0] or b"reason=" + m[1]).decode() for m in RULE.findall(run[2]))


def classify(shell, again, core):
    if shell != again:
        return "shell-unstable"
    if shell == core:
        return "same"
    if bash_parity.reviewed(shell, core):
        return "reviewed-" + decision(core)
    if decision(shell) == "block" and decision(core) == "allow":
        return "core-allows-shell-blocks"
    if decision(shell) == "allow" and decision(core) == "block":
        return "core-blocks-shell-allows"
    return "text-differs" if decision(shell) == decision(core) else "other"


def private(path):
    return open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8")


def text(run):
    return [run[0], run[1].decode(errors="replace"), run[2].decode(errors="replace")]


def killed(run):
    """tests/helpers/bash-replay.sh has the sandbox kill a process that touches the real state
    directory. A kill of the launcher's own process shows as status -9 or 128+9; one of the CLI
    under it is reported by the shell on standard error ("Killed: 9") while the launcher ends with
    a status of its own, such as 2, the same on every side. The run stops on either, since the
    death would otherwise be a decision like any other. Not every kill shows here (see above)."""
    if run.returncode < 0 or run.returncode == 128 + 9 or KILLED in run.stderr:
        raise RuntimeError("bash_replay: a process was killed (status %d): it touched what the sandbox "
                           "profile guards, or something else killed it" % run.returncode)


commands = []
skipped = 0
for line in open(inputs, encoding="utf-8"):
    try:
        command = json.loads(line)["tool_input"]["command"]
    except (ValueError, KeyError, TypeError):
        command = None
    if isinstance(command, str) and command and "\0" not in command:
        commands.append(command)
    else:
        skipped += 1
os.makedirs(out_dir, mode=0o700)
results = [None] * len(commands)
lock = threading.Lock()


def worker(index):
    base = bash_parity.make_base()
    try:
        env, work = bash_parity.sandbox(base, scanner, jq)
        trace = os.path.join(base, "trace")
        parts = ("h", "s", "t")

        def restore():
            for part in parts:
                shutil.rmtree(os.path.join(base, part))
                shutil.copytree(os.path.join(base, "snapshot", part), os.path.join(base, part), symlinks=True)

        def ask(data, native):
            restore()
            if os.path.exists(trace):
                os.remove(trace)
            r = subprocess.run(["sh", launcher, "claude", "hook-pre-tool", plugin], input=data, cwd=work,
                               env=dict(env, AGENT_GUARD_NATIVE_HOOKS="ab" if native else "off",
                                        AGENT_GUARD_NATIVE_TRACE=trace),
                               capture_output=True, timeout=60)
            killed(r)
            try:
                line = open(trace).read().strip().split("\n")[-1] if native else ""
            except OSError:
                line = ""
            return (r.returncode, r.stdout, r.stderr), line

        # A glob command builds both deny-path regex files; the snapshot keeps them.
        killed(subprocess.run(["sh", launcher, "claude", "hook-pre-tool", plugin], input=bash_parity.payload("ls *.md", work),
                              cwd=work, env=dict(env, AGENT_GUARD_NATIVE_HOOKS="off"), capture_output=True, timeout=60))
        os.mkdir(os.path.join(base, "snapshot"))
        for part in parts:
            shutil.copytree(os.path.join(base, part), os.path.join(base, "snapshot", part), symlinks=True)
        for i in range(index, len(commands), workers):
            data = bash_parity.payload(commands[i], work)
            shell, _ = ask(data, False)
            again, _ = ask(data, False)
            core, line = ask(data, True)
            results[i] = (shell, again, core, line)
    finally:
        shutil.rmtree(base, ignore_errors=True)


workers = max(1, min(4, os.cpu_count() or 1))
threads = [threading.Thread(target=worker, args=(i,)) for i in range(workers)]
for t in threads:
    t.start()
for t in threads:
    t.join()
if None in results:
    sys.exit("a worker stopped before it replayed every command")
counts = {}
with open(os.path.join(out_dir, "results.jsonl"), "w", encoding="utf-8") as public, \
        private(os.path.join(out_dir, "differences.private")) as kept:
    for command, (shell, again, core, line) in zip(commands, results):
        kind = classify(shell, again, core)
        counts[kind] = counts.get(kind, 0) + 1
        public.write(json.dumps({"sha256": hashlib.sha256(command.encode()).hexdigest(), "shell": decision(shell),
                                 "core": decision(core), "rule": rule(shell), "core_line": line, "class": kind}) + "\n")
        if kind != "same":
            kept.write(json.dumps({"command": command, "class": kind, "shell": text(shell), "shell_again": text(again),
                                   "core": text(core)}, ensure_ascii=False) + "\n")
failed = sum(n for kind, n in counts.items() if kind not in ("same", "shell-unstable", "reviewed-allow", "reviewed-block"))
summary = {"commands": len(commands), "skipped_lines": skipped, "classes": counts,
           "core_answered": sum(1 for r in results if r[3] and not r[3].startswith("defer "))}
json.dump(summary, open(os.path.join(out_dir, "summary.json"), "w"), indent=1)
print(json.dumps(summary))
sys.exit(1 if failed else 0)
