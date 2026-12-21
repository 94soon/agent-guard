"""Asks the shell CLI about every Bash command the native core answers:

    python3 -I native/hook-core/bash_oracle.py PLUGIN SCANNER JQ COUNT

PLUGIN is a plugin root whose libexec holds the core, SCANNER the gitleaks and
JQ the jq both sides find first on PATH. COUNT commands are generated from
bash_parity.seeds (the Bash commands of tests/fixtures/*.json and tests/run.sh,
a path for each deny-read-paths rule and a command for each deny-bash-patterns
rule) with quotes split and nested, backslashes, neighbouring UTF-8 letters,
`$`, separators, wrappers and here-documents applied (a fixed seed, so a run is
reproducible). Each command goes to the core first. One the core leaves to
the CLI for its text costs nothing more; any other goes to the CLI through
the launcher with AGENT_GUARD_NATIVE_HOOKS=off, which also fills the caches
the core waits for, and then to the core again. The clean cache is emptied
before the CLI is asked, so it never takes its scan verdict from an entry a
bash-engine core stored. A call the core ends with exit 0 or 2 must
end as the CLI ends it, exit status, standard output and error byte for byte
(an allow is the CLI's pass with status 0 and no output), whatever the core
traced; a call it ends with any other exit must write nothing to either
output. Any other fails the run, and so does a run where the core answered
nothing. A command whose text
the core proved (it waits only for a cache) must also be one the CLI passes,
unless its scan found a secret: the clean cache the core waits for is what
covers the scan, and it would otherwise hide a wrong text proof, since the
CLI fills it for no command it blocks.

Each worker has its own HOME, state directory and TMPDIR under /tmp (the
gitleaks helper's socket path must stay short) and a git repository to run
in, removed at the end.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bash_parity  # noqa: E402

plugin, scanner, jq, count = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
core = os.path.join(plugin, "libexec", "agent-guard-hook")
launcher = os.path.join(plugin, "hooks", "launch.sh")

seeds = bash_parity.seeds(repo_root)
generated = bash_parity.generate(seeds, count)
payload = bash_parity.payload

# A reason the core gives from the text alone: the CLI is not asked.
WAITING = {"bash-scan-cache", "bash-path-cache", "bash-proven"}


def text_reason(line):
    reason = line.split(" ")[1] if line.startswith("defer ") else ""
    return reason.startswith("bash-") and reason not in WAITING


# The launcher takes the core's answer only when it exits 0 (allow) or 2
# (block); any other exit hands the call to the CLI and the core's output is
# dropped, so it must have none.
ANSWER = (0, 2)


def answered_differently(run, cli):
    """Whatever the core traced: an answer ends as the CLI ends, any other exit says nothing."""
    if run[1] in ANSWER:
        return run[1:] != cli
    return bool(run[2] or run[3])


lock = threading.Lock()
totals = {"commands": 0, "text": 0, "cli": 0, "proven": 0, "answered": 0, "compared": 0, "cli_not_clean": 0}
SECRET_BLOCK = b"shell command contains secret-like values"
violations = []


def worker(index, batch):
    base = bash_parity.make_base()
    try:
        env, work = bash_parity.sandbox(base, scanner, jq)
        trace = os.path.join(base, "trace")

        def ask_core(data):
            """The line the core traced, and what it exited with and wrote."""
            if os.path.exists(trace):
                os.remove(trace)
            r = subprocess.run([core, plugin, "claude", "hook-pre-tool"], input=data, cwd=work,
                               env=dict(env, AGENT_GUARD_NATIVE_TRACE=trace), capture_output=True, timeout=10)
            try:
                # The answer line ends with the core's build (core-<short commit>).
                line = open(trace).read().strip().split("\n")[-1].rsplit(" core-", 1)[0]
            except OSError:
                line = ""
            return line, r.returncode, r.stdout, r.stderr

        def ask_cli(data):
            r = subprocess.run(["sh", launcher, "claude", "hook-pre-tool", plugin], input=data, cwd=work,
                               env=dict(env, AGENT_GUARD_NATIVE_HOOKS="off"), capture_output=True, timeout=60)
            return r.returncode, r.stdout, r.stderr

        # A glob command builds both deny-path regex files.
        ask_cli(payload("ls *.md", work))
        for command in batch:
            data = payload(command, work)
            first = ask_core(data)
            counted = {"commands": 1}
            if text_reason(first[0]) and first[1] not in ANSWER:
                counted["text"] = 1
                if first[2] or first[3]:
                    with lock:
                        violations.append({"command": command, "core": first[0], "status": first[1],
                                           "stdout": first[2].decode(errors="replace")[:300],
                                           "stderr": first[3].decode(errors="replace")[:300]})
            else:
                # An entry is 64 characters; the config-<sum> markers stay.
                for entry in glob.glob(os.path.join(env["XDG_STATE_HOME"], "agent-guard", "gitleaks-clean", "?" * 64)):
                    os.remove(entry)
                cli = ask_cli(data)
                status, out, err = cli
                counted["cli"] = 1
                clean = status == 0 and not out and not err
                counted["cli_not_clean"] = int(not clean)
                second = ask_core(data)
                lines = [first[0], second[0]]
                proven = [line for line in lines if line.split(" ")[:2][-1] in WAITING or line == "allow"]
                answered = [line for line in lines if line == "allow" or line.startswith("defer bash-proven")]
                # A call the core ended with 0 or 2 ended its own way, whatever it
                # traced: the CLI's way is the one. Any other exit has no output.
                differs = [r[0] or "no-trace" for r in (first, second) if answered_differently(r, cli)]
                counted["proven"] = int(bool(proven))
                counted["answered"] = int(bool(answered))
                counted["compared"] = int(any(r[1] in ANSWER for r in (first, second)))
                scan_block = status == 2 and not out and SECRET_BLOCK in err
                if (answered and not clean) or (proven and not clean and not scan_block) or differs:
                    with lock:
                        violations.append({"command": command, "core": (differs or answered or proven)[0], "status": status,
                                           "stdout": out.decode(errors="replace")[:300],
                                           "stderr": err.decode(errors="replace")[:300]})
            with lock:
                for key, n in counted.items():
                    totals[key] += n
    finally:
        shutil.rmtree(base, ignore_errors=True)


workers = max(1, min(4, os.cpu_count() or 1))
threads = [threading.Thread(target=worker, args=(i, generated[i::workers])) for i in range(workers)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(json.dumps({"seeds": len(seeds), "workers": workers, **totals, "violations": violations},
                 ensure_ascii=True, indent=1))
if totals["commands"] != count or violations or not totals["answered"]:
    sys.exit(1)
