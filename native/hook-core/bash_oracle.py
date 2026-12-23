"""Asks the shell CLI about every Bash command the native core answers:

    python3 -I native/hook-core/bash_oracle.py PLUGIN SCANNER JQ COUNT [INDEX PARTS]

PLUGIN is a plugin root whose libexec holds the core, SCANNER the gitleaks and
JQ the jq both sides find first on PATH. COUNT commands are generated from
bash_parity.seeds (the Bash commands of tests/fixtures/*.json and tests/run.sh,
a path for each deny-read-paths rule and a command for each deny-bash-patterns
rule) with quotes split and nested, backslashes, neighbouring UTF-8 letters,
`$`, separators, wrappers and here-documents applied (a fixed seed, so a run is
reproducible). Shard INDEX of PARTS takes commands INDEX, INDEX + PARTS, ...
Compare the core's first answer and its answer with the
CLI's clean entry cached. The CLI never sees a clean entry from the core.
A core that defers must write nothing. Report defer reasons separately.
AGENT_GUARD_INFRA_FAILURE_MODE applies to both sides. Under closed, what a check
cannot resolve is a block, not a notice, and the run starts with
bash_parity.UNRESOLVED.
Shard 0 also runs bash_parity.workdir_cases, each from its own directory: there
the core must answer, as the CLI does and with the status the case names.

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
index, parts = map(int, sys.argv[5:]) if len(sys.argv) > 5 else (0, 1)
mode = os.environ.get("AGENT_GUARD_INFRA_FAILURE_MODE", "")
commands = ((bash_parity.UNRESOLVED if mode == "closed" else []) + bash_parity.generate(seeds, count))[index::parts]
payload = bash_parity.payload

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
totals = {"commands": 0, "answered": 0, "compared": 0}
deferred = {}
violations = []
workdirs = {"cases": 0, "wrong": []}


def worker(batch, with_workdirs):
    base = bash_parity.make_base()
    try:
        env, work = bash_parity.sandbox(base, scanner, jq)
        trace = os.path.join(base, "trace")
        # A warning on one arm must not suppress the other arm's output.
        env["AGENT_GUARD_WARNING_DIR"] = os.path.join(base, "warning")
        if mode:
            env["AGENT_GUARD_INFRA_FAILURE_MODE"] = mode

        def ask_core(data, cwd):
            """The line the core traced, and what it exited with and wrote."""
            shutil.rmtree(env["AGENT_GUARD_WARNING_DIR"], ignore_errors=True)
            if os.path.exists(trace):
                os.remove(trace)
            r = subprocess.run([core, plugin, "claude", "hook-pre-tool"], input=data, cwd=cwd,
                               env=dict(env, AGENT_GUARD_NATIVE_TRACE=trace, AGENT_GUARD_NATIVE_HOOKS="ab"), capture_output=True, timeout=10)
            try:
                # The answer line ends with the core's build (core-<short commit>).
                line = open(trace).read().strip().split("\n")[-1].rsplit(" core-", 1)[0]
            except OSError:
                line = ""
            return line, r.returncode, r.stdout, r.stderr

        def ask_cli(data, cwd):
            r = subprocess.run(["sh", launcher, "claude", "hook-pre-tool", plugin], input=data, cwd=cwd,
                               env=dict(env, AGENT_GUARD_NATIVE_HOOKS="off"), capture_output=True, timeout=60)
            return r.returncode, r.stdout, r.stderr

        def ask_both(command, cwd):
            """The core's first answer, the CLI's, and the core's with the CLI's clean entry cached."""
            data = payload(command, cwd)
            first = ask_core(data, cwd)
            for entry in glob.glob(os.path.join(env["XDG_STATE_HOME"], "agent-guard", "gitleaks-clean", "?" * 64)):
                os.remove(entry)
            shutil.rmtree(env["AGENT_GUARD_WARNING_DIR"], ignore_errors=True)
            cli = ask_cli(data, cwd)
            return first, cli, ask_core(data, cwd)

        # A glob command builds both deny-path regex files.
        ask_cli(payload("ls *.md", work), work)
        for cwd, command, status in bash_parity.workdir_cases(base, env) if with_workdirs else []:
            first, cli, second = ask_both(command, cwd)
            workdirs["cases"] += 1
            if (cli[0] != status or not any(r[1] in ANSWER for r in (first, second))
                    or any(answered_differently(r, cli) for r in (first, second))):
                workdirs["wrong"].append({"cwd": cwd, "command": command, "expected": status, "cli": cli[0],
                                          "core": [first[:2], second[:2]]})
        for command in batch:
            first, cli, second = ask_both(command, work)
            with lock:
                totals["commands"] += 1
                totals["compared"] += int(any(r[1] in ANSWER for r in (first, second)))
                if first[1] in ANSWER:
                    totals["answered"] += 1
                else:
                    deferred[first[0]] = deferred.get(first[0], 0) + 1
                for result in (first, second):
                    if answered_differently(result, cli):
                        violations.append({"command": command, "core": result[0], "status": cli[0],
                                           "stdout": cli[1].decode(errors="replace")[:300],
                                           "stderr": cli[2].decode(errors="replace")[:300]})
                        break
    finally:
        shutil.rmtree(base, ignore_errors=True)


workers = max(1, min(4, os.cpu_count() or 1))
threads = [threading.Thread(target=worker, args=(commands[i::workers], index == i == 0)) for i in range(workers)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(json.dumps({"seeds": len(seeds), "mode": mode, "workers": workers, "index": index, "parts": parts,
                  **totals, "deferred": deferred, "workdirs": workdirs, "violations": violations},
                 ensure_ascii=True, indent=1))
if (totals["commands"] != len(commands) or violations or not totals["answered"]
        or workdirs["wrong"] or not (workdirs["cases"] or index)):
    sys.exit(1)
