"""Asks the shell CLI about every Bash command the native core answers:

    python3 -I native/hook-core/bash_oracle.py PLUGIN SCANNER JQ COUNT [INDEX PARTS]

PLUGIN is a plugin root whose libexec holds the core, SCANNER the gitleaks and
JQ the jq both sides find first on PATH. COUNT commands are generated from
bash_parity.seeds (the Bash commands of tests/fixtures/*.json and tests/run.sh,
a path for each deny-read-paths rule and a command for each deny-bash-patterns
rule) with quotes split and nested, backslashes, neighbouring UTF-8 letters,
`$`, separators, wrappers and here-documents applied (a fixed seed, so a run is
reproducible); bash_parity.REQUESTS take the first places. Shard INDEX of PARTS takes commands INDEX, INDEX + PARTS, ...
Compare the core's first answer and its answer with the
CLI's clean entry cached. The CLI never sees a clean entry from the core.
A core that defers must write nothing. Report defer reasons separately.
AGENT_GUARD_INFRA_FAILURE_MODE applies to both sides. Under closed, what a check
cannot resolve is a block, not a notice, and the run starts with
bash_parity.UNRESOLVED.
Shard 0 also runs bash_parity.workdir_cases, each from its own directory: there
the core must answer, as the CLI does and with the status the case names, or,
where the case says so, leave the call to the CLI both times. The
launcher with the core must end the same way.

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
commands = ((bash_parity.UNRESOLVED if mode == "closed" else []) +
            (bash_parity.REQUESTS + bash_parity.generate(seeds, count))[:count])[index::parts]
payload = bash_parity.payload

# The launcher takes the core's answer only when it exits 0 (allow) or 2
# (block); any other exit hands the call to the CLI and the core's output is
# dropped, so it must have none.
ANSWER = (0, 2)


def answered_differently(run, cli):
    """Whatever the core traced: an answer ends as the CLI ends or as bash_parity.reviewed lets it,
    any other exit says nothing."""
    if run[1] in ANSWER:
        return run[1:] != cli and not bash_parity.reviewed(cli, run[1:])
    return bool(run[2] or run[3])


lock = threading.Lock()
# passed_text: a protected name that is only text, which the CLI blocks.
# unread, blocked_first, place_lost: a block the function of that name in bash_parity allows.
totals = {"commands": 0, "answered": 0, "compared": 0, "passed_text": 0, "unread": 0, "blocked_first": 0,
          "place_lost": 0}
deferred = {}
violations = []
workdirs = {"cases": 0, "left_to_cli": 0, "wrong": []}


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

        def ask_launcher(data, cwd, native):
            shutil.rmtree(env["AGENT_GUARD_WARNING_DIR"], ignore_errors=True)
            r = subprocess.run(["sh", launcher, "claude", "hook-pre-tool", plugin], input=data, cwd=cwd,
                               env=dict(env, AGENT_GUARD_NATIVE_HOOKS=native), capture_output=True, timeout=60)
            return r.returncode, r.stdout, r.stderr

        def ask_both(data, cwd):
            """The core's first answer, the CLI's, and the core's with the CLI's clean entry cached."""
            first = ask_core(data, cwd)
            for entry in glob.glob(os.path.join(env["XDG_STATE_HOME"], "agent-guard", "gitleaks-clean", "?" * 64)):
                os.remove(entry)
            cli = ask_launcher(data, cwd, "off")
            return first, cli, ask_core(data, cwd)

        # A glob command builds both deny-path regex files.
        ask_launcher(payload("ls *.md", work), work, "off")
        for cwd, command, status, to_cli in bash_parity.workdir_cases(base, env) if with_workdirs else []:
            # No process can start in file/..; the hook enters the event's directory itself.
            data, start = payload(command, cwd), os.path.normpath(cwd)
            first, cli, second = ask_both(data, start)
            final = ask_launcher(data, start, "ab")
            answers = [r[1] in ANSWER for r in (first, second)]
            workdirs["cases"] += 1
            workdirs["left_to_cli"] += to_cli
            different = final != cli and not bash_parity.reviewed(cli, final)
            if (final[0] != status or different or (any(answers) if to_cli else not any(answers))
                    or any(answered_differently(r, cli) for r in (first, second))):
                workdirs["wrong"].append({"cwd": cwd, "command": command, "expected": status, "cli": cli[0],
                                          "launcher": final[0], "core": [first[:2], second[:2]]})
        for command in batch:
            first, cli, second = ask_both(payload(command, work), work)
            wrong = [r for r in (first, second) if answered_differently(r, cli)]
            unread = bool(wrong) and all(bash_parity.unread(command, cli, r[1:]) for r in wrong)
            blocked_first = bool(wrong) and all(bash_parity.blocked_first(cli, r[1:]) for r in wrong)

            def again():
                _, cli, core = ask_both(payload(command, work), work)
                return cli, core[1:]
            place_lost = bool(wrong) and all(bash_parity.place_lost(cli, r[1:], again) for r in wrong)
            with lock:
                totals["unread"] += unread
                totals["blocked_first"] += blocked_first
                totals["place_lost"] += place_lost
                totals["commands"] += 1
                totals["compared"] += int(any(r[1] in ANSWER for r in (first, second)))
                totals["passed_text"] += int(first[1] == 0 and bash_parity.reviewed(cli, first[1:]))
                if first[1] in ANSWER:
                    totals["answered"] += 1
                else:
                    deferred[first[0]] = deferred.get(first[0], 0) + 1
                if wrong and not (unread or blocked_first or place_lost):
                    violations.append({"command": command, "core": wrong[0][0], "status": cli[0],
                                       "stdout": cli[1].decode(errors="replace")[:300],
                                       "stderr": cli[2].decode(errors="replace")[:300]})
    finally:
        if with_workdirs:  # One of its directories is closed to rmtree too.
            subprocess.run(["chmod", "-R", "u+rwx", base])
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
    # The job log is public: the generated command and what each side decided, no output of either.
    print(f"bash_oracle: {len(violations)} of {totals['commands']} commands and {len(workdirs['wrong'])} of "
          f"{workdirs['cases']} directory cases differ, {totals['answered']} answered; the first of each:", file=sys.stderr)
    for case in violations[:5] + workdirs["wrong"][:5]:
        print(json.dumps({k: v for k, v in case.items() if k not in ("stdout", "stderr")})[:500], file=sys.stderr)
    sys.exit(1)
