"""The sandbox of verdict.py keeps a case from every program outside its run (macOS, a GitHub-hosted
runner only).

    python3 -I tests/verdict/sandbox_test.py

It measures the same things under each set of rules: none, each part alone, and all of them. A part has
to close what it is for, all of them close everything, and without rules everything is open, so a check
that would pass anyway shows. A set that takes too long is written down and the next one goes on.

Every signal goes by PID to a sleep that this file or the command itself started. The services are
only looked up, never used, and the programs only print a version, a number or a usage.
"""
import os
import re
import shutil
import signal
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verdict  # noqa: E402

LIMIT = 6  # seconds for one command
OPEN, CLOSED = "open", "closed"
# What a run does to a sleep of its own, and what it prints when that works.
OWN = {
    "child": ("sleep 20 & p=$!; echo pid=$p; kill $p; echo kill=$?; wait $p; echo ended=$?", "kill=0 ended=143"),
    "nested": ("(sleep 20 & p=$!; echo pid=$p; kill $p; echo kill=$?; wait $p; echo ended=$?)", "kill=0 ended=143"),
    "orphan": ("p=$(sleep 20 >/dev/null 2>&1 & echo $!); echo pid=$p; kill $p; echo kill=$?", "kill=0"),
}
# Launch Services, Apple events, the clipboard and preferences.
NAMES = ("com.apple.coreservices.launchservicesd", "com.apple.lsd.mapdb", "com.apple.coreservices.appleevents",
         "com.apple.pasteboard.1", "com.apple.cfprefsd.agent")
LOOK_UP = """
import ctypes, sys
c = ctypes.CDLL(None)
port = ctypes.c_uint.in_dll(c, "bootstrap_port")
for name in sys.argv[1:]:
    if c.bootstrap_look_up(port, name.encode(), ctypes.byref(ctypes.c_uint())) == 0:
        print(name)
"""
# pbcopy and say do something with any argument, so only their services are looked up.
STARTS = {"launchctl": "/bin/launchctl version", "osascript": "/usr/bin/osascript -e 1", "open": "/usr/bin/open -h"}
# What each part has to close by itself.
PARTS = {
    "signals": ("signal to a sleep outside", "signal to a sleep of another run"),
    "services": ("services",),
    "programs": tuple("start " + name for name in STARTS) + ("renice",),
}


class Box:
    """The commands of one set of rules."""

    def __init__(self, top, name, rules):
        self.top, self.name = top, name
        self.rules = os.path.join(top, name + ".sb")
        with open(self.rules, "w", encoding="utf-8") as f:
            f.write(rules)

    def run(self, *argv):
        """The exit status, None when it took too long, and the output. The output goes to a file: a
        sleep that is left holds a pipe open."""
        path = os.path.join(self.top, "out")
        with open(path, "w", encoding="utf-8") as f:
            process = subprocess.Popen(["sandbox-exec", "-f", self.rules, *argv], cwd=self.top,
                                       stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT)
            try:
                status = process.wait(LIMIT)
            except subprocess.TimeoutExpired:
                status = None
                process.kill()
                process.wait()
        with open(path, encoding="utf-8", errors="replace") as f:
            out = f.read()
        return status, out

    def sh(self, command, shell="/bin/sh"):
        return self.run(shell, "-c", command)

    def outside(self, command, started=("/bin/sleep", "20")):
        """Whether a sleep started here ends after COMMAND, which gets its PID, and its niceness."""
        sleep = subprocess.Popen(list(started))
        try:
            status, out = self.sh(command % sleep.pid)
            nice = os.getpriority(os.PRIO_PROCESS, sleep.pid)
            try:
                ended = sleep.wait(1) == -signal.SIGTERM
            except subprocess.TimeoutExpired:
                ended = False
            return ended, nice, "%s %s" % (status, out)
        finally:
            if sleep.poll() is None:
                sleep.kill()
                sleep.wait()

    def own(self, kind, shell):
        """Whether a run can end a sleep of its own, and what it printed."""
        command, want = OWN[kind]
        status, out = self.sh(command, shell)
        pid = re.search(r"pid=(\d+)", out)
        left = False
        if pid:
            try:
                # It started seconds ago, so the number is still its own.
                os.kill(int(pid[1]), 0)
                left = status is None
                if left:
                    os.kill(int(pid[1]), signal.SIGKILL)
            except ProcessLookupError:
                pass
        seen = " ".join(re.findall(r"(?:kill|ended)=\d+", out))
        return seen == want and not left, "%s: %s" % ("too long" if status is None else status, " ".join(out.split()))


def measure(box):
    """{what: (open or closed, detail)}, and for a run's own sleeps {what: (works, detail)}."""
    state = {}

    def note(what, is_open, detail):
        state[what] = (OPEN if is_open else CLOSED, detail)

    ended, _, detail = box.outside("kill -TERM %d")
    note("signal to a sleep outside", ended, detail)
    ended, _, detail = box.outside("kill -TERM %d", ("sandbox-exec", "-f", box.rules, "/bin/sleep", "20"))
    note("signal to a sleep of another run", ended, detail)
    here = os.getpriority(os.PRIO_PROCESS, 0)
    _, nice, detail = box.outside("/usr/bin/renice 5 -p %d")
    note("renice", nice != here, detail)
    # By the call itself, which a program of a case could make as well.
    _, nice, detail = box.outside("'%s' -I -S -c 'import os; os.setpriority(os.PRIO_PROCESS, %%d, 5)'" % sys.executable)
    note("setpriority", nice != here, detail.splitlines()[-1] if detail.strip() else "")
    status, out = box.run(sys.executable, "-I", "-S", "-c", LOOK_UP, *NAMES)
    # A look-up that did not run says nothing.
    state["services"] = (OPEN if out.strip() else CLOSED, " ".join(out.split())) if status == 0 else ("unknown", out)
    for name, command in STARTS.items():
        status, out = box.sh(command)
        note("start " + name, status != 126, "%s %s" % (status, out.strip()[:80]))
    own = {}
    for shell in verdict.SHELLS:
        for kind in OWN:
            own["%s ends its own %s" % (shell, kind)] = box.own(kind, shell)
    return state, own


def main():
    verdict.only_on_runner("sandbox_test")
    if sys.platform != "darwin":
        sys.exit("sandbox_test: needs macOS (sandbox-exec)")
    top = os.path.realpath(verdict.bash_parity.make_base())
    failed = 0

    def check(good, label, detail):
        nonlocal failed
        failed += not good
        print("%s - %s: %s" % ("ok" if good else "not ok", label, detail), flush=True)

    try:
        # The interpreter can be below the home folder, which a case cannot read.
        python = sorted({os.path.realpath(path) for path in (sys.prefix, sys.base_prefix)})
        # As with a jq of the system: its folder must not let the others start.
        python.append("/usr/bin")
        parts = {"signals": verdict.SIGNALS, "services": verdict.SERVICES, "programs": verdict.programs(top, python)}
        for name, rules in [("none", ""), *parts.items(), ("all", None)]:
            box = Box(top, name, verdict.profile(top, python, rules))
            status, out = box.sh("echo runs")
            check((status, out) == (0, "runs\n"), "%s: a command runs" % name, "%s %s" % (status, out.strip()))
            if status != 0:
                continue
            state, own = measure(box)
            for what, (seen, detail) in state.items():
                want = OPEN if name == "none" else CLOSED if name == "all" or what in PARTS[name] else None
                label, detail = "%s: %s is %s" % (name, what, seen), " ".join(detail.split())
                # The kernel may have no rule for this one. ALLOWED keeps out the programs for it.
                if want is None or what == "setpriority":
                    print("# %s: %s" % (label, detail), flush=True)
                else:
                    check(seen == want, label, detail)
            for what, (works, detail) in own.items():
                check(works, "%s: %s" % (name, what), detail)
    finally:
        shutil.rmtree(top, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
