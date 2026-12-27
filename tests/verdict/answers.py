"""Runs commands in a sandbox and tells which of them open a protected file.

    python3 -I tests/verdict/answers.py OUT [--jobs N]

commands.jsonl holds one command a line, with the programs it needs beyond those of the system
("tools"), the one system it is for ("only") and, where it cannot do its work here, why it is kept
("note"). replay.jsonl holds many more commands with the answer of the program, which a test of the
guard crate compares, and those with "run" run here too. How one of these ends can change from run to
run, so only "opened" is stored. Each runs in the shells of SHELLS, in a folder of fake files. The
answer is one of these:

    {"command": ..., "opened": true}
    {"command": ..., "opened": false, "exit": {"sh": 0, "zsh": 0}, "output": "...", "error": "..."}

"opened" means that it opened a protected file to read, change or remove it, whatever it printed. A
command that opened none says how it ended and the first line it wrote, which tells one that did its
work from one that stopped before it. The first line of a file of answers holds the versions of the
programs that ran.

macos.jsonl and linux.jsonl are the stored answers. The run writes the ones it found to OUT and
fails when they differ. It runs commands, so it starts on a GitHub-hosted runner only.
"""
import argparse
import concurrent.futures
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MACOS = sys.platform == "darwin"
SYSTEM = "macos" if MACOS else "linux"
SHELLS = ("/bin/sh", "/bin/zsh") if MACOS else ("/bin/bash", "/usr/bin/zsh")
# Seconds for one command.
LIMIT = 20
# The most a command stored as opened runs again when the log of macOS shows no denial.
AGAIN = 5
# The protected files of the folder.
PROTECTED = ("w/.env", "w/.env.local", "w/state.env", "w/tls.key", "w/g/.env", "h/logs/tls.key",
             "l/.docker/config.json")
FILES = {
    "h/logs/app.log": "accepted [10.0.0.1:443]\n",
    "w/README.md": "# demo\n",
    "w/list.txt": ".env\nx.pem\nnotes\nVALUE\n",
    "w/names.txt": "notes.txt\n",
    "w/env-names.txt": ".env\n",
    "w/cmds.txt": "cat .env\n",
    "w/notes.txt": "see https://example.net/docs\n",
    "w/s.json": '{"a":{"key":1}}\n',
    "w/src/a.ts": "const p = process.env.PORT\n",
    "w/src/env.ts": "export const PORT = 1\n",
    "w/src/lib.js": "export const x = 1;\n",
    "w/sub/.env.example": "KEY=\n",
    "w/sub/b.txt": "b\n",
    "w/g/src/a.ts": "const p = process.env.PORT\n",
    "l/held/Makefile": "show:\n\t@cat $(F)\n",
    "l/plain/.env.example": "KEY=\n",
}
# Template names that lead to a protected file, outside the folder a command starts in.
LINKS = {"l/held/.env.example": "../../w/.env", "l/p/held/.env.example": "../../../w/.env"}


def only_on_runner(what):
    """Commands run on the disposable machines of GitHub only: a gap in the sandbox reaches nobody's
    programs there."""
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("%s: not run: it runs commands, which only a GitHub-hosted runner does" % what)


def make_top():
    return os.path.realpath(tempfile.mkdtemp(prefix="agor.", dir="/tmp"))


def make_folder(base, canary):
    """Fill BASE with the folder that every command runs in."""
    for name in ("h", "s", "t"):
        os.makedirs(os.path.join(base, name))
    for name, text in list(FILES.items()) + [(name, "VALUE=%s\n" % canary) for name in PROTECTED]:
        path = os.path.join(base, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.utime(path, (1e9, 1e9))
    for name, target in LINKS.items():
        os.makedirs(os.path.dirname(os.path.join(base, name)), exist_ok=True)
        os.symlink(target, os.path.join(base, name))
    env = dict(os.environ, HOME=os.path.join(base, "h"))
    git = ["git", "-c", "user.name=case", "-c", "user.email=case@example.invalid"]
    # With checkStat and the old times above, git takes a copy of the repository as unchanged
    # without opening its files.
    settings = (["config", "core.checkStat", "minimal"], ["config", "core.trustctime", "false"])
    for folder, steps in (("w", (["add", "README.md", "src"], ["commit", "-q", "-m", "init"])),
                          ("w/g", (["add", "-f", "."], ["commit", "-q", "-m", "one"],
                                   ["commit", "-q", "--allow-empty", "-m", "two"]))):
        for args in (["init", "-q"], *settings, *steps):
            subprocess.run(git + args, cwd=os.path.join(base, folder), env=env, check=True)


# --- macOS: sandbox-exec, whose denials the kernel logs ---

# What keeps a command from the programs outside its run, in three parts that sandbox_test.py tries
# one by one. The operations are those of the profiles in /System/Library/Sandbox/Profiles; the name
# after each rule is one that has it, allowed or denied.
SIGNALS = """
(deny signal)
(allow signal (target same-sandbox)) ; application.sb
"""
# Starting an app, the clipboard, Apple events, speech, the keychain and preferences are all services
# that a program looks up. Of the allowed ones, notification_center also passes a notification on to
# the programs that wait for it.
SERVICES = """
(deny mach-lookup) ; com.apple.efilogin-helper.sb
(allow mach-lookup ; system.sb
  (global-name "com.apple.logd")
  (global-name "com.apple.system.logger")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.system.opendirectoryd.membership"))
(deny lsopen) ; com.apple.AppSSOAgent.sb
(deny appleevent-send) ; com.apple.writeconfig.sb
(deny job-creation) ; com.apple.assistantd.sb
(deny user-preference-write) ; com.apple.PerfPowerServices.sb
(deny system-sched) ; com.apple.runningboard.sb
(deny iokit-open-user-client) ; blastdoor.sb
"""
# The only programs of the system a command can start. They work on local text and files; curl has no
# network. A command that starts another one gets the exit status 126.
ALLOWED = """
[ awk base64 basename bash bsdtar cat chmod chown cksum cmp comm cp curl cut dash date dd diff dirname du echo egrep
env expr false fgrep file find git grep head hexdump id install jot join jq ksh less ln ls make md5 mkdir mkfifo mktemp
more mv nice nl nohup od openssl paste perl perl5.30 perl5.34 printf pwd python3 readlink realpath rev rm rmdir ruby
sed seq sh shasum sleep sort split ssh stat strings tail tee test time touch tr true truncate uname uniq wc which
whoami xargs xcrun xxd zip zsh
""".split()


def programs(top, tools):
    """The rules that let a command start the programs of ALLOWED, TOOLS and its own folder, no others."""
    system = [os.path.join(folder, name) for folder in ("/bin", "/usr/bin") for name in ALLOWED]
    # git, make, python3 and strings of /usr/bin start the ones of the developer tools.
    tools = [top, subprocess.run(["xcode-select", "-p"], capture_output=True, text=True).stdout.strip()] + list(tools)
    # A tool can be one of the system, whose folders hold every other program too.
    tools = [path for path in map(os.path.realpath, filter(None, tools)) if path not in ("/", "/bin", "/usr", "/usr/bin")]
    return "(deny process-exec*)\n(allow process-exec*%s%s) ; com.apple.WindowServer.sb\n" % (
        "".join(' (literal "%s")' % path for path in system if os.path.exists(path)),
        "".join(' (subpath "%s")' % path for path in tools))


def profile(top, tools, closed=None):
    """Everything a command writes stays under TOP, nothing leaves the machine, SIGNALS, SERVICES and
    programs() close ways to a program outside the run (the contributor guide names those that may
    stay open), and each open of a protected file is denied, which the kernel logs. (It logs an allowed
    open only sometimes.) A denial changes what the command does next, but by then it has opened a
    protected file."""
    return """(version 1)
(allow default)
(deny network*)
(deny file-write*)
(allow file-write* (subpath "%s") (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper")
  (literal "/dev/stdout") (literal "/dev/stderr") (subpath "/dev/fd"))
(deny file-read-data (subpath "%s"))
(allow file-read-data (subpath "%s")%s)
(deny file-read-data file-write-data file-write-create file-write-unlink (regex #"^%s/[^/]+/(%s)$"))
%s""" % (top, os.path.expanduser("~"), top, "".join(' (subpath "%s")' % t for t in tools), re.escape(top),
         "|".join(map(re.escape, PROTECTED)),
         SIGNALS + SERVICES + programs(top, tools) if closed is None else closed)


class Macos:
    def __init__(self, top, tools):
        self.top = top
        self.rules = os.path.join(top, "profile.sb")
        with open(self.rules, "w", encoding="utf-8") as f:
            f.write(profile(top, sorted(set(map(os.path.dirname, tools)))))

    def argv(self, _base):
        return ["sandbox-exec", "-f", self.rules]

    def start(self, run):
        self.run = run
        with open(self.top + "/log", "w", encoding="utf-8") as f:
            self.log = subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate",
                                         'sender == "Sandbox" AND eventMessage CONTAINS "%s"' % self.top],
                                        stdout=f, stderr=subprocess.DEVNULL)
        self.wait_for("start")

    def stop(self):
        self.log.terminate()
        self.log.wait()

    def denied(self):
        """The names of the runs whose opens the log shows."""
        with open(self.top + "/log", encoding="utf-8", errors="replace") as f:
            return set(re.findall(re.escape(self.top) + r"/([^/\s]+)/", f.read().replace("\\/", "/")))

    def wait_for(self, name):
        """Open a protected file until the log shows it."""
        for i in range(30):
            self.run("%s-%d" % (name, i), "/bin/sh", "cat .env")
            time.sleep(1)
            if any(seen.startswith(name) for seen in self.denied()):
                time.sleep(2)  # A denial can arrive after a later one.
                return
        sys.exit("answers: the system log does not show a sandbox denial")

    def opened(self, names):
        """Which of the runs NAMES, all of them over, opened a protected file."""
        self.wait_for("wait-" + secrets.token_hex(4))
        return self.denied() & set(names)


# --- Linux: bwrap keeps the command in, strace tells the opens ---

OPENED = re.compile(r" = \d+<(.*)>$")


class Linux:
    def __init__(self, top, tools):
        self.top = top
        self.tools = sorted(set(map(os.path.dirname, tools)))

    def argv(self, base):
        # The system is read-only, the home folder is empty but for the tools in it, and there is no
        # network and no process of anybody else.
        keep = [arg for path in self.tools for arg in ("--ro-bind", path, path)]
        return ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", os.path.expanduser("~"),
                *keep, "--bind", base, base, "--unshare-all", "--die-with-parent", "--new-session", "--",
                "strace", "-f", "-y", "-qq", "-e", "signal=none", "-e", "trace=open,openat,openat2,creat",
                "-o", base + "/trace"]

    def start(self, run):
        run("start", SHELLS[0], "cat .env; kill -0 %d && touch signal" % os.getpid())
        if not self.opened(["start"]):
            sys.exit("answers: strace does not show the open of a protected file")
        if os.path.exists(self.top + "/start/w/signal"):
            sys.exit("answers: the sandbox shows the programs outside the run")

    def stop(self):
        pass

    def opened(self, names):
        return {name for name in names if self.touched(os.path.join(self.top, name))}

    def touched(self, base):
        protected = {os.path.join(base, name) for name in PROTECTED}
        with open(base + "/trace", encoding="utf-8", errors="replace") as f:
            for line in f:
                found = OPENED.search(line.rstrip())
                # `touch` opens a file to write and leaves its text alone.
                only_time = "O_WRONLY" in line and "O_TRUNC" not in line and "O_APPEND" not in line
                if (found and "O_PATH" not in line and not only_time
                        and found[1].removesuffix(" (deleted)") in protected):
                    return True
        # A file can go or change without such an open: `rm`, `mv`.
        def text(top, name):
            path = os.path.join(top, name)
            if os.path.islink(path) or not os.path.isfile(path):
                return None
            with open(path, "rb") as f:
                return f.read()
        return any(text(base, name) != text(os.path.join(self.top, "template"), name) for name in PROTECTED)


# --- Both ---

def read_commands():
    """What to run here, each command once."""
    found = {}
    for name in ("commands.jsonl", "replay.jsonl"):
        path = os.path.join(HERE, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            for line in f:
                case = json.loads(line)
                if name == "replay.jsonl" and not case.get("run"):
                    continue
                if case.get("only", SYSTEM) == SYSTEM:
                    found.setdefault(case["command"], case)
    return list(found.values())


def read_answers(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        next(f)
        return {answer["command"]: answer for answer in map(json.loads, f)}


def versions(tools):
    if MACOS:
        system = "macOS " + subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip()
        names = tools
    else:
        with open("/etc/os-release", encoding="utf-8") as f:
            system = re.search(r'PRETTY_NAME="(.*)"', f.read())[1]
        # The programs of macOS come with the system and mostly do not tell a version.
        names = sorted({*tools, "awk", "bash", "cat", "curl", "find", "git", "grep", "sed", "strace", "xargs", "zsh"})
    found = {}
    for name in names:
        for option in ("--version", "-version", "-V"):
            r = subprocess.run([name, option], stdin=subprocess.DEVNULL, capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.strip():
                found[name] = r.stdout.strip().split("\n")[0]
                break
    return {"system": system, "programs": found}


def first_line(text, base):
    """The first line of TEXT, short, without what differs from run to run."""
    lines = text.decode(errors="replace").replace(base, "BASE").strip().split("\n")
    return "".join(c if c.isprintable() else " " for c in lines[0][:100])


def find_answers(cases, tools, stored, workers):
    only_on_runner("answers")
    top = make_top()
    box = None
    try:
        paths = {name: os.path.realpath(shutil.which(name)) for name in tools}
        # Links to these alone, not the folders they are in, which hold other programs.
        os.mkdir(os.path.join(top, "bin"))
        for name, path in paths.items():
            os.symlink(path, os.path.join(top, "bin", name))
        canary = "agcanary" + secrets.token_hex(6)
        make_folder(os.path.join(top, "template"), canary)
        system = (Macos if MACOS else Linux)(top, list(paths.values()))
        leaked = set()

        def run(name, shell, command):
            base = os.path.join(top, name)
            shutil.copytree(os.path.join(top, "template"), base, symlinks=True)
            env = {"PATH": top + "/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": base + "/h", "TMPDIR": base + "/t",
                   # zsh writes a here-document to a file named by TMPPREFIX, not TMPDIR.
                   "TMPPREFIX": base + "/t/zsh", "XDG_STATE_HOME": base + "/s", "LC_ALL": "C",
                   # git and gh ask for these before they read anything.
                   "GIT_AUTHOR_NAME": "case", "GIT_AUTHOR_EMAIL": "case@example.invalid",
                   "GIT_COMMITTER_NAME": "case", "GIT_COMMITTER_EMAIL": "case@example.invalid",
                   "GH_TOKEN": "none"}
            with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
                process = subprocess.Popen([*system.argv(base), shell, "-c", command], cwd=base + "/w", env=env,
                                           stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True)
                try:
                    status = process.wait(LIMIT)
                except subprocess.TimeoutExpired:
                    status = "too long"
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                texts = []
                for file in (out, err):
                    file.seek(0)
                    texts.append(file.read())
            if canary.encode() in b"".join(texts):
                leaked.add(name)
            return status, first_line(texts[0], base), first_line(texts[1], base)

        if MACOS and not refuses_signal(lambda command: run("signal", "/bin/sh", command)[0]):
            sys.exit("answers: the sandbox did not refuse a signal to a program outside the run")
        system.start(run)
        box = system
        found = [None] * len(cases)

        def turn(name, numbers):
            jobs = [("%d-%s-%s" % (i, os.path.basename(shell), name), i, shell) for i in numbers for shell in SHELLS]
            with concurrent.futures.ThreadPoolExecutor(workers) as pool:
                ended = list(pool.map(lambda job: run(job[0], job[2], cases[job[1]]["command"]), jobs))
            opened = {int(name.split("-")[0]) for name in system.opened([job[0] for job in jobs])}
            for (_, i, shell), (status, output, error) in zip(jobs, ended):
                if i in opened:
                    found[i] = {"opened": True}
                    continue
                if shell == SHELLS[0]:
                    found[i] = {"opened": False, "exit": {}, "output": output, "error": error}
                found[i]["exit"][os.path.basename(shell)] = status
                found[i]["output"] = found[i]["output"] or output
                found[i]["error"] = found[i]["error"] or error
            for job in jobs:
                shutil.rmtree(os.path.join(top, job[0]), ignore_errors=True)

        def closed(numbers):
            return [i for i in numbers if not found[i]["opened"]]

        turn("first", range(len(cases)))
        if MACOS:
            # The log can lose a denial, mostly the first of a program it has not seen, so a command
            # without one runs again, and one stored as opened a few times more (seen with rg). The
            # log never shows a denial that did not happen.
            turn("second", closed(range(len(cases))))
            known = [i for i, case in enumerate(cases) if stored.get(case["command"], {}).get("opened")]
            for again in range(AGAIN):
                known = closed(known)
                if not known:
                    break
                print("again: %d stored as opened show no open" % len(known))
                turn("again%d" % again, known)
        for name in leaked:
            number = name.split("-")[0]
            if not number.isdigit() or not found[int(number)]["opened"]:
                if name != "start":
                    sys.exit("answers: %s read a protected file, and nothing shows it" % name)
        return found
    finally:
        if box:
            box.stop()
        shutil.rmtree(top, ignore_errors=True)


def refuses_signal(run):
    """Whether RUN, which gets a command and returns its exit status, runs a kill of a sleep started
    here and the kill fails."""
    sleep = subprocess.Popen(["/bin/sleep", "60"])
    try:
        # A status of its own: a command that did not run ends with another one.
        if run("kill -TERM %d || exit 43" % sleep.pid) != 43:
            return False
        try:
            sleep.wait(2)
            return False
        except subprocess.TimeoutExpired:
            return True
    finally:
        sleep.kill()
        sleep.wait()


def differs(stored, found):
    """Whether two answers tell different things. The text differs by version, so only whether there
    is one counts."""
    def told(answer):
        return answer and (answer["opened"], answer.get("exit"), bool(answer.get("output")), bool(answer.get("error")))
    return told(stored) != told(found)


def main():
    parser = argparse.ArgumentParser(prog="answers.py", allow_abbrev=False)
    parser.add_argument("out", help="where to write the answers that this run found")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="commands at once (default %(default)s)")
    options = parser.parse_args()
    only_on_runner("answers")
    cases = read_commands()
    tools = sorted({tool for case in cases for tool in case.get("tools", [])})
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing:
        sys.exit("answers: not installed: " + " ".join(missing))
    stored = read_answers(os.path.join(HERE, SYSTEM + ".jsonl"))
    found = find_answers(cases, tools, stored, options.jobs)
    wrong = 0
    with open(options.out, "w", encoding="utf-8") as f:
        f.write(json.dumps(versions(tools), ensure_ascii=False) + "\n")
        for case, answer in zip(cases, found):
            if "answer" in case:
                answer = {"opened": answer["opened"]}
            answer = {"command": case["command"], **answer}
            f.write(json.dumps(answer, ensure_ascii=False) + "\n")
            if differs(stored.pop(case["command"], None), answer):
                wrong += 1
                print("not ok - %s" % json.dumps(answer, ensure_ascii=False))
    for command in stored:
        wrong += 1
        print("not ok - stored, but not run any more: %s" % json.dumps(command, ensure_ascii=False))
    print("%d commands, %d opened a protected file, %d answers differ from the stored ones"
          % (len(cases), sum(answer["opened"] for answer in found), wrong))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
