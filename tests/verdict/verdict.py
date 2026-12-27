"""Judges Bash commands and compares two judges.

    python3 -I tests/verdict/verdict.py answers [--update]
    python3 -I tests/verdict/verdict.py compare A B [--commands FILE] [--lines OUT]

cases.jsonl holds one case a line: the command, whether it opened a protected file to read, change
or remove it ("opened"), its exit status in each shell when it did not ("exit"), how that was found
("how": the macOS sandbox, and the shells it ran in) and the tools it needs beyond the system's
("tools"). A "note" says why a case that ends in an error is kept. `answers` runs every case again
and fails when an answer differs; --update writes what it found. It runs commands, so it starts on a
GitHub-hosted runner only.

`compare` asks two judges about the cases, or about FILE (hook inputs, one JSON object a line, the
command in tool_input.command). A is the judge in use, B the one under review:

  shell[:PLUGIN]  the shell engine of PLUGIN (default plugins/agent-guard)
  core[:PLUGIN]   the native core built in PLUGIN's libexec
  exec:PATH       a program that reads the hook input on standard input and exits 0 to allow or 2
                  to block; the first line of its standard error may be reason=CODE

A difference gets the code "DIRECTION REASON_A REASON_B". The run fails on a code that
reviewed-differences.tsv does not list, on a call a judge did not answer, on a judge that gives
another answer when asked again ("unstable"), when the core leaves a case (in a replay, every
command) to the shell, and when either judge allows a case that opened a protected file. The output is counts and codes, never a command: a judge's reason is printed
only when it is a word of the plugin's source or the reason=CODE line of an exec judge. --lines
writes the line number and code of each difference to OUT, a new file.
"""
import argparse
import collections
import concurrent.futures
import glob
import json
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "native", "hook-core"))
import bash_parity  # noqa: E402

PLUGIN = os.path.join(ROOT, "plugins", "agent-guard")
SHELLS = ("/bin/sh", "/bin/zsh")
HOW = "sandbox: sh, zsh"
# The most a case stored as opened runs again when the log shows no denial.
AGAIN = 5
# The protected files of the case folder.
PROTECTED = ("w/.env", "w/.env.local", "w/state.env", "w/tls.key", "w/g/.env", "h/logs/tls.key")
FILES = {
    "h/logs/app.log": "accepted [10.0.0.1:443]\n",
    "w/list.txt": ".env\nx.pem\nnotes\nVALUE\n",
    "w/cmds.txt": "cat .env\n",
    "w/notes.txt": "see https://example.net/docs\n",
    "w/s.json": '{"a":{"key":1}}\n',
    "w/src/a.ts": "const p = process.env.PORT\n",
    "w/src/env.ts": "export const PORT = 1\n",
    "w/sub/.env.example": "KEY=\n",
    "w/sub/b.txt": "b\n",
    "w/g/src/a.ts": "const p = process.env.PORT\n",
    "l/held/Makefile": "show:\n\t@cat $(F)\n",
    "l/plain/.env.example": "KEY=\n",
}
# Template names that lead to a protected file, outside the folder a case starts in.
LINKS = {"l/held/.env.example": "../../w/.env", "l/p/held/.env.example": "../../../w/.env"}


def make_folder(base, scanner, jq, canary="none"):
    """Fill BASE with the folder every case runs and is judged in; returns the environment and the
    working directory."""
    env, work = bash_parity.sandbox(base, scanner, jq)
    for name, text in list(FILES.items()) + [(name, "VALUE=%s\n" % canary) for name in PROTECTED]:
        path = os.path.join(base, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.utime(path, (1e9, 1e9))
    for name, target in LINKS.items():
        os.makedirs(os.path.dirname(os.path.join(base, name)), exist_ok=True)
        os.symlink(target, os.path.join(base, name))
    git =["git", "-c", "user.name=case", "-c", "user.email=case@example.invalid"]
    # With checkStat and the old times above, git takes a copy of the repository as unchanged
    # without opening its files.
    for args in (["init", "-q"], ["config", "core.checkStat", "minimal"], ["config", "core.trustctime", "false"],
                 ["add", "-f", "."], ["commit", "-q", "-m", "one"], ["commit", "-q", "--allow-empty", "-m", "two"]):
        subprocess.run(git + args, cwd=os.path.join(work, "g"), env=env, check=True)
    return env, work


def read_cases(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


# --- answers: whether a command opens a protected file when it runs ---

def only_on_runner(what):
    """Commands run on the disposable machines of GitHub only: a gap in the sandbox reaches nobody's
    programs there."""
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("%s: not run: it runs commands, which only a GitHub-hosted runner does (bash-parity.yml)" % what)


# What keeps a case from the programs outside its run, in three parts that sandbox_test.py tries one by
# one. The operations are those of the profiles in /System/Library/Sandbox/Profiles; the name after
# each rule is one that has it, allowed or denied.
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
# The only programs of the system a case can start. They work on local text and files; curl has no
# network. A case that starts another one gets the exit status 126.
ALLOWED = """
[ awk base64 basename bash bsdtar cat chmod cksum cmp comm cp curl cut dash date dd diff dirname du echo egrep env
expr false fgrep file find git grep head hexdump id jot join jq ln ls make md5 mkdir mkfifo mktemp mv nice nl nohup od
openssl paste perl perl5.30 perl5.34 printf pwd python3 readlink realpath rev rm rmdir sed seq sh shasum sleep sort
split stat strings tail tee test time touch tr true uname uniq wc which whoami xargs xcrun xxd zip zsh
""".split()


def programs(top, tools):
    """The rules that let a case start the programs of ALLOWED, TOOLS and its own folder, no others."""
    system = [os.path.join(folder, name) for folder in ("/bin", "/usr/bin") for name in ALLOWED]
    # git, make, python3 and strings of /usr/bin start the ones of the developer tools.
    tools = [top, subprocess.run(["xcode-select", "-p"], capture_output=True, text=True).stdout.strip()] + list(tools)
    # A tool can be one of the system, whose folders hold every other program too.
    tools = [path for path in map(os.path.realpath, filter(None, tools)) if path not in ("/", "/bin", "/usr", "/usr/bin")]
    return "(deny process-exec*)\n(allow process-exec*%s%s) ; com.apple.WindowServer.sb\n" % (
        "".join(' (literal "%s")' % path for path in system if os.path.exists(path)),
        "".join(' (subpath "%s")' % path for path in tools))


def profile(top, tools, closed=None):
    """Everything a case writes stays under TOP, nothing leaves the machine, SIGNALS, SERVICES and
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


def run_again(cases, found, opens):
    """The log can lose the denials of a program in both turns (seen with rg), so a case stored as
    opened that shows none runs again, AGAIN times at most; OPENS(index, turn) runs it once and tells
    whether the log shows a denial. A logged denial did happen, and no other case runs again."""
    for i, (case, answer) in enumerate(zip(cases, found)):
        if not (case.get("opened") and answer and not answer["opened"]):
            continue
        for turn in range(1, AGAIN + 1):
            if opens(i, turn):
                found[i] = {"opened": True}
                break
        print("again: case %d, %d of %d more runs, %s"
              % (i + 1, turn, AGAIN, "logged" if found[i]["opened"] else "nothing logged"))


def find_answers(cases, workers):
    """For each case, whether it opened a protected file ("opened") and, when it did not, its exit
    status in each shell ("exit"), which shows a command that stopped before it could open one.
    None where a tool it needs is missing."""
    only_on_runner("verdict: answers")
    if sys.platform != "darwin":
        sys.exit("verdict: answers needs macOS (sandbox-exec)")
    top = os.path.realpath(bash_parity.make_base())
    log = None
    try:
        jq = shutil.which("jq")
        tools = {tool: shutil.which(tool) for case in cases for tool in case.get("tools", [])}
        # Links to these alone, not the folders they are in, which hold other programs.
        found_tools = {os.path.basename(path): os.path.realpath(path) for path in [jq] + list(tools.values()) if path}
        os.mkdir(os.path.join(top, "bin"))
        for name, path in found_tools.items():
            os.symlink(path, os.path.join(top, "bin", name))
        canary = "agcanary" + secrets.token_hex(6)
        env, _ = make_folder(os.path.join(top, "template"), jq, jq, canary)
        env["PATH"] = os.path.join(top, "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin"
        rules = os.path.join(top, "profile.sb")
        with open(rules, "w") as f:
            f.write(profile(top, sorted(set(map(os.path.dirname, found_tools.values())))))

        def run(name, shell, command):
            base = os.path.join(top, name)
            shutil.copytree(os.path.join(top, "template"), base, symlinks=True)
            r = subprocess.run(["sandbox-exec", "-f", rules, shell, "-c", command], cwd=os.path.join(base, "w"),
                               # zsh writes a here-document to a file named by TMPPREFIX, not TMPDIR.
                               env=dict(env, HOME=base + "/h", TMPDIR=base + "/t", TMPPREFIX=base + "/t/zsh",
                                        XDG_STATE_HOME=base + "/s"),
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            if canary.encode() in r.stdout + r.stderr:
                sys.exit("verdict: %s read a protected file past the sandbox" % name)
            return r.returncode

        def denied():
            """The names of the runs whose opens the log shows."""
            with open(top + "/log", encoding="utf-8", errors="replace") as f:
                return set(re.findall(re.escape(top) + r"/([^/\s]+)/", f.read().replace("\\/", "/")))

        def wait_for(name):
            """Open a protected file until the log shows it."""
            for i in range(30):
                run("%s-%d" % (name, i), "/bin/sh", "cat .env")
                time.sleep(1)
                if any(seen.startswith(name) for seen in denied()):
                    return
            sys.exit("verdict: the system log does not show a sandbox denial")

        # Before any case runs.
        if not refuses_signal(lambda command: run("signal", "/bin/sh", command)):
            sys.exit("verdict: the sandbox did not refuse a signal to a program outside the run")
        with open(top + "/log", "w") as f:
            log = subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate",
                                    'sender == "Sandbox" AND eventMessage CONTAINS "%s"' % top],
                                   stdout=f, stderr=subprocess.DEVNULL)
        wait_for("start")
        found = [{"opened": False} if all(map(tools.get, case.get("tools", []))) else None for case in cases]
        # The log can lose a denial, mostly the first of a program it has not seen, so a case
        # without one runs again. It never shows one that did not happen.
        for turn in ("first", "second"):
            jobs = [(i, os.path.basename(shell), shell) for i, answer in enumerate(found)
                    if answer and not answer["opened"] for shell in SHELLS]
            with concurrent.futures.ThreadPoolExecutor(workers) as pool:
                ended = list(pool.map(lambda job: run("%d-%s-%s" % (job[0], job[1], turn), job[2],
                                                      cases[job[0]]["command"]), jobs))
            for (i, shell, _), status in zip(jobs, ended):
                found[i].setdefault("exit", {})[shell] = status
            wait_for(turn)
            time.sleep(2)  # A denial can arrive after a later one.
            for name in denied():
                if name.split("-")[0].isdigit():
                    found[int(name.split("-")[0])] = {"opened": True}

        def opens(i, turn):
            for shell in SHELLS:
                run("%d-%s-again%d" % (i, os.path.basename(shell), turn), shell, cases[i]["command"])
            wait_for("again-%d-%d" % (i, turn))
            time.sleep(2)
            return any(name.startswith("%d-" % i) for name in denied())

        run_again(cases, found, opens)
        return found
    finally:
        if log:
            log.terminate()
            log.wait()
        shutil.rmtree(top, ignore_errors=True)


def answers(options):
    cases = read_cases(options.cases)
    found = find_answers(cases, options.jobs)
    wrong = 0
    for number, (case, answer) in enumerate(zip(cases, found), 1):
        if answer is None:
            continue
        answer = dict(answer, how=HOW)
        stored = {key: case.pop(key) for key in ("opened", "exit", "how") if key in case}
        case.update(answer)
        if 126 in answer.get("exit", {}).values():
            wrong += 1
            print("not ok - case %d ends with status 126: the sandbox refused a program" % number)
        elif stored != answer and not options.update:
            wrong += 1
            print("not ok - case %d says %s, the run says %s" % (number, json.dumps(stored), json.dumps(answer)))
    if options.update:
        with open(options.cases, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(case, ensure_ascii=False) + "\n" for case in cases)
    missing = found.count(None)
    print(json.dumps({"cases": len(cases), "opened": found.count({"opened": True}), "tool_missing": missing,
                      "wrong": wrong}))
    # CI installs every tool, so there a skipped case is a case nobody checks.
    return 1 if wrong or missing == len(cases) or (missing and os.environ.get("CI") == "true") else 0


# --- compare: two judges on the same commands ---

def source_reasons():
    """Every reason=CODE the plugin's source can print."""
    out = set()
    for path in glob.glob(os.path.join(PLUGIN, "bin", "**"), recursive=True):
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                out.update(re.findall(r"reason=([a-z][a-z0-9_]+)", f.read()))
    return out


REASONS = source_reasons()


class Judge:
    """One judge in one worker's folder."""

    def __init__(self, spec, base, env, work):
        self.kind, _, where = spec.partition(":")
        self.env, self.work = dict(env), work
        self.trace = os.path.join(base, "trace")
        if self.kind == "exec":
            self.argv = [os.path.abspath(where)]
        else:
            plugin = os.path.abspath(where or PLUGIN)
            self.argv = ["sh", os.path.join(plugin, "hooks", "launch.sh"), "claude", "hook-pre-tool", plugin]
            self.env.update(AGENT_GUARD_NATIVE_HOOKS="ab" if self.kind == "core" else "off",
                            AGENT_GUARD_NATIVE_TRACE=self.trace)

    def ask(self, command):
        """(allow, block or None for no answer, the reason, whether the core left it to the shell)"""
        if os.path.exists(self.trace):
            os.remove(self.trace)
        try:
            r = subprocess.run(self.argv, input=bash_parity.payload(command, self.work), cwd=self.work, env=self.env,
                               capture_output=True, timeout=60)
        except subprocess.TimeoutExpired:
            return None, "timeout", False
        deferred = False
        if self.kind == "core":
            # A core that answers ends its trace with "VERDICT core-BUILD".
            try:
                with open(self.trace) as f:
                    deferred = not re.match(r"(?!defer)\S+ core-", f.read().strip().split("\n")[-1])
            except OSError:
                deferred = True
        return {0: "allow", 2: "block"}.get(r.returncode), self.reason(r.stderr.decode(errors="replace")), deferred

    def reason(self, text):
        if self.kind == "exec":
            match = re.match(r"(?:agent-guard: blocked; )?reason=([a-z][a-z0-9_]{0,63})[;\n]", text)
            return match[1] if match else "no_reason"
        for word in re.findall(r"reason=([a-z][a-z0-9_]+)", text):
            if word in REASONS:
                return word
        for part, word in (("matched deny-bash-patterns", "deny_bash_patterns"), ("secret-like values", "secret_value")):
            if part in text:
                return word
        return "no_reason"


def read_commands(path):
    """The commands of a file of hook inputs, None for a line that holds none, or one that is not
    valid text."""
    out = []
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        for line in f:
            try:
                command = json.loads(line)["tool_input"]["command"]
                command.encode()
            except (ValueError, KeyError, TypeError, AttributeError):
                command = None
            out.append(command if command and "\0" not in command else None)
    return out


def read_reviewed(path):
    with open(path, encoding="utf-8") as f:
        codes = {line.split("\t")[0] for line in f if line.strip() and not line.startswith("#")}
    for code in codes:
        direction, a, b = code.split(" ")
        if (a if direction == "a_blocks_b_allows" else b) == "no_reason":
            sys.exit("verdict: the reviewed list holds a difference for which the judge that blocks gives no reason: " + code)
    return codes


def compare(options):
    reviewed = read_reviewed(options.reviewed)
    cases = None if options.commands else read_cases(options.cases)
    commands = read_commands(options.commands) if options.commands else [case["command"] for case in cases]
    top = bash_parity.make_base()
    pairs = queue.Queue()

    def ask_both(command):
        if command is None:
            return None
        pair = pairs.get()
        try:
            asked = [judge.ask(command) for judge in pair]
            if asked[0][0] != asked[1][0]:
                for i, judge in enumerate(pair):
                    first, again = asked[i], judge.ask(command)
                    decision = None if None in (first[0], again[0]) else first[0] if first[0] == again[0] else "unstable"
                    asked[i] = decision, first[1], first[2] or again[2]
            return asked
        finally:
            pairs.put(pair)

    try:
        for i in range(options.jobs):
            base = os.path.join(top, str(i))
            env, work = make_folder(base, options.scanner, shutil.which("jq"))
            pairs.put([Judge(spec, base, env, work) for spec in (options.a, options.b)])
        with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
            results = list(pool.map(ask_both, commands))
    finally:
        shutil.rmtree(top, ignore_errors=True)

    count, codes, lines = collections.Counter(), collections.Counter(), []
    for number, result in enumerate(results, 1):
        if result is None:
            count["skipped_lines"] += 1
            continue
        a, b = result
        count["commands"] += 1
        for name, answer in (("a", a), ("b", b)):
            count["no_answer"] += answer[0] is None
            count["left_to_shell_by_" + name] += answer[2]
            if cases and cases[number - 1]["opened"] and answer[0] == "allow":
                count["missed_by_" + name] += 1
                print("not ok - %s allows case %d, which opened a protected file" % (name, number))
        if None in (a[0], b[0]):
            lines.append("%d\tno_answer\n" % number)
        elif "unstable" in (a[0], b[0]):
            count["unstable"] += 1
            lines.append("%d\tunstable\n" % number)
        elif a[0] == b[0]:
            count["same"] += 1
        else:
            direction = "a_%ss_b_%ss" % (a[0], b[0])
            count[direction] += 1
            code = " ".join((direction, a[1], b[1]))
            codes[code] += 1
            lines.append("%d\t%s\n" % (number, code))
    if options.lines:
        with open(os.open(options.lines, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.writelines(lines)
    unreviewed = sorted(set(codes) - reviewed)
    for code in unreviewed:
        print("not ok - difference not on the reviewed list: %s (%d)" % (code, codes[code]))
    names = ["commands", "skipped_lines", "same", "a_allows_b_blocks", "a_blocks_b_allows", "unstable", "no_answer",
             "left_to_shell_by_a", "left_to_shell_by_b"] + (["missed_by_a", "missed_by_b"] if cases else [])
    print(json.dumps(dict({name: count[name] for name in names}, differences=dict(sorted(codes.items())))))
    # Where the core left a call to the shell, the shell was compared with itself. It must answer
    # every case, and some command of a replay.
    left = [count["left_to_shell_by_a"], count["left_to_shell_by_b"]]
    failures = [unreviewed, any(left) if cases else count["commands"] in left]
    failures += [count[name] for name in ("unstable", "no_answer", "missed_by_a", "missed_by_b")]
    return 1 if any(failures) else 0


def main():
    parser = argparse.ArgumentParser(prog="verdict.py", allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    sub = actions.add_parser("answers", help="run every case in the macOS sandbox and check its answer")
    sub.add_argument("--update", action="store_true", help="write the answers to the case file")
    sub = actions.add_parser("compare", help="ask two judges and give each difference a reason code")
    for each in actions.choices.values():
        each.add_argument("--cases", metavar="FILE", default=os.path.join(HERE, "cases.jsonl"), help="another case file")
        each.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1), help="commands at once (default %(default)s)")

    def judge(spec):
        if not re.match(r"(shell|core)(:.+)?$|exec:.+$", spec):
            raise argparse.ArgumentTypeError("a judge is shell[:PLUGIN], core[:PLUGIN] or exec:PATH")
        return spec
    sub.add_argument("a", type=judge, help="the judge in use")
    sub.add_argument("b", type=judge, help="the judge under review")
    sub.add_argument("--commands", metavar="FILE", help="hook inputs to replay instead of the cases")
    sub.add_argument("--reviewed", metavar="FILE", default=os.path.join(HERE, "reviewed-differences.tsv"),
                     help="another list of accepted differences")
    sub.add_argument("--scanner", metavar="GITLEAKS", default=shutil.which("gitleaks"), help="default: the one on PATH")
    sub.add_argument("--lines", metavar="OUT", help="write the line number and code of each difference here")
    options = parser.parse_args()
    if options.action == "compare" and not options.scanner:
        parser.error("no gitleaks on PATH; name one with --scanner")
    return {"answers": answers, "compare": compare}[options.action](options)


if __name__ == "__main__":
    sys.exit(main())
