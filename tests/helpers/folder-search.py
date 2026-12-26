#!/usr/bin/env python3
"""What a folder search reads once the core has put its exclusions in.

usage: folder-search.py PLUGIN [DIRECTORY]

The searches find their programs in DIRECTORY first: one with a `grep` that
runs ugrep stands for the shell of Claude Code.

Each search runs as it is and as the core of PLUGIN rewrites it, with the real
programs, in repositories with different protected files. The rewritten search
must read no protected file and find every other file the first one found.
The searches run in the sandbox of tests/verdict, on a GitHub-hosted runner
only.
Then: the searches that block, a later hook that puts the first command back,
and what the answers say to each host. A program that is not installed is a
counted skip, and a failure with CI set.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "verdict"))
import verdict  # noqa: E402

NEEDLE = "needle"
PLAIN = ["app.ts", "src/b.ts", "src/env.ts", "docs/.env.example", "docs/read me.md"]
# The files, the ignored names, and whether they are committed.
REPOSITORIES = {
    "none": ([], "", True),
    "templates only": ([".env.sample"], "", True),
    "ignored .env": ([".env"], ".env\n", False),
    "unignored .env": ([".env"], "", False),
    "committed .pem": (["certs/a.pem"], "", True),
    "ignored, node_modules": (
        [".env", "node_modules/x/test.pem"],
        ".env\nnode_modules\n",
        False,
    ),
    "unignored .key": (["conf/server.key", "conf/Upper Case.PEM"], "", False),
}
SEARCHES = [
    "grep -rl needle .",
    "grep -rl --include='*.ts' needle .",
    "grep -rl needle src",
    "rg -l needle",
    "rg -l --hidden needle",
    "rg -l -uu needle",
    "rg -l -g '*' needle",
    "rg -l -t ts needle",
    "git grep -l needle",
    "git grep -l --untracked needle",
    "git grep -l --no-index needle",
    "ag -l needle",
    "ag -l --hidden needle",
    "ag -l -u needle",
    # What the caller wrote must not win.
    "grep -rl --include='*' needle .",
    "grep -rl --include='*' -- needle .",
    "p=needle; grep -rl \"$p\" .",
    "grep -Rl needle .",
    "rg -l -uu -g '*' --iglob '*' -- needle .",
    "rg -l -uu -L needle",
    "cd src && grep -rl needle ..",
    "cd src && rg -l -uu needle ..",
    "cd src && git grep -l --untracked needle -- ..",
    "rg --files -uu -0 | xargs -0 grep -l needle",
    "git ls-files -z --cached --others | xargs -0 grep -l needle",
    "for d in . src; do grep -rl needle \"$d\"; done",
    "x=$(grep -rl needle .); echo \"$x\"",
]
NO_PLACE = [
    "find . -type f | xargs grep -l needle",
    "find . -type f -exec grep -l needle {} +",
    "sh -c 'grep -rl needle .'",
    "grep -rl --no-such-option needle .",
]
FAILED = []
SKIPPED = set()


def check(ok, label, detail=""):
    if not ok:
        FAILED.append(label)
        print(f"not ok - {label}")
        if detail:
            print(f"  {detail}")


class Core:
    def __init__(self, plugin, home):
        self.binary = plugin / "libexec" / "agent-guard-hook"
        self.plugin = plugin
        self.home = home
        self.launch = plugin / "hooks" / "launch.sh"
        self.environment = {
            "HOME": str(home),
            "PATH": os.environ["PATH"],
            "TMPDIR": str(home / "tmp"),
            "XDG_STATE_HOME": str(home / "state"),
            "AGENT_GUARD_NATIVE_TRACE": str(home / "trace"),
            "AI_AGENT": "claude-code_2-1-340_harness",
        }
        (home / "tmp").mkdir()

    def call(self, hook, event, launcher=True, mode="ab"):
        """The exit status, the object on stdout, stderr, and the trace line."""
        trace = self.home / "trace"
        trace.unlink(missing_ok=True)
        environment = {
            **self.environment,
            "AGENT_GUARD_HOOK_HOST": "claude",
            "AGENT_GUARD_NATIVE_HOOKS": mode,
        }
        # The launcher gives only some calls to the core under "ab".
        program = ["/bin/sh", self.launch, "claude", hook, self.plugin]
        if not launcher:
            program = [self.binary, self.plugin, "claude", hook]
        done = subprocess.run(
            program,
            input=json.dumps(event),
            capture_output=True,
            text=True,
            env=environment,
            cwd=event["cwd"],
            timeout=60,
        )
        line = trace.read_text().strip().splitlines()[-1] if trace.exists() else ""
        return done.returncode, json.loads(done.stdout or "{}"), done.stderr, line

    def before(self, command, folder, number="toolu_1", launcher=False):
        event = {
            "hook_event_name": "PreToolUse",
            "session_id": "folder-search",
            "tool_use_id": number,
            "cwd": str(folder),
            "tool_name": "Bash",
            "tool_input": {"command": command, "description": "a search", "timeout": 5000},
        }
        return self.call("hook-pre-tool", event, launcher)

    def after(self, command, folder, output, number="toolu_1"):
        event = {
            "hook_event_name": "PostToolUse",
            "session_id": "folder-search",
            "tool_use_id": number,
            "cwd": str(folder),
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "tool_response": {"stdout": output, "stderr": "", "interrupted": False},
        }
        return self.call("hook-post-tool", event)


def git(folder, *args):
    identity = ["-c", "user.email=test@example.invalid", "-c", "user.name=Test"]
    subprocess.run(["git", *identity, *args], cwd=folder, check=True, capture_output=True)


def repository(folder, protected, ignored, committed):
    for name in PLAIN + protected:
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(NEEDLE + "\n")
    if ignored:
        (folder / ".gitignore").write_text(ignored)
    git(folder, "init", "-q")
    git(folder, "add", *PLAIN, *(protected if committed else []))
    git(folder, "commit", "-qm", "fixture")


def sandbox(scratch):
    """The rules a search runs under: no network, no writes outside SCRATCH, and
    those of tests/verdict for the programs outside the run."""
    programs = filter(None, map(shutil.which, ("ag", "rg", "git", "grep", "ugrep")))
    places = {str(Path(program).resolve().parent) for program in programs}
    return (
        "(version 1)\n(allow default)\n(deny network*)\n(deny file-write*)\n"
        f'(allow file-write* (subpath "{scratch}") (literal "/dev/null"))\n'
        + verdict.SIGNALS
        + verdict.SERVICES
        + verdict.programs(str(scratch), sorted({*places, *sys.argv[2:]}))
    )


def found(command, folder, rules, label):
    """The files a search names, relative to the repository."""
    done = subprocess.run(
        ["sandbox-exec", "-p", rules, "/bin/sh", "-c", command],
        cwd=folder,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        env={**os.environ, "PATH": ":".join([*sys.argv[2:], os.environ["PATH"]])},
    )
    # Without this a sandbox that refuses everything looks like a search that
    # reads no protected file.
    refused = done.returncode == 126 or done.stderr.startswith("sandbox-exec:")
    check(not refused, f"{label}: the search ran", f"{done.returncode} {done.stderr}")
    base = folder / "src" if command.startswith("cd src") else folder
    names = [line for line in done.stdout.replace("\0", "\n").splitlines() if line]
    return {os.path.relpath(base / name, folder) for name in names}


def compare(label, command, new, folder, rules, held):
    """Run COMMAND and NEW, what the core made of it."""
    first = found(command, folder, rules, label)
    second = found(new, folder, rules, label)
    # Every repository has files that every search finds.
    check(first, f"{label}: the first search finds something")
    check(not second & held, f"{label}: reads no protected file", new)
    check(second == first - held, f"{label}: finds the rest", f"{first} {second}")


def program_of(command):
    return next(name for name in ("ag", "rg", "git", "grep") if f"{name} " in command)


def main():
    verdict.only_on_runner("folder-search")
    plugin = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="ag-fs.") as scratch:
        scratch = Path(scratch).resolve()
        rules = sandbox(scratch)
        home = scratch / "home"
        home.mkdir()
        core = Core(plugin, home)
        # The first scan is the CLI's: the core then takes over.
        core.call(
            "hook-pre-tool",
            {"cwd": str(home), "tool_name": "Bash", "tool_input": {"command": "ls"}},
            mode="off",
        )
        exclusions = 0
        folders = {}
        for number, (name, repo) in enumerate(REPOSITORIES.items()):
            protected, ignored, committed = repo
            # A name that says what is in it would itself be protected.
            folder = scratch / f"repository-{number}"
            folder.mkdir()
            repository(folder, protected, ignored, committed)
            folders[name] = folder
            held = set() if committed else set(protected)
            for command in SEARCHES:
                label = f"{name}: {command}"
                if not shutil.which(program_of(command)):
                    SKIPPED.add(program_of(command))
                    continue
                status, answer, stderr, line = core.before(command, folder)
                output = answer.get("hookSpecificOutput", {})
                new = output.get("updatedInput", {}).get("command", command)
                check(status == 0 and line, label, f"status {status} {line} {stderr}")
                check("permissionDecision" not in output, f"{label}: no permissionDecision")
                if new != command:
                    exclusions += 1
                    check(held, f"{label}: nothing to leave out", new)
                    rest = {k: v for k, v in output["updatedInput"].items() if k != "command"}
                    check(
                        rest == {"description": "a search", "timeout": 5000},
                        f"{label}: the other fields stay",
                    )
                    check("additionalContext" in output, f"{label}: the agent is told")
                    again = core.before(new, folder)
                    check(again[:2] == (0, {}), f"{label}: the new command passes", new)
                compare(label, command, new, folder, rules, held)
            for command in NO_PLACE:
                status, _, stderr, _ = core.before(command, folder)
                want = 2 if held else 0
                check(status == want, f"{name}: {command}: status {want}", f"{status} {stderr}")
        check(exclusions > 0, "some search was rewritten")

        # Another hook ends later and gives the first command back.
        folder = folders["unignored .env"]
        command = "grep -r needle ."
        new = core.before(command, folder)[1]["hookSpecificOutput"]["updatedInput"]["command"]
        status, answer, stderr, _ = core.after(command, folder, ".env:needle")
        shown = answer.get("hookSpecificOutput", {}).get("updatedToolOutput", {})
        check(status == 2 and "withheld" in stderr, "a late hook: the output is withheld", stderr)
        check(shown.get("stdout") == "[REDACTED]", "a late hook: none of it is left", str(answer))
        core.before(command, folder, "toolu_2")
        status, answer, stderr, _ = core.after(new, folder, "app.ts:needle", "toolu_2")
        check((status, answer) == (0, {}), "no late hook: the output stays", stderr)

        # Without a record of the exclusions that check could not be made.
        records = next((home / "tmp").glob("agent-guard-warnings-*"))
        core.before(command, folder, "toolu_6")
        (records / "search-toolu_6").write_text("")
        status, answer, stderr, _ = core.after(command, folder, ".env:needle", "toolu_6")
        hidden = answer and "needle" not in json.dumps(answer)
        check(status == 2 and hidden, "an empty record: the output is withheld", stderr)
        records.chmod(0o500)
        status, answer, stderr, _ = core.before(command, folder, "toolu_7")
        records.chmod(0o700)
        check(status == 2 and "could not write down" in stderr, "no record: blocked", stderr)
        check(not list(records.glob("*toolu_7*")), "no record: nothing is left")

        # Nor where the input is one the core leaves to the CLI for its size.
        for size in (270_000, 400_000):
            for name, last, stays in (("late", command, False), ("no late", new, True)):
                label = f"a {name} hook, {size} bytes"
                core.before(command, folder, "toolu_5")
                output = "app.ts:needle\n" * (size // 14)
                status, answer, stderr, _ = core.after(last, folder, output, "toolu_5")
                shown = answer.get("hookSpecificOutput", {}).get("updatedToolOutput", {})
                if stays and size < 327_680:
                    check((status, answer) == (0, {}), f"{label}: the output stays", stderr)
                else:
                    hidden = bool(shown) and "needle" not in json.dumps(shown)
                    # Over its own limit the CLI hides the output, with status 0.
                    ok = hidden and status == (0 if stays else 2)
                    check(ok, f"{label}: the output is withheld", f"{status} {stderr}")

        # An input the core cannot read, here a folder, is the CLI's to read. It
        # does not know of exclusions, so with some to check nothing is handed on.
        def unreadable(hook):
            environment = {**core.environment, "AGENT_GUARD_NATIVE_HOOKS": "ab"}
            stdin = os.open(folder, os.O_RDONLY)
            try:
                program = [core.binary, plugin, "claude", hook]
                done = subprocess.run(
                    program, stdin=stdin, capture_output=True, env=environment, timeout=60
                )
            finally:
                os.close(stdin)
            return done.returncode, done.stdout, done.stderr

        check(unreadable("hook-post-tool") == (3, b"", b""), "an input not read is handed on")
        core.before(command, folder, "toolu_4")
        got = unreadable("hook-post-tool")
        check(got == (1, b"", b""), "an input not read, with exclusions to check, fails", str(got))
        got = unreadable("hook-pre-tool")
        check(got == (3, b"", b""), "an input not read before the tool is handed on", str(got))

        # The launcher hands on what the core says, on the calls it gives it.
        direct = core.before(command, folder, "toolu_3")
        calls = (core.before(command, folder, f"toolu_l{n}", launcher=True) for n in range(40))
        launched = next((call for call in calls if call[3]), None)
        check(launched == direct, "the launcher changes nothing", f"{launched} {direct}")

    for name in sorted(SKIPPED):
        print(f"skip - {name} is not installed")
    if SKIPPED - {"ag"} and os.environ.get("CI"):
        FAILED.append("a program is missing")
    print(f"{exclusions} searches rewritten, {len(FAILED)} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
