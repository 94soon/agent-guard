#!/usr/bin/env python3
"""Times the answer of the program to commands in a large repository.

    python3 -I tests/hook-times.py PROGRAM [--runs N]

Makes a repository with 20,000 files in a temporary folder and asks about each
command there, first without and then with 100 added rules. Runs none of them. Ends with 1 where the fastest answer is over
its limit: other work on a shared runner slows the median, never the fastest.
The limits are twice the goals on a developer's machine, for a slower runner.
"""
import argparse
import json
import os
import statistics
import subprocess
import tempfile
import time

SEARCH, GIT = 40, 120
COMMANDS = [
    ("ls", SEARCH),
    ("git grep -n foo", SEARCH),
    ("git grep -n foo -- '*.ts' ':!*.test.ts'", SEARCH),
    ("cd src && git grep -n foo HEAD -- d*/*.ts ':!*.test.ts'", SEARCH),
    ("show(){ git show HEAD:$1 | head -$2; }; show src/d1/f1.ts 5; git grep -n foo", SEARCH),
    ("for u in a b; do git grep -n $u -- '*.ts'; done", SEARCH),
    ("grep -rn foo .", SEARCH),
    ("cd src/d1; grep -rnE foo *.ts ../*/f1.ts", SEARCH),
    ("rg foo", SEARCH),
    ("find . -name '*.ts' -print0 | xargs -0 grep -l foo", SEARCH),
    ("git add -A; git commit -m x", GIT),
    ("git commit -qam x && git fetch origin; git push", GIT),
]


def make_repository(top, env):
    def git(*args):
        subprocess.run(["git", "-C", top, *args], env=env, check=True, stdout=subprocess.DEVNULL)

    git("init", "-q", "-b", "main")
    for folder in range(400):
        os.makedirs(f"{top}/src/d{folder}")
        for file in range(50):
            with open(f"{top}/src/d{folder}/f{file}.ts", "w") as out:
                out.write(f"export const value = {folder * file};\n" * 20)
    git("add", "-A")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "first")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    for folder in range(9):
        with open(f"{top}/src/d{folder}/f1.ts", "a") as out:
            out.write("// changed\n")


def add_rules(home):
    folder = f"{home}/.config/agent-guard"
    os.makedirs(folder, 0o700)
    kinds = ['command = "tool{} apply"', 'file = "exports{}/*.csv"', 'tool = "mcp__mail{}__send"']
    with open(f"{folder}/rules.toml", "w") as out:
        out.write("version = 1\n")
        for n in range(50):
            out.write(f'[[rule]]\nid = "call-{n}"\neffect = "deny"\n{kinds[n % 3].format(n)}\n')
    with open(f"{folder}/secrets.toml", "w") as out:
        out.write("version = 1\n")
        for n in range(50):
            out.write(f"[[rules]]\nid = \"value-{n}\"\nregex = '''\\bcust{n}-[0-9]{{8}}\\b'''\n"
                      f'keywords = ["cust{n}-"]\n')


def count_slow(options, top, env):
    slow = 0
    for command, limit in COMMANDS:
        call = json.dumps({"session_id": "t", "hook_event_name": "PreToolUse",
                           "tool_name": "Bash", "tool_input": {"command": command},
                           "cwd": top}).encode()
        times = []
        for _ in range(options.runs):
            begun = time.perf_counter()
            answer = subprocess.run([options.program, "hook", "claude", "hook-pre-tool"],
                                    input=call, cwd=top, env=env, capture_output=True)
            times.append((time.perf_counter() - begun) * 1000)
            if answer.returncode != 0:
                raise SystemExit(f"{command}: status {answer.returncode}\n{answer.stderr.decode()}")
        fastest = min(times)
        slow += fastest > limit
        print(f"{'ok' if fastest <= limit else 'not ok'} - {fastest:.1f} ms, median "
              f"{statistics.median(times):.1f}, limit {limit}: {command}")
    return slow


def main():
    options = argparse.ArgumentParser()
    options.add_argument("program", type=os.path.abspath)
    options.add_argument("--runs", type=int, default=15)
    options = options.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        folder = os.path.realpath(folder)
        env = {"HOME": f"{folder}/home", "XDG_STATE_HOME": f"{folder}/state",
               "GIT_CONFIG_NOSYSTEM": "1", "PATH": os.environ["PATH"]}
        for name in ("home", "state", "work"):
            os.mkdir(f"{folder}/{name}", 0o700)
        top = f"{folder}/work"
        make_repository(top, env)
        slow = count_slow(options, top, env)
        add_rules(env["HOME"])
        print("With 100 added rules:")
        slow += count_slow(options, top, env)
    raise SystemExit(slow > 0)


if __name__ == "__main__":
    main()
