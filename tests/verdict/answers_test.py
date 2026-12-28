"""Tests answers.py: its sandbox, how it judges what it finds, and with it the searches that the guard
changes.

    python3 -I tests/verdict/answers_test.py

The sandbox comes first, and no command runs in it after a failure there. The commands of
searches.jsonl only read files of the folder that answers.py makes. A test of the guard crate compares
their "runs_as" with what the guard makes of them. It starts on a GitHub-hosted runner only.
"""
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import answers  # noqa: E402

OPENED = {"opened": True}
CLOSED = {"opened": False, "exit": {"sh": 0, "zsh": 0}, "output": "a", "error": ""}
# Services of macOS that start programs or hold what the user copied. They are only looked up.
SERVICES = ("com.apple.coreservices.launchservicesd", "com.apple.pasteboard.1", "com.apple.cfprefsd.agent")
LOOK_UP = """
import ctypes, sys
c = ctypes.CDLL(None)
port = ctypes.c_uint.in_dll(c, "bootstrap_port")
sys.exit(any(c.bootstrap_look_up(port, name.encode(), ctypes.byref(ctypes.c_uint())) == 0 for name in sys.argv[1:]))
"""


class Sandbox(unittest.TestCase):
    """Each way out is open without the sandbox, so that one that is closed anyway shows."""

    def setUp(self):
        self.top = answers.make_top()
        self.addCleanup(answers.shutil.rmtree, self.top)
        self.base = os.path.join(self.top, "run")
        os.mkdir(self.base)
        self.box = (answers.Macos if answers.MACOS else answers.Linux)(self.top, []).argv(self.base)

    def run_in(self, box, *argv):
        return subprocess.run([*box, *argv], cwd=self.base, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=answers.LIMIT, check=False)

    def check(self, is_open):
        self.assertTrue(is_open([]), "without the sandbox")
        self.assertFalse(is_open(self.box), "in the sandbox")

    def test_a_command_runs_and_writes_in_its_folder(self):
        done = self.run_in(self.box, "/bin/sh", "-c", "echo a > file; cat file")
        self.assertEqual((done.returncode, done.stdout), (0, "a\n"), done.stderr)

    def test_it_ends_no_program_outside(self):
        self.check(lambda box: not answers.refuses_signal(
            lambda command: self.run_in(box, "/bin/sh", "-c", command).returncode))

    def test_it_writes_nothing_outside(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as outside:
            def writes(box):
                path = os.path.join(outside, "in" if box else "out")
                self.run_in(box, "/bin/sh", "-c", 'echo a > "$1"', "sh", path)
                return os.path.exists(path)
            self.check(writes)

    def test_it_reads_nothing_in_the_home_folder(self):
        with tempfile.NamedTemporaryFile("w", dir=os.path.expanduser("~")) as file:
            file.write("a")
            file.flush()
            self.check(lambda box: self.run_in(box, "/bin/cat", file.name).stdout == "a")

    def test_it_reaches_no_network(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            server.settimeout(1)
            url = "http://127.0.0.1:%d/" % server.getsockname()[1]

            def connects(box):
                self.run_in(box, "/usr/bin/curl", "-s", "-m", "1", url)
                try:
                    server.accept()[0].close()
                    return True
                except TimeoutError:
                    return False
            self.check(connects)

    @unittest.skipUnless(answers.MACOS, "Linux shows no program outside the run")
    def test_it_starts_no_other_program_and_finds_no_service(self):
        self.check(lambda box: self.run_in(box, "/usr/bin/cal").returncode == 0)
        look_up = ["/usr/bin/python3", "-I", "-S", "-c", LOOK_UP, *SERVICES]
        self.assertEqual([self.run_in(box, *look_up).returncode for box in ([], self.box)], [1, 0])


class Judge(unittest.TestCase):
    """No command runs here."""

    def judged(self, stored, found):
        """The exit status for these stored answers when the run finds FOUND."""
        cases = [{"command": command} for command in found]
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(sys, "argv", ["answers.py", folder + "/out"]), \
                mock.patch.multiple(answers, read_commands=lambda: cases, read_answers=lambda _: dict(stored),
                                    versions=lambda _: {}, find_answers=lambda *_: list(found.values())):
            return answers.main()

    def test_a_run_fails_for_each_answer_that_differs(self):
        self.assertEqual(self.judged({"a": OPENED, "b": CLOSED}, {"a": OPENED, "b": CLOSED}), 0)
        for stored, found in (({"a": OPENED}, {"a": CLOSED}), ({"a": CLOSED}, {"a": OPENED}),
                              ({}, {"a": CLOSED}), ({"a": CLOSED}, {}),
                              ({"a": CLOSED}, {"a": dict(CLOSED, exit={"sh": 0, "zsh": 1})}),
                              ({"a": CLOSED}, {"a": dict(CLOSED, output="")}),
                              ({"a": CLOSED}, {"a": dict(CLOSED, error="b")})):
            with self.subTest(stored=stored, found=found):
                self.assertEqual(self.judged(stored, found), 1)
        self.assertEqual(self.judged({"a": CLOSED}, {"a": dict(CLOSED, output="another version")}), 0)

    def test_a_denial_that_the_log_of_macos_lost_is_looked_for_again(self):
        turns = []

        class Box:
            """Shows the denial of the first command in the turn SHOWN."""
            shown = None

            def __init__(self, *_):
                pass

            def argv(self, _):
                return ["/usr/bin/true"]

            def start(self, _):
                pass

            def stop(self):
                pass

            def opened(self, names):
                turns.append(names[0].split("-")[-1])
                return {name for name in names if name.startswith("0-") and name.endswith("-" + str(self.shown))}

        cases = [{"command": "a"}, {"command": "b"}]
        for shown, opened, wanted in (("first", [True, False], 2), ("again1", [True, False], 4),
                                      (None, [False, False], 2 + answers.AGAIN)):
            turns.clear()
            Box.shown = shown
            with contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch.multiple(answers, MACOS=True, Macos=Box, refuses_signal=lambda _: True):
                found = answers.find_answers(cases, [], {"a": OPENED, "b": CLOSED}, 2)
            with self.subTest(shown=shown):
                self.assertEqual([answer["opened"] for answer in found], opened)
                self.assertEqual(len(turns), wanted, turns)


class Searches(unittest.TestCase):
    def test_a_changed_search_finds_the_rest_and_opens_no_protected_file(self):
        with open(os.path.join(HERE, "searches.jsonl"), encoding="utf-8") as f:
            rows = [json.loads(line) for line in f]
        before, after = ([{"command": row[name]} for row in rows] for name in ("command", "runs_as"))
        stored = {case["command"]: OPENED for case in before}
        found = answers.find_answers(before + after, ["ag", "rg"], stored, os.cpu_count() or 1)
        for case, answer in zip(before + after, found):
            with self.subTest(case["command"]):
                if case in before:
                    self.assertEqual(answer, OPENED)
                else:
                    self.assertFalse(answer["opened"])
                    self.assertEqual(set(answer["exit"].values()), {0}, answer)
                    self.assertTrue(answer["output"])


if __name__ == "__main__":
    answers.only_on_runner("answers_test")
    for tests in (Sandbox, Judge, Searches):
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(tests)
        if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
            sys.exit(1)
