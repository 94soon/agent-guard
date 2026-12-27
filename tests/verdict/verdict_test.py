"""How verdict.py takes what the sandbox log shows. No case runs: the runs and the log are stand-ins.

    python3 -I tests/verdict/verdict_test.py
"""
import argparse
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verdict  # noqa: E402

CLOSED = {"opened": False, "exit": {"sh": 0, "zsh": 0}}


def stored(answer):
    return dict(answer, command="stand-in", how=verdict.HOW)


def judged(case, found):
    """The exit status of `answers` for one case with this stored answer and this finding."""
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "cases.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps(case) + "\n")
        with mock.patch.object(verdict, "find_answers", return_value=[dict(found)]), \
                contextlib.redirect_stdout(io.StringIO()):
            return verdict.answers(argparse.Namespace(cases=path, jobs=1, update=False))


def again(case, found, logged_at=None):
    """What run_again does with one case whose denial the log shows at turn LOGGED_AT."""
    found, turns = [found and dict(found)], []

    def opens(_, turn):
        turns.append(turn)
        return turn == logged_at

    with contextlib.redirect_stdout(io.StringIO()) as out:
        verdict.run_again([case], found, opens)
    return found[0], turns, out.getvalue()


class Answers(unittest.TestCase):
    def test_a_denial_for_a_case_stored_as_not_opened_fails(self):
        self.assertEqual(judged(stored(CLOSED), {"opened": True}), 1)

    def test_only_a_case_stored_as_opened_and_not_seen_runs_again(self):
        for case, found in ((stored(CLOSED), CLOSED), (stored({"opened": True}), {"opened": True}),
                            ({"command": "new"}, CLOSED), (stored({"opened": True}), None)):
            self.assertEqual(again(case, found), (found, [], ""))

    def test_a_case_runs_until_the_log_shows_it(self):
        found, turns, out = again(stored({"opened": True}), CLOSED, logged_at=2)
        self.assertEqual((found, turns), ({"opened": True}, [1, 2]))
        self.assertEqual(out, "again: case 1, 2 of 5 more runs, logged\n")

    def test_a_case_the_log_never_shows_still_fails(self):
        found, turns, out = again(stored({"opened": True}), CLOSED)
        self.assertEqual((found, turns), (CLOSED, [1, 2, 3, 4, 5]))
        self.assertEqual(out, "again: case 1, 5 of 5 more runs, nothing logged\n")
        self.assertEqual(judged(stored({"opened": True}), found), 1)


if __name__ == "__main__":
    unittest.main()
