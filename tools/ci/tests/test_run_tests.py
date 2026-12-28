"""The runner CI uses for the tools tests: a skip that is not listed, a listed test that ran, a changed reason, a failure and an empty run
each make it fail."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parents[1] / "run_tests.py"
PASSES = "    def test_passes(self):\n        pass\n"
SKIPS = "    def test_skips(self):\n        self.skipTest('no tool here')\n"
FAILS = "    def test_fails(self):\n        self.fail('broken')\n"


def run(methods: str, listed: str = "", extra: str = ""):
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "tree").mkdir()
        if methods:
            (d / "tree" / "test_fx.py").write_text("import unittest\n\n\nclass T(unittest.TestCase):\n" + methods)
        (d / "skips.txt").write_text("# comment\n" + listed)
        args = [sys.executable, "-B", str(RUNNER), "--start", str(d / "tree"), "--top", str(d / "tree"), "--skips", str(d / "skips.txt")]
        if extra:
            (d / "test_outside.py").write_text("import unittest\n\n\nclass O(unittest.TestCase):\n" + extra)
            args += ["--also", str(d / "test_outside.py")]
        return subprocess.run(args, capture_output=True, text=True, timeout=60)


class RunnerTests(unittest.TestCase):
    def test_passing_tests_and_an_empty_list_succeed(self):
        self.assertEqual(run(PASSES).returncode, 0)

    def test_a_listed_skip_succeeds_and_is_named_with_its_reason(self):
        r = run(PASSES + SKIPS, "test_fx.T.test_skips\tno tool here\n")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("SKIPPED test_fx.T.test_skips: no tool here", r.stdout)

    def test_a_skip_that_is_not_listed_fails(self):
        r = run(PASSES + SKIPS)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("skipped but not listed: test_fx.T.test_skips", r.stdout)

    def test_a_listed_test_that_ran_fails(self):
        r = run(PASSES, "test_fx.T.test_passes\tno tool here\n")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("listed but not skipped: test_fx.T.test_passes", r.stdout)

    def test_a_skip_for_another_reason_fails(self):
        r = run(SKIPS, "test_fx.T.test_skips\tanother reason\n")
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_a_failing_test_fails(self):
        self.assertEqual(run(PASSES + FAILS).returncode, 1)

    def test_a_run_with_no_tests_fails(self):
        self.assertEqual(run("").returncode, 1)

    def test_a_file_outside_the_tree_is_run_too(self):
        self.assertEqual(run(PASSES, extra=FAILS).returncode, 1)

    def test_a_test_file_that_discovery_passes_over_fails_unless_it_is_named(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "tree" / "loose").mkdir(parents=True)
            body = "import unittest\n\n\nclass T(unittest.TestCase):\n" + PASSES
            (d / "tree" / "test_fx.py").write_text(body)
            (d / "tree" / "loose" / "test_loose.py").write_text(body)  # no __init__.py: discovery does not go in
            (d / "skips.txt").write_text("")
            args = [sys.executable, "-B", str(RUNNER), "--start", str(d / "tree"), "--top", str(d / "tree"), "--skips", str(d / "skips.txt")]
            r = subprocess.run(args, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("test file not loaded: loose/test_loose.py", r.stdout)
            r = subprocess.run(args + ["--also", str(d / "tree" / "loose" / "test_loose.py")], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout)


if __name__ == "__main__":
    unittest.main()
