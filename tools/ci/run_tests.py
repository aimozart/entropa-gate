"""Run the Python tests of this repository and hold their skips to a list: python3 tools/ci/run_tests.py

It fails on a failing test, on a skip that is not in the list (or is there with another reason), on a listed test that ran or is
gone, on a test file under the start directory that gave no test (discovery passes over a directory that is not a package), and
on a run with no tests. So no test stops running without the list saying which and why."""
import argparse
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read_list(path: Path) -> dict:
    """One skip per line: the test's id, a tab, the reason it prints. Lines starting with # are comments."""
    listed = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        test, tab, reason = line.partition("\t")
        if not tab or not reason.strip() or test in listed:
            raise SystemExit(f"FAIL {path.name}: a line without a reason, or a test listed twice: {test}")
        listed[test] = reason
    return listed


def load_file(path: Path) -> unittest.TestSuite:
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[path.stem] = module
    spec.loader.exec_module(module)
    return unittest.defaultTestLoader.loadTestsFromModule(module)


def tests_of(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from tests_of(item)
        else:
            yield item


def not_loaded(start: Path, suite: unittest.TestSuite) -> list:
    """The test_*.py files under `start` that no test of `suite` comes from."""
    loaded = {Path(sys.modules[type(t).__module__].__file__).resolve() for t in tests_of(suite) if type(t).__module__ in sys.modules}
    return [p.relative_to(start).as_posix() for p in sorted(start.rglob("test_*.py")) if p.resolve() not in loaded]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--start", type=Path, default=ROOT / "tools")
    ap.add_argument("--top", type=Path, default=ROOT)
    ap.add_argument("--skips", type=Path, default=ROOT / "scripts" / "ci" / "tools-skips.txt")
    ap.add_argument("--also", type=Path, action="append", default=[], help="a test file outside the start directory")
    a = ap.parse_args()
    listed = read_list(a.skips)
    suite = unittest.TestLoader().discover(str(a.start), top_level_dir=str(a.top))
    suite.addTests(load_file(p) for p in a.also)
    # before the run: a suite lets go of its tests as it runs them
    missed = not_loaded(a.start, suite)
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=1).run(suite)
    skipped = {test.id(): reason for test, reason in result.skipped}
    bad = [f"test file not loaded: {name}" for name in missed]
    for test, reason in sorted(skipped.items()):
        print(f"SKIPPED {test}: {reason}")
        if test not in listed:
            bad.append(f"skipped but not listed: {test}")
        elif listed[test] != reason:
            bad.append(f"skipped for another reason than the listed one: {test}")
    bad += [f"listed but not skipped: {test}" for test in sorted(listed) if test not in skipped]
    if result.testsRun == 0:
        bad.append("no test ran")
    if not result.wasSuccessful():
        bad.append("a test failed")
    for line in bad:
        print(f"FAIL {line}")
    print(f"tests run {result.testsRun}, skipped {len(skipped)}, problems {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
