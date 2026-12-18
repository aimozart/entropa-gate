"""The verify commands print their OK line and then a verdict line (`Unpinned (no key given)` or `Verified against log key
FINGERPRINT`). The node wrapper must return the OK line, never the verdict line after it, and refuse output that has none."""
import stat
import tempfile
import unittest
from pathlib import Path

from tools.controls.receipts import Node, ReceiptError


def stub(path: Path, stdout: str) -> Path:
    path.write_text("#!/bin/sh\nprintf '%s' '" + stdout + "'\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class VerifyLineTests(unittest.TestCase):
    def verify(self, stdout: str, ai: bool = False) -> str:
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            n = Node(t / "node", stub(t / "bin", stdout))
            return n.verify_ai() if ai else n.verify()

    def test_the_ok_line_is_returned_before_an_unpinned_verdict(self):
        out = "OK records=2 checkpoints=2\nUnpinned (no key given)\n"
        self.assertEqual(self.verify(out), "OK records=2 checkpoints=2")
        self.assertEqual(self.verify(out, ai=True), "OK records=2 checkpoints=2")

    def test_the_ok_line_is_returned_before_a_pinned_verdict(self):
        out = "OK records=5 checkpoints=5\nVerified against log key 0123456789abcdef\n"
        self.assertEqual(self.verify(out), "OK records=5 checkpoints=5")

    def test_the_ok_line_alone_is_still_read(self):
        self.assertEqual(self.verify("OK records=1 checkpoints=1\n"), "OK records=1 checkpoints=1")

    def test_output_without_an_ok_line_is_refused(self):
        with self.assertRaises(ReceiptError):
            self.verify("Unpinned (no key given)\n")


if __name__ == "__main__":
    unittest.main()
