"""The parts of the second reader against known values. That it agrees with the Rust programs over whole ledgers, their signatures
included, is tested in crates/gate/tests/independent_reader.rs."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/ledger_reader"))
import read_ledger as r  # noqa: E402
from mldsa65_verify import PublicKey  # noqa: E402

VECTORS = json.loads((ROOT / "crates/ledger/tests/vectors/event_v2.json").read_text())


class Parts(unittest.TestCase):
    def test_blake3_of_nothing_and_of_abc_is_that_of_the_specification(self):
        self.assertEqual(r.blake3(b"").hex(), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        self.assertEqual(r.blake3(b"abc").hex(), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")

    def test_the_copy_of_blake3_is_the_one_the_vectors_were_made_with(self):
        both = [(ROOT / d / "blake3_pure.py").read_bytes() for d in ("tools/ledger_reader", "docs/evidence")]
        self.assertEqual(both[0], both[1])

    def test_every_known_event_is_accepted_and_none_with_a_field_more_or_less(self):
        self.assertEqual(len(VECTORS), 8)
        for v in VECTORS:
            e = r.parse(v["text"])
            r.event_2(e)
            for k in list(e):
                with self.subTest(event=v["name"], without=k), self.assertRaises(r.Refused):
                    r.event_2({f: x for f, x in e.items() if f != k})
            with self.assertRaises(r.Refused):
                r.event_2({**e, "more": None})

    def test_a_wrong_key_or_signature_length_is_refused_without_an_error(self):
        with self.assertRaises(ValueError):
            PublicKey(bytes(1951))
        key = PublicKey(hashlib.shake_256(b"any").digest(1952))
        for n in (0, 3308, 3309, 3310):
            self.assertFalse(key.verifies(b"text", bytes(n)))

    def test_the_command_says_what_it_did_and_what_it_did_not(self):
        with tempfile.TemporaryDirectory() as d:
            key = hashlib.shake_256(b"any").digest(1952).hex()
            self.assertEqual(r.verdict(d, "work", key)[0], "REFUSED no ledger is there: no records.log")
            (Path(d) / "records.log").write_text("")
            said, more = r.verdict(d, "decisions", key)
            self.assertEqual(said, "OK records=0 checkpoints=0")
            for part in ("0 record(s) of version 1, 0 of version 2", "\nchecked: ", "\nnot checked: "):
                self.assertIn(part, more)
            (Path(d) / "records.log").write_text("zz\n")
            said, more = r.verdict(d, "decisions", key)
            self.assertEqual((said, more), ("REFUSED record 0: not lower-case hex", ""))
            self.assertEqual(r.verdict(d, "decisions", "ab")[0], "REFUSED not an ML-DSA-65 public key")


if __name__ == "__main__":
    unittest.main()
