"""End-to-end coverage of the README's no-install command."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
FIXTURE = Path("examples/local-review")
SCRIPT = FIXTURE / "demo.py"


class FirstRunDemo(unittest.TestCase):
    def test_stdout_and_html_are_repeatable_from_outside_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            def run(*args):
                return subprocess.run(
                    [sys.executable, str(REPO / SCRIPT), *args], cwd=tmp,
                    capture_output=True, check=True,
                ).stdout

            expected = b"Slot 1: CHANGED (28 -> 28 bytes)\nSlot 2: UNCHANGED (23 -> 23 bytes)\n"
            self.assertEqual(run(), expected)
            self.assertEqual(run(), expected)
            self.assertEqual(run("--html"), (REPO / FIXTURE / "comparison/review.html").read_bytes())
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_missing_fixture_fails_instead_of_printing_a_canned_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp)
            shutil.copytree(REPO / "capsule", copy / "capsule")
            shutil.copytree(REPO / FIXTURE, copy / FIXTURE)
            (copy / FIXTURE / "revised/checklist.txt").unlink()
            actual = subprocess.run([sys.executable, str(SCRIPT)], cwd=copy, capture_output=True)
            self.assertNotEqual(actual.returncode, 0)
            self.assertEqual(actual.stdout, b"")
            self.assertIn(b"REJECTED", actual.stderr)
