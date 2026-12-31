"""Real POSIX file tests; all inputs are disposable, invented artifacts."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from capsule import local_review as lr


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX file selection")
class LocalReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        # macOS temp commonly traverses /var -> /private/var; the product
        # deliberately rejects symlink components, so use the physical path.
        self.base = Path(self.temp.name).resolve()
        self.source = self.base / "source"
        self.source.mkdir()
        (self.source / "private-name.txt").write_bytes(b"private literal <script>secret</script>\n")
        (self.source / "second.bin").write_bytes(b"a" * 10_000)
        (self.source / "unused.txt").write_text("not selected")
        self.paths = ["private-name.txt", "second.bin"]

    def tearDown(self):
        self.temp.cleanup()

    def snapshot(self):
        path = self.base / "baseline"
        result = lr.run("snapshot", str(self.source), self.paths, str(path))
        return result, path

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "capsule.local_review", *args],
                              capture_output=True, text=True, timeout=8)

    def test_selected_receipt_and_private_report(self):
        result, out = self.snapshot()
        self.assertEqual(result["result"], "RECORDED")
        self.assertEqual(result["selection_count"], 2)
        receipt = (out / "receipt.json").read_bytes()
        self.assertEqual(result["current_receipt_sha256"], hashlib.sha256(receipt).hexdigest())
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
        for file in out.iterdir():
            data = file.read_bytes()
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            for private in (b"private-name", b"second.bin", b"<script>secret", b"unused.txt", str(self.source).encode()):
                self.assertNotIn(private, data)
        self.assertEqual(json.loads(receipt)["items"][0]["sha256"], hashlib.sha256((self.source / self.paths[0]).read_bytes()).hexdigest())

    def test_unchanged_files(self):
        result, out = self.snapshot()
        report = lr.run("recheck", str(self.source), self.paths, str(self.base / "check"),
                        str(out / "receipt.json"), result["current_receipt_sha256"])
        self.assertEqual(report["result"], "UNCHANGED")
        self.assertEqual(report["changed_slots"], 0)

    def test_same_size_revision_detected(self):
        result, out = self.snapshot()
        (self.source / "second.bin").write_bytes(b"b" * 10_000)
        report = lr.run("recheck", str(self.source), self.paths, str(self.base / "check"),
                        str(out / "receipt.json"), result["current_receipt_sha256"])
        self.assertEqual(report["result"], "CHANGED")
        self.assertEqual([x["status"] for x in report["rows"]], ["UNCHANGED", "CHANGED"])

    def test_reorder_not_silently_matched(self):
        result, out = self.snapshot()
        report = lr.run("recheck", str(self.source), self.paths[::-1], str(self.base / "check"),
                        str(out / "receipt.json"), result["current_receipt_sha256"])
        self.assertEqual(report["changed_slots"], 2)

    def test_receipt_wrong_pin_rejected_before_output(self):
        _, out = self.snapshot()
        with self.assertRaisesRegex(lr.ReviewError, "receipt_pin_mismatch"):
            lr.run("recheck", str(self.source), self.paths, str(self.base / "check"),
                   str(out / "receipt.json"), "0" * 64)
        self.assertFalse((self.base / "check").exists())

    def test_count_mismatch_rejected(self):
        result, out = self.snapshot()
        with self.assertRaisesRegex(lr.ReviewError, "selection_count_mismatch"):
            lr.run("recheck", str(self.source), self.paths[:1], str(self.base / "check"),
                   str(out / "receipt.json"), result["current_receipt_sha256"])

    def test_invalid_selection_paths(self):
        for bad in ("../a", "foo/../a", "/etc/passwd", "./x", "nested//f", "x\\y", "bad\x00"):
            with self.subTest(path=bad), self.assertRaisesRegex(lr.ReviewError, "invalid_relative_path"):
                lr.collect(str(self.source), [bad])

    def test_duplicate_selected_paths(self):
        with self.assertRaisesRegex(lr.ReviewError, "duplicate_selected_path"):
            lr.collect(str(self.source), [self.paths[0], self.paths[0]])

    def test_symlink_leaf(self):
        (self.source / "linked").symlink_to(self.source / self.paths[0])
        with self.assertRaises(lr.ReviewError):
            lr.collect(str(self.source), ["linked"])

    def test_symlink_directory_component(self):
        other = self.base / "other"
        other.mkdir()
        (other / "secret").write_text("not selected")
        (self.source / "dirlink").symlink_to(other, target_is_directory=True)
        with self.assertRaises(lr.ReviewError):
            lr.collect(str(self.source), ["dirlink/secret"])

    def test_symlink_root(self):
        link = self.base / "rootlink"
        link.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(lr.ReviewError):
            lr.collect(str(link), self.paths)

    def test_hardlink_rejected(self):
        os.link(self.source / self.paths[0], self.source / "hardlink")
        with self.assertRaisesRegex(lr.ReviewError, "not_single_link_regular_file"):
            lr.collect(str(self.source), [self.paths[0]])

    def test_fifo_nonblocking_rejected(self):
        os.mkfifo(self.source / "pipe")
        r = self.cli("snapshot", "--root", str(self.source), "--file", "pipe",
                     "--output", str(self.base / "no"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("not_single_link_regular_file", r.stderr)
        self.assertFalse((self.base / "no").exists())

    def test_directory_rejected(self):
        (self.source / "directory").mkdir()
        with self.assertRaisesRegex(lr.ReviewError, "not_single_link_regular_file"):
            lr.collect(str(self.source), ["directory"])

    def test_oversize_regular_file_rejected(self):
        with (self.source / "large").open("wb") as s:
            s.truncate(lr.MAX_ARTIFACT_BYTES + 1)
        with self.assertRaisesRegex(lr.ReviewError, "capacity_exceeded"):
            lr.collect(str(self.source), ["large"])

    def test_total_budget_enforced(self):
        with patch.object(lr, "MAX_TOTAL_BYTES", 100):
            with self.assertRaisesRegex(lr.ReviewError, "capacity_exceeded"):
                lr.collect(str(self.source), self.paths)

    def test_empty_file_and_selection_count(self):
        (self.source / "empty").touch()
        r = lr.collect(str(self.source), ["empty"])
        self.assertEqual(r["items"][0]["sha256"], hashlib.sha256(b"").hexdigest())
        with self.assertRaisesRegex(lr.ReviewError, "selection_count_out_of_range"):
            lr.collect(str(self.source), [])

    def test_source_mutation_during_read_rejected(self):
        original_read = os.read
        changed = False
        def read(fd, n):
            nonlocal changed
            data = original_read(fd, n)
            if not changed:
                changed = True
                (self.source / self.paths[0]).write_bytes(b"changed")
            return data
        with patch.object(lr.os, "read", side_effect=read):
            with self.assertRaisesRegex(lr.ReviewError, "source_changed"):
                lr.collect(str(self.source), self.paths[:1])

    def test_output_is_exclusive(self):
        out = self.base / "already"
        out.mkdir()
        (out / "receipt.json").write_text("keep")
        with self.assertRaisesRegex(lr.ReviewError, "output_already_exists"):
            lr.run("snapshot", str(self.source), self.paths, str(out))
        self.assertEqual((out / "receipt.json").read_text(), "keep")

    def test_output_symlink_parent_rejected(self):
        other = self.base / "other"
        other.mkdir()
        link = self.base / "outlink"
        link.symlink_to(other, target_is_directory=True)
        with self.assertRaisesRegex(lr.ReviewError, "output_unavailable_or_incomplete"):
            lr.run("snapshot", str(self.source), self.paths, str(link / "new"))
        self.assertFalse((other / "new").exists())

    def test_receipt_schema_and_canonical_validation(self):
        good = lr.collect(str(self.source), self.paths)
        for mutation in (
            lambda v: v.update(schema="unknown"),
            lambda v: v["items"][0].update(slot=True),
            lambda v: v["items"][0].update(size_bytes=True),
            lambda v: v["items"][0].update(sha256="X"*64),
            lambda v: v.update(path="/private"),
        ):
            with self.subTest(mutation=mutation):
                obj = json.loads(lr._canonical(good))
                mutation(obj)
                data = lr._canonical(obj)
                with self.assertRaises(lr.ReviewError):
                    lr._validate_receipt(data, hashlib.sha256(data).hexdigest())
        for data in (b'{"schema":"x","schema":"y","items":[]}', json.dumps(good).encode()):
            with self.assertRaises(lr.ReviewError):
                lr._validate_receipt(data, hashlib.sha256(data).hexdigest())

    def test_cli_exit_codes_and_redacted_errors(self):
        args = ["--root", str(self.source), "--file", self.paths[0]]
        baseline = self.base / "receipt"
        snap = self.cli("snapshot", *args, "--output", str(baseline))
        self.assertEqual(snap.returncode, 0, snap.stderr)
        pin = json.loads(snap.stdout)["current_receipt_sha256"]
        self.assertEqual(self.cli("recheck", *args, "--receipt", str(baseline / "receipt.json"),
                                  "--expected-sha256", pin, "--output", str(self.base / "same")).returncode, 0)
        (self.source / self.paths[0]).write_bytes(b"updated")
        changed = self.cli("recheck", *args, "--receipt", str(baseline / "receipt.json"),
                           "--expected-sha256", pin, "--output", str(self.base / "change"))
        self.assertEqual(changed.returncode, 1)
        self.assertEqual(json.loads(changed.stdout)["changed_slots"], 1)
        fail = self.cli("snapshot", "--root", str(self.source), "--file", "private-no-such-name",
                        "--output", str(self.base / "not-created"))
        self.assertEqual(fail.returncode, 2)
        self.assertNotIn("private-no-such-name", fail.stderr)
        self.assertFalse((self.base / "not-created").exists())

    def test_receipt_symlink_rejected_even_with_correct_pin(self):
        result, out = self.snapshot()
        linked = self.base / "linked-receipt.json"
        linked.symlink_to(out / "receipt.json")
        with self.assertRaises(lr.ReviewError):
            lr.load_receipt(str(linked), result["current_receipt_sha256"])

    def test_static_html_has_no_active_elements_or_external_resources(self):
        from html.parser import HTMLParser
        result, out = self.snapshot()
        class Inspector(HTMLParser):
            def __init__(self):
                super().__init__()
                self.tags = []
                self.attrs = []
            def handle_starttag(self, tag, attrs):
                self.tags.append(tag)
                self.attrs.extend(attrs)
        parser = Inspector()
        parser.feed((out / "review.html").read_text())
        self.assertNotIn("script", parser.tags)
        self.assertNotIn("iframe", parser.tags)
        self.assertNotIn("img", parser.tags)
        self.assertNotIn("a", parser.tags)
        self.assertFalse(any(k.startswith("on") or k in ("src", "href") for k, v in parser.attrs))
        self.assertTrue(any("default-src 'none'" in (v or "") for k, v in parser.attrs if k == "content"))
        self.assertEqual(parser.tags.count("tr"), 3)

    def test_pinned_receipt_with_huge_integer_is_redacted_exit2(self):
        malicious = (
            b'{"items":[{"sha256":"' + b"0"*64 +
            b'","size_bytes":' + b"9"*5000 +
            b',"slot":1}],"schema":"review-capsule.local-receipt.v1"}\n'
        )
        self.assertLess(len(malicious), lr.MAX_RECEIPT_BYTES)
        receipt = self.base / "oversized-number.json"
        receipt.write_bytes(malicious)
        output = self.base / "no-output"
        result = self.cli("recheck", "--root", str(self.source), "--file", self.paths[0],
                          "--receipt", str(receipt), "--expected-sha256",
                          hashlib.sha256(malicious).hexdigest(), "--output", str(output))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(result.stderr), {"result": "REJECTED", "reason": "invalid_receipt_integer"})
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn(str(receipt), result.stderr)
        self.assertFalse(output.exists())
