"""Actual local loopback process/restart tests, only original generated fixtures."""
import copy
from dataclasses import replace
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from capsule import loopback as lb

ROOT=Path(__file__).resolve().parents[1]


def run_cli(*args):
    return subprocess.run([sys.executable,"-B","-m","capsule.loopback",*map(str,args)],cwd=ROOT,
                          capture_output=True,text=True,timeout=25,
                          env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})


class LoopbackTests(unittest.TestCase):
    def fixture(self):
        m=lb._fixture_manifest(lb._new_scope())
        return m,lb.fixture_payloads(),lb._new_pairing(),lb._connection(1)

    def interrupt(self,path,*,chunks=2):
        m,selected,pair,first=self.fixture()
        before,sent=lb._run_generation(m,selected,pair,first,path,tear_after=chunks)
        self.assertEqual(before["state"],"interrupted")
        self.assertEqual(before["retained_chunks"],chunks)
        self.assertEqual(before["retained_bytes"],sum(m.artifacts[0].chunk_length(i) for i in range(chunks)))
        self.assertIsNotNone(sent["torn_full_frame"])
        second=lb._connection(2,retained=chunks,pin=before["checkpoint_sha256"],previous=first.connection_id)
        return m,selected,pair,first,before,sent,second

    def test_actual_cli_export_import_restart_and_mobile_report(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/"source";out=root/"out"
            exported=run_cli("export","--output",source)
            self.assertEqual(exported.returncode,0,exported.stderr)
            self.assertEqual(json.loads(exported.stdout)["artifacts"],3)
            transferred=run_cli("import","--source",source,"--output",out,"--interrupt-after",4)
            self.assertEqual(transferred.returncode,0,transferred.stderr)
            report=json.loads(transferred.stdout)
            self.assertTrue(report["actual_loopback_tcp"])
            self.assertTrue(report["distinct_receiver_processes"] and report["checkpoint_rehashed_after_restart"] and report["torn_frame_rejected"])
            self.assertEqual(report["receiver_processes"],2)
            self.assertEqual(report["retained_chunks"],4)
            self.assertEqual(report["retained_verified_bytes"],4*8192)
            self.assertEqual(report["resumed_payload_bytes"],report["declared_bytes"]-report["retained_verified_bytes"])
            self.assertGreater(report["initial_payload_attempted_bytes"],report["retained_verified_bytes"])
            self.assertEqual(report["final_verified_bytes"],report["declared_bytes"])
            self.assertEqual(report["verified_chunks"],report["expected_chunks"])
            self.assertEqual(report,json.loads((out/"report.json").read_bytes()))
            for name,data in zip(lb._FILES,lb.fixture_payloads()):
                self.assertEqual((out/"received"/name).read_bytes(),data)
            for flag in ("remote_transfer","device_authenticated","source_authenticated","authorized","shared","live_ready"):
                self.assertFalse(report[flag])
            self.assertEqual(report["artifacts"][1]["dimensions"],[8,8])
            self.assertTrue(all(x["integrity"]=="verified" and not x["actual_rendered"] for x in report["artifacts"]))
            view=(out/"preview.html").read_text()
            self.assertIn("Interrupted. Resumed. Verified.",view);self.assertIn("connect-src 'none'",view)
            self.assertIn("@media(max-width:460px)",view);self.assertNotIn("https://",view)
            manifest=json.loads((source/"manifest.json").read_bytes())
            for raw in [*manifest["scope"].values(),*[x["sha256"] for x in manifest["artifacts"]]]:
                self.assertNotIn(raw,view);self.assertNotIn(raw,json.dumps(report))
            self.assertNotIn("checkpoint.json",{x.name for x in out.iterdir()})
            self.assertEqual(run_cli("import","--source",source,"--output",out).returncode,2)

    def test_actual_wrong_pairing_refused_no_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);m,selected,pair,c=self.fixture()
            result,send=lb._run_generation(m,selected,pair,c,path,wrong_pair=True)
            self.assertEqual((result["state"],result["reason"]),("rejected","pairing_rejected"))
            self.assertEqual(result["retained_chunks"],0);self.assertFalse((path/"checkpoint.json").exists())

    def test_actual_modified_length_rejected_before_chunk(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);m,selected,pair,c=self.fixture()
            result,send=lb._run_generation(m,selected,pair,c,path,modify_length=True)
            self.assertEqual((result["state"],result["reason"]),("rejected","frame_header_mismatch"))
            self.assertEqual(result["retained_chunks"],0);self.assertFalse((path/"checkpoint.json").exists())

    def test_actual_old_generation_same_expected_ordinal_not_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);m,selected,pair,first,before,sent,second=self.interrupt(path)
            old=sent["torn_full_frame"]
            # Full original gen1 frame of the exact *next* missing ordinal,
            # valid content/length and earlier session HMAC, not a wrong index.
            self.assertEqual(lb._HEADER.unpack(old[:lb._HEADER.size])[2],second.retained)
            result,_=lb._run_generation(m,selected,pair,second,path,old_frame=old)
            self.assertEqual((result["state"],result["reason"]),("rejected","frame_header_mismatch"))
            self.assertEqual(result["retained_chunks"],before["retained_chunks"])
            self.assertEqual(lb._digest((path/"checkpoint.json").read_bytes()),before["checkpoint_sha256"])

    def test_actual_corrupt_checkpoint_never_restored(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);m,selected,pair,first,before,sent,second=self.interrupt(path)
            raw=(path/"checkpoint.json").read_bytes()
            (path/"checkpoint.json").write_bytes(raw[:-1]+b"!")
            result,_=lb._run_generation(m,selected,pair,second,path)
            self.assertEqual((result["state"],result["reason"]),("rejected","checkpoint_pin_mismatch"))
            self.assertEqual(result["restored_chunks"],0)

    def test_valid_older_checkpoint_replay_rejected_by_independent_pin(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);m,selected,pair,first,before,sent,second=self.interrupt(path)
            # An old prefix with a valid authentic-in-fixture HMAC for the same
            # pair/generation, not merely garbage. Parent independently pinned
            # the newer 2-chunk checkpoint, so even this authentic replay holds.
            old_pin=lb._atomic_checkpoint(path,m,pair,first,[selected[0][:lb._CHUNK]])
            self.assertNotEqual(old_pin,before["checkpoint_sha256"])
            result,_=lb._run_generation(m,selected,pair,second,path)
            self.assertEqual(result["reason"],"checkpoint_pin_mismatch")

    def test_resume_cannot_redeclare_pairing_deadline(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);m,selected,pair,first,before,sent,second=self.interrupt(path)
            # Same pair ID/key but a modified expiry declaration cannot
            # restore an exact original checkpoint even while still fresh.
            modified=replace(pair,expires_ns=pair.expires_ns-1)
            result,_=lb._run_generation(m,selected,modified,second,path)
            self.assertEqual(result["state"],"rejected")
            self.assertEqual(result["reason"],"checkpoint_binding_mismatch")

    def test_pair_expiry_and_wrong_connection_scope(self):
        m,selected,pair,c=self.fixture()
        with self.assertRaisesRegex(lb.TransferError,"pairing_expired"):
            lb._context(m,replace(pair,expires_ns=0),c)
        with self.assertRaisesRegex(lb.TransferError,"connection_invalid"):
            lb._context(m,pair,replace(c,generation=2))
        with self.assertRaisesRegex(lb.TransferError,"connection_invalid"):
            lb._context(m,pair,replace(c,retained=1))

    def test_import_source_is_closed_original_fixture_and_no_follow(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/"source"
            lb.export_fixture(source)
            (source/"fixture-progress.txt").write_bytes(b"not original")
            with patch("capsule.loopback._run_generation") as forbidden:
                with self.assertRaisesRegex(lb.TransferError,"fixture_payload_changed"):
                    lb.import_fixture(source,root/"out")
                forbidden.assert_not_called()
            # A linked selected file must not be followed even when named like
            # an expected fixture. Both targets are our small generated fixtures.
            (source/"fixture-progress.txt").unlink()
            other=root/"inert";other.write_bytes(lb.fixture_payloads()[0])
            (source/"fixture-progress.txt").symlink_to(other)
            with patch("capsule.loopback._run_generation") as forbidden:
                with self.assertRaises(lb.TransferError):lb.import_fixture(source,root/"out")
                forbidden.assert_not_called()

    def test_self_consistent_alternate_manifest_not_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/"source";lb.export_fixture(source)
            payload=json.loads((source/"manifest.json").read_bytes())
            payload["artifacts"][0]["size_bytes"]=1
            (source/"manifest.json").write_bytes(lb.canonical_json(payload))
            with patch("capsule.loopback._run_generation") as forbidden:
                with self.assertRaisesRegex(lb.TransferError,"not_original_fixture_manifest"):
                    lb.import_fixture(source,root/"out")
                forbidden.assert_not_called()


if __name__=="__main__":unittest.main()
