from dataclasses import replace
from hashlib import sha256
import json
import subprocess
import sys
import unittest
from threading import Barrier
from concurrent.futures import ThreadPoolExecutor
from capsule import ArtifactSpec,CapsuleError,Manifest,Scope,TransferBinding
from capsule.index import CapsuleIndex,LinkObservation,RetainedChunk
from capsule.__main__ import demo
from capsule.fixtures import sample_png,sample_pdf,sample_docx
from capsule.manifest import MAX_CHUNKS_PER_ARTIFACT,MAX_ARTIFACT_BYTES


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.scope=Scope("h","d","run","cap","epoch")
        self.data=b"abcdefghij"
        self.art=ArtifactSpec.from_bytes("a","text/plain",self.data,chunk_size=4)
        self.manifest=Manifest(self.scope,(self.art,))
        self.index=CapsuleIndex(max_age_ms=100)
        self.index.register(self.manifest)
        self.binding=TransferBinding(self.scope,1,"c1","p2p")

    def open(self):
        self.index.begin(self.binding,now_ms=0)
        self.index.observe(LinkObservation(self.binding,1,0,"connected",True),now_ms=0)
        self.index.confirm_manifest(self.binding,self.manifest.digest,now_ms=0)

    def row(self,now=None):
        return self.index.snapshot(now_ms=now)["capsules"][0]

    def chunk(self,n,now=0,binding=None):
        b=self.binding if binding is None else binding
        return self.index.record_chunk(b,"a",n,self.data[n*4:(n+1)*4],now_ms=now)

    def test_canonical_manifest_hash_scope_and_order(self):
        payload=self.manifest.payload(); serialized=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
        self.assertEqual(self.manifest.digest,sha256(serialized).hexdigest())
        self.assertNotEqual(Manifest(replace(self.scope,device_id="other"),(self.art,)).digest,self.manifest.digest)
        b=replace(self.art,artifact_id="b")
        self.assertNotEqual(Manifest(self.scope,(self.art,b)).digest,Manifest(self.scope,(b,self.art)).digest)
        self.assertEqual(self.art.chunk_count,3);self.assertEqual([self.art.chunk_length(i) for i in range(3)],[4,4,2])

    def test_manifest_rejects_unknown_metadata_and_bounds(self):
        for kw in ({"artifact_id":"/path"},{"media_type":"text/html"},{"size_bytes":True},{"chunk_size":0},{"sha256":"x"*64},{"chunk_sha256":list(self.art.chunk_sha256)},{"chunk_sha256":self.art.chunk_sha256[:-1]}):
            with self.subTest(kw=kw),self.assertRaises(CapsuleError): replace(self.art,**kw)
        with self.assertRaises(CapsuleError): Scope("h","d","run","cap","/private")
        with self.assertRaises(CapsuleError): Manifest(self.scope,(self.art,self.art))
        with self.assertRaises(CapsuleError): Manifest(self.scope,())
        with self.assertRaises(CapsuleError): ArtifactSpec.from_bytes("a","text/plain",b"x"*(MAX_CHUNKS_PER_ARTIFACT+1),chunk_size=1)

    def test_start_existing_manifest_idempotent_conflict_refused(self):
        old=self.index.snapshot()
        self.assertEqual(self.index.register(self.manifest),self.manifest.digest)
        self.assertEqual(self.index.snapshot(),old)
        with self.assertRaises(CapsuleError): self.index.register(Manifest(self.scope,(replace(self.art,artifact_id="b"),)))
        self.assertEqual(self.index.snapshot(),old)

    def test_transport_ack_alone_does_not_confirm_manifest(self):
        self.assertEqual(self.row()["state"],"selected")
        self.index.begin(self.binding,now_ms=0)
        self.index.observe(LinkObservation(self.binding,1,0,"connected",True),now_ms=0)
        self.assertEqual(self.row()["link_state"],"resync_required")
        with self.assertRaises(CapsuleError): self.chunk(0)
        with self.assertRaises(CapsuleError): self.index.confirm_manifest(self.binding,"0"*64,now_ms=0)
        self.index.confirm_manifest(self.binding,self.manifest.digest,now_ms=0)
        self.assertEqual(self.row()["link_state"],"connected")
        self.assertFalse(self.index.snapshot()["authorized"])

    def test_pre_generation_observation_cannot_confirm_or_progress(self):
        self.index.begin(self.binding,now_ms=10)
        before=self.index.snapshot()
        with self.assertRaises(CapsuleError):
            self.index.observe(LinkObservation(self.binding,1,9,"connected",True),now_ms=10)
        with self.assertRaises(CapsuleError): self.index.confirm_manifest(self.binding,self.manifest.digest,now_ms=10)
        with self.assertRaises(CapsuleError): self.chunk(0,now=10)
        self.assertEqual(self.index.snapshot(),before)
        # Replaying the same begin does not reset its original start timestamp.
        self.assertFalse(self.index.begin(self.binding,now_ms=11))
        self.index.observe(LinkObservation(self.binding,1,10,"connected",True),now_ms=11)
        self.index.confirm_manifest(self.binding,self.manifest.digest,now_ms=11)
        self.chunk(0,now=11)
        second=replace(self.binding,generation=2,connection_id="new",transport="relay")
        self.index.begin(second,now_ms=20)
        before=self.index.snapshot()
        retained=(RetainedChunk("a",0,b"abcd"),)
        with self.assertRaises(CapsuleError):
            self.index.observe(LinkObservation(second,1,19,"connected",True),now_ms=20)
        with self.assertRaises(CapsuleError):
            self.index.confirm_manifest(second,self.manifest.digest,retained,now_ms=20)
        with self.assertRaises(CapsuleError): self.chunk(1,now=20,binding=second)
        self.assertEqual(self.index.snapshot(),before)
        self.index.observe(LinkObservation(second,1,20,"connected",True),now_ms=20)
        self.index.confirm_manifest(second,self.manifest.digest,retained,now_ms=20)
        self.chunk(1,now=20,binding=second)
        self.assertEqual(self.row()["verified_bytes"],8)

    def test_link_unknown_cannot_resync(self):
        self.index.begin(self.binding,now_ms=0)
        self.index.observe(LinkObservation(self.binding,1,0,"resync_required",False),now_ms=0)
        with self.assertRaises(CapsuleError): self.index.confirm_manifest(self.binding,self.manifest.digest,now_ms=0)

    def test_exact_bytes_out_of_order_and_duplicate_receipts(self):
        self.open()
        self.assertTrue(self.chunk(2))
        self.assertTrue(self.chunk(0))
        self.assertFalse(self.chunk(0))
        a=self.row()["artifacts"][0]
        self.assertEqual((a["received_chunks"],a["verified_bytes"],a["integrity_state"]),(2,6,"partial"))
        with self.assertRaises(CapsuleError): self.index.record_chunk(self.binding,"a",0,b"zzzz",now_ms=0)
        with self.assertRaises(CapsuleError): self.index.verify_artifact(self.binding,"a",self.data,now_ms=0)
        self.chunk(1)
        self.assertEqual(self.row()["state"],"partial")
        self.assertEqual(self.row()["verified_bytes"],10)
        with self.assertRaises(CapsuleError): self.index.verify_artifact(self.binding,"a",b"abcdefghiz",now_ms=0)
        self.assertTrue(self.index.verify_artifact(self.binding,"a",self.data,now_ms=0))
        self.assertFalse(self.index.verify_artifact(self.binding,"a",self.data,now_ms=0))
        self.assertEqual(self.row()["state"],"verified")

    def test_retained_chunks_explicitly_rehashed_after_switch(self):
        self.open();self.chunk(0);self.chunk(2)
        self.index.observe(LinkObservation(self.binding,2,1,"disconnected",False),now_ms=1)
        self.assertEqual((self.row()["state"],self.row()["verified_bytes"]),("stale",6))
        new=TransferBinding(self.scope,2,"c2","relay")
        self.index.begin(new,now_ms=2)
        with self.assertRaises(CapsuleError): self.chunk(1,now=2,binding=self.binding)
        self.index.observe(LinkObservation(new,1,2,"connected",True),now_ms=2)
        for ret in ((),(RetainedChunk("a",0,b"abcd"),),(RetainedChunk("a",0,b"abcd"),RetainedChunk("a",0,b"abcd")),(RetainedChunk("a",0,b"abcd"),RetainedChunk("a",2,b"xx"))):
            with self.assertRaises(CapsuleError): self.index.confirm_manifest(new,self.manifest.digest,ret,now_ms=2)
        self.assertEqual(self.row()["link_state"],"resync_required")
        retained=(RetainedChunk("a",2,b"ij"),RetainedChunk("a",0,b"abcd"))
        self.index.confirm_manifest(new,self.manifest.digest,retained,now_ms=2)
        self.chunk(1,now=2,binding=new)
        self.assertEqual(self.row()["verified_bytes"],10)
        self.index.verify_artifact(new,"a",self.data,now_ms=2)
        self.assertEqual(self.row()["state"],"verified")

    def test_expired_connection_must_resync_even_same_generation(self):
        self.open();self.chunk(0)
        self.assertEqual(self.row(101)["link_state"],"stale")
        with self.assertRaises(CapsuleError): self.chunk(1,now=101)
        with self.assertRaises(CapsuleError): self.row(0)
        self.index.observe(LinkObservation(self.binding,2,102,"connected",True),now_ms=102)
        self.assertEqual(self.row()["link_state"],"resync_required")
        with self.assertRaises(CapsuleError): self.chunk(1,now=102)
        self.index.confirm_manifest(self.binding,self.manifest.digest,(RetainedChunk("a",0,b"abcd"),),now_ms=102)
        self.chunk(1,now=102)

    def test_old_generation_and_connection_reuse_refused(self):
        self.open();old=self.index.snapshot()
        self.assertFalse(self.index.begin(self.binding,now_ms=0))
        self.assertEqual(self.index.snapshot(),old)
        for b in (replace(self.binding,generation=3,connection_id="c3"),replace(self.binding,generation=2),replace(self.binding,scope=replace(self.scope,device_id="other"))):
            with self.assertRaises(CapsuleError): self.index.begin(b,now_ms=0)
        new=replace(self.binding,generation=2,connection_id="c2")
        self.index.begin(new,now_ms=1)
        with self.assertRaises(CapsuleError): self.index.observe(LinkObservation(self.binding,2,1,"connected",True),now_ms=1)
        self.assertEqual(self.row()["generation"],2)

    def test_host_epoch_replacement_requires_explicit_choice_and_never_inherits_chunks(self):
        self.open();self.chunk(0)
        new_scope=replace(self.scope,host_epoch="epoch-next")
        new_manifest=Manifest(new_scope,(self.art,))
        with self.assertRaises(CapsuleError): self.index.register(new_manifest)
        self.index.register(new_manifest,replace_current=True)
        rows={r["host_epoch"]:r for r in self.index.snapshot()["capsules"]}
        self.assertEqual((rows["epoch"]["state"],rows["epoch"]["verified_bytes"]),("stale",4))
        self.assertEqual((rows["epoch-next"]["state"],rows["epoch-next"]["verified_bytes"]),("selected",0))
        with self.assertRaises(CapsuleError): self.index.register(self.manifest,replace_current=True)
        with self.assertRaises(CapsuleError): self.chunk(1)
        b=TransferBinding(new_scope,1,"new","direct")
        self.index.begin(b,now_ms=1);self.index.observe(LinkObservation(b,1,1,"connected",True),now_ms=1)
        with self.assertRaises(CapsuleError): self.index.confirm_manifest(b,self.manifest.digest,now_ms=1)
        self.index.confirm_manifest(b,new_manifest.digest,now_ms=1)

    def test_same_labels_on_other_device_or_host_are_independent(self):
        self.open();self.chunk(0)
        for key in ("host_id","device_id"):
            other=replace(self.scope,**{key:"other"})
            m=Manifest(other,(self.art,)); self.index.register(m)
            b=TransferBinding(other,1,"c1","direct")
            self.index.begin(b,now_ms=0);self.index.observe(LinkObservation(b,1,0,"connected",True),now_ms=0)
            self.index.confirm_manifest(b,m.digest,now_ms=0)
            self.index.record_chunk(b,"a",1,b"efgh",now_ms=0)
        self.assertEqual(len(self.index.snapshot()["capsules"]),3)
        self.assertTrue(all(r["verified_bytes"]==4 for r in self.index.snapshot()["capsules"]))

    def test_stale_replay_and_invalid_health_flags(self):
        self.open()
        self.assertFalse(self.index.observe(LinkObservation(self.binding,1,0,"connected",True),now_ms=1))
        for ob,now in ((LinkObservation(self.binding,1,1,"connected",True),1),(LinkObservation(self.binding,2,0,"connected",True),1),(LinkObservation(self.binding,2,3,"connected",True),2)):
            with self.assertRaises(CapsuleError): self.index.observe(ob,now_ms=now)
        with self.assertRaises(CapsuleError): LinkObservation(self.binding,2,2,"connected",False)
        with self.assertRaises(CapsuleError): LinkObservation(self.binding,2,2,"unknown",True)
        self.index.observe(LinkObservation(self.binding,2,2,"unknown",False),now_ms=2)
        self.assertEqual(self.row()["link_state"],"unknown")
        with self.assertRaises(CapsuleError): self.chunk(0,now=2)

    def test_zero_byte_artifact_is_not_verified_until_explicit(self):
        scope=replace(self.scope,capsule_id="zero")
        a=ArtifactSpec.from_bytes("empty","text/plain",b"")
        m=Manifest(scope,(a,));self.index.register(m)
        b=TransferBinding(scope,1,"zero-c","direct")
        self.index.begin(b,now_ms=0); self.index.observe(LinkObservation(b,1,0,"connected",True),now_ms=0)
        self.index.confirm_manifest(b,m.digest,now_ms=0)
        z=next(r for r in self.index.snapshot()["capsules"] if r["capsule_id"]=="zero")
        self.assertEqual(z["state"],"selected")
        self.index.verify_artifact(b,"empty",b"",now_ms=0)
        z=next(r for r in self.index.snapshot()["capsules"] if r["capsule_id"]=="zero")
        self.assertEqual(z["state"],"verified")

    def test_concurrent_duplicate_chunk_has_one_receipt(self):
        self.open();sync=Barrier(8)
        def worker(_):
            sync.wait(timeout=5);return self.chunk(0)
        with ThreadPoolExecutor(max_workers=8) as pool: out=list(pool.map(worker,range(8)))
        self.assertEqual(sum(out),1);self.assertEqual(self.row()["verified_bytes"],4)

    def test_snapshot_no_raw_bytes_or_active_preview_and_demo(self):
        s=demo();self.assertFalse(s["shared"]);self.assertFalse(s["authorized"]);self.assertFalse(s["live_ready"])
        self.assertEqual([(r["state"],r["link_state"],r["verified_bytes"],r["size_bytes"]) for r in s["capsules"]],
            [("verified","connected",76+len(sample_png()),76+len(sample_png())),("stale","disconnected",32+len(b"Invented completed fixture note."),114+len(b"Invented completed fixture note.")+len(sample_pdf())+len(sample_docx())),("partial","connected",64,152)])
        interrupted=s["capsules"][1]
        self.assertEqual(interrupted["artifact_count"],4)
        self.assertTrue(all(a["received_chunks"]==0 and a["integrity_state"]=="selected" for a in interrupted["artifacts"] if a["media_type"] not in ("text/plain",)))
        raw=json.dumps(s)
        self.assertNotIn("Fixture report",raw)
        self.assertNotIn("chunk_sha256",raw)
        self.assertTrue(all(a["preview_kind"]=="unavailable" for r in s["capsules"] for a in r["artifacts"]))
        r=subprocess.run([sys.executable,"-B","-m","capsule","demo"],capture_output=True,text=True,timeout=5,check=True)
        self.assertEqual(json.loads(r.stdout),s)


if __name__=="__main__": unittest.main()
