"""Selected synthetic bytes only; no filesystem/network in integrity ledger."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from capsule.manifest import Scope, ArtifactSpec, Manifest, TransferBinding, CapsuleError
from capsule.chunks import (ChunkLedger, IntegrityError,
                            bind_manifest, make_context, fixture_artifact, make_packet,
                            MAX_ARTIFACT_BYTES, MAX_CHUNK_BYTES)


def data(n):
    return bytes((i * 73 + 31) % 256 for i in range(n))


def fixture(*, count=10, chunk_size=17, remainder=3, media="text/plain",
            artifact_id="fixture-artifact", scope=None):
    scope = scope if scope is not None else Scope("fixture-host","device-fixture","run-fixture","capsule-fixture","boot-one")
    payload = data(chunk_size * (count-1) + remainder)
    spec = fixture_artifact(artifact_id,media,payload,chunk_size=chunk_size)
    manifest = Manifest(scope,(spec,))
    context = make_context(manifest,connection_id="fixture-conn-one")
    return payload,spec,manifest,context


def packet(ctx,spec,payload,index):
    start=index*spec.chunk_size
    return make_packet(ctx,spec,index,payload[start:start+spec.chunk_size])


class ChunkTests(unittest.TestCase):
    def error(self, code, func):
        with self.assertRaises(IntegrityError) as got:
            func()
        self.assertEqual(got.exception.code,code)
        self.assertEqual(str(got.exception),code)

    def test_10_chunks_final_ordered_digest_and_private_bytes(self):
        payload,spec,manifest,ctx=fixture()
        self.assertEqual(len(spec.chunk_sha256),10)
        ledger=ChunkLedger(manifest,ctx)
        for i in range(9):
            r=ledger.receive(packet(ctx,spec,payload,i))
            self.assertEqual(r.status,"accepted")
            self.assertFalse(r.complete_byte_integrity)
        self.error("incomplete_fixture",lambda:ledger.complete_fixture_chunks(ctx,spec.artifact_id))
        r=ledger.receive(packet(ctx,spec,payload,9))
        self.assertTrue(r.complete_byte_integrity)
        self.assertFalse(r.whole_artifact_verified)
        assembled=b"".join(ledger.complete_fixture_chunks(ctx,spec.artifact_id))
        self.assertEqual(assembled,payload)
        self.assertEqual(sha256(assembled).hexdigest(),spec.sha256)
        s=ledger.public_snapshot()
        self.assertEqual(s["state"],"complete_digest_match")
        self.assertEqual(s["whole_bytes_matched"],len(payload))
        self.assertFalse(s["source_authenticated"])
        self.assertFalse(s["authorized"])
        self.assertFalse(s["whole_artifact_verified"])

    def test_100_chunks_out_of_order_and_missing_prefix(self):
        payload,spec,manifest,ctx=fixture(count=100,chunk_size=67,remainder=12)
        ledger=ChunkLedger(manifest,ctx)
        for i in range(99,0,-1):
            self.assertEqual(ledger.receive(packet(ctx,spec,payload,i)).status,"accepted")
        s=ledger.public_snapshot()["artifacts"][0]
        self.assertEqual(s["received_chunks"],99)
        self.assertEqual(s["missing_chunks"],(0,))
        self.assertEqual(s["contiguous_prefix_chunks"],0)
        self.assertEqual(s["state"],"partial")
        self.assertEqual(s["whole_bytes_matched"],0)
        self.assertTrue(ledger.receive(packet(ctx,spec,payload,0)).complete_byte_integrity)
        self.assertEqual(b"".join(ledger.complete_fixture_chunks(ctx,spec.artifact_id)),payload)

    def test_corrupt_chunk_rejected_then_exact_repair(self):
        payload,spec,manifest,ctx=fixture()
        ledger=ChunkLedger(manifest,ctx)
        p=packet(ctx,spec,payload,0)
        tampered=replace(p,payload=bytes([p.payload[0]^1])+p.payload[1:])
        bad=ledger.receive(tampered)
        self.assertEqual((bad.status,bad.reason,bad.received_chunks),("rejected","corrupt_chunk",0))
        self.assertFalse(bad.complete_byte_integrity)
        self.assertEqual(ledger.receive(p).received_chunks,1)
        self.assertEqual(ledger.receive(tampered).status,"rejected")
        self.assertEqual(ledger.public_snapshot()["buffered_bytes"],len(p.payload))

    def test_exact_duplicate_and_changed_metadata_not_dedup(self):
        payload,spec,manifest,ctx=fixture()
        ledger=ChunkLedger(manifest,ctx)
        p=packet(ctx,spec,payload,0)
        self.assertEqual(ledger.receive(p).status,"accepted")
        dup=ledger.receive(replace(p))
        self.assertEqual((dup.status,dup.reason,dup.duplicate),("duplicate","exact_chunk_replay",True))
        for wrong in (replace(p,offset=1),replace(p,size_bytes=True),
                      replace(p,sha256="f"*64),replace(p,payload=p.payload[:-1]),
                      replace(p,chunk_index=999),replace(p,chunk_index=True)):
            with self.subTest(wrong=wrong):
                r=ledger.receive(wrong)
                self.assertEqual(r.status,"rejected");self.assertFalse(r.duplicate)
        self.assertEqual(ledger.public_snapshot()["artifacts"][0]["received_chunks"],1)

    def test_manifest_fork_wrong_host_device_run_capsule_epoch_rejected(self):
        payload,spec,manifest,ctx=fixture()
        ledger=ChunkLedger(manifest,ctx)
        p=packet(ctx,spec,payload,0)
        for name in ("host_id","device_id","run_id","capsule_id","host_epoch"):
            scope=replace(ctx.scope,**{name:"different-fixture"})
            wrong=replace(ctx,binding=replace(ctx.binding,scope=scope))
            with self.subTest(name=name):
                r=ledger.receive(replace(p,context=wrong))
                self.assertEqual(r.reason,"stale_or_mismatched_transfer")
                self.assertEqual(r.received_chunks,0)
        for wrong in (replace(ctx,manifest_sha256="c"*64),
                      replace(ctx,binding=replace(ctx.binding,generation=2)),
                      replace(ctx,binding=replace(ctx.binding,connection_id="other-conn")),
                      replace(ctx,binding=replace(ctx.binding,transport="relay"))):
            self.assertEqual(ledger.receive(replace(p,context=wrong)).status,"rejected")
        fork=Manifest(manifest.scope,(replace(spec,sha256="e"*64),))
        self.error("manifest_context_mismatch",lambda:ChunkLedger(fork,ctx))
        self.assertEqual(ledger.public_snapshot()["state"],"partial")

    def test_interrupt_resume_current_exact_binding_with_transport_change(self):
        payload,spec,manifest,ctx=fixture(count=10)
        ledger=ChunkLedger(manifest,ctx)
        for i in (0,2,4,6):
            ledger.receive(packet(ctx,spec,payload,i))
        before=ledger.public_snapshot()["buffered_bytes"]
        self.assertEqual(ledger.interrupt(ctx).status,"interrupted")
        self.assertTrue(ledger.interrupt(ctx).duplicate)
        self.assertEqual(ledger.receive(packet(ctx,spec,payload,1)).reason,"transfer_interrupted")
        self.assertEqual(ledger.public_snapshot()["state"],"interrupted_partial")
        resumed=bind_manifest(manifest,TransferBinding(manifest.scope,2,"fixture-conn-two","relay"))
        wrong_scope=replace(manifest.scope,host_epoch="boot-two")
        wrong=replace(resumed,binding=replace(resumed.binding,scope=wrong_scope))
        self.assertEqual(ledger.resume(ctx,wrong).reason,"resume_identity_or_epoch_conflict")
        for bad in (replace(resumed,manifest_sha256="f"*64),
                    replace(resumed,binding=replace(resumed.binding,generation=3)),
                    replace(resumed,binding=replace(resumed.binding,connection_id=ctx.connection_id))):
            self.assertEqual(ledger.resume(ctx,bad).status,"rejected")
        self.assertEqual(ledger.public_snapshot()["buffered_bytes"],before)
        self.assertEqual(ledger.resume(ctx,resumed).status,"resumed")
        self.assertEqual(ledger.receive(packet(ctx,spec,payload,1)).reason,"stale_or_mismatched_transfer")
        self.assertEqual(ledger.receive(packet(resumed,spec,payload,0)).status,"duplicate")
        for i in range(10):
            ledger.receive(packet(resumed,spec,payload,i))
        self.assertEqual(ledger.public_snapshot()["state"],"complete_digest_match")
        self.assertEqual(ledger.public_snapshot()["transfer_generation"],2)
        self.error("stale_or_mismatched_transfer",lambda:ledger.complete_fixture_chunks(ctx,spec.artifact_id))
        self.assertEqual(b"".join(ledger.complete_fixture_chunks(resumed,spec.artifact_id)),payload)

    def test_new_host_epoch_new_ledger_cannot_inherit_bytes(self):
        payload,spec,manifest,ctx=fixture()
        old=ChunkLedger(manifest,ctx)
        old.receive(packet(ctx,spec,payload,0))
        new_manifest=Manifest(replace(manifest.scope,host_epoch="boot-new"),manifest.artifacts)
        new_context=make_context(new_manifest,connection_id="new-conn")
        new=ChunkLedger(new_manifest,new_context)
        self.assertEqual(new.receive(packet(ctx,spec,payload,0)).status,"rejected")
        self.assertEqual(new.public_snapshot()["buffered_bytes"],0)
        self.assertEqual(old.public_snapshot()["buffered_bytes"],len(packet(ctx,spec,payload,0).payload))

    def test_context_and_manifest_detached_from_caller_mutation(self):
        payload,spec,manifest,ctx=fixture()
        ledger=ChunkLedger(manifest,ctx)
        # Deliberate local abuse of frozen fixture inputs after registration.
        object.__setattr__(spec,"sha256","e"*64)
        object.__setattr__(ctx.binding,"connection_id","other-fixture")
        self.assertEqual(ledger.public_snapshot()["state"],"partial")
        self.assertEqual(ledger.receive(packet(ctx,spec,payload,0)).status,"rejected")
        original_payload,original_spec,original_manifest,original_ctx=fixture()
        self.assertEqual(ledger.receive(packet(original_ctx,original_spec,original_payload,0)).status,"accepted")

    def test_valid_chunks_with_inconsistent_whole_digest_never_complete(self):
        payload,spec,manifest,ctx=fixture()
        inconsistent=replace(spec,sha256="f"*64)
        manifest=Manifest(manifest.scope,(inconsistent,))
        ctx=make_context(manifest,connection_id="conflict-fixture")
        ledger=ChunkLedger(manifest,ctx)
        for i in range(len(inconsistent.chunk_sha256)):
            r=ledger.receive(packet(ctx,inconsistent,payload,i))
        self.assertEqual((r.status,r.reason),("hold","final_digest_conflict"))
        self.assertFalse(r.complete_byte_integrity)
        s=ledger.public_snapshot()
        self.assertEqual(s["state"],"final_digest_conflict")
        self.assertEqual(s["whole_bytes_matched"],0)
        self.error("incomplete_fixture",lambda:ledger.complete_fixture_chunks(ctx,spec.artifact_id))
        dup=ledger.receive(packet(ctx,inconsistent,payload,0))
        self.assertEqual(dup.status,"duplicate");self.assertFalse(dup.complete_byte_integrity)

    def test_zero_chunks_requires_explicit_empty_fixture(self):
        spec=fixture_artifact("empty-fixture","text/plain",b"",chunk_size=17)
        manifest=Manifest(Scope("h","d","r","c","e"),(spec,))
        ctx=make_context(manifest,connection_id="fixture-conn")
        ledger=ChunkLedger(manifest,ctx,max_buffered_bytes=0)
        self.assertEqual(ledger.public_snapshot()["state"],"partial")
        self.assertFalse(ledger.public_snapshot()["artifacts"][0]["empty_bytes_attested"])
        self.error("incomplete_fixture",lambda:ledger.complete_fixture_chunks(ctx,spec.artifact_id))
        self.assertEqual(ledger.attest_empty(ctx,spec.artifact_id,b"x").status,"rejected")
        self.assertTrue(ledger.attest_empty(ctx,spec.artifact_id,b"").complete_byte_integrity)
        self.assertTrue(ledger.attest_empty(ctx,spec.artifact_id,b"").duplicate)
        self.assertEqual(ledger.complete_fixture_chunks(ctx,spec.artifact_id),())

    def test_unsupported_preview_and_semantic_claims_remain_false(self):
        payload,spec,manifest,ctx=fixture(media="application/octet-stream")
        ledger=ChunkLedger(manifest,ctx)
        for i in range(spec.chunk_count):ledger.receive(packet(ctx,spec,payload,i))
        s=ledger.public_snapshot()
        self.assertTrue(s["complete_byte_integrity"])
        self.assertFalse(s["whole_artifact_verified"])
        self.assertFalse(s["source_authenticated"])
        self.assertEqual(s["artifacts"][0]["preview_status"],"unsupported")
        self.assertFalse(s["artifacts"][0]["whole_artifact_verified"])
        with self.assertRaises((IntegrityError,CapsuleError)):
            fixture_artifact("invalid","video/unsafe",b"x")

    def test_buffer_capacity_and_total_replay_bytes(self):
        payload,spec,manifest,ctx=fixture(count=10,chunk_size=64,remainder=13)
        ledger=ChunkLedger(manifest,ctx,max_buffered_bytes=64)
        first=packet(ctx,spec,payload,0)
        self.assertEqual(ledger.receive(first).status,"accepted")
        for _ in range(20):self.assertEqual(ledger.receive(first).status,"duplicate")
        r=ledger.receive(packet(ctx,spec,payload,1))
        self.assertEqual((r.status,r.reason),("hold","buffer_capacity"))
        s=ledger.public_snapshot()
        self.assertEqual(s["buffered_bytes"],64)
        self.assertEqual(s["state"],"partial")
        self.assertEqual(s["artifacts"][0]["received_chunks"],1)
        self.error("invalid_buffer_capacity",lambda:ChunkLedger(manifest,ctx,max_buffered_bytes=True))
        self.error("invalid_selected_fixture",
                   lambda:fixture_artifact("oversized","text/plain",b"x"*(MAX_ARTIFACT_BYTES+1)))

    def test_two_artifacts_snapshot_partial_counts_and_exact_artifact_id(self):
        payload,spec,manifest,_=fixture()
        other=fixture_artifact("other-artifact","image/png",b"abc",chunk_size=2)
        manifest=Manifest(manifest.scope,(spec,other))
        ctx=make_context(manifest,connection_id="multi-conn")
        ledger=ChunkLedger(manifest,ctx)
        p=packet(ctx,spec,payload,0)
        self.assertEqual(ledger.receive(replace(p,artifact_id="wrong-artifact")).reason,"unknown_artifact")
        self.assertEqual(ledger.receive(replace(p,artifact_id=other.artifact_id)).status,"rejected")
        for i in range(spec.chunk_count):ledger.receive(packet(ctx,spec,payload,i))
        s=ledger.public_snapshot()
        self.assertEqual(s["state"],"partial")
        self.assertEqual(s["whole_bytes_matched"],len(payload))
        self.assertEqual(s["artifacts"][1]["received_chunks"],0)
        self.assertFalse(s["complete_byte_integrity"])
        for i in range(other.chunk_count):ledger.receive(packet(ctx,other,b"abc",i))
        s=ledger.public_snapshot()
        self.assertTrue(s["complete_byte_integrity"])
        self.assertEqual(s["whole_bytes_matched"],len(payload)+3)
        self.assertEqual(s["artifacts"][1]["preview_status"],"not_assessed")

    def test_privacy_aliases_exact_scope_and_no_payload(self):
        fake="123456:fixtureSecret_1234"
        scope=Scope(fake,"fakeDeviceSecret","fakeRunSecret","fakeCapsuleSecret","fakeEpochSecret")
        payload=b"PRIVATE_FIXTURE_PAYLOAD_TEXT"
        spec=fixture_artifact("fakeArtifactSecret","text/plain",payload,chunk_size=4)
        m=Manifest(scope,(spec,));ctx=make_context(m,connection_id="fakeConnectionSecret")
        ledger=ChunkLedger(m,ctx)
        for i in range(spec.chunk_count):ledger.receive(packet(ctx,spec,payload,i))
        key=b"x"*32
        s=ledger.public_snapshot(alias_key=key)
        raw=json.dumps(s)
        for secret in (fake,"fakeDeviceSecret","fakeRunSecret","fakeCapsuleSecret","fakeEpochSecret",
                       "fakeArtifactSecret","fakeConnectionSecret",payload.decode(),key.hex(),
                       m.manifest_sha256,spec.sha256,*spec.chunk_sha256):
            self.assertNotIn(secret,raw)
        self.assertEqual(s,ledger.public_snapshot(alias_key=key))
        self.assertNotEqual(s,ledger.public_snapshot(alias_key=b"y"*32))
        self.assertNotEqual(ledger.public_snapshot(),ledger.public_snapshot())
        with self.assertRaises((CapsuleError,IntegrityError)) as got:
            fixture_artifact("/Users/example/private/data","text/plain",b"x")
        self.assertNotIn("/Users",str(got.exception))
        self.assertFalse(s["authorized"]);self.assertFalse(s["executed"])

    def test_public_identity_binds_manifest_descriptor_and_exact_transfer(self):
        payload,spec,manifest,ctx=fixture()
        ledger=ChunkLedger(manifest,ctx)
        key=b"k"*32
        view=ledger.public_snapshot(alias_key=key)
        self.assertNotIn("manifest_sha256",view)
        self.assertNotIn(manifest.manifest_sha256,json.dumps(view))
        self.assertRegex(view["manifest_alias"],r"^manifest:[0-9a-f]{32}$")
        artifact_alias=view["artifacts"][0]["artifact_alias"]
        # Separate ledgers with same canonical raw scope/ID but changed bytes,
        # MIME, chunk geometry or another declared manifest entry.
        changed_specs=(fixture_artifact(spec.artifact_id,spec.media_type,b"different",chunk_size=3),
                       replace(spec,media_type="image/png"),
                       fixture_artifact(spec.artifact_id,spec.media_type,payload,chunk_size=8))
        for changed in changed_specs:
            new_manifest=Manifest(manifest.scope,(changed,))
            new_context=make_context(new_manifest,connection_id=ctx.connection_id)
            changed_view=ChunkLedger(new_manifest,new_context).public_snapshot(alias_key=key)
            self.assertNotEqual(view["manifest_alias"],changed_view["manifest_alias"])
            self.assertNotEqual(artifact_alias,changed_view["artifacts"][0]["artifact_alias"])
        other=fixture_artifact("additional","text/plain",b"another",chunk_size=2)
        multi=Manifest(manifest.scope,(spec,other))
        added_view=ChunkLedger(multi,make_context(multi,connection_id=ctx.connection_id)).public_snapshot(alias_key=key)
        self.assertNotEqual(view["manifest_alias"],added_view["manifest_alias"])
        self.assertNotEqual(artifact_alias,added_view["artifacts"][0]["artifact_alias"])
        # An exact transfer binding is also part of the integrity-view alias.
        for alt in (make_context(manifest,connection_id="another-connection"),
                    make_context(manifest,connection_id=ctx.connection_id,transport="relay")):
            changed_view=ChunkLedger(manifest,alt).public_snapshot(alias_key=key)
            self.assertNotEqual(view["manifest_alias"],changed_view["manifest_alias"])
            self.assertNotEqual(artifact_alias,changed_view["artifacts"][0]["artifact_alias"])
        ledger.receive(packet(ctx,spec,payload,0))
        self.assertEqual(ledger.public_snapshot(alias_key=key)["artifacts"][0]["artifact_alias"],artifact_alias)
        self.assertEqual(ledger.interrupt(ctx).status,"interrupted")
        next_ctx=make_context(manifest,transfer_generation=2,connection_id="fixture-conn-two",transport="relay")
        self.assertEqual(ledger.resume(ctx,next_ctx).status,"resumed")
        resumed=ledger.public_snapshot(alias_key=key)
        self.assertNotEqual(view["manifest_alias"],resumed["manifest_alias"])
        self.assertNotEqual(artifact_alias,resumed["artifacts"][0]["artifact_alias"])
        self.assertEqual(resumed["buffered_bytes"],len(packet(ctx,spec,payload,0).payload))
        self.assertEqual(ledger.receive(packet(next_ctx,spec,payload,0)).status,"duplicate")
        self.assertNotIn(manifest.manifest_sha256,json.dumps(resumed))

    def test_public_alias_collision_fails_closed(self):
        payload,spec,manifest,ctx=fixture()
        second=fixture_artifact("different-artifact","text/plain",b"other",chunk_size=2)
        m=Manifest(manifest.scope,(spec,second))
        ledger=ChunkLedger(m,make_context(m,connection_id="fixture-conn"))
        with patch("capsule.chunks.hmac.new") as forged:
            forged.return_value.hexdigest.return_value="0"*64
            self.error("opaque_alias_collision",lambda:ledger.public_snapshot(alias_key=b"k"*32))

    def test_concurrent_exact_replay_once_and_chunk_capacity_bound(self):
        payload,spec,manifest,ctx=fixture()
        ledger=ChunkLedger(manifest,ctx)
        p=packet(ctx,spec,payload,0)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:ledger.receive(p),range(20)))
        self.assertEqual(sum(r.status=="accepted" for r in results),1)
        self.assertEqual(sum(r.status=="duplicate" for r in results),19)
        self.assertEqual(ledger.public_snapshot()["buffered_bytes"],len(p.payload))
        with self.assertRaises((CapsuleError,IntegrityError)):
            fixture_artifact("too-many","text/plain",b"x"*4097,chunk_size=1)
        self.error("invalid_chunk_bytes",lambda:make_packet(ctx,spec,0,b"x"*(MAX_CHUNK_BYTES+1)))

    def test_corrupt_or_stale_packet_cannot_replace_complete_fixture(self):
        payload,spec,manifest,ctx=fixture()
        ledger=ChunkLedger(manifest,ctx)
        for i in range(spec.chunk_count):
            ledger.receive(packet(ctx,spec,payload,i))
        original=ledger.public_snapshot(alias_key=b"a"*32)
        p=packet(ctx,spec,payload,0)
        corrupted=replace(p,payload=b"x"*len(p.payload))
        self.assertEqual(ledger.receive(corrupted).status,"rejected")
        stale=replace(ctx,binding=replace(ctx.binding,generation=2))
        self.assertEqual(ledger.receive(replace(p,context=stale)).status,"rejected")
        self.assertEqual(ledger.public_snapshot(alias_key=b"a"*32),original)
        self.assertEqual(b"".join(ledger.complete_fixture_chunks(ctx,spec.artifact_id)),payload)

    def test_4096_maximum_inventory_order_and_no_copy_on_replay(self):
        payload=bytes(range(256))*16
        spec=fixture_artifact("max-chunks","text/plain",payload,chunk_size=1)
        manifest=Manifest(Scope("h","d","r","c","e"),(spec,))
        ctx=make_context(manifest,connection_id="one")
        ledger=ChunkLedger(manifest,ctx,max_buffered_bytes=len(payload))
        for i in reversed(range(spec.chunk_count)):
            r=ledger.receive(packet(ctx,spec,payload,i))
            self.assertEqual(r.status,"accepted")
        self.assertTrue(r.complete_byte_integrity)
        self.assertEqual(ledger.public_snapshot()["buffered_bytes"],len(payload))
        self.assertEqual(ledger.receive(packet(ctx,spec,payload,0)).status,"duplicate")
        self.assertEqual(ledger.public_snapshot()["buffered_bytes"],len(payload))
        self.assertEqual(b"".join(ledger.complete_fixture_chunks(ctx,spec.artifact_id)),payload)

    def test_resume_history_capacity_no_automatic_generation_takeover(self):
        payload,spec,manifest,ctx=fixture()
        ledger=ChunkLedger(manifest,ctx)
        replacement=make_context(manifest,transfer_generation=2,connection_id="next-conn")
        self.assertEqual(ledger.resume(ctx,replacement).reason,"explicit_interruption_required")
        ledger.interrupt(ctx)
        with patch("capsule.chunks.MAX_TRANSFER_HISTORY",1):
            self.assertEqual(ledger.resume(ctx,replacement).reason,"transfer_history_capacity")
        self.assertEqual(ledger.public_snapshot()["state"],"interrupted_partial")
        self.assertEqual(ledger.resume(ctx,replacement).status,"resumed")

    def test_core_binding_exact_and_no_implicit_new_manifest(self):
        payload,spec,manifest,ctx=fixture()
        binding=TransferBinding(manifest.scope,1,"fixture-conn-one","direct")
        self.assertEqual(bind_manifest(manifest,binding),ctx)
        ledger=ChunkLedger(manifest,binding)
        self.assertEqual(ledger.receive(packet(ctx,spec,payload,0)).status,"accepted")
        foreign=TransferBinding(replace(manifest.scope,device_id="other-device"),1,"same-conn","direct")
        self.error("manifest_context_mismatch",lambda:bind_manifest(manifest,foreign))


if __name__ == "__main__":
    unittest.main()
