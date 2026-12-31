"""Actual local socketpair with selected in-process invented artifact data."""
from dataclasses import replace
import socket
import unittest
from unittest.mock import patch
from capsule import ArtifactSpec,CapsuleError,Manifest,Scope,TransferBinding
from capsule.index import CapsuleIndex
from capsule.link import LinkScope,Transport,create_link
from capsule.ipc_demo import demo,encode_frame,local_exchange,map_connected,_ack_fixture,_HEADER,_read_frame
from capsule.fixtures import sample_png


class LocalIpcTests(unittest.TestCase):
    def setUp(self):
        self.scope=Scope("h","d","r","c","e")
        self.data=b"0123456789"
        self.spec=ArtifactSpec.from_bytes("a","text/plain",self.data,chunk_size=4)
        self.manifest=Manifest(self.scope,(self.spec,))
        self.binding=TransferBinding(self.scope,1,"c1","direct")
        self.frame=encode_frame(self.manifest,self.binding,self.spec,0,self.data[:4])

    def exchange(self,frame=None,**kwargs):
        return local_exchange(self.frame if frame is None else frame,self.manifest,self.binding,self.spec,0,**kwargs)

    def test_actual_socketpair_demo_with_torn_frame_and_generation_change(self):
        with patch("capsule.ipc_demo.socket.socketpair",wraps=socket.socketpair) as spy, patch(
                "capsule.ipc_demo.socket.create_connection",side_effect=AssertionError("external connection not allowed")):
            r=demo()
            self.assertEqual(spy.call_count,6+(len(sample_png())+31)//32)
            self.assertTrue(all(call.args==(socket.AF_UNIX,socket.SOCK_STREAM) for call in spy.call_args_list))
        self.assertEqual((r["retained_bytes"],r["final_verified_bytes"],r["received_chunks"]),(16,64+len(sample_png()),4+(len(sample_png())+31)//32))
        self.assertEqual(r["image_dimensions"],[8,8]);self.assertEqual(r["image_preview_status"],"image_metadata_only")
        self.assertFalse(r["actual_rendered"]);self.assertTrue(r["public_projection_redacted"])
        self.assertEqual(r["artifact_count"],2)
        self.assertTrue(r["interrupted_frame_rejected"] and r["old_generation_rejected"] and r["local_socketpair"])
        self.assertFalse(r["remote_transfer"] or r["authorized"] or r["live_ready"] or r["shared"])
        self.assertTrue(r["link_ack_simulated"]); self.assertEqual(r["stale_state_during_interruption"],"stale")

    def test_corrupt_truncated_and_trailing_data_rejected(self):
        self.assertEqual(self.exchange(),b"0123")
        for frame,reason in ((self.frame[:-1]+b"x","fixture_frame_digest_mismatch"),
                             (self.frame+b"x","fixture_frame_trailing_bytes")):
            with self.subTest(reason=reason), self.assertRaisesRegex(CapsuleError,reason):self.exchange(frame)
        for n in (0,1,_HEADER.size-1,_HEADER.size,_HEADER.size+2):
            with self.subTest(n=n),self.assertRaisesRegex(CapsuleError,"fixture_frame_interrupted"):self.exchange(truncate=n)

    def test_wrong_scope_generation_and_chunk_identity_rejected(self):
        for binding in (replace(self.binding,generation=2,connection_id="c2"),replace(self.binding,transport="p2p")):
            with self.assertRaisesRegex(CapsuleError,"fixture_frame_header_mismatch"):
                local_exchange(self.frame,self.manifest,binding,self.spec,0)
        with self.assertRaisesRegex(CapsuleError,"fixture_frame_header_mismatch"):
            local_exchange(self.frame,self.manifest,self.binding,self.spec,1)
        with self.assertRaisesRegex(CapsuleError,"fixture_frame_scope_mismatch"):
            encode_frame(self.manifest,replace(self.binding,scope=replace(self.scope,device_id="other")),self.spec,0,b"0123")

    def test_invalid_frame_context_rejected_before_callback_or_socket(self):
        class MethodProbe:
            @property
            def artifact_id(self): raise AssertionError("foreign property executed")
            def chunk_length(self,index): raise AssertionError("foreign method executed")
            def recv(self,size): raise AssertionError("foreign recv executed")
        probe=MethodProbe()
        invalid=((self.manifest,self.binding,probe,0),
                 (probe,self.binding,self.spec,0),(self.manifest,probe,self.spec,0),
                 (self.manifest,self.binding,self.spec,probe),
                 (self.manifest,self.binding,self.spec,True),
                 (self.manifest,self.binding,self.spec,-1),
                 (self.manifest,self.binding,self.spec,2**64))
        with patch("capsule.ipc_demo.socket.socketpair",side_effect=AssertionError("socket opened")) as spy:
            for args in invalid:
                with self.subTest(args=args),self.assertRaises(CapsuleError): local_exchange(self.frame,*args)
                with self.assertRaises(CapsuleError): _read_frame(probe,*args)
                with self.assertRaises(CapsuleError): encode_frame(*args,b"0123")
            spy.assert_not_called()
        big=ArtifactSpec.from_bytes("big","text/plain",b"x"*32769,chunk_size=32769)
        big_manifest=Manifest(self.scope,(big,))
        with patch("capsule.ipc_demo.socket.socketpair",side_effect=AssertionError("socket opened")) as spy:
            with self.assertRaisesRegex(CapsuleError,"fixture_frame_size_limit"):
                local_exchange(self.frame,big_manifest,self.binding,big,0)
            spy.assert_not_called()

    def test_invalid_link_context_rejected_without_mutation(self):
        idx=CapsuleIndex();idx.register(self.manifest);idx.begin(self.binding,now_ms=0)
        state=_ack_fixture(create_link(LinkScope(*self.scope.key),generation=1,connection_id="c1",transport=Transport.DIRECT,now_ms=0),0)
        before=idx.snapshot()
        class MethodProbe:
            def observe(self,*args,**kw):raise AssertionError("foreign index callback")
        probe=MethodProbe()
        for args in ((idx,state,None,1,1),(idx,probe,self.binding,1,1),
                     (probe,state,self.binding,1,1),(idx,state,self.binding,True,1),
                     (idx,state,self.binding,1,False),(idx,state,self.binding,0,1),
                     (idx,state,self.binding,1,-1)):
            with self.subTest(args=args),self.assertRaises(CapsuleError): map_connected(*args)
            self.assertEqual(idx.snapshot(),before)
        map_connected(idx,state,self.binding,1,1)
        idx.confirm_manifest(self.binding,self.manifest.digest,now_ms=1)

    def test_unavailable_ipc_is_not_silently_replaced(self):
        with patch("capsule.ipc_demo.socket.socketpair",side_effect=OSError("disabled")),patch("capsule.ipc_demo.socket.create_connection",side_effect=AssertionError("no fallback")):
            with self.assertRaisesRegex(CapsuleError,"local_socketpair_unavailable_or_timeout"): self.exchange()

    def test_stale_and_wrong_scope_link_never_refresh_current_binding(self):
        idx=CapsuleIndex();idx.register(self.manifest);idx.begin(self.binding,now_ms=0)
        state=create_link(LinkScope(*self.scope.key),generation=1,connection_id="c1",transport=Transport.DIRECT,now_ms=0)
        before=idx.snapshot()
        with self.assertRaisesRegex(CapsuleError,"link_not_fresh_exact_fixture"): map_connected(idx,state,self.binding,1,0)
        foreign=create_link(LinkScope(*replace(self.scope,device_id="other").key),generation=1,connection_id="c1",transport=Transport.DIRECT,now_ms=0)
        with self.assertRaisesRegex(CapsuleError,"link_not_fresh_exact_fixture"):map_connected(idx,_ack_fixture(foreign,0),self.binding,1,1)
        self.assertEqual(idx.snapshot(),before)
        state=_ack_fixture(state,0)
        map_connected(idx,state,self.binding,1,1)
        idx.confirm_manifest(self.binding,self.manifest.digest,now_ms=1)
        with self.assertRaises(CapsuleError):map_connected(idx,state,self.binding,2,1)
        with self.assertRaises(CapsuleError):map_connected(idx,state,self.binding,2,30002)
        self.assertEqual(idx.snapshot(now_ms=30002)["capsules"][0]["state"],"stale")


if __name__=="__main__":unittest.main()
