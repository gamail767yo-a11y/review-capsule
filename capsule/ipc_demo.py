"""Actual local AF_UNIX socketpair for invented artifact bytes, no remote I/O.

Transport direct/relay labels are simulated. The same process owns both
socketpair endpoints; no listener, address, remote peer, credential or
external network. Link ACKs remain synthetic. This is not a deployable wire
protocol or authenticated transfer service.
"""
from __future__ import annotations
from dataclasses import asdict
from hashlib import sha256
import json
import socket
import struct
import secrets

from .manifest import ArtifactSpec,CapsuleError,Manifest,Scope,TransferBinding,canonical_json,bounded_int,MAX_GENERATION
from .index import CapsuleIndex,LinkObservation,RetainedChunk
from .fixtures import sample_png
from .preview import PreviewScope,ArtifactDeclaration,SelectedArtifact,PreviewStatus,inspect_artifact
from .privacy import public_status
from .chunks import ChunkLedger,bind_manifest,make_packet
from .link import (AckKind,EventKind,HeartbeatAck,LinkScope,LinkState,LinkStatus,Transport,
                   TransportEvent,create_link,inspect,issue_probe,observe_ack,
                   observe_transport,switch_transport)

# Tiny bounded demonstration frame, not production protocol.
_MAGIC=b"RCF1"
_HEADER=struct.Struct(">4s32sII32s")
_MAX_PAYLOAD=32*1024


def _binding_digest(manifest,binding,spec):
    if type(manifest) is not Manifest or type(binding) is not TransferBinding or manifest.scope!=binding.scope:
        raise CapsuleError("fixture_frame_scope_mismatch")
    if type(spec) is not ArtifactSpec or manifest.artifact(spec.artifact_id)!=spec:
        raise CapsuleError("fixture_frame_artifact_mismatch")
    return sha256(canonical_json({"manifest":manifest.digest,"binding":asdict(binding),"artifact":spec.artifact_id})).digest()


def _frame_context(manifest,binding,spec,index):
    # Check exact types before invoking any supplied object method or socket I/O.
    context=_binding_digest(manifest,binding,spec)
    expected=spec.chunk_length(index)
    if expected>_MAX_PAYLOAD: raise CapsuleError("fixture_frame_size_limit")
    return context,expected


def encode_frame(manifest,binding,spec,index,data):
    """Fixture frame bound to exact generation, artifact and ordered chunk."""
    context,expected=_frame_context(manifest,binding,spec,index)
    if type(data) is not bytes or len(data)!=expected or sha256(data).hexdigest()!=spec.chunk_sha256[index]:
        raise CapsuleError("invalid_fixture_frame_bytes")
    return _HEADER.pack(_MAGIC,context,index,len(data),sha256(data).digest())+data


def _read_exact(sock,size):
    if not 0<=size<=_MAX_PAYLOAD+_HEADER.size: raise CapsuleError("fixture_frame_size_limit")
    data=bytearray()
    while len(data)<size:
        part=sock.recv(size-len(data))
        if not part: raise CapsuleError("fixture_frame_interrupted")
        data.extend(part)
    return bytes(data)


def _read_frame(sock,manifest,binding,spec,index):
    expected_context,expected=_frame_context(manifest,binding,spec,index)
    magic,context,claimed_index,size,digest=_HEADER.unpack(_read_exact(sock,_HEADER.size))
    if (magic!=_MAGIC or context!=expected_context or claimed_index!=index or
            size!=expected or size>_MAX_PAYLOAD or digest.hex()!=spec.chunk_sha256[index]):
        raise CapsuleError("fixture_frame_header_mismatch")
    data=_read_exact(sock,size)
    if sha256(data).digest()!=digest: raise CapsuleError("fixture_frame_digest_mismatch")
    if sock.recv(1): raise CapsuleError("fixture_frame_trailing_bytes")
    return data


def local_exchange(frame,manifest,binding,spec,index,*,truncate=None):
    """One bounded local socketpair, optional synthetic EOF interruption."""
    if type(frame) is not bytes or len(frame)>_MAX_PAYLOAD+_HEADER.size+1:
        raise CapsuleError("fixture_frame_size_limit")
    if truncate is not None:
        if type(truncate) is not int or not 0<=truncate<len(frame): raise CapsuleError("invalid_fixture_truncation")
        frame=frame[:truncate]
    _frame_context(manifest,binding,spec,index)
    try:
        # Explicit AF_UNIX socketpair, no external network or listening port.
        sender,receiver=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
        with sender,receiver:
            sender.settimeout(1.0);receiver.settimeout(1.0)
            sender.sendall(frame); sender.shutdown(socket.SHUT_WR)
            return _read_frame(receiver,manifest,binding,spec,index)
    except (AttributeError,OSError) as e:
        raise CapsuleError("local_socketpair_unavailable_or_timeout") from e


def _scope_matches(scope,link_scope):
    return (type(link_scope) is LinkScope and
            (link_scope.host_id,link_scope.device_id,link_scope.run_id,link_scope.capsule_id,link_scope.host_epoch)==scope.key)


def map_connected(index,state,binding,sequence,now):
    """Inspect actual typed fixture state, never refresh cached ACK age."""
    if type(index) is not CapsuleIndex or type(binding) is not TransferBinding or type(state) is not LinkState:
        raise CapsuleError("invalid_fixture_link_context")
    bounded_int(sequence,1,MAX_GENERATION); bounded_int(now,0,MAX_GENERATION)
    result=inspect(state,now_ms=now); v=result.view
    if (v is None or v.status is not LinkStatus.CONNECTED_OBSERVED or not v.connected_observed or
            v.live_ready or v.authorized or not _scope_matches(binding.scope,v.scope) or
            (v.generation,v.connection_id,v.transport.value)!=(binding.generation,binding.connection_id,binding.transport)
            or type(v.last_ack_age_ms) is not int or v.last_ack_age_ms<0):
        raise CapsuleError("link_not_fresh_exact_fixture")
    index.observe(LinkObservation(binding,sequence,now-v.last_ack_age_ms,"connected",True),now_ms=now)
    return result.state


def _ack_fixture(state,now):
    probe_result=issue_probe(state,now_ms=now)
    if not probe_result.accepted or probe_result.probe is None: raise CapsuleError("fixture_probe_failed")
    p=probe_result.probe
    ack=HeartbeatAck(p.scope,p.generation,p.connection_id,p.transport,p.probe_sequence,p.challenge_sha256,
                     probe_result.state.peer_sequence+1,now+1,AckKind.COMPLETE)
    result=observe_ack(probe_result.state,ack,now_ms=now+1)
    if not result.accepted: raise CapsuleError("fixture_ack_failed")
    return result.state


def demo():
    """An interrupted byte transfer, explicit generation change, rehash/resume."""
    scope=Scope("fixture-host","fixture-device","fixture-run","fixture-capsule","fixture-host-epoch")
    source=b"Review Capsule local IPC fixture. No real user or provider data."
    spec=ArtifactSpec.from_bytes("fixture-artifact","text/plain",source,chunk_size=16)
    png=sample_png()
    image=ArtifactSpec.from_bytes("fixture-image","image/png",png,chunk_size=32)
    manifest=Manifest(scope,(spec,image)); idx=CapsuleIndex();idx.register(manifest)
    first=TransferBinding(scope,1,"fixture-c1","direct")
    ctx=bind_manifest(manifest,first); ledger=ChunkLedger(manifest,ctx)
    state=create_link(LinkScope(*scope.key),generation=1,connection_id=first.connection_id,transport=Transport.DIRECT,now_ms=0)
    idx.begin(first,now_ms=0);state=_ack_fixture(state,0);state=map_connected(idx,state,first,1,1)
    idx.confirm_manifest(first,manifest.digest,now_ms=1)
    def frame(binding,i):
        return encode_frame(manifest,binding,spec,i,source[i*16:(i+1)*16])
    raw0=local_exchange(frame(first,0),manifest,first,spec,0)
    receipt=ledger.receive(make_packet(ctx,spec,0,raw0))
    if receipt.status!="accepted": raise CapsuleError("fixture_chunk_ledger_rejected")
    idx.record_chunk(first,spec.artifact_id,0,raw0,now_ms=1)
    # Torn frame has no admissible bytes and no chunk receipt.
    interrupted=False
    try: local_exchange(frame(first,1),manifest,first,spec,1,truncate=_HEADER.size+2)
    except CapsuleError as err:
        if str(err)!="fixture_frame_interrupted": raise
        interrupted=True
    before=idx.snapshot(now_ms=2)["capsules"][0]
    if not interrupted or before["verified_bytes"]!=len(raw0): raise CapsuleError("fixture_interruption_mismatch")
    had=ledger.interrupt(ctx)
    if had.status!="interrupted": raise CapsuleError("fixture_interrupt_not_recorded")
    lost=observe_transport(state,TransportEvent(state.scope,1,first.connection_id,Transport.DIRECT,1,2,EventKind.DISCONNECTED),now_ms=2)
    if not lost.accepted or lost.view.connected_observed: raise CapsuleError("fixture_disconnect_not_fenced")
    state=lost.state;idx.observe(LinkObservation(first,2,2,"disconnected",False),now_ms=2)
    stale=idx.snapshot()["capsules"][0]
    # A replacement path is explicitly selected after backoff; still local IPC.
    switched=switch_transport(state,expected_generation=1,expected_connection_id=first.connection_id,
        new_connection_id="fixture-c2",new_transport=Transport.RELAY,now_ms=2000)
    if not switched.accepted: raise CapsuleError("fixture_switch_failed")
    second=TransferBinding(scope,2,"fixture-c2","relay")
    next_ctx=bind_manifest(manifest,second)
    if ledger.resume(ctx,next_ctx).status!="resumed": raise CapsuleError("fixture_resume_failed")
    idx.begin(second,now_ms=2000); state=_ack_fixture(switched.state,2000)
    state=map_connected(idx,state,second,1,2001)
    idx.confirm_manifest(second,manifest.digest,(RetainedChunk(spec.artifact_id,0,raw0),),now_ms=2001)
    old_blocked=False
    try: local_exchange(frame(first,1),manifest,second,spec,1)
    except CapsuleError as e:
        if str(e)!="fixture_frame_header_mismatch":raise
        old_blocked=True
    if not old_blocked or ledger.receive(make_packet(ctx,spec,1,source[16:32])).status!="rejected":
        raise CapsuleError("old_generation_accepted")
    # Only newly received exact bytes enter both ledgers.
    for n in range(1,spec.chunk_count):
        actual=local_exchange(frame(second,n),manifest,second,spec,n)
        if ledger.receive(make_packet(next_ctx,spec,n,actual)).status!="accepted":
            raise CapsuleError("fixture_chunk_ledger_rejected")
        idx.record_chunk(second,spec.artifact_id,n,actual,now_ms=2001)
    assembled=b"".join(ledger.complete_fixture_chunks(next_ctx,spec.artifact_id))
    idx.verify_artifact(second,spec.artifact_id,assembled,now_ms=2001)
    # A real generated PNG byte fixture also traverses the local pair, rather
    # than using a placeholder or claiming an arbitrary image was decoded.
    for n in range(image.chunk_count):
        chunk=png[n*image.chunk_size:(n+1)*image.chunk_size]
        encoded=encode_frame(manifest,second,image,n,chunk)
        actual=local_exchange(encoded,manifest,second,image,n)
        if ledger.receive(make_packet(next_ctx,image,n,actual)).status!="accepted":
            raise CapsuleError("fixture_image_ledger_rejected")
        idx.record_chunk(second,image.artifact_id,n,actual,now_ms=2001)
    image_bytes=b"".join(ledger.complete_fixture_chunks(next_ctx,image.artifact_id))
    idx.verify_artifact(second,image.artifact_id,image_bytes,now_ms=2001)
    private=idx.snapshot();final=private["capsules"][0]
    if assembled!=source or image_bytes!=png or final["state"]!="verified": raise CapsuleError("fixture_whole_mismatch")
    ps=PreviewScope(*scope.key)
    def classify(a,bytes_):
        # Explicit mapping of sealed canonical declaration, exact scope.
        return inspect_artifact(SelectedArtifact(ps,ArtifactDeclaration(a.artifact_id,a.media_type,
            a.size_bytes,a.sha256,a.chunk_size,a.chunk_sha256),bytes_,True),expected_scope=ps)
    text_view=classify(spec,assembled);image_view=classify(image,image_bytes)
    if (text_view.status is not PreviewStatus.TEXT or image_view.status is not PreviewStatus.IMAGE_METADATA
            or not text_view.bytes_match_declaration or not image_view.bytes_match_declaration
            or (image_view.width,image_view.height)!=(8,8) or text_view.actual_rendered or image_view.actual_rendered):
        raise CapsuleError("fixture_preview_classification_mismatch")
    # Never return literal text or private metadata. Exercise independent per-view
    # redaction path; key is random, kept local, never embedded or exported.
    projected=public_status(private,alias_key=secrets.token_bytes(32))
    public_bytes=canonical_json(projected)
    integrity_public=canonical_json(ledger.public_snapshot(alias_key=secrets.token_bytes(32)))
    hidden=(*scope.key,manifest.digest,spec.artifact_id,spec.sha256,image.artifact_id,image.sha256,second.connection_id)
    for view in (public_bytes,integrity_public):
        if any(x.encode("ascii") in view for x in hidden) or source in view or png in view:
            raise CapsuleError("fixture_public_projection_leak")
    return {"mode":"offline_fixture","local_socketpair":True,"remote_transfer":False,
            "link_ack_simulated":True,"authorized":False,"shared":False,"live_ready":False,
            "interrupted_frame_rejected":interrupted,"old_generation_rejected":old_blocked,
            "retained_bytes":stale["verified_bytes"],"final_verified_bytes":final["verified_bytes"],
            "declared_bytes":len(source)+len(png),"received_chunks":sum(a["received_chunks"] for a in final["artifacts"]),
            "expected_chunks":spec.chunk_count+image.chunk_count,"final_fixture_integrity":final["state"],
            "artifact_count":2,"text_preview_status":text_view.status.value,
            "image_preview_status":image_view.status.value,"image_dimensions":[image_view.width,image_view.height],
            "actual_rendered":False,"public_projection_redacted":True,
            "stale_state_during_interruption":stale["state"],"simulated_path_transition":"direct_to_relay"}


if __name__=="__main__":print(json.dumps(demo(),sort_keys=True,indent=2))
