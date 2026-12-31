"""Actual bounded localhost-only transfer of our original synthetic fixtures.

The desktop parent and a disposable receiver process exchange selected fixture
bytes over 127.0.0.1. A fresh process resumes from a validated private
checkpoint after intentional EOF. No arbitrary artifact sharing, remote
host, external network, credential reuse, device authentication or production
security claim. The per-run pairing key is passed only over local process IPC.
"""
from __future__ import annotations
import argparse
import base64
from dataclasses import asdict,dataclass
from hashlib import sha256
import hmac
import json
import multiprocessing
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import tempfile
import time

from .manifest import ArtifactSpec,Manifest,Scope,TransferBinding,canonical_json
from .chunks import ChunkLedger,bind_manifest,make_packet
from .fixtures import sample_png
from .preview import ArtifactDeclaration,PreviewScope,SelectedArtifact,PreviewStatus,inspect_artifact

_HOST="127.0.0.1"
_CHUNK=8192
_MAX_TOTAL=512*1024
_MAX_CHECKPOINT=1024*1024
_MAX_META=128*1024
_MAX_FRAME=_CHUNK
_TTL_NS=30_000_000_000
_TIMEOUT=5.0
_PROFILE="review-capsule.original-local-fixture.v2"
_FILES=("fixture-progress.txt","fixture-image.png","fixture-summary.txt")
_MEDIA=("text/plain","image/png","text/plain")
_MAGIC=b"RCF2"
_HELLO=struct.Struct(">4s32s32s")
_AUTH=struct.Struct(">4s32s32s")
_SERVER_AUTH=struct.Struct(">4s32s")
_HEADER_BASE=struct.Struct(">4s32sII32s")
_HEADER=struct.Struct(">4s32sII32s32s")
_ACK_BASE=struct.Struct(">4sI32s")
_ACK=struct.Struct(">4sI32s32s")
_ID=re.compile(r"[a-f0-9]{24}\Z",re.ASCII)
_SHA=re.compile(r"[a-f0-9]{64}\Z",re.ASCII)


class TransferError(ValueError):
    """Fixed safe reason; no paths, tokens, bytes, raw IDs."""


def _fail(code):raise TransferError(code) from None
def _hex(v):return type(v) is str and len(v)==64 and _SHA.fullmatch(v) is not None
def _int(v,lo=0,hi=2**53-1):return type(v) is int and lo<=v<=hi
def _tag(key,domain,*parts):
    mac=hmac.new(key,domain,"sha256")
    for part in parts:mac.update(part)
    return mac.digest()
def _digest(data):return sha256(data).hexdigest()


def _strict_json(raw,limit):
    if type(raw) is not bytes or not 0<len(raw)<=limit:_fail("fixture_json_limit")
    def pairs(rows):
        d={}
        for k,v in rows:
            if k in d:raise ValueError("duplicate")
            d[k]=v
        return d
    def invalid(_):raise ValueError("number")
    try:
        row=json.loads(raw.decode("utf8","strict"),object_pairs_hook=pairs,parse_float=invalid,parse_constant=invalid)
    except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError):_fail("fixture_json_invalid")
    if type(row) is not dict:_fail("fixture_json_invalid")
    return row


def fixture_payloads():
    """Closed original generated fixtures, never accepts user artifact data."""
    report=b"".join(f"Review Capsule synthetic fixture record {i:04d}: phase checked; no user data.\n".encode("ascii") for i in range(2048))
    note=b"Original synthetic receipt summary. No user, provider or remote device data.\n"
    return (report,sample_png(),note)


def _fixture_scope(scope):
    return (type(scope) is Scope and scope.host_id=="loopback-fixture-host" and scope.device_id=="loopback-fixture-receiver"
            and all(type(v) is str and v.startswith(prefix) and _ID.fullmatch(v[len(prefix):]) is not None
                    for v,prefix in ((scope.run_id,"run-"),(scope.capsule_id,"capsule-"),(scope.host_epoch,"epoch-"))))


def _new_scope():
    return Scope("loopback-fixture-host","loopback-fixture-receiver","run-"+secrets.token_hex(12),
                 "capsule-"+secrets.token_hex(12),"epoch-"+secrets.token_hex(12))


def _fixture_manifest(scope):
    if not _fixture_scope(scope):_fail("not_original_fixture_scope")
    return Manifest(scope,tuple(ArtifactSpec.from_bytes(f"fixture-{i}",media,data,chunk_size=_CHUNK)
                                for i,(media,data) in enumerate(zip(_MEDIA,fixture_payloads()))))


def _manifest_valid(manifest):
    if type(manifest) is not Manifest or not _fixture_scope(manifest.scope):_fail("not_original_fixture_manifest")
    expected=_fixture_manifest(manifest.scope)
    if canonical_json(manifest.payload())!=canonical_json(expected.payload()) or manifest.size_bytes>_MAX_TOTAL:
        _fail("not_original_fixture_manifest")
    return expected


def _inventory(manifest):
    return tuple((i,j,spec) for i,spec in enumerate(manifest.artifacts) for j in range(spec.chunk_count))


def _fixture_export_meta(manifest):
    return {"schema":"review-capsule.fixture-export.v2","profile":_PROFILE,"simulated":True,
            "manifest_sha256":manifest.digest,"files":[{"name":n,"size_bytes":a.size_bytes,"sha256":a.sha256}
                                                         for n,a in zip(_FILES,manifest.artifacts)]}


def _fresh_dir(path):
    p=Path(path)
    try:p.mkdir(mode=0o700)
    except OSError:_fail("output_directory_not_fresh")
    return p


def _open_directory(path):
    # A single selected exact directory descriptor; no directory scanning,
    # symlink targets, path extraction or filenames from the wire.
    try:return os.open(path,os.O_RDONLY|getattr(os,"O_DIRECTORY",0)|getattr(os,"O_NOFOLLOW",0))
    except OSError:_fail("fixture_directory_unavailable")


def _read_file_at(dirfd,name,limit):
    if type(name) is not str or "/" in name or "\\" in name or name in ("",".",".."):_fail("fixture_filename_invalid")
    try:
        fd=os.open(name,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0),dir_fd=dirfd)
        with os.fdopen(fd,"rb") as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size>limit:_fail("fixture_file_limit")
            data=stream.read(limit+1)
    except OSError:_fail("fixture_file_unavailable")
    if len(data)>limit:_fail("fixture_file_limit")
    return data


def _fresh_write(path,data):
    if type(data) is not bytes:_fail("fixture_write_invalid")
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(data);stream.flush();os.fsync(stream.fileno())
    except OSError:_fail("fixture_write_failed")


def export_fixture(output):
    root=_fresh_dir(output)
    manifest=_fixture_manifest(_new_scope())
    for name,data in zip(_FILES,fixture_payloads()):_fresh_write(root/name,data)
    _fresh_write(root/"manifest.json",canonical_json(manifest.payload()))
    _fresh_write(root/"bundle.json",canonical_json(_fixture_export_meta(manifest)))
    return {"mode":"synthetic_fixture_export","artifacts":len(_FILES),"declared_bytes":manifest.size_bytes,
            "selected_fixture_only":True,"shared":False,"authorized":False}


def _load_export(source):
    fd=_open_directory(source)
    try:
        raw=_read_file_at(fd,"manifest.json",_MAX_META);value=_strict_json(raw,_MAX_META)
        if set(value)!={"schema","scope","artifacts"} or type(value["scope"]) is not dict:
            _fail("not_original_fixture_manifest")
        try:scope=Scope(**value["scope"])
        except (TypeError,ValueError):_fail("not_original_fixture_scope")
        manifest=_fixture_manifest(scope)
        if raw!=canonical_json(manifest.payload()):_fail("not_original_fixture_manifest")
        meta=_read_file_at(fd,"bundle.json",_MAX_META)
        if meta!=canonical_json(_fixture_export_meta(manifest)):_fail("not_original_fixture_bundle")
        selected=tuple(_read_file_at(fd,n,s.size_bytes) for n,s in zip(_FILES,manifest.artifacts))
        # Closed original bytes; an arbitrary manifest or user file cannot be
        # imported even if it supplies self-consistent SHA256 declarations.
        if selected!=fixture_payloads():_fail("fixture_payload_changed")
    finally:os.close(fd)
    return manifest,selected


@dataclass(frozen=True,slots=True)
class Pairing:
    run_id:str
    secret:bytes
    expires_ns:int


def _new_pairing():
    return Pairing("pair-"+secrets.token_hex(12),secrets.token_bytes(32),time.monotonic_ns()+_TTL_NS)


def _pair_valid(pair):
    if (type(pair) is not Pairing or type(pair.run_id) is not str or not pair.run_id.startswith("pair-")
            or _ID.fullmatch(pair.run_id[5:]) is None or type(pair.secret) is not bytes or len(pair.secret)!=32
            or type(pair.expires_ns) is not int):_fail("pairing_invalid")
    remain=pair.expires_ns-time.monotonic_ns()
    if not 0<remain<=_TTL_NS:_fail("pairing_expired")
    return min(_TIMEOUT,remain/1e9)


@dataclass(frozen=True,slots=True)
class Connection:
    generation:int
    connection_id:str
    retained:int=0
    checkpoint_sha256:str|None=None
    previous_connection_id:str|None=None


def _connection(generation,*,retained=0,pin=None,previous=None):
    return Connection(generation,"conn-"+secrets.token_hex(12),retained,pin,previous)


def _conn_id(x):return type(x) is str and x.startswith("conn-") and _ID.fullmatch(x[5:]) is not None


def _context(manifest,pair,connection):
    _manifest_valid(manifest);_pair_valid(pair)
    entries=_inventory(manifest)
    if (type(connection) is not Connection or not _int(connection.generation,1,2) or not _conn_id(connection.connection_id)
            or not _int(connection.retained,0,len(entries)-1)):_fail("connection_invalid")
    if connection.generation==1:
        if connection.retained!=0 or connection.checkpoint_sha256 is not None or connection.previous_connection_id is not None:_fail("connection_invalid")
    elif (connection.retained==0 or not _hex(connection.checkpoint_sha256) or not _conn_id(connection.previous_connection_id)
          or connection.previous_connection_id==connection.connection_id):_fail("connection_invalid")
    return sha256(canonical_json({"schema":"review-capsule.loopback-context.v2","manifest_sha256":manifest.digest,
                                  "pair_id":pair.run_id,"pair_expires_ns":pair.expires_ns,"connection":asdict(connection)})).digest()


def _read_exact(sock,n,pair):
    if not _int(n,0,_MAX_FRAME+_HEADER.size):_fail("wire_length_limit")
    data=bytearray()
    while len(data)<n:
        sock.settimeout(_pair_valid(pair))
        try:part=sock.recv(n-len(data))
        except socket.timeout:_fail("wire_timeout")
        except OSError:_fail("wire_interrupted")
        if not part:_fail("wire_interrupted")
        data.extend(part)
    return bytes(data)


def _send(sock,data,pair):
    if type(data) is not bytes or len(data)>_MAX_FRAME+_HEADER.size:_fail("wire_length_limit")
    sock.settimeout(_pair_valid(pair))
    try:sock.sendall(data)
    except socket.timeout:_fail("wire_timeout")
    except OSError:_fail("wire_interrupted")


def _server_handshake(sock,pair,context):
    sn=secrets.token_bytes(32)
    _send(sock,_HELLO.pack(b"RCH2",context,sn),pair)
    magic,cn,proof=_AUTH.unpack(_read_exact(sock,_AUTH.size,pair))
    if magic!=b"RCA2" or not hmac.compare_digest(proof,_tag(pair.secret,b"fixture-client-v2\0",context,sn,cn)):
        _fail("pairing_rejected")
    _send(sock,_SERVER_AUTH.pack(b"RCS2",_tag(pair.secret,b"fixture-server-v2\0",context,sn,cn)),pair)
    return _tag(pair.secret,b"fixture-session-v2\0",context,sn,cn)


def _client_handshake(sock,pair,context,*,wrong_pair=False):
    magic,observed,sn=_HELLO.unpack(_read_exact(sock,_HELLO.size,pair))
    if magic!=b"RCH2" or observed!=context:_fail("pairing_context_mismatch")
    cn=secrets.token_bytes(32);key=secrets.token_bytes(32) if wrong_pair else pair.secret
    _send(sock,_AUTH.pack(b"RCA2",cn,_tag(key,b"fixture-client-v2\0",context,sn,cn)),pair)
    magic,proof=_SERVER_AUTH.unpack(_read_exact(sock,_SERVER_AUTH.size,pair))
    if magic!=b"RCS2" or not hmac.compare_digest(proof,_tag(key,b"fixture-server-v2\0",context,sn,cn)):
        _fail("pairing_rejected")
    return _tag(key,b"fixture-session-v2\0",context,sn,cn)


def _frame(context,key,ordinal,spec,index,payload):
    if type(payload) is not bytes or len(payload)!=spec.chunk_length(index) or len(payload)>_MAX_FRAME or _digest(payload)!=spec.chunk_sha256[index]:
        _fail("frame_payload_invalid")
    base=_HEADER_BASE.pack(_MAGIC,context,ordinal,len(payload),sha256(payload).digest())
    return base+_tag(key,b"fixture-frame-v2\0",base)+payload


def _receive_frame(sock,pair,context,key,ordinal,spec,index):
    raw=_read_exact(sock,_HEADER.size,pair)
    magic,binding,reported,size,digest,proof=_HEADER.unpack(raw)
    if (magic!=_MAGIC or binding!=context or reported!=ordinal or size!=spec.chunk_length(index)
            or size>_MAX_FRAME or digest.hex()!=spec.chunk_sha256[index]
            or not hmac.compare_digest(proof,_tag(key,b"fixture-frame-v2\0",raw[:_HEADER_BASE.size]))):
        _fail("frame_header_mismatch")
    data=_read_exact(sock,size,pair)
    if not hmac.compare_digest(sha256(data).digest(),digest):_fail("frame_digest_mismatch")
    return data


def _ack(sock,pair,key,ordinal,checkpoint_sha):
    base=_ACK_BASE.pack(b"RCK2",ordinal,bytes.fromhex(checkpoint_sha))
    _send(sock,base+_tag(key,b"fixture-ack-v2\0",base),pair)


def _check_ack(sock,pair,key,ordinal):
    raw=_read_exact(sock,_ACK.size,pair);magic,reported,digest,proof=_ACK.unpack(raw)
    if magic!=b"RCK2" or reported!=ordinal or not hmac.compare_digest(proof,_tag(key,b"fixture-ack-v2\0",raw[:_ACK_BASE.size])):
        _fail("checkpoint_ack_mismatch")
    return digest.hex()


def _checkpoint_body(manifest,pair,connection,chunks):
    return {"schema":"review-capsule.private-checkpoint.v2","pair_id":pair.run_id,"pair_expires_ns":pair.expires_ns,
            "manifest_sha256":manifest.digest,"generation":connection.generation,"connection_id":connection.connection_id,
            "chunks":[{"ordinal":i,"size_bytes":len(data),"sha256":_digest(data),"data_b64":base64.b64encode(data).decode("ascii")}
                      for i,data in enumerate(chunks)]}


def _atomic_checkpoint(work,manifest,pair,connection,chunks):
    body=_checkpoint_body(manifest,pair,connection,chunks)
    row={"body":body,"seal":_tag(pair.secret,b"fixture-checkpoint-v2\0",canonical_json(body)).hex()}
    data=canonical_json(row)
    if len(data)>_MAX_CHECKPOINT:_fail("checkpoint_limit")
    fd,temp=tempfile.mkstemp(prefix=".checkpoint-",dir=work)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"wb") as out:
            out.write(data);out.flush();os.fsync(out.fileno())
        os.replace(temp,work/"checkpoint.json")
        dirfd=_open_directory(work)
        try:os.fsync(dirfd)
        finally:os.close(dirfd)
    except OSError:_fail("checkpoint_write_failed")
    finally:
        try:os.unlink(temp)
        except FileNotFoundError:pass
    return _digest(data)


def _load_checkpoint(work,manifest,pair,connection):
    if connection.generation==1:
        if (work/"checkpoint.json").exists() or (work/"checkpoint.json").is_symlink():_fail("unexpected_checkpoint")
        return []
    fd=_open_directory(work)
    try:raw=_read_file_at(fd,"checkpoint.json",_MAX_CHECKPOINT)
    finally:os.close(fd)
    if not hmac.compare_digest(_digest(raw),connection.checkpoint_sha256):_fail("checkpoint_pin_mismatch")
    row=_strict_json(raw,_MAX_CHECKPOINT)
    if set(row)!={"body","seal"} or type(row["body"]) is not dict or not _hex(row["seal"]):_fail("checkpoint_invalid")
    body=row["body"]
    if set(body)!={"schema","pair_id","pair_expires_ns","manifest_sha256","generation","connection_id","chunks"}:_fail("checkpoint_invalid")
    if not hmac.compare_digest(row["seal"],_tag(pair.secret,b"fixture-checkpoint-v2\0",canonical_json(body)).hex()):_fail("checkpoint_seal_mismatch")
    if (body["schema"]!="review-capsule.private-checkpoint.v2" or body["pair_id"]!=pair.run_id
            or type(body["pair_expires_ns"]) is not int or body["pair_expires_ns"]!=pair.expires_ns
            or body["manifest_sha256"]!=manifest.digest
            or type(body["generation"]) is not int or body["generation"]!=connection.generation-1
            or body["connection_id"]!=connection.previous_connection_id or type(body["chunks"]) is not list
            or len(body["chunks"])!=connection.retained):_fail("checkpoint_binding_mismatch")
    inventory=_inventory(manifest);out=[]
    for ordinal,packet in enumerate(body["chunks"]):
        _,index,spec=inventory[ordinal]
        if (type(packet) is not dict or set(packet)!={"ordinal","size_bytes","sha256","data_b64"} or type(packet["ordinal"]) is not int
                or packet["ordinal"]!=ordinal or type(packet["size_bytes"]) is not int or packet["size_bytes"]!=spec.chunk_length(index)
                or packet["sha256"]!=spec.chunk_sha256[index] or type(packet["data_b64"]) is not str
                or len(packet["data_b64"])>4*((_MAX_FRAME+2)//3)):_fail("checkpoint_chunk_mismatch")
        try:data=base64.b64decode(packet["data_b64"],validate=True)
        except (ValueError,TypeError):_fail("checkpoint_chunk_mismatch")
        if (base64.b64encode(data).decode("ascii")!=packet["data_b64"] or len(data)!=spec.chunk_length(index)
                or _digest(data)!=spec.chunk_sha256[index]):_fail("checkpoint_chunk_mismatch")
        out.append(data)
    return out


def _receiver(report,manifest,pair,connection,work):
    """Only new child process, fixed loopback address, one connection, bounded."""
    state="rejected";reason="receiver_unavailable";chunks=[];pin=None;restored=0;listener=None
    try:
        work=Path(work);context=_context(manifest,pair,connection)
        chunks=_load_checkpoint(work,manifest,pair,connection);restored=len(chunks);pin=connection.checkpoint_sha256
        inventory=_inventory(manifest);binding=TransferBinding(manifest.scope,connection.generation,connection.connection_id,"direct")
        ctx=bind_manifest(manifest,binding);ledger=ChunkLedger(manifest,ctx)
        for ordinal,data in enumerate(chunks):
            _,index,spec=inventory[ordinal]
            if ledger.receive(make_packet(ctx,spec,index,data)).status!="accepted":_fail("checkpoint_ledger_rejected")
        _pair_valid(pair)
        listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        listener.settimeout(_pair_valid(pair));listener.bind((_HOST,0));listener.listen(1)
        host,port=listener.getsockname()
        if host!=_HOST or not _int(port,1,65535):_fail("nonloopback_listener")
        report.send({"kind":"ready","port":port,"pid":os.getpid()})
        sock,addr=listener.accept();listener.close();listener=None
        with sock:
            if type(addr) is not tuple or addr[0]!=_HOST or sock.getsockname()[0]!=_HOST:_fail("nonloopback_peer")
            key=_server_handshake(sock,pair,context)
            for ordinal in range(len(chunks),len(inventory)):
                _,index,spec=inventory[ordinal]
                data=_receive_frame(sock,pair,context,key,ordinal,spec,index)
                if ledger.receive(make_packet(ctx,spec,index,data)).status!="accepted":_fail("chunk_ledger_rejected")
                # Persist only exact whole accepted chunks. Torn frame bytes
                # never enter the chunk ledger or checkpoint.
                candidate=chunks+[data]
                pin=_atomic_checkpoint(work,manifest,pair,connection,candidate)
                chunks=candidate
                _ack(sock,pair,key,ordinal,pin)
            sock.settimeout(_pair_valid(pair))
            if sock.recv(1):_fail("unexpected_trailing_frame")
        final=[]
        for spec in manifest.artifacts:
            data=b"".join(ledger.complete_fixture_chunks(ctx,spec.artifact_id))
            if len(data)!=spec.size_bytes or _digest(data)!=spec.sha256:_fail("whole_artifact_mismatch")
            final.append(data)
        for name,data in zip(_FILES,final):_fresh_write(work/("received-"+name),data)
        state="verified";reason="exact_fixture_verified"
    except TransferError as exc:
        reason=str(exc)
        state="interrupted" if reason=="wire_interrupted" else "rejected"
    except (OSError,ValueError,TypeError,AttributeError,OverflowError):
        state="rejected";reason="receiver_unavailable"
    finally:
        if listener is not None:listener.close()
        try:report.send({"kind":"result","state":state,"reason":reason,"retained_chunks":len(chunks),
                         "retained_bytes":sum(len(x) for x in chunks),"checkpoint_sha256":pin,
                         "restored_chunks":restored,"pid":os.getpid()})
        except (OSError,EOFError,BrokenPipeError):pass
        report.close()


def _run_generation(manifest,selected,pair,connection,work,*,tear_after=None,wrong_pair=False,modify_length=False,old_frame=None):
    """The trusted local parent sender; fault knobs are internal test fixtures."""
    if selected!=fixture_payloads():_fail("fixture_payload_changed")
    context=_context(manifest,pair,connection);work=Path(work)
    inventory=_inventory(manifest)
    if tear_after is not None and not _int(tear_after,connection.retained,len(inventory)-1):_fail("invalid_fixture_tear")
    mp=multiprocessing.get_context("spawn");rx,tx=mp.Pipe(duplex=False)
    child=mp.Process(target=_receiver,args=(tx,manifest,pair,connection,work),daemon=False)
    try:child.start()
    except (OSError,RuntimeError):
        tx.close();rx.close();_fail("receiver_start_failed")
    tx.close()
    first_frame=None;torn_full_frame=None;attempted=0;last_ack=connection.checkpoint_sha256;last_ack_ordinal=connection.retained-1
    initial=None;result=None;send_reason=None
    try:
        if not rx.poll(_pair_valid(pair)+1):_fail("receiver_ready_timeout")
        initial=rx.recv()
        if type(initial) is not dict:_fail("receiver_protocol_invalid")
        if initial.get("kind")=="result":result=initial
        else:
            if initial.get("kind")!="ready" or initial.get("pid")!=child.pid or not _int(initial.get("port"),1,65535):_fail("receiver_protocol_invalid")
            try:
                with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
                    sock.settimeout(_pair_valid(pair));sock.connect((_HOST,initial["port"]))
                    if sock.getpeername()[0]!=_HOST or sock.getsockname()[0]!=_HOST:_fail("nonloopback_peer")
                    key=_client_handshake(sock,pair,context,wrong_pair=wrong_pair)
                    for ordinal in range(connection.retained,len(inventory)):
                        artifact,index,spec=inventory[ordinal]
                        payload=selected[artifact][index*spec.chunk_size:index*spec.chunk_size+spec.chunk_length(index)]
                        frame=_frame(context,key,ordinal,spec,index,payload)
                        if first_frame is None:first_frame=frame
                        if old_frame is not None and ordinal==connection.retained:
                            _send(sock,old_frame,pair);sock.shutdown(socket.SHUT_WR);break
                        if modify_length and ordinal==connection.retained:
                            parts=list(_HEADER.unpack(frame[:_HEADER.size]));parts[3]+=1
                            _send(sock,_HEADER.pack(*parts)+payload,pair);sock.shutdown(socket.SHUT_WR);break
                        if tear_after==ordinal:
                            torn_full_frame=frame  # private exact old-generation negative test witness
                            part=frame[:_HEADER.size+max(1,len(payload)//2)]
                            attempted+=len(part)-_HEADER.size
                            _send(sock,part,pair);sock.shutdown(socket.SHUT_WR);break
                        attempted+=len(payload)
                        _send(sock,frame,pair)
                        last_ack=_check_ack(sock,pair,key,ordinal);last_ack_ordinal=ordinal
                    else:sock.shutdown(socket.SHUT_WR)
            except TransferError as exc:send_reason=str(exc)
            except OSError:send_reason="sender_unavailable"
            if not rx.poll(_pair_valid(pair)+1):_fail("receiver_result_timeout")
            result=rx.recv()
        if type(result) is not dict or result.get("kind")!="result" or result.get("pid")!=child.pid:_fail("receiver_protocol_invalid")
        child.join(_TIMEOUT)
        if child.is_alive() or child.exitcode!=0:_fail("receiver_exit_failed")
        if result["state"] in ("verified","interrupted") and result["checkpoint_sha256"]!=last_ack:
            _fail("checkpoint_ack_result_mismatch")
        if result["state"] in ("verified","interrupted") and result["retained_chunks"]!=last_ack_ordinal+1:
            _fail("checkpoint_receipt_count_mismatch")
        return result,{"payload_attempted_bytes":attempted,"first_frame":first_frame,"torn_full_frame":torn_full_frame,"sender_reason":send_reason}
    except (EOFError,OSError):_fail("receiver_protocol_invalid")
    finally:
        rx.close()
        if child.is_alive():child.terminate();child.join(_TIMEOUT)
        if child.is_alive():child.kill();child.join(_TIMEOUT)
        child.close()


def _verify_received(work,manifest,selected):
    fd=_open_directory(work)
    try:
        actual=tuple(_read_file_at(fd,"received-"+n,a.size_bytes) for n,a in zip(_FILES,manifest.artifacts))
    finally:os.close(fd)
    if actual!=selected or any(_digest(b)!=a.sha256 for a,b in zip(manifest.artifacts,actual)):_fail("receiver_whole_mismatch")
    return actual


def _preview_status(manifest,payloads):
    scope=PreviewScope(*manifest.scope.key)
    results=[]
    for spec,data in zip(manifest.artifacts,payloads):
        v=inspect_artifact(SelectedArtifact(scope,ArtifactDeclaration(spec.artifact_id,spec.media_type,spec.size_bytes,
                            spec.sha256,spec.chunk_size,spec.chunk_sha256),data,True),expected_scope=scope)
        if not v.bytes_match_declaration or v.actual_rendered:_fail("fixture_preview_unavailable")
        if spec.media_type=="image/png":
            if v.status is not PreviewStatus.IMAGE_METADATA or (v.width,v.height)!=(8,8):_fail("fixture_preview_unavailable")
            status="image_metadata_verified";dimensions=[v.width,v.height]
        else:
            if v.status is not PreviewStatus.TEXT:_fail("fixture_preview_unavailable")
            status="text_utf8_verified";dimensions=None
        results.append({"kind":"image" if spec.media_type=="image/png" else "text","bytes":len(data),
                        "integrity":"verified","preview_status":status,"dimensions":dimensions,"actual_rendered":False})
    return results


def _mobile_html(report):
    # A closed projection, only integer values and known fixture labels from
    # this successful local operation. No endpoint, raw IDs, hashes or content.
    rows="".join(f'<article><strong>{ "PNG metadata" if p["kind"]=="image" else "UTF-8 text" }</strong>'
                 f'<span class="tag">Verified · {p["bytes"]:,} B</span>'
                 f'<p>{ "8 × 8 · metadata only" if p["kind"]=="image" else "Strict UTF-8 · verified selected bytes" }</p></article>'
                 for p in report["artifacts"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'">
<title>Review Capsule · local verified transfer</title><style>
:root{{color-scheme:dark;font-family:system-ui,sans-serif;background:#0d1421;color:#e9f3ff}}*{{box-sizing:border-box}}body{{margin:0}}main{{max-width:760px;margin:auto;padding:2rem 1.25rem}}.kicker{{color:#8bd6d4;letter-spacing:.09em;font-size:.8rem;text-transform:uppercase}}h1{{font-size:clamp(2rem,8vw,3.5rem);line-height:1.05;margin:.75rem 0}}p{{color:#b4c3d6;line-height:1.5}}.grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}}article,.box{{background:#172538;border:1px solid #314156;border-radius:16px;padding:1rem;min-width:0}}article strong{{display:block;font-size:1.08rem}}.tag{{display:block;color:#80e0ba;margin:.6rem 0;font-weight:650}}.value{{font-size:1.5rem;font-weight:750}}.bar{{height:10px;background:#24344a;border-radius:20px;overflow:hidden}}.bar i{{display:block;width:100%;height:100%;background:#80e0ba}}.steps{{margin:1rem 0;display:grid;gap:.7rem}}.step{{border-left:3px solid #8bd6d4;padding:.5rem .8rem;background:#132033}}footer{{margin-top:2rem;color:#a0afc2;font-size:.9rem}}@media(max-width:460px){{.grid{{grid-template-columns:1fr}}main{{padding:1.5rem 1rem}}}}
</style></head><body><main><div class="kicker">Review Capsule v0.2 · local fixture</div><h1>Interrupted. Resumed. Verified.</h1><p>Actual localhost transfer between two processes, with a fresh receiver process after an intentional torn frame.</p>
<div class="grid"><div class="box"><div class="kicker">Final verified bytes</div><div class="value">{report['final_verified_bytes']:,} B</div><div class="bar"><i></i></div></div><div class="box"><div class="kicker">Retained / not resent</div><div class="value">{report['retained_verified_bytes']:,} B</div><p>{report['retained_chunks']} whole chunks rehashed</p></div></div>
<div class="steps"><div class="step">1. First receiver: complete chunks checkpointed; torn frame not accepted.</div><div class="step">2. New receiver: exact checkpoint revalidated; only missing chunks transferred.</div><div class="step">3. Final per-artifact size and SHA-256 verified locally.</div></div><h2>Selected fixture preview readiness</h2><div class="grid">{rows}</div><footer>Only original generated fixtures. No Internet transfer, remote sharing, device authentication, document-rendering promise or live authority. No raw pairing key, source IDs, digests or file contents shown.</footer></main></body></html>""".encode("utf8")


def import_fixture(source,output,*,interrupt_after=3):
    manifest,selected=_load_export(source)
    if Path(output).exists() or Path(output).is_symlink():_fail("output_directory_not_fresh")
    inventory=_inventory(manifest)
    if not _int(interrupt_after,1,len(inventory)-1):_fail("invalid_fixture_tear")
    start=time.monotonic_ns();pair=_new_pairing();first=_connection(1)
    with tempfile.TemporaryDirectory(prefix="review-capsule-v02-") as tmp:
        work=Path(tmp)
        a,sent1=_run_generation(manifest,selected,pair,first,work,tear_after=interrupt_after)
        if (a["state"]!="interrupted" or a["reason"]!="wire_interrupted" or a["retained_chunks"]!=interrupt_after
                or not _hex(a["checkpoint_sha256"]) or a["restored_chunks"]!=0):_fail("fixture_interruption_failed")
        second=_connection(2,retained=a["retained_chunks"],pin=a["checkpoint_sha256"],previous=first.connection_id)
        b,sent2=_run_generation(manifest,selected,pair,second,work)
        if (b["state"]!="verified" or b["restored_chunks"]!=a["retained_chunks"] or b["pid"]==a["pid"]
                or a["pid"]==os.getpid() or b["pid"]==os.getpid() or b["retained_bytes"]!=manifest.size_bytes
                or sent2["payload_attempted_bytes"]!=manifest.size_bytes-a["retained_bytes"]):_fail("fixture_resume_failed")
        final=_verify_received(work,manifest,selected);previews=_preview_status(manifest,final)
        report={"schema":"review-capsule.loopback-report.v2","mode":"offline_synthetic_fixture","actual_loopback_tcp":True,
                "receiver_processes":2,"distinct_receiver_processes":True,"local_pairing_verified":True,
                "checkpoint_rehashed_after_restart":True,"torn_frame_rejected":True,"remote_transfer":False,
                "device_authenticated":False,"source_authenticated":False,"authorized":False,"shared":False,"live_ready":False,
                "declared_bytes":manifest.size_bytes,"retained_verified_bytes":a["retained_bytes"],
                "retained_chunks":a["retained_chunks"],"resumed_payload_bytes":sent2["payload_attempted_bytes"],
                "initial_payload_attempted_bytes":sent1["payload_attempted_bytes"],
                "final_verified_bytes":b["retained_bytes"],"verified_chunks":b["retained_chunks"],
                "expected_chunks":len(inventory),"artifact_count":len(final),"artifacts":previews,
                "elapsed_ms":round((time.monotonic_ns()-start)/1e6)}
        root=_fresh_dir(output)
        received=_fresh_dir(root/"received")
        for name,data in zip(_FILES,final):_fresh_write(received/name,data)
        _fresh_write(root/"report.json",canonical_json(report));_fresh_write(root/"preview.html",_mobile_html(report))
        # The private in-run checkpoint and pairing key are not exported.
        return report


def demo(output,*,interrupt_after=3):
    root=_fresh_dir(output);export_fixture(root/"export")
    return import_fixture(root/"export",root/"import",interrupt_after=interrupt_after)


def main(argv=None):
    p=argparse.ArgumentParser(description="Original selected synthetic localhost Review Capsule fixture")
    sub=p.add_subparsers(dest="command",required=True)
    e=sub.add_parser("export",help="create a fresh original fixture export");e.add_argument("--output",type=Path,required=True)
    i=sub.add_parser("import",help="verify own export, interrupt/restart/resume locally");i.add_argument("--source",type=Path,required=True);i.add_argument("--output",type=Path,required=True);i.add_argument("--interrupt-after",type=int,default=3)
    d=sub.add_parser("demo",help="export + actual local reconnect + verified preview");d.add_argument("--output",type=Path,required=True);d.add_argument("--interrupt-after",type=int,default=3)
    args=p.parse_args(argv)
    try:
        if args.command=="export":r=export_fixture(args.output)
        elif args.command=="import":r=import_fixture(args.source,args.output,interrupt_after=args.interrupt_after)
        else:r=demo(args.output,interrupt_after=args.interrupt_after)
    except (TransferError,ValueError,TypeError,OSError,OverflowError):print("LOCAL_FIXTURE_TRANSFER_UNAVAILABLE",file=__import__("sys").stderr);return 2
    print(json.dumps(r,sort_keys=True,indent=2));return 0


if __name__=="__main__":raise SystemExit(main())
