"""Canonical selected-artifact manifest, metadata only; no file/network access."""
from __future__ import annotations
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

MAX_ARTIFACTS = 64
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_CHUNK_BYTES = 1024 * 1024
MAX_CHUNKS_PER_ARTIFACT = 4096
MAX_CHUNKS = 8192
MAX_GENERATION = 2**53 - 1
SCHEMA = "review-capsule.manifest.v1"
MEDIA_TYPES = frozenset(("text/plain","image/png","image/jpeg","application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/octet-stream"))
TRANSPORTS = frozenset(("direct","p2p","relay"))
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)
_HASH = re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
EMPTY_SHA256 = sha256(b"").hexdigest()


class CapsuleError(ValueError):
    """Stable error code; does not include supplied opaque identities or bytes."""


def canonical_id(value):
    if type(value) is not str or not _ID.fullmatch(value):
        raise CapsuleError("invalid_identity")
    return value


def digest_id(value):
    if type(value) is not str or not _HASH.fullmatch(value):
        raise CapsuleError("invalid_digest")
    return value


def bounded_int(value,low,high):
    if type(value) is not int or not low<=value<=high:
        raise CapsuleError("invalid_integer")
    return value


def canonical_json(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def content_sha256(data):
    if type(data) is not bytes or len(data)>MAX_ARTIFACT_BYTES:
        raise CapsuleError("invalid_selected_bytes")
    return sha256(data).hexdigest()


@dataclass(frozen=True,slots=True)
class Scope:
    host_id: str
    device_id: str
    run_id: str
    capsule_id: str
    host_epoch: str

    def __post_init__(self):
        for v in (self.host_id,self.device_id,self.run_id,self.capsule_id,self.host_epoch): canonical_id(v)

    @property
    def key(self):
        return self.host_id,self.device_id,self.run_id,self.capsule_id,self.host_epoch


@dataclass(frozen=True,slots=True)
class ArtifactSpec:
    artifact_id: str
    media_type: str
    size_bytes: int
    sha256: str
    chunk_size: int
    chunk_sha256: tuple[str,...]

    def __post_init__(self):
        canonical_id(self.artifact_id)
        if type(self.media_type) is not str or self.media_type not in MEDIA_TYPES:
            raise CapsuleError("unsupported_media_type")
        bounded_int(self.size_bytes,0,MAX_ARTIFACT_BYTES)
        bounded_int(self.chunk_size,1,MAX_CHUNK_BYTES)
        digest_id(self.sha256)
        expected=(self.size_bytes+self.chunk_size-1)//self.chunk_size
        if type(self.chunk_sha256) is not tuple or len(self.chunk_sha256)!=expected or expected>MAX_CHUNKS_PER_ARTIFACT:
            raise CapsuleError("invalid_chunk_inventory")
        for h in self.chunk_sha256: digest_id(h)
        if self.size_bytes==0 and self.sha256!=EMPTY_SHA256:
            raise CapsuleError("invalid_empty_digest")

    @property
    def chunk_count(self): return len(self.chunk_sha256)

    def chunk_length(self,index):
        bounded_int(index,0,self.chunk_count-1)
        return min(self.chunk_size,self.size_bytes-index*self.chunk_size)

    @classmethod
    def from_bytes(cls,artifact_id,media_type,data,*,chunk_size=64*1024):
        """Explicit selected fixture bytes only. Never reads a path."""
        digest=content_sha256(data)
        bounded_int(chunk_size,1,MAX_CHUNK_BYTES)
        if (len(data)+chunk_size-1)//chunk_size>MAX_CHUNKS_PER_ARTIFACT:
            raise CapsuleError("invalid_chunk_inventory")
        chunks=tuple(sha256(data[i:i+chunk_size]).hexdigest() for i in range(0,len(data),chunk_size))
        return cls(artifact_id,media_type,len(data),digest,chunk_size,chunks)


@dataclass(frozen=True,slots=True)
class Manifest:
    scope: Scope
    artifacts: tuple[ArtifactSpec,...]

    def __post_init__(self):
        if type(self.scope) is not Scope or type(self.artifacts) is not tuple or not 1<=len(self.artifacts)<=MAX_ARTIFACTS:
            raise CapsuleError("invalid_manifest")
        if any(type(a) is not ArtifactSpec for a in self.artifacts):
            raise CapsuleError("invalid_artifact")
        if len({a.artifact_id for a in self.artifacts})!=len(self.artifacts):
            raise CapsuleError("duplicate_artifact")
        if sum(a.size_bytes for a in self.artifacts)>MAX_TOTAL_BYTES or sum(a.chunk_count for a in self.artifacts)>MAX_CHUNKS:
            raise CapsuleError("manifest_capacity_exceeded")

    def payload(self):
        return {"schema":SCHEMA,"scope":asdict(self.scope),"artifacts":[asdict(a) for a in self.artifacts]}

    @property
    def manifest_sha256(self): return sha256(canonical_json(self.payload())).hexdigest()

    @property
    def digest(self): return self.manifest_sha256

    @property
    def size_bytes(self): return sum(a.size_bytes for a in self.artifacts)

    def artifact(self,artifact_id):
        canonical_id(artifact_id)
        for a in self.artifacts:
            if a.artifact_id==artifact_id: return a
        raise CapsuleError("unknown_artifact")


@dataclass(frozen=True,slots=True)
class TransferBinding:
    scope: Scope
    generation: int
    connection_id: str
    transport: str

    def __post_init__(self):
        if type(self.scope) is not Scope: raise CapsuleError("invalid_scope")
        bounded_int(self.generation,1,MAX_GENERATION)
        canonical_id(self.connection_id)
        if type(self.transport) is not str or self.transport not in TRANSPORTS:
            raise CapsuleError("invalid_transport")
