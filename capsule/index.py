"""Bounded, in-memory selected-artifact index for explicit offline fixtures.

An independently reviewed link module supplies a mapped fixture observation.
This index checks the actual selected bytes against the manifest but retains
only metadata. Nothing is shared externally, opened, rendered, or executed.
A caller must not treat a fixture observation as real transport/authentication.
"""
from __future__ import annotations
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from threading import RLock
from .manifest import (ArtifactSpec,CapsuleError,Manifest,Scope,TransferBinding,
    MAX_GENERATION,MAX_CHUNKS,MAX_TOTAL_BYTES,bounded_int,canonical_id,digest_id,content_sha256)

SCHEMA="review-capsule.status.v1"
MAX_CAPSULES=128
MAX_INDEX_ARTIFACTS=1024
MAX_INDEX_CHUNKS=32768
MAX_GENERATIONS=4096
MAX_CLOCK=2**53-1
LINK_STATES=frozenset(("disconnected","connecting","resync_required","connected","stale","unknown"))


@dataclass(frozen=True,slots=True)
class LinkObservation:
    binding: TransferBinding
    sequence: int
    observed_ms: int
    state: str
    connected_observed: bool

    def __post_init__(self):
        if type(self.binding) is not TransferBinding: raise CapsuleError("invalid_transfer_binding")
        bounded_int(self.sequence,1,MAX_CLOCK); bounded_int(self.observed_ms,0,MAX_CLOCK)
        if type(self.state) is not str or self.state not in LINK_STATES or type(self.connected_observed) is not bool:
            raise CapsuleError("invalid_link_observation")
        if self.connected_observed != (self.state=="connected"):
            raise CapsuleError("incoherent_connection_observation")


@dataclass(frozen=True,slots=True)
class RetainedChunk:
    artifact_id: str
    index: int
    data: bytes


@dataclass(slots=True)
class _Progress:
    receipts: set[int]=field(default_factory=set)
    verified: bool=False


@dataclass(slots=True)
class _Capsule:
    manifest: Manifest
    binding: TransferBinding|None=None
    binding_started_ms: int|None=None
    observation: LinkObservation|None=None
    confirmed: bool=False
    retired: bool=False
    used_connections: set[str]=field(default_factory=set)
    progress: dict[str,_Progress]=field(default_factory=dict)


class CapsuleIndex:
    """Single local fixture index, no durable authority or active transport.

    register(manifest): immutable selected artifact declaration, idempotent.
    begin(binding): fence old connection generation, require fresh link/resync.
    observe(LinkObservation): exact bound fresh synthetic transport observation.
    confirm_manifest(binding,digest,retained): revalidate actual retained bytes.
    record_chunk(...,data): verify exact chunk bytes; duplicate is idempotent.
    verify_artifact(...,data): final whole SHA/size plus each chunk, never opens it.
    snapshot(now_ms): bounded metadata. Time is one virtual fixture timeline.
    """

    def __init__(self,*,max_age_ms=2500):
        self.max_age_ms=bounded_int(max_age_ms,1,300_000)
        self._entries={}
        self._current={}
        self._clock=0
        self._sequence=0
        self._lock=RLock()

    @staticmethod
    def _stable(scope):
        return scope.key[:-1]

    def _time(self,now):
        now=bounded_int(now,0,MAX_CLOCK)
        if now<self._clock: raise CapsuleError("fixture_clock_rollback")
        self._clock=now

    def _bump(self):
        if self._sequence>=MAX_CLOCK: raise CapsuleError("index_sequence_exhausted")
        self._sequence+=1

    def _entry(self,scope):
        if type(scope) is not Scope: raise CapsuleError("invalid_scope")
        e=self._entries.get(scope.key)
        if e is None: raise CapsuleError("unknown_capsule")
        return e

    def _current_entry(self,binding):
        if type(binding) is not TransferBinding: raise CapsuleError("invalid_transfer_binding")
        e=self._entry(binding.scope)
        if e.retired or e.binding!=binding: raise CapsuleError("stale_or_foreign_transfer")
        return e

    def register(self,manifest,*,replace_current=False):
        if type(manifest) is not Manifest or type(replace_current) is not bool: raise CapsuleError("invalid_manifest")
        with self._lock:
            key=manifest.scope.key
            existing=self._entries.get(key)
            if existing is not None:
                if existing.retired: raise CapsuleError("retired_host_epoch")
                if existing.manifest!=manifest: raise CapsuleError("manifest_identity_conflict")
                return manifest.manifest_sha256
            if (len(self._entries)>=MAX_CAPSULES
                    or sum(len(e.manifest.artifacts) for e in self._entries.values())+len(manifest.artifacts)>MAX_INDEX_ARTIFACTS
                    or sum(sum(a.chunk_count for a in e.manifest.artifacts) for e in self._entries.values())+sum(a.chunk_count for a in manifest.artifacts)>MAX_INDEX_CHUNKS):
                raise CapsuleError("index_capacity_exceeded")
            stable=self._stable(manifest.scope)
            prior=self._current.get(stable)
            if prior is not None and not replace_current:
                raise CapsuleError("explicit_host_epoch_replacement_required")
            self._bump()
            if prior is not None:
                # Host incarnation explicitly changed: old bytes remain indexed
                # as stale, never relabeled for the new epoch.
                old=self._entries[prior]
                old.retired=True; old.confirmed=False
            self._entries[key]=_Capsule(manifest,progress={a.artifact_id:_Progress() for a in manifest.artifacts})
            self._current[stable]=key
            return manifest.manifest_sha256

    def begin(self,binding,*,now_ms):
        if type(binding) is not TransferBinding: raise CapsuleError("invalid_transfer_binding")
        with self._lock:
            self._time(now_ms); e=self._entry(binding.scope)
            if e.retired: raise CapsuleError("retired_host_epoch")
            if e.binding==binding: return False  # explicit replay, no readiness reset
            expected=1 if e.binding is None else e.binding.generation+1
            if (binding.generation!=expected or binding.connection_id in e.used_connections
                    or len(e.used_connections)>=MAX_GENERATIONS):
                raise CapsuleError("transfer_generation_conflict")
            self._bump()
            e.binding=binding; e.binding_started_ms=now_ms; e.observation=None; e.confirmed=False
            e.used_connections.add(binding.connection_id)
            return True

    def _link_state(self,e,now):
        if e.retired: return "stale"
        if e.binding is None: return "disconnected"
        if e.observation is None: return "connecting"
        o=e.observation
        if now-o.observed_ms>self.max_age_ms: return "stale"
        if o.state=="connected": return "connected" if e.confirmed else "resync_required"
        return o.state

    def observe(self,observation,*,now_ms):
        if type(observation) is not LinkObservation: raise CapsuleError("invalid_link_observation")
        with self._lock:
            self._time(now_ms); e=self._current_entry(observation.binding)
            if (e.binding_started_ms is None or observation.observed_ms<e.binding_started_ms
                    or not 0<=now_ms-observation.observed_ms<=self.max_age_ms):
                raise CapsuleError("stale_or_future_observation")
            if e.observation==observation: return False
            old=e.observation
            if old is not None and (observation.sequence<=old.sequence or observation.observed_ms<=old.observed_ms):
                raise CapsuleError("link_observation_replay")
            old_live=self._link_state(e,now_ms)=="connected"
            self._bump(); e.observation=observation
            # Every disconnect/expiry requires explicit fresh manifest resync.
            e.confirmed=old_live and observation.state=="connected"
            return True

    @staticmethod
    def _chunk(spec,index,data):
        if type(data) is not bytes or len(data)!=spec.chunk_length(index):
            raise CapsuleError("chunk_length_mismatch")
        if sha256(data).hexdigest()!=spec.chunk_sha256[index]:
            raise CapsuleError("chunk_digest_mismatch")

    def confirm_manifest(self,binding,manifest_sha256,retained=(),*,now_ms):
        """Revalidate all previously retained chunk bytes on current generation.

        No new chunk is accepted here. An absent or corrupt retained chunk
        never creates a claim that it is present. Caller must explicitly
        supply exact selected bytes; this index does not store or fetch them.
        """
        digest_id(manifest_sha256)
        if type(retained) is not tuple or len(retained)>MAX_CHUNKS: raise CapsuleError("invalid_retained_inventory")
        with self._lock:
            self._time(now_ms); e=self._current_entry(binding)
            if manifest_sha256!=e.manifest.manifest_sha256: raise CapsuleError("manifest_digest_mismatch")
            if (self._link_state(e,now_ms) not in ("resync_required","connected")
                    or e.observation is None or not e.observation.connected_observed):
                raise CapsuleError("link_not_ready_for_resync")
            expected={(aid,index) for aid,p in e.progress.items() for index in p.receipts}
            if len(retained)!=len(expected): raise CapsuleError("retained_inventory_mismatch")
            seen=set()
            for item in retained:
                if type(item) is not RetainedChunk: raise CapsuleError("invalid_retained_chunk")
                canonical_id(item.artifact_id)
                spec=e.manifest.artifact(item.artifact_id)
                bounded_int(item.index,0,spec.chunk_count-1)
                key=(item.artifact_id,item.index)
                if key not in expected or key in seen: raise CapsuleError("retained_inventory_mismatch")
                self._chunk(spec,item.index,item.data); seen.add(key)
            if e.confirmed: return False
            self._bump(); e.confirmed=True
            return True

    def _ready(self,binding,now):
        self._time(now); e=self._current_entry(binding)
        if self._link_state(e,now)!="connected":
            raise CapsuleError("transfer_not_fresh_or_resynced")
        return e

    def record_chunk(self,binding,artifact_id,index,data,*,now_ms):
        """Actual selected chunk bytes are checked but not retained."""
        with self._lock:
            e=self._ready(binding,now_ms); spec=e.manifest.artifact(artifact_id)
            self._chunk(spec,index,data)
            p=e.progress[artifact_id]
            if index in p.receipts: return False
            self._bump(); p.receipts.add(index)
            return True

    def verify_artifact(self,binding,artifact_id,data,*,now_ms):
        """Final actual assembled selected bytes, not a claimed receipt."""
        with self._lock:
            e=self._ready(binding,now_ms); spec=e.manifest.artifact(artifact_id); p=e.progress[artifact_id]
            if len(p.receipts)!=spec.chunk_count: raise CapsuleError("incomplete_chunks")
            if type(data) is not bytes or len(data)!=spec.size_bytes or content_sha256(data)!=spec.sha256:
                raise CapsuleError("artifact_digest_or_size_mismatch")
            for index in range(spec.chunk_count):
                start=index*spec.chunk_size
                self._chunk(spec,index,data[start:start+spec.chunk_length(index)])
            if p.verified: return False
            self._bump(); p.verified=True
            return True

    def snapshot(self,*,now_ms=None):
        """Metadata only. Explicit query time advances virtual clock floor."""
        with self._lock:
            self._time(self._clock if now_ms is None else now_ms)
            capsules=[]
            for _,e in sorted(self._entries.items()):
                link=self._link_state(e,self._clock)
                stale=(e.binding is not None and link!="connected") or e.retired
                artifacts=[]
                for a in e.manifest.artifacts:
                    p=e.progress[a.artifact_id]
                    integrity="verified" if p.verified else ("partial" if p.receipts else "selected")
                    row={"artifact_id":a.artifact_id,"media_type":a.media_type,"size_bytes":a.size_bytes,
                         "sha256":a.sha256,"chunk_size":a.chunk_size,"chunk_count":a.chunk_count,
                         "received_chunks":len(p.receipts),"verified_bytes":sum(a.chunk_length(i) for i in p.receipts),
                         "integrity_state":integrity,"state":"stale" if stale else integrity,
                         "preview_kind":"unavailable"}
                    artifacts.append(row)
                state="verified" if all(a["integrity_state"]=="verified" for a in artifacts) else ("partial" if any(a["integrity_state"]!="selected" for a in artifacts) else "selected")
                b=e.binding; capsules.append({**asdict(e.manifest.scope),"manifest_sha256":e.manifest.manifest_sha256,
                    "generation":None if b is None else b.generation,
                    "connection_id":None if b is None else b.connection_id,
                    "transport":None if b is None else b.transport,"link_state":link,
                    "state":"stale" if stale else state,"artifact_count":len(artifacts),"size_bytes":e.manifest.size_bytes,
                    "verified_bytes":sum(a["verified_bytes"] for a in artifacts),"artifacts":artifacts})
            return {"schema":SCHEMA,"mode":"offline_fixture","sequence":self._sequence,
                    "live_ready":False,"authorized":False,"shared":False,"capsules":capsules}
