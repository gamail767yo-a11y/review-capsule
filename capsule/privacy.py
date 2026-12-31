"""Clean-room, fixture-only Review Capsule privacy/share-preview contract.

Explicit selected manifest metadata only. No arbitrary path, file discovery,
content read, rendering, active-content scan, transfer, networking or sharing.
HMAC aliases hide raw metadata in previews; they are not signatures, access
tokens, encryption, proof of recipient identity, or authorization. Trusted
operator supplies exact scope, selected manifest and intended-recipient IDs.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import hmac
import json
import re
import threading

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z",re.ASCII)
_SHA = re.compile(r"[a-f0-9]{64}\Z")
_ALIAS = re.compile(r"(?:scope|selection|artifact|recipient|offer|receipt|source|capsule|manifest):[a-f0-9]{32}\Z")
_MAX_N = 2**53-1
_MAX_ARTIFACTS = 64
_MAX_SIZE = 16*1024*1024
_MAX_TOTAL = 64*1024*1024
_MAX_CHUNK = 1024*1024
_MAX_CHUNKS = 4096
_MAX_TOTAL_CHUNKS = 8192
_MAX_TTL = 86400
_EMPTY_SHA256=hashlib.sha256(b"").hexdigest()
_MEDIA = frozenset((
    "text/plain","image/png","image/jpeg","application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/octet-stream"))
_LABELS = {
    "text/plain":"Text", "image/png":"PNG image", "image/jpeg":"JPEG image",
    "application/pdf":"PDF", "application/vnd.openxmlformats-officedocument.wordprocessingml.document":"Word document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":"Spreadsheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation":"Presentation",
    "application/octet-stream":"Binary artifact",
}
_TRANSPORT = frozenset(("direct","p2p","relay"))
_FIELDS = frozenset(("artifact_id","media_type","size_bytes","sha256","chunk_size","chunk_sha256"))


class PrivacyError(ValueError):
    """Stable generic error; never embeds raw input."""


def _id(v):
    return type(v) is str and _ID.fullmatch(v) is not None


def _sha(v):
    return type(v) is str and _SHA.fullmatch(v) is not None


def _int(v,*,low=0,high=_MAX_N):
    return type(v) is int and low<=v<=high


def _enum(v,choices):
    return type(v) is str and v in choices


def _alias_key(key):
    if type(key) is not bytes or not 32<=len(key)<=64:
        raise PrivacyError("trusted_alias_key_required")


def _canonical(value):
    try:
        return json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(",",":"),
                          allow_nan=False).encode("ascii")
    except (TypeError,ValueError,UnicodeError,RecursionError):
        raise PrivacyError("invalid_fixture_metadata") from None


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _alias(key,kind,value):
    _alias_key(key)
    return kind+":"+hmac.new(key,_canonical(("review-capsule-preview-v1",kind,value)),
                            hashlib.sha256).hexdigest()[:32]


def _alias_shape(value,kind):
    return (type(value) is str and value.startswith(kind+":") and
            _ALIAS.fullmatch(value) is not None)


def _alias_same(a,b,kind):
    return _alias_shape(a,kind) and _alias_shape(b,kind) and hmac.compare_digest(a,b)


def _flags():
    # These flags are fixed by the actual capability of this module. Do not
    # turn a declared artifact or a preview receipt into an integrity/privacy
    # assessment, authenticated recipient, or share authority.
    return {"mode":"fixture_preview","simulated":True,"read_only":True,
            "shared":False,"action_authorized":False,"executed":False,
            "recipient_authenticated":False,"integrity_verified":False,
            "privacy_verified":False,"content_inspected":False,
            "active_content_assessed":False,"rendered":False,
            "transport_verified":False}


@dataclass(frozen=True,order=True)
class Scope:
    host_id: str
    device_id: str
    run_id: str
    capsule_id: str
    host_epoch: str
    generation: int

    def __post_init__(self):
        if not all(_id(v) for v in (self.host_id,self.device_id,self.run_id,
                                   self.capsule_id,self.host_epoch)) or not _int(self.generation,low=1):
            raise PrivacyError("invalid_fixture_scope")

    @property
    def base(self):
        return self.host_id,self.device_id,self.run_id,self.capsule_id

    def fields(self):
        return (*self.base,self.host_epoch,self.generation)


@dataclass(frozen=True,order=True)
class Recipient:
    """Declared single recipient scope, never authenticated by this adapter."""
    host_id: str
    device_id: str
    recipient_id: str

    def __post_init__(self):
        if not all(_id(v) for v in (self.host_id,self.device_id,self.recipient_id)):
            raise PrivacyError("invalid_recipient_scope")

    def fields(self):
        return self.host_id,self.device_id,self.recipient_id


@dataclass(frozen=True)
class SelectedArtifact:
    """Exact manifest declaration; no path, title, content or implicit file."""
    artifact_id: str
    media_type: str
    size_bytes: int
    sha256: str
    chunk_size: int
    chunk_sha256: tuple[str,...]

    def __post_init__(self):
        if (not _id(self.artifact_id) or not _enum(self.media_type,_MEDIA) or
                not _int(self.size_bytes,high=_MAX_SIZE) or
                not _sha(self.sha256) or not _int(self.chunk_size,low=1,high=_MAX_CHUNK)
                or type(self.chunk_sha256) is not tuple or len(self.chunk_sha256)>_MAX_CHUNKS):
            raise PrivacyError("invalid_selected_artifact")
        count=(self.size_bytes+self.chunk_size-1)//self.chunk_size
        if (len(self.chunk_sha256)!=count or any(not _sha(v) for v in self.chunk_sha256) or
                self.size_bytes==0 and self.sha256!=_EMPTY_SHA256):
            raise PrivacyError("invalid_selected_chunk_inventory")

    def fields(self):
        return (self.artifact_id,self.media_type,self.size_bytes,self.sha256,
                self.chunk_size,self.chunk_sha256)

    @classmethod
    def from_manifest(cls,fields):
        """Explicit exact-key adapter; never inspect arbitrary object fields."""
        if type(fields) is not dict or fields.keys()!=_FIELDS:
            raise PrivacyError("invalid_selected_manifest_fields")
        chunks=fields["chunk_sha256"]
        if type(chunks) not in (list,tuple) or len(chunks)>_MAX_CHUNKS:
            raise PrivacyError("invalid_selected_chunk_inventory")
        return cls(fields["artifact_id"],fields["media_type"],fields["size_bytes"],
                   fields["sha256"],fields["chunk_size"],tuple(chunks))


@dataclass(frozen=True)
class _Selection:
    scope: Scope
    artifacts: tuple[SelectedArtifact,...]
    fingerprint: str


@dataclass(frozen=True)
class _Offer:
    scope: Scope
    recipient: Recipient
    offer_id: str
    selection_fingerprint: str
    chosen: tuple[SelectedArtifact,...]
    transport: str
    fingerprint: str
    issued_at: int
    expires_at: int
    reviewed: bool = False
    revoked: bool = False


def _scope(scope):
    if type(scope) is not Scope:
        raise PrivacyError("invalid_fixture_scope")
    Scope.__post_init__(scope)
    # Reconstruct immutable data from exact typed scalars, rather than expose or
    # retain a caller object (frozen dataclasses are not a trust boundary).
    return Scope(*scope.fields())


def _recipient(recipient):
    if type(recipient) is not Recipient:
        raise PrivacyError("invalid_recipient_scope")
    Recipient.__post_init__(recipient)
    return Recipient(*recipient.fields())


def _artifact(artifact):
    if type(artifact) is not SelectedArtifact:
        raise PrivacyError("invalid_selected_artifact")
    SelectedArtifact.__post_init__(artifact)
    return SelectedArtifact(*artifact.fields())


def _selection(scope,artifacts):
    scope=_scope(scope)
    if type(artifacts) not in (tuple,list) or not 1<=len(artifacts)<=_MAX_ARTIFACTS:
        raise PrivacyError("invalid_explicit_selection")
    # Snapshot caller's bounded explicit list; preserve manifest order with
    # no expansion, default selection or path interpretation.
    supplied=tuple(artifacts)
    if not 1<=len(supplied)<=_MAX_ARTIFACTS:
        raise PrivacyError("invalid_explicit_selection")
    rows=tuple(_artifact(a) for a in supplied)
    if (len({a.artifact_id for a in rows})!=len(rows) or
            sum(a.size_bytes for a in rows)>_MAX_TOTAL or
            sum(len(a.chunk_sha256) for a in rows)>_MAX_TOTAL_CHUNKS):
        raise PrivacyError("selection_inventory_conflict_or_bound")
    # Match the explicit core manifest contract (epoch included, connection
    # generation separately bound by aliases). No file content is read.
    fingerprint=_digest({"schema":"review-capsule.manifest.v1",
                         "scope":dict(zip(("host_id","device_id","run_id","capsule_id","host_epoch"),
                                           scope.fields()[:5])),
                         "artifacts":[dict(zip(("artifact_id","media_type","size_bytes","sha256",
                                                "chunk_size","chunk_sha256"),a.fields())) for a in rows]})
    return _Selection(scope,rows,fingerprint)


def _scope_alias(selection,key):
    return _alias(key,"scope",selection.scope.fields())


def _selection_alias(selection,key):
    return _alias(key,"selection",(selection.scope.fields(),selection.fingerprint))


def _visible_descriptor(artifact):
    return (artifact.artifact_id,artifact.sha256,artifact.media_type,artifact.size_bytes,
            artifact.chunk_size,len(artifact.chunk_sha256))


def _manifest_alias(selection,key):
    return _alias(key,"manifest",(selection.scope.fields(),selection.fingerprint,
                                 tuple(_visible_descriptor(a) for a in selection.artifacts)))


def _artifact_alias(selection,artifact,key):
    # Include manifest fingerprint so an alias cannot silently move between
    # generations, host/device/run/capsule or changed metadata.
    return _alias(key,"artifact",(selection.scope.fields(),selection.fingerprint,_visible_descriptor(artifact)))


def _artifact_view(selection,artifact,key):
    artifact=_artifact(artifact)
    return {"artifact_alias":_artifact_alias(selection,artifact,key),
            "declared_media_type":artifact.media_type,
            "label":_LABELS[artifact.media_type],
            "declared_size_bytes":artifact.size_bytes,
            "declared_chunk_count":len(artifact.chunk_sha256),
            "preview_kind":"unavailable","integrity_verified":False,
            "privacy_verified":False,"content_inspected":False,
            "active_content_assessed":False}


def _selected_view(selection,key,*,status="selection_preview",duplicate=False):
    rows=tuple(_artifact_view(selection,a,key) for a in selection.artifacts)
    aliases=[row["artifact_alias"] for row in rows]
    if len(set(aliases))!=len(aliases):
        raise PrivacyError("opaque_alias_collision")
    return {**_flags(),"status":status,"duplicate":duplicate,
            "scope_alias":_scope_alias(selection,key),"generation":selection.scope.generation,
            "selection_alias":_selection_alias(selection,key),"manifest_alias":_manifest_alias(selection,key),
            "artifact_count":len(rows),
            "declared_size_bytes":sum(a.size_bytes for a in selection.artifacts),
            "artifacts":rows}


def public_selection(scope,artifacts,*,alias_key):
    """Pure selected manifest metadata projection. No byte inspection."""
    _alias_key(alias_key)
    return _selected_view(_selection(scope,artifacts),alias_key)


def _hold(reason):
    # No previous offer/selection/receipt/artifact/recipient metadata leaks on
    # wrong recipient, scope, or stale selectors.
    return {**_flags(),"status":"hold","reason":reason,"duplicate":False}


def _offer_alias(offer,key):
    return _alias(key,"offer",(offer.scope.fields(),offer.offer_id,offer.fingerprint))


def _receipt_alias(offer,key):
    return _alias(key,"receipt",(offer.scope.fields(),offer.recipient.fields(),offer.offer_id,
                                 offer.fingerprint,offer.issued_at,offer.expires_at))


def _offer_view(selection,offer,key,*,status,duplicate=False):
    return {**_flags(),"status":status,"duplicate":duplicate,
            "scope_alias":_scope_alias(selection,key),"selection_alias":_selection_alias(selection,key),
            "manifest_alias":_manifest_alias(selection,key),"offer_alias":_offer_alias(offer,key),"receipt_alias":_receipt_alias(offer,key),
            "recipient_alias":_alias(key,"recipient",(offer.scope.fields(),offer.recipient.fields())),
            "declared_transport":offer.transport,"expires_at":offer.expires_at,
            "artifact_count":len(offer.chosen),
            "declared_size_bytes":sum(a.size_bytes for a in offer.chosen),
            "artifacts":tuple(_artifact_view(selection,a,key) for a in offer.chosen)}


class SharePreviewLedger:
    """Bounded in-memory declaration ledger, no real share API.

    Explicit current manifest per base scope; host-epoch transitions need exact
    prior selection and never return to a used epoch. Within an epoch,
    generation increases. Revoke/expiry/selection replacement invalidates all
    old receipt previews. The operator's declared recipient is not authenticated.
    """
    def __init__(self,*,alias_key,max_scopes=1024,max_versions=4096,max_offers=4096,
                 max_manifest_artifacts=4096,max_manifest_chunks=32768):
        _alias_key(alias_key)
        if any(not _int(v,low=1,high=65536) for v in (max_scopes,max_versions,max_offers,
                                                  max_manifest_artifacts,max_manifest_chunks)):
            raise PrivacyError("invalid_fixture_capacity")
        self._key=alias_key
        self._max_scopes=max_scopes
        self._max_versions=max_versions
        self._max_offers=max_offers
        self._max_manifest_artifacts=max_manifest_artifacts
        self._max_manifest_chunks=max_manifest_chunks
        self._manifest_artifacts=0
        self._manifest_chunks=0
        self._current={}
        self._epochs={}
        self._offers={}
        self._versions=0
        self._floor=0
        self._lock=threading.RLock()

    def _now(self,now):
        if not _int(now) or now<self._floor:
            raise PrivacyError("fixture_clock_rollback")
        self._floor=now

    def _has_capacity(self,selection):
        return (self._versions<self._max_versions and
                self._manifest_artifacts+len(selection.artifacts)<=self._max_manifest_artifacts and
                self._manifest_chunks+sum(len(a.chunk_sha256) for a in selection.artifacts)<=self._max_manifest_chunks)

    def _record_version(self,selection):
        self._versions+=1
        self._manifest_artifacts+=len(selection.artifacts)
        self._manifest_chunks+=sum(len(a.chunk_sha256) for a in selection.artifacts)

    def declare_selection(self,scope,artifacts,*,now):
        """First selection only; exact repeat idempotent, replacement explicit."""
        selection=_selection(scope,artifacts)
        with self._lock:
            self._now(now)
            old=self._current.get(selection.scope.base)
            if old is not None:
                if selection==old:
                    return _selected_view(old,self._key,duplicate=True)
                return _hold("selection_replacement_required")
            if len(self._current)>=self._max_scopes or not self._has_capacity(selection):
                return _hold("selection_capacity")
            # Validate public alias inventory before creating state.
            view=_selected_view(selection,self._key)
            self._current[selection.scope.base]=selection
            self._epochs[selection.scope.base]={selection.scope.host_epoch}
            self._record_version(selection)
            return view

    def replace_selection(self,previous_scope,scope,artifacts,*,expected_selection_alias,now):
        previous=_scope(previous_scope)
        selection=_selection(scope,artifacts)
        with self._lock:
            self._now(now)
            old=self._current.get(previous.base)
            if (old is None or old.scope!=previous or selection.scope.base!=previous.base
                    or not _alias_same(expected_selection_alias,_selection_alias(old,self._key),"selection")):
                return _hold("unknown_or_stale_selection")
            if selection==old:
                return _selected_view(old,self._key,duplicate=True)
            new=selection.scope
            if ((new.host_epoch==previous.host_epoch and new.generation<=previous.generation) or
                    (new.host_epoch!=previous.host_epoch and
                     new.host_epoch in self._epochs[previous.base])):
                return _hold("stale_selection_generation_or_epoch")
            if not self._has_capacity(selection):
                return _hold("selection_capacity")
            view=_selected_view(selection,self._key)
            self._current[previous.base]=selection
            self._epochs[previous.base].add(new.host_epoch)
            self._record_version(selection)
            return view

    def _current_selection(self,scope):
        selection=self._current.get(scope.base)
        return selection if selection is not None and selection.scope==scope else None

    def _live(self,offer,now):
        selection=self._current_selection(offer.scope)
        if (offer.revoked or now>=offer.expires_at or selection is None or
                selection.fingerprint!=offer.selection_fingerprint):
            return None
        return selection

    def prepare_offer(self,scope,recipient,*,offer_id,selection_alias,artifact_aliases,
                      transport,ttl,now):
        """Explicit nonempty allowlisted artifact subset. Preview only."""
        scope=_scope(scope)
        recipient=_recipient(recipient)
        if (not _id(offer_id) or not _enum(transport,_TRANSPORT) or
                not _int(ttl,low=1,high=_MAX_TTL) or type(artifact_aliases) not in (list,tuple)
                or not 1<=len(artifact_aliases)<=_MAX_ARTIFACTS):
            raise PrivacyError("invalid_explicit_offer_selection")
        wanted=tuple(artifact_aliases)
        if not 1<=len(wanted)<=_MAX_ARTIFACTS or any(not _alias_shape(v,"artifact") for v in wanted):
            raise PrivacyError("invalid_explicit_offer_selection")
        if len(set(wanted))!=len(wanted):
            raise PrivacyError("duplicate_selected_artifact")
        with self._lock:
            self._now(now)
            if now>_MAX_N-ttl:
                raise PrivacyError("invalid_offer_deadline")
            selection=self._current_selection(scope)
            if selection is None or not _alias_same(selection_alias,_selection_alias(selection,self._key),"selection"):
                return _hold("unknown_or_stale_selection")
            choices={_artifact_alias(selection,a,self._key):a for a in selection.artifacts}
            if len(choices)!=len(selection.artifacts) or any(v not in choices for v in wanted):
                return _hold("selection_not_allowlisted")
            chosen=tuple(choices[v] for v in wanted)
            fingerprint=_digest(("offer-preview",scope.fields(),recipient.fields(),offer_id,
                                 selection.fingerprint,[a.fields() for a in chosen],transport,ttl))
            k=(scope.base,offer_id)
            old=self._offers.get(k)
            if old is not None:
                if old.fingerprint!=fingerprint or old.scope!=scope or old.recipient!=recipient:
                    return _hold("unknown_or_conflicting_offer")
                if self._live(old,now) is None:
                    return _hold("stale_or_revoked_offer")
                return _offer_view(selection,old,self._key,status="offer_preview",duplicate=True)
            if len(self._offers)>=self._max_offers:
                return _hold("offer_capacity")
            offer=_Offer(scope,recipient,offer_id,selection.fingerprint,chosen,transport,
                         fingerprint,now,now+ttl)
            view=_offer_view(selection,offer,self._key,status="offer_preview")
            self._offers[k]=offer
            return view

    def review_offer(self,scope,recipient,*,offer_id,expected_receipt_alias,now):
        """Exact scoped receipt preview. Never shares or returns authority."""
        scope=_scope(scope)
        recipient=_recipient(recipient)
        if not _id(offer_id):
            raise PrivacyError("invalid_offer_id")
        with self._lock:
            self._now(now)
            k=(scope.base,offer_id)
            offer=self._offers.get(k)
            if (offer is None or offer.scope!=scope or offer.recipient!=recipient or
                    not _alias_same(expected_receipt_alias,_receipt_alias(offer,self._key),"receipt")):
                return _hold("unknown_or_mismatched_offer")
            selection=self._live(offer,now)
            if selection is None:
                return _hold("stale_or_revoked_offer")
            duplicate=offer.reviewed
            result=_offer_view(selection,offer,self._key,status="receipt_preview",duplicate=duplicate)
            if not duplicate:
                self._offers[k]=replace(offer,reviewed=True)
            return result

    def revoke_offer(self,scope,recipient,*,offer_id,expected_receipt_alias,now):
        """Revoke local preview record only; no external message/action."""
        scope=_scope(scope)
        recipient=_recipient(recipient)
        if not _id(offer_id):
            raise PrivacyError("invalid_offer_id")
        with self._lock:
            self._now(now)
            k=(scope.base,offer_id)
            offer=self._offers.get(k)
            if (offer is None or offer.scope!=scope or offer.recipient!=recipient or
                    not _alias_same(expected_receipt_alias,_receipt_alias(offer,self._key),"receipt")):
                return _hold("unknown_or_mismatched_offer")
            duplicate=offer.revoked
            if not duplicate:
                self._offers[k]=replace(offer,revoked=True)
            return {**_flags(),"status":"revoked_preview","duplicate":duplicate}


# Explicit adapter for core's selected offline fixture status v1. It validates
# status/counter consistency; missing chunk hashes/bytes mean this projection
# cannot independently re-verify the fixture integrity claims.
_STATUS_FIELDS=frozenset(("schema","mode","sequence","live_ready","authorized","shared","capsules"))
_CAPSULE_FIELDS=frozenset(("host_id","device_id","run_id","capsule_id","host_epoch",
    "manifest_sha256","generation","connection_id","transport","link_state","state",
    "artifact_count","size_bytes","verified_bytes","artifacts"))
_STATUS_ARTIFACT_FIELDS=frozenset(("artifact_id","media_type","size_bytes","sha256",
    "chunk_size","chunk_count","received_chunks","verified_bytes","integrity_state","state","preview_kind"))
_LINK=frozenset(("disconnected","connecting","resync_required","connected","stale","unknown"))
_INTEGRITY=frozenset(("selected","partial","verified"))
_STATE=_INTEGRITY|{"stale"}
_MAX_STATUS_CAPSULES=128
_MAX_STATUS_ARTIFACTS=1024
_MAX_STATUS_CHUNKS=32768


def _exact(value,fields):
    return type(value) is dict and value.keys()==fields


def _status_artifact(row,scope,manifest,key,stale):
    if not _exact(row,_STATUS_ARTIFACT_FIELDS):
        raise PrivacyError("invalid_fixture_artifact_status")
    row=dict(row)
    if (not _exact(row,_STATUS_ARTIFACT_FIELDS) or not _id(row["artifact_id"])
            or not _enum(row["media_type"],_MEDIA) or not _sha(row["sha256"])
            or not _int(row["size_bytes"],high=_MAX_SIZE)
            or not _int(row["chunk_size"],low=1,high=_MAX_CHUNK)
            or not _int(row["chunk_count"],high=_MAX_CHUNKS)
            or not _enum(row["integrity_state"],_INTEGRITY)
            or not _enum(row["state"],_STATE) or
            type(row["preview_kind"]) is not str or row["preview_kind"]!="unavailable"):
        raise PrivacyError("invalid_fixture_artifact_status")
    size,chunk,count=row["size_bytes"],row["chunk_size"],row["chunk_count"]
    received,verified=row["received_chunks"],row["verified_bytes"]
    if (count!=(size+chunk-1)//chunk or not _int(received,high=count)
            or not _int(verified,high=size)
            or size==0 and row["sha256"]!=_EMPTY_SHA256):
        raise PrivacyError("inconsistent_fixture_artifact_counters")
    if received==0:
        possibilities={0}
    elif received==count:
        possibilities={size}
    else:
        tail=size-(count-1)*chunk
        possibilities={received*chunk,(received-1)*chunk+tail}
    integrity=row["integrity_state"]
    if (verified not in possibilities or
            integrity=="selected" and received!=0 or
            integrity=="partial" and received==0 or
            integrity=="verified" and (received!=count or verified!=size) or
            row["state"]!=("stale" if stale else integrity)):
        raise PrivacyError("inconsistent_fixture_artifact_state")
    descriptor=(row["artifact_id"],row["sha256"],row["media_type"],size,chunk,count)
    return row["artifact_id"],descriptor,{"artifact_alias":_alias(key,"artifact",(scope,manifest,descriptor)),
            "media_type":row["media_type"],"size_bytes":size,"chunk_size":chunk,
            "chunk_count":count,"received_chunks":received,"verified_bytes":verified,
            "integrity_state":integrity,"state":row["state"],"preview_kind":"unavailable"}


def _status_capsule(row,key):
    if not _exact(row,_CAPSULE_FIELDS):
        raise PrivacyError("invalid_fixture_capsule_status")
    row=dict(row)
    if (not _exact(row,_CAPSULE_FIELDS) or
            not all(_id(row[k]) for k in ("host_id","device_id","run_id","capsule_id","host_epoch"))
            or not _sha(row["manifest_sha256"]) or not _enum(row["link_state"],_LINK)
            or not _enum(row["state"],_STATE)
            or not _int(row["artifact_count"],low=1,high=_MAX_ARTIFACTS)
            or type(row["artifacts"]) is not list or len(row["artifacts"])!=row["artifact_count"]
            or not _int(row["size_bytes"],high=_MAX_TOTAL)
            or not _int(row["verified_bytes"],high=row["size_bytes"])):
        raise PrivacyError("invalid_fixture_capsule_status")
    generation,connection,transport=row["generation"],row["connection_id"],row["transport"]
    link=row["link_state"]
    if generation is None:
        if connection is not None or transport is not None or link not in ("disconnected","stale"):
            raise PrivacyError("inconsistent_fixture_link_binding")
    elif not _int(generation,low=1) or not _id(connection) or not _enum(transport,_TRANSPORT):
        raise PrivacyError("invalid_fixture_link_binding")
    stale=link=="stale" or generation is not None and link!="connected"
    scope=(row["host_id"],row["device_id"],row["run_id"],row["capsule_id"],row["host_epoch"],generation)
    manifest=row["manifest_sha256"]
    supplied=tuple(row["artifacts"])
    if len(supplied)!=row["artifact_count"]:
        raise PrivacyError("invalid_fixture_artifact_inventory")
    pairs=[_status_artifact(a,scope,manifest,key,stale) for a in supplied]
    artifacts=[public for _,_,public in pairs]
    if len({aid for aid,_,_ in pairs})!=len(artifacts) or len(
            {a["artifact_alias"] for a in artifacts})!=len(artifacts):
        raise PrivacyError("duplicate_fixture_status_artifact")
    integrity=[a["integrity_state"] for a in artifacts]
    expected=("verified" if all(s=="verified" for s in integrity) else
              "partial" if any(s!="selected" for s in integrity) else "selected")
    if (sum(a["size_bytes"] for a in artifacts)!=row["size_bytes"] or
            sum(a["verified_bytes"] for a in artifacts)!=row["verified_bytes"] or
            sum(a["chunk_count"] for a in artifacts)>_MAX_TOTAL_CHUNKS or
            row["state"]!=("stale" if stale else expected) or
            generation is None and expected!="selected"):
        raise PrivacyError("inconsistent_fixture_capsule_status")
    return scope[:5],{"source_alias":_alias(key,"source",(scope[0],scope[1],scope[2],scope[4])),
            "capsule_alias":_alias(key,"capsule",scope),
            "manifest_alias":_alias(key,"manifest",(scope,manifest,tuple(desc for _,desc,_ in pairs))),
            "generation":generation,"transport":transport,"link_state":link,"state":row["state"],
            "artifact_count":row["artifact_count"],"size_bytes":row["size_bytes"],
            "verified_bytes":row["verified_bytes"],"artifacts":artifacts}


def public_status(snapshot,*,alias_key=None):
    """Exact core offline status projection, alias-only UI input.

    Preserves structurally consistent fixture counters and separates link,
    artifact integrity and selected display state. No receipt freshness,
    actual transport/authentication/share, or content safety claim added.
    Unknown shape/enum and malformed fields fail closed with generic codes.
    """
    _alias_key(alias_key)
    if not _exact(snapshot,_STATUS_FIELDS):
        raise PrivacyError("invalid_fixture_status")
    snapshot=dict(snapshot)
    if (not _exact(snapshot,_STATUS_FIELDS) or
            type(snapshot["schema"]) is not str or snapshot["schema"]!="review-capsule.status.v1" or
            type(snapshot["mode"]) is not str or snapshot["mode"]!="offline_fixture" or
            not _int(snapshot["sequence"]) or snapshot["live_ready"] is not False
            or snapshot["authorized"] is not False or snapshot["shared"] is not False
            or type(snapshot["capsules"]) is not list or len(snapshot["capsules"])>_MAX_STATUS_CAPSULES):
        raise PrivacyError("invalid_fixture_status")
    # Preserve exact validated scalar values only. Core status must be a
    # trusted immutable selected snapshot; this function does not read sources.
    scopes=set()
    current_bases=set()
    rows=[]
    artifact_count=chunks=0
    supplied=tuple(snapshot["capsules"])
    if len(supplied)>_MAX_STATUS_CAPSULES:
        raise PrivacyError("fixture_status_capacity")
    for row in supplied:
        scope,public=_status_capsule(row,alias_key)
        if scope in scopes:
            raise PrivacyError("duplicate_fixture_status_capsule")
        scopes.add(scope)
        # Core retires previous host epoch under the same base. A current
        # epoch may also be stale, but two non-stale epochs cannot coexist.
        if public["link_state"]!="stale":
            base=scope[:4]
            if base in current_bases:
                raise PrivacyError("conflicting_current_fixture_epochs")
            current_bases.add(base)
        artifact_count+=public["artifact_count"]
        chunks+=sum(a["chunk_count"] for a in public["artifacts"])
        if artifact_count>_MAX_STATUS_ARTIFACTS or chunks>_MAX_STATUS_CHUNKS:
            raise PrivacyError("fixture_status_capacity")
        rows.append(public)
    if len({r["capsule_alias"] for r in rows})!=len(rows):
        raise PrivacyError("opaque_alias_collision")
    return {"schema":"review-capsule.public-status.v1","mode":"offline_fixture",
            "sequence":snapshot["sequence"],"live_ready":False,"authorized":False,
            "shared":False,"capsules":rows}
