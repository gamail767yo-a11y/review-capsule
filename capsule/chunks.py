"""Clean-room selected-fixture chunk integrity. No network/file discovery.

A declared manifest and explicit transfer context are prerequisites. Only exact
selected bytes, chunk digest/length/offset, and final ordered SHA-256 match are
attested here. Matching declared fixture bytes never authenticates a source,
validates content/preview, grants access, uploads or shares anything. Raw
canonical references and payloads remain trusted-supervisor-local; public
status uses per-view keyed aliases. In-memory only, bounded, no durable
transfer authentication or restart recovery claimed.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import hmac
import json
import re
import secrets
from threading import RLock

from .manifest import Scope, ArtifactSpec, Manifest, TransferBinding

MAX_GENERATION = 2**53 - 1
MAX_CHUNK_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_BUFFERED_BYTES = 64 * 1024 * 1024
MAX_ARTIFACTS = 64
MAX_ARTIFACT_CHUNKS = 4096
MAX_MANIFEST_CHUNKS = 8192
MAX_TRANSFER_HISTORY = 4096
TRANSPORTS = frozenset(("direct", "p2p", "relay"))
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_MEDIA = frozenset(("text/plain", "image/png", "image/jpeg", "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/octet-stream"))


class IntegrityError(ValueError):
    """Fixed generic code; no raw source content, IDs or path in error text."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _fail(code):
    raise IntegrityError(code) from None


def _id(value):
    return type(value) is str and bool(_ID.fullmatch(value))


def _digest(value):
    return type(value) is str and bool(_SHA.fullmatch(value))


def _integer(value, low=0, high=MAX_GENERATION):
    return type(value) is int and low <= value <= high


def _choice(value, options):
    return type(value) is str and value in options


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def _scope_copy(scope):
    if type(scope) is not Scope:
        _fail("invalid_fixture_scope")
    try:
        fields = tuple(getattr(scope, name) for name in
                       ("host_id", "device_id", "run_id", "capsule_id", "host_epoch"))
        if any(not _id(value) for value in fields):
            _fail("invalid_fixture_scope")
        return Scope(*fields)
    except IntegrityError:
        raise
    except (ValueError, TypeError, AttributeError):
        _fail("invalid_fixture_scope")


def _spec_copy(spec):
    # Reconstruct core's canonical immutable type and enforce local storage
    # caps. No alternate digest or schema is introduced here.
    if type(spec) is not ArtifactSpec:
        _fail("invalid_artifact_spec")
    try:
        if (not _id(spec.artifact_id) or not _choice(spec.media_type, _MEDIA) or
                not _integer(spec.size_bytes, 0, MAX_ARTIFACT_BYTES) or not _digest(spec.sha256) or
                not _integer(spec.chunk_size, 1, MAX_CHUNK_BYTES) or
                type(spec.chunk_sha256) is not tuple or len(spec.chunk_sha256) > MAX_ARTIFACT_CHUNKS or
                any(not _digest(value) for value in spec.chunk_sha256)):
            _fail("invalid_artifact_spec")
        if len(spec.chunk_sha256) != (spec.size_bytes + spec.chunk_size - 1) // spec.chunk_size:
            _fail("invalid_chunk_inventory")
        return ArtifactSpec(spec.artifact_id, spec.media_type, spec.size_bytes,
                            spec.sha256, spec.chunk_size, tuple(spec.chunk_sha256))
    except IntegrityError:
        raise
    except (TypeError, ValueError, AttributeError):
        _fail("invalid_artifact_spec")


def _manifest_copy(manifest):
    if type(manifest) is not Manifest:
        _fail("invalid_manifest")
    try:
        if type(manifest.artifacts) is not tuple or len(manifest.artifacts) > MAX_ARTIFACTS:
            _fail("manifest_capacity")
        specs = tuple(_spec_copy(item) for item in manifest.artifacts)
        if (sum(item.size_bytes for item in specs) > MAX_BUFFERED_BYTES or
                sum(len(item.chunk_sha256) for item in specs) > MAX_MANIFEST_CHUNKS or
                len({item.artifact_id for item in specs}) != len(specs)):
            _fail("manifest_capacity_or_duplicate")
        out = Manifest(_scope_copy(manifest.scope), specs)
        if not _digest(out.manifest_sha256) or manifest.manifest_sha256 != out.manifest_sha256:
            _fail("manifest_digest_conflict")
        return out
    except IntegrityError:
        raise
    except (TypeError, ValueError, AttributeError):
        _fail("invalid_manifest")


@dataclass(frozen=True)
class TransferContext:
    """Manifest-bound canonical TransferBinding, private fixture scope."""
    binding: TransferBinding
    manifest_sha256: str
    simulated: bool = True

    def __post_init__(self):
        _binding_copy(self.binding)
        if not _digest(self.manifest_sha256) or self.simulated is not True:
            _fail("invalid_fixture_transfer")

    @property
    def scope(self):
        return self.binding.scope

    @property
    def transfer_generation(self):
        return self.binding.generation

    @property
    def connection_id(self):
        return self.binding.connection_id

    @property
    def transport(self):
        return self.binding.transport


def _binding_copy(value):
    if type(value) is not TransferBinding:
        _fail("invalid_fixture_transfer")
    try:
        if (not _integer(value.generation, 1) or not _id(value.connection_id) or
                not _choice(value.transport, TRANSPORTS)):
            _fail("invalid_fixture_transfer")
        return TransferBinding(_scope_copy(value.scope), value.generation,
                               value.connection_id, value.transport)
    except IntegrityError:
        raise
    except (ValueError, TypeError, AttributeError):
        _fail("invalid_fixture_transfer")


def bind_manifest(manifest, binding):
    """Exact canonical core binding plus manifest digest; no external handshake."""
    frozen, exact = _manifest_copy(manifest), _binding_copy(binding)
    if frozen.scope != exact.scope:
        _fail("manifest_context_mismatch")
    return TransferContext(exact, frozen.manifest_sha256)


def make_context(manifest, *, transfer_generation=1, connection_id, transport="direct"):
    frozen = _manifest_copy(manifest)
    try:
        binding = TransferBinding(frozen.scope, transfer_generation, connection_id, transport)
    except (TypeError, ValueError):
        _fail("invalid_fixture_transfer")
    return bind_manifest(frozen, binding)


def _context_copy(value):
    if type(value) is not TransferContext:
        _fail("invalid_fixture_transfer")
    try:
        return TransferContext(_binding_copy(value.binding), value.manifest_sha256, value.simulated)
    except IntegrityError:
        raise
    except (ValueError, TypeError, AttributeError):
        _fail("invalid_fixture_transfer")


@dataclass(frozen=True)
class ChunkPacket:
    """Private selected synthetic bytes with declared manifest chunk identity."""
    context: TransferContext
    artifact_id: str
    chunk_index: int
    offset: int
    size_bytes: int
    sha256: str
    payload: bytes


def fixture_artifact(artifact_id, media_type, payload, *, chunk_size=64 * 1024):
    """Create canonical manifest spec from explicitly supplied fixture bytes.

    Does not read from paths, URLs, provider output or ambient history.
    """
    if (not _id(artifact_id) or not _choice(media_type, _MEDIA) or type(payload) is not bytes or
            len(payload) > MAX_ARTIFACT_BYTES or not _integer(chunk_size, 1, MAX_CHUNK_BYTES)):
        _fail("invalid_selected_fixture")
    if (len(payload) + chunk_size - 1) // chunk_size > MAX_ARTIFACT_CHUNKS:
        _fail("artifact_chunk_capacity")
    try:
        return _spec_copy(ArtifactSpec.from_bytes(artifact_id, media_type, payload, chunk_size=chunk_size))
    except IntegrityError:
        raise
    except (ValueError, TypeError):
        _fail("invalid_selected_fixture")


def make_packet(context, spec, chunk_index, payload):
    """Build a fixture packet in O(1) metadata work per index.

    Ledger declaration independently validates and copies the entire canonical
    manifest once. This sender-side helper checks the indexed fields, not the
    entire digest list every time; receipt still verifies against its own
    sealed manifest and recomputes the bytes' digest.
    """
    ctx = _context_copy(context)
    if (type(spec) is not ArtifactSpec or not _id(spec.artifact_id) or
            not _integer(spec.size_bytes, 0, MAX_ARTIFACT_BYTES) or
            not _integer(spec.chunk_size, 1, MAX_CHUNK_BYTES) or
            type(spec.chunk_sha256) is not tuple or len(spec.chunk_sha256)>MAX_ARTIFACT_CHUNKS or
            len(spec.chunk_sha256)!=(spec.size_bytes+spec.chunk_size-1)//spec.chunk_size):
        _fail("invalid_artifact_spec")
    if not _integer(chunk_index, 0, len(spec.chunk_sha256) - 1):
        _fail("invalid_chunk_index")
    if type(payload) is not bytes or len(payload) > MAX_CHUNK_BYTES:
        _fail("invalid_chunk_bytes")
    declared_digest = spec.chunk_sha256[chunk_index]
    if not _digest(declared_digest):
        _fail("invalid_artifact_spec")
    offset = chunk_index * spec.chunk_size
    expected_size = min(spec.chunk_size, spec.size_bytes - offset)
    return ChunkPacket(ctx, spec.artifact_id, chunk_index, offset, expected_size,
                       declared_digest, payload)


@dataclass(frozen=True)
class ChunkReceipt:
    status: str
    reason: str
    artifact_ordinal: int | None = None
    chunk_index: int | None = None
    received_chunks: int = 0
    expected_chunks: int = 0
    received_bytes: int = 0
    complete_byte_integrity: bool = False
    duplicate: bool = False
    simulated: bool = True
    source_authenticated: bool = False
    whole_artifact_verified: bool = False
    authorized: bool = False
    executed: bool = False


class _Artifact:
    def __init__(self, spec):
        self.spec = spec
        self.chunks = {}
        self.received_bytes = 0
        self.state = "partial"
        self.empty_attested = False


class ChunkLedger:
    """Single exact fixture manifest; bounded byte store and resumable transfer.

    Valid out-of-order chunks are retained once. All replay checks compare
    exact context, manifest metadata and bytes. Complete fixtures remain in
    this bounded store to preserve byte-exact dedup. A new host epoch or
    changed manifest requires a new ledger; never implicitly transplant
    chunks. No durable or network session, no external authorization.
    """

    def __init__(self, manifest, context, *, max_buffered_bytes=MAX_BUFFERED_BYTES):
        self._manifest = _manifest_copy(manifest)
        self._context = (bind_manifest(self._manifest, context) if type(context) is TransferBinding
                         else _context_copy(context))
        if (self._context.scope != self._manifest.scope or
                self._context.manifest_sha256 != self._manifest.manifest_sha256):
            _fail("manifest_context_mismatch")
        if not _integer(max_buffered_bytes, 0, MAX_BUFFERED_BYTES):
            _fail("invalid_buffer_capacity")
        self._max_buffered_bytes = max_buffered_bytes
        self._buffered_bytes = 0
        self._artifacts = {item.artifact_id: _Artifact(item) for item in self._manifest.artifacts}
        self._ordinals = {item.artifact_id: i for i, item in enumerate(self._manifest.artifacts)}
        self._connection_ids = {self._context.connection_id}
        self._interrupted = False
        self._mutex = RLock()

    def _exact_context(self, ctx):
        try:
            value = _context_copy(ctx)
        except IntegrityError:
            return False
        return value == self._context

    def _receipt(self, status, reason, artifact=None, *, index=None, duplicate=False):
        if artifact is None:
            return ChunkReceipt(status, reason, duplicate=duplicate)
        return ChunkReceipt(status, reason, self._ordinals[artifact.spec.artifact_id],
                            index, len(artifact.chunks), len(artifact.spec.chunk_sha256),
                            artifact.received_bytes, artifact.state == "complete_digest_match",
                            duplicate)

    def _finish_if_complete(self, artifact):
        if len(artifact.chunks) != len(artifact.spec.chunk_sha256):
            return False
        if not artifact.spec.chunk_sha256 and not artifact.empty_attested:
            return False
        digest = sha256()
        total = 0
        for i in range(len(artifact.spec.chunk_sha256)):
            data = artifact.chunks[i]
            total += len(data)
            digest.update(data)
        if (total != artifact.spec.size_bytes or artifact.received_bytes != total or
                digest.hexdigest() != artifact.spec.sha256):
            artifact.state = "final_digest_conflict"
            return False
        artifact.state = "complete_digest_match"
        return True

    def receive(self, packet):
        if type(packet) is not ChunkPacket:
            _fail("invalid_chunk_packet")
        # No output ever contains packet content or identifiers. Validate
        # context before consulting artifact existence/state.
        with self._mutex:
            if not self._exact_context(packet.context):
                return self._receipt("rejected", "stale_or_mismatched_transfer")
            if self._interrupted:
                return self._receipt("rejected", "transfer_interrupted")
            if not _id(packet.artifact_id):
                return self._receipt("rejected", "invalid_artifact_id")
            item = self._artifacts.get(packet.artifact_id)
            if item is None:
                return self._receipt("rejected", "unknown_artifact")
            spec = item.spec
            index = packet.chunk_index
            if not _integer(index, 0, len(spec.chunk_sha256) - 1):
                return self._receipt("rejected", "invalid_chunk_index", item)
            offset = index * spec.chunk_size
            expected = min(spec.chunk_size, spec.size_bytes - offset)
            payload = packet.payload
            if (not _integer(packet.offset, 0, MAX_ARTIFACT_BYTES) or packet.offset != offset or
                    not _integer(packet.size_bytes, 1, MAX_CHUNK_BYTES) or packet.size_bytes != expected or
                    not _digest(packet.sha256) or packet.sha256 != spec.chunk_sha256[index] or
                    type(payload) is not bytes or len(payload) != expected):
                return self._receipt("rejected", "chunk_metadata_or_length_mismatch", item, index=index)
            if sha256(payload).hexdigest() != spec.chunk_sha256[index]:
                return self._receipt("rejected", "corrupt_chunk", item, index=index)
            prior = item.chunks.get(index)
            if prior is not None:
                if prior != payload:
                    return self._receipt("rejected", "conflicting_duplicate", item, index=index)
                return self._receipt("duplicate", "exact_chunk_replay", item, index=index, duplicate=True)
            if len(payload) > self._max_buffered_bytes - self._buffered_bytes:
                return self._receipt("hold", "buffer_capacity", item, index=index)
            item.chunks[index] = payload
            item.received_bytes += len(payload)
            self._buffered_bytes += len(payload)
            self._finish_if_complete(item)
            if item.state == "final_digest_conflict":
                return self._receipt("hold", "final_digest_conflict", item, index=index)
            return self._receipt("accepted", "chunk_bytes_matched", item, index=index)

    def attest_empty(self, context, artifact_id, payload):
        """Zero chunks is not an implicit success; require explicit empty bytes."""
        with self._mutex:
            if not self._exact_context(context):
                return self._receipt("rejected", "stale_or_mismatched_transfer")
            if self._interrupted:
                return self._receipt("rejected", "transfer_interrupted")
            if not _id(artifact_id):
                return self._receipt("rejected", "invalid_artifact_id")
            item = self._artifacts.get(artifact_id)
            if item is None:
                return self._receipt("rejected", "unknown_artifact")
            if item.spec.size_bytes != 0 or type(payload) is not bytes or payload != b"":
                return self._receipt("rejected", "empty_fixture_required", item)
            if item.empty_attested:
                return self._receipt("duplicate", "exact_empty_replay", item, duplicate=True)
            item.empty_attested = True
            if not self._finish_if_complete(item):
                return self._receipt("hold", "final_digest_conflict", item)
            return self._receipt("accepted", "empty_bytes_matched", item)

    def interrupt(self, context):
        with self._mutex:
            if not self._exact_context(context):
                return self._receipt("rejected", "stale_or_mismatched_transfer")
            if self._interrupted:
                return self._receipt("duplicate", "already_interrupted", duplicate=True)
            if all(a.state == "complete_digest_match" for a in self._artifacts.values()):
                return self._receipt("hold", "all_fixture_bytes_matched")
            self._interrupted = True
            return self._receipt("interrupted", "explicit_fixture_interruption")

    def resume(self, previous, replacement):
        """Explicit resume; requires same manifest and host epoch, new connection."""
        with self._mutex:
            if not self._exact_context(previous):
                return self._receipt("rejected", "stale_or_mismatched_transfer")
            if not self._interrupted:
                return self._receipt("rejected", "explicit_interruption_required")
            try:
                new = _context_copy(replacement)
            except IntegrityError:
                return self._receipt("rejected", "invalid_fixture_transfer")
            if (new.scope != self._context.scope or new.manifest_sha256 != self._context.manifest_sha256 or
                    new.transfer_generation != self._context.transfer_generation + 1 or
                    new.connection_id in self._connection_ids):
                return self._receipt("rejected", "resume_identity_or_epoch_conflict")
            if len(self._connection_ids) >= MAX_TRANSFER_HISTORY:
                return self._receipt("hold", "transfer_history_capacity")
            self._connection_ids.add(new.connection_id)
            self._context = new
            self._interrupted = False
            return self._receipt("resumed", "same_manifest_fixture_resume")

    def complete_fixture_chunks(self, context, artifact_id):
        """Private trusted caller: immutable ordered bytes only after final SHA.

        Returns references to bounded fixture chunks, not an external share or
        content/source verification. Caller must independently recheck final
        bytes; no automatic assembly, download or filesystem materialization.
        """
        with self._mutex:
            if not self._exact_context(context):
                _fail("stale_or_mismatched_transfer")
            if not _id(artifact_id):
                _fail("invalid_artifact_id")
            item = self._artifacts.get(artifact_id)
            if item is None or item.state != "complete_digest_match":
                _fail("incomplete_fixture")
            return tuple(item.chunks[i] for i in range(len(item.spec.chunk_sha256)))

    def _artifact_status(self, item, alias):
        spec = item.spec
        missing = tuple(i for i in range(len(spec.chunk_sha256)) if i not in item.chunks)
        prefix = next(iter(missing), len(spec.chunk_sha256))
        state = item.state
        if state == "partial" and self._interrupted:
            state = "interrupted_partial"
        return {"artifact_alias": alias, "media_type": spec.media_type,
                "expected_bytes": spec.size_bytes, "received_bytes": item.received_bytes,
                "expected_chunks": len(spec.chunk_sha256), "received_chunks": len(item.chunks),
                "missing_chunks": missing, "contiguous_prefix_chunks": prefix,
                "empty_bytes_attested": item.empty_attested,
                "state": state, "complete_byte_integrity": item.state == "complete_digest_match",
                "whole_bytes_matched": spec.size_bytes if item.state == "complete_digest_match" else 0,
                "preview_status": "unsupported" if spec.media_type == "application/octet-stream" else "not_assessed",
                "source_authenticated": False, "whole_artifact_verified": False, "authorized": False}

    def public_snapshot(self, *, alias_key=None):
        """Alias-only receipt view; no raw source identity, digest or payload.

        Integrity aliases intentionally bind the exact manifest AND transfer
        generation/connection/transport plus visible artifact descriptor; they
        are not interchangeable with metadata-selection tokens, and cannot
        grant authority. A new random key per view is the default. Keyed
        aliases are pseudonyms, not a source-authentication or privacy proof.
        """
        if alias_key is None:
            alias_key = secrets.token_bytes(32)
        if type(alias_key) is not bytes or not 32 <= len(alias_key) <= 64:
            _fail("invalid_alias_key")
        seen = {}
        def alias(domain, value):
            canonical = _json(("review-capsule-integrity-ui-v1", domain, value))
            token = domain + ":" + hmac.new(alias_key, canonical, sha256).hexdigest()[:32]
            if token in seen and seen[token] != canonical:
                _fail("opaque_alias_collision")
            seen[token] = canonical
            return token
        def descriptor(spec):
            return (spec.artifact_id, spec.sha256, spec.media_type, spec.size_bytes,
                    spec.chunk_size, len(spec.chunk_sha256))
        with self._mutex:
            scope = asdict(self._manifest.scope)
            context = self._context
            transfer = (scope, self._manifest.manifest_sha256, context.transfer_generation,
                        context.connection_id, context.transport)
            descriptors = tuple(descriptor(item.spec) for item in self._artifacts.values())
            entries = tuple(self._artifact_status(item, alias("artifact", (transfer, descriptor(item.spec))))
                            for item in self._artifacts.values())
            complete = bool(entries) and all(row["complete_byte_integrity"] for row in entries)
            conflict = any(row["state"] == "final_digest_conflict" for row in entries)
            status = ("final_digest_conflict" if conflict else "complete_digest_match" if complete else
                      "interrupted_partial" if self._interrupted else "partial")
            return {"schema": "review-capsule.integrity.fixture.v1", "simulated": True,
                    "capsule_alias": alias("capsule", transfer),
                    "host_alias": alias("host", scope["host_id"]),
                    "device_alias": alias("device", (scope["host_id"], scope["device_id"])),
                    "run_alias": alias("run", (scope["host_id"], scope["device_id"], scope["run_id"], scope["host_epoch"])),
                    "epoch_alias": alias("epoch", (scope["host_id"], scope["device_id"], scope["host_epoch"])),
                    "connection_alias": alias("connection", transfer),
                    "manifest_alias": alias("manifest", (transfer, descriptors)),
                    "transfer_generation": context.transfer_generation, "transport": context.transport,
                    "state": status, "interrupted": self._interrupted,
                    "expected_bytes": sum(row["expected_bytes"] for row in entries),
                    "buffered_bytes": self._buffered_bytes, "max_buffered_bytes": self._max_buffered_bytes,
                    "whole_bytes_matched": sum(row["whole_bytes_matched"] for row in entries),
                    "complete_byte_integrity": complete, "artifacts": entries,
                    "source_authenticated": False, "whole_artifact_verified": False,
                    "authorized": False, "executed": False}
