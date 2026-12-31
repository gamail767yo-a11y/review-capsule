# Review Capsule canonical selected-artifact contract

## Manifest (metadata only)
Package `capsule.manifest` is the canonical shared schema.

- `Scope(host_id, device_id, run_id, capsule_id, host_epoch)` uses opaque
  canonical ASCII IDs ([A-Za-z0-9][A-Za-z0-9._:-]{0,95}). Device is the selected
  recipient fixture. Host epoch is an opaque incarnation, not a sortable
  wall-clock or actual machine identity. A canonical shape is not secret
  detection or authentication; real IDs/credentials/paths are not inputs.
- `ArtifactSpec(artifact_id,media_type,size_bytes,sha256,chunk_size,chunk_sha256)`.
  Media allowlist is text/plain, PNG, JPEG, PDF, OOXML Word, Excel, PowerPoint,
  and application/octet-stream (unsupported preview). Content-type declaration
  does not establish actual file format, safety, or renderability. SHA-256 is
  lowercase hex. Size 0–16 MiB/artifact, chunk size 1–1 MiB, maximum 4096 ordered
  chunks/artifact. Chunk count is derived from size; final chunk may be shorter.
  Empty artifact requires the empty SHA-256 and zero chunks, but still needs
  explicit whole-byte verification. No file path or free-form user title.
- `Manifest(scope,artifacts)` immutable tuple, 1–64 artifacts, unique IDs,
  total <=64 MiB and <=8192 chunks. Selection order is retained. Manifest SHA
  is canonical JSON of schema review-capsule.manifest.v1, exact scope,
  ordered artifacts, sorted keys, ASCII, compact separators. It measures
  integrity of supplied declaration, not the sender's identity.
- `TransferBinding(scope,generation,connection_id,transport)`: positive
  integer generation, exact opaque connection ID, labels direct/p2p/relay
  only, no actual network. The manifest hash is stable across a transfer
  reconnection on the same selected scope; a new host epoch is a different
  manifest scope, never inherits bytes.

## Index (single local, in-memory fixture)
`capsule.index.CapsuleIndex` retains metadata for up to 128 capsules, 1024
artifacts and 32768 chunks total. No content bytes retained after hash
checks and no external I/O. Clock is one supplied virtual monotonic timeline,
not native clocks across independent hosts. Queries can advance the virtual
floor and reject rollback; sequence counts index mutations, not time.

- `register(manifest,replace_current=False)`: idempotent exact declaration,
  refuses conflicting manifest. Replacing same host/device/run/capsule with
  a new epoch requires explicit replace_current=True; previous scope stays
  stale, cannot be reactivated and its receipts are never transferred.
- `begin(binding,now_ms=...)`: same binding idempotent; new exact generation
  increments by one, connection ID never reused. Old attempt loses readiness.
- `observe(LinkObservation(binding,sequence,observed_ms,state,connected_observed),
  now_ms=...)`: typed synthetic observation, exact fresh monotonic attempt.
  A connected transport observation alone is insufficient; content resync
  required. No old, duplicate, future or foreign observation refreshes it.
- `confirm_manifest(binding,manifest_sha256,retained=tuple(RetainedChunk(...)),
  now_ms=...)`: fresh healthy link and exact current manifest. Every retained
  prior chunk's exact selected bytes must be supplied again and rehashed;
  no omitted/extra/duplicate inputs or new bytes in a resync inventory.
  No content is recovered from a third party, no automatic resend. Link loss
  or expiry requires new explicit confirmation, even on same generation.
- `record_chunk(binding,artifact_id,index,data,now_ms=...)`: fresh resynced
  exact generation only; validate actual selected bytes length and ordered SHA.
  Out-of-order allowed; duplicate exact bytes idempotent; mismatching bytes
  refused. Count cannot exceed inventory.
- `verify_artifact(binding,artifact_id,data,now_ms=...)`: all chunks present,
  actual selected assembled bytes exact whole length/SHA and every chunk
  digest. Integrity verification is not authentication, safe content, actual
  delivery receipt, or permission. Index does not decode, open or share bytes.
- `snapshot(now_ms=...)`: private synthetic metadata schema
  review-capsule.status.v1, flags live_ready/authorized/shared all false.
  Each capsule exposes exact canonical scope+manifest digest, nullable link
  generation/connection_id/transport, link_state, state and aggregate counts;
  artifact has metadata, chunk_count/received_chunks/verified_bytes, distinct
  integrity_state, state and preview_kind=unavailable. A stale transfer retains
  counters and integrity status, but capsule/artifact view is stale. Even all
  chunk bytes don't mean whole verified until explicit assembled SHA check.
  A new unbound capsule is selected/disconnected. A retired unbound capsule
  may be stale with null generation: identity is retired, no link claimed.

This snapshot is private fixture metadata (IDs and whole digests present).
Public UI must use reviewed sanitized per-view projection, never embed raw
snapshot or a retained HMAC key. No actual artifact content embedded. Declared
PDF/Office files are shown as unsupported/no rendering, not fake previews.

## Limitations
Neither this index nor a successful exact chunk hash attests real sender,
recipient, host, authorization, or secure transport. In-memory state is not
durable resume across machine restart or independent anti-rollback storage.
A real deployment needs separate authenticated owner-approved transport,
protected immutable manifests, transparent recipient verification, exact
generation fencing, durable storage with recovery, bounded format validation
and safe capability isolation. Do not attach to actual provider or network.
