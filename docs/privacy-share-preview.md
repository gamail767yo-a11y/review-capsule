# Review Capsule privacy and recipient-scope preview — fixture candidate

Clean-room module capsule/privacy.py. No external service, filesystem discovery,
file bytes, source credentials, arbitrary paths, rendering, active-content scan,
sharing or actual recipient authentication. All manifests/recipient identifiers
are explicitly supplied synthetic fixture metadata. No actual data transfer or
read access granted by any result.

## Explicit selection/offer contract

- Scope is exact host/device/run/capsule + opaque host epoch and positive
  transfer generation, matching the core selected manifest namespace.
  A generation change or explicit new epoch invalidates previous selection
  aliases and offers. New epoch can be installed only against the exact current
  previous scope and selection alias; previously used epoch never reused.
- SelectedArtifact is the exact six-field core manifest metadata declaration:
  opaque artifact ID, fixed MIME enum, declared size, SHA-256, chunk size and
  ordered chunk SHA-256 tuple. Exact dict adapter rejects additional fields;
  no paths, free-form title, content, user text or nested metadata accepted.
  Explicit manifest list: 1–64 artifacts, each 0–16 MiB, aggregate ≤64 MiB,
  chunk size 1–1 MiB, ≤4096 chunks/item and ≤8192 total; empty digest checked.
  A manifest hash here validates metadata shape and binding, not bytes.
- public_selection(scope, artifacts, alias_key=...) projects only explicit
  selected manifest entries. HMAC-SHA256 128-bit aliases are field/domain
  separated and bound to full scope/epoch/generation + manifest digest +
  artifact ID/digest and exact visible MIME/size/chunk descriptor. Canonical manifest digest matches core metadata schema;
  same-key public_status artifact alias matches this view for the same scope.
  Actual file paths, raw IDs/digests and alias key never emitted; no provider
  account or secret lookup. Operator should supply a fresh random 32–64 byte
  alias key per public view/export; omitted/invalid key fails closed.
- SharePreviewLedger requires a registered current selection, exact selection
  alias and explicit nonempty subset of its artifact aliases. No default all,
  wildcard, artifact outside manifest, directory expansion, or inferred hidden
  files. Recipient(host_id, device_id, recipient_id) is an exact declared
  single recipient scope; target can be a different host, but substituting any
  component on review/revoke gives a generic hold without offer metadata.
  Only direct/p2p/relay transport labels accepted as declarations, not proof of
  a route or active connection.
- prepare_offer creates an expiring local preview receipt bound to exact full
  selection, explicit subset/order, recipient, transport and private offer ID.
  review_offer checks the exact receiver/scope/receipt alias and current
  selection; exact repeats are idempotent, changed/replayed scope rejected
  without leaking artifact metadata. revoke_offer invalidates the local
  preview; expiry and selection replacement also fail closed. No actual
  sharing, upload, file access, recipient notification or transferable capability.
  All flags shared/action_authorized/executed/recipient_authenticated/
  integrity_verified/privacy_verified/content_inspected/active_content_assessed/
  rendered/transport_verified remain false. A preview cannot safely open a file
  and does not establish encryption, active content safety or owner consent.
- Ledger is in-memory bounded/serialized (default 1024 scopes, 4096 versions,
  4096 offers, cumulative 4096 declared artifacts and 32768 chunks). Clock
  high-water rejects rewind; never automatically evict offer or epoch history.
  Restart loses all state; no durable replay protection or external identity
  authentication provided. Real share would need a separate owner-authorized,
  authenticated, durable capability with content/privacy validation; no such
  operation or service is implemented.

## Strict selected core status UI contract

public_status(snapshot, alias_key=...) accepts only
review-capsule.status.v1, mode offline_fixture, sequence int and exact false
live_ready/authorized/shared flags, exact capsule/artifact key sets from core.
Requires ≤128 capsules/1024 artifacts/32768 aggregate chunks, exact MIME
allowlist, declared chunk arithmetic and received/verified-byte consistency,
link/generation binding and artifact state/integrity-state agreement. Retired
epoch/stale link may preserve recorded chunk bytes and whole fixture digest
match, but display state remains stale. Full received chunk set is not by
itself verified if integrity_state remains partial. Duplicate non-stale epochs for the same base, duplicated full scope or
artifact IDs, malformed types, unknown fields/enums, invalid preview_kind,
inconsistent counters or missing/invalid alias key raise a generic error with
no input values. Unknown/unrecognized MIME rejected rather than echoed.

Exact public schema:
  schema review-capsule.public-status.v1, mode offline_fixture, sequence,
  live_ready/authorized/shared false, capsules[]
  capsule: source_alias, capsule_alias, manifest_alias, generation nullable,
    transport nullable, link_state, state, artifact_count, size_bytes,
    verified_bytes, artifacts[]
  artifact: artifact_alias, media_type, size_bytes, chunk_size, chunk_count,
    received_chunks, verified_bytes, integrity_state, state,
    preview_kind unavailable

Every alias has a fixed label prefix and 32 lowercase hexadecimal characters.
Sources include host/device/run/epoch; capsule/manifest/artifact aliases include
exact transfer generation; recipient includes declared scope binding. Same
raw IDs across hosts/devices/epochs/generations do not share artifact aliases.
No raw connection ID, digest, content, filename, path or metadata leaves the
adapter. Actual MIME enum and bounded byte/chunk counters are permitted.
The manifest alias binds claimed metadata digest plus ordered visible descriptors;
artifact alias binds the exact descriptor as well. Structurally valid changed
status metadata cannot reuse the prior selected artifact alias merely by
retaining a claimed hash. This is not independent manifest authentication.
Public status preserves structurally consistent *recorded synthetic fixture
integrity* from core, not independent byte verification by this adapter; no
last-verified receipt/timestamp fabricated. UI must clearly label fixture
byte-match, unknown/stale link, unavailable content preview; not a live
connection, source identity/auth, access grant, privacy assessment or sharing.

## Tests and provenance

PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p 'test_privacy.py' -v

19/19 passed: explicit subset, foreign host/device/recipient/receipt, scoped
same-ID collision, hidden/unselected alias/wildcard/path refusal, raw token-like
metadata and nested malformed value suppression, empty/bounded declared
metadata, generation/epoch replacement, revoke/expiry/clock rewind, replay and
concurrent duplicate preview, neutral MIME/unsupported unavailable content,
exact core status schema and consistent fields, stale link with partial fixture
bytes, malformed nested/boolean/counter rejection, alias matching between core
manifest and selected view and changed-descriptor refusal, conflicting current epoch rejection, duplicate scope/aggregate cap and key requirement.
Additionally projected the core's synthetic offline demo status from the
explicitly supplied /tmp/review-capsule-demo.json; no actual artifact data read.
Independent read-only review pending. Core source unchanged.
