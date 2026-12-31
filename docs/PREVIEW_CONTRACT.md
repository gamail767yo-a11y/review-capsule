# Review Capsule: bounded synthetic preview classification

The candidate is clean-room and standard-library-only. It accepts **already
selected synthetic bytes**, not local paths, remote URLs, filesystem scans,
live agent artifacts, provider credentials or attachments. No network, shell,
real download, rendering, execution, decompression, archive traversal or
platform calls. There is no product integration or live readiness here.

## Canonical scope and manifest bridge

`PreviewScope(host_id, device_id, run_id, capsule_id, host_epoch)` binds a
selection to the exact registered capsule identity. Transport reconnection
generation/token/protocol is a separate concern of the transfer module; do not
decide trust from an active connection. `ArtifactDeclaration` mirrors manifest
fields: opaque artifact ID, canonical MIME, size_bytes, whole SHA256, chunk_size,
ordered tuple of chunk SHA256. An integration must pass the **trusted** manifest
declaration and scoped selected bytes explicitly. The preview verifies size,
whole digest and ordered chunks again; matching a caller-provided digest is
integrity relative to that trusted declaration, **not** authentication or
proof of provenance. Unselected, out-of-scope or non-synthetic inputs fail
closed. No file paths or filenames form part of the declaration.

Hard limits: 1–64 artifacts, 16 MiB each, 64 MiB aggregate, 1 MiB max chunk,
4096 chunks per artifact, 8192 aggregate chunks; preflight aggregate bytes and
counts before returning any classifications. Text <=256 KiB; preview <=4096
characters. Image dimensions <=8192 each, <=16,777,216 total pixels; bounded
PNG chunk count and JPEG header markers, with at most 16 consecutive fill bytes. Callers can lower, not raise limits.

## Statuses

- `literal_text`: strict UTF-8, rejects obvious active markup, shebang,
  invalid/control text and bidi overrides. Text is **data only**; display using
  a text node/textContent, never HTML/Markdown/JavaScript evaluation. The
  conservative sniff is not a general malware or script detector.
- `image_metadata_only`: bounded PNG envelope with signature, first IHDR,
  dimensions, CRC/chunk length checks, IDAT and exact IEND; JPEG SOI, common
  bounded SOF/SOS header dimensions, selector/segment checks and EOI envelope.
  Reserved/unsupported markers and over-budget fill runs are rejected. At most
  four quantization table IDs and eight Huffman class/ID pairs may be defined
  before the first scan; duplicate IDs and excessive segment payloads fail closed.
  No inflation or JPEG
  entropy decoding. The result does not certify complete decodability,
  authenticity or lack of malicious payloads. The MVP does not perform an
  actual image render; a later vetted decoder would be a separate trust boundary.
- `unsupported`: declared PDF matched header/end marker, or declared non-macro
  OOXML matched only ZIP header. No PDF parsing, Office inspection or archive
  expansion. ZIP header cannot establish the actual Office format or whether it
  contains macros. No preview or export of these payloads in this MVP.
- `rejected`: missing selection, wrong scope, unknown/opaque or explicitly
  active content type, invalid size/digests/chunks, mismatched header,
  malformed or over-budget structure. Do not show a fake placeholder as verified.

The explicit download selection API rechecks immutable scoped declaration and
bytes with the same limits. It returns exact **local synthetic data** only for
supported literal-text/image-metadata types; it does not save, open or transfer
a file, grant user permission, return a signed URL, or assert the bytes are
safe to execute. Unsupported PDF/Office/macro-enabled/opaque types are blocked.
Actual delivery/open/render UI is not included. Separate, reviewed trusted
offline rendering of explicit files is a future feature and needs renderer
version, provenance, sandbox, memory/CPU/time/output limits, no scripts or
external data, safe page rasterization and independent tests. Do not loosen
the unsupported status based on header checks or a harmless fixture.

## Integration / threat boundary

A trusted supervisor must authenticate the manifest/key/publisher independently
(e.g. established signed manifest verification; do not implement custom crypto),
authorize exact selected artifact bytes and bind the selection to the current
capsule. Do not interpret a checksum supplied alongside untrusted bytes as a
publisher identity. Do not auto-share private data or render active content.
Never use an old preview result as export authorization. No provider access or
agent command execution belongs in this module.
