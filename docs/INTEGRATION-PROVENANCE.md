# Review Capsule v0.1 offline integration provenance (31 Dec 2026)

Original independent selected-artifact project. Not a DSH Go fork, and no
DSH/AGPL source, assets, brand, signing material or service copied. DAWN and
Workspace Governor remain separate. Original eight-source core freeze
SHA-256 `282497a7364037d86a9301142fc7c3794b5567f302cc0afe5be8b27b284753fc`
unchanged. Core R2 was independently reviewed after rejecting observations
that predate the exact current connection generation; same-binding replay
does not reset original start time. Canonical manifest unchanged.

## Independently reviewed offline slices

- Core manifest/index R2: 16 tests plus independent original initial/reconnect
  pre-generation reproduction blocked, stale/unknown and exact retained chunk
  rehash, whole+chunk SHA, explicit new host epoch, no raw bytes in status.
  Immutable selection digest, not real host/source authentication.
- Link R2: 21 tests, prior fabricated connected/generation cap reproductions
  blocked. Typed current generation/path/probe/ACK, cached flags not fresh,
  bounded backoff and explicit transition only. Deterministic challenge digest
  is fixture correlation, NOT a credential, authentication or actual delivery.
- Chunk integrity R2: 21 tests and seven adversarial groups. Exact same canonical
  manifest module, scoped packet generations, bounded selected bytes, ordered
  final digest, duplicate/out-of-order, explicit interruption/resume. Public
  projection omits raw digest and binds per-view alias to exact source,
  manifest/descriptor and generation/connection/path. Bytes verified
  against supplied declaration, not sender identity, content safety, rendering
  or external permission. In-memory buffer, not durable process restart resume.
- Preview R3: 18 tests, independent header/selector/batch adversarial fixes.
  Literal UTF-8 and PNG/JPEG structural metadata for exact selected bytes only;
  never actual image decoding/rendering. PDF/Office are explicitly unsupported
  for preview/export, even on matching fixture bytes. No parser, macro,
  embedded script or arbitrary viewer execution.
- Privacy: 19 tests and six adversarial groups. Exact bounded selected scopes
  and recipient/share preview, redacted per-view identifier/manifest aliases,
  no raw path/payload/title/digest/key in public status, no actual share.
- Viewer: 7 tests + independent DOM/adversarial. Uses exact final public_status
  projection and default random per-view alias; no source/session credential
  or arbitrary content embedded. File-type glyphs, unsupported PDF/Office
  labels, partial/latest status distinct from final integrity. No real download
  or share controls.
- Composition IPC R2: seven tests + independent adversarial frame and typed
  boundary reproductions. Exact malformed objects rejected before callbacks or
  socket opening, stale/wrong generation and partial frames fail closed, exact
  32 KiB local frame roundtrip. Bounded actual local AF_UNIX socketpair for invented text
  and tiny generated PNG only. Local sender and receiver are both owned by
  one process, no listener, remote address or external socket. Actual selected
  146 bytes verified (64 text + 82 PNG, 7 chunks), intentionally induced local torn EOF leaves
  16 bytes retained, explicit synthetic generation/path replacement and
  rehashed retained bytes, old-generation frame/packet denied, final whole
  digest and each chunk exact. Preview classifies literal text and PNG metadata
  8x8, not rendered; redacted core/ledger public projections checked. Link ACK,
  direct-to-relay label and host identity remain simulated. No claim of real
  network failover, transfer speed, encrypted/authenticated delivery or actual
  receipt by phone. Any framing/IPC failure refuses bytes, no external fallback.

## Real browser QA (separate from byte-transfer fixture)

Exact redacted standalone HTML SHA-256:
`68353d6824a338e1852bec7283a6949f5d1bd39178072f1f2b9ba976474d9f0f`.
Independent Chrome 159 review: 10 actual screenshots and 9 layout checks at
1440x1000, 390x844 and 320x760. No horizontal overflow, external page requests
or JavaScript errors; enabled controls at least 44 px on mobile. The actual
core fixture's interrupted capsule displays 64/1686 verified chunk bytes,
1/4 complete; another verified capsule 158/158 and 2/2; resumed partial capsule
64/152. PDF and DOCX selected/unsupported at 0 bytes; no active document
rendering, original download disabled; aliases only; filter/navigation/focus
and immutable model checks pass. The tested HTML is a static snapshot, not
connected to the IPC fixture or a real backend.

## Reproduce locally

From the extracted source directory with Python 3.12+ (stdlib only), optional
Node executable for DOM harness:

```sh
python -m unittest discover -s tests -v
python -m capsule.ipc_demo
```

The historical tested v0.1 HTML was a separate review artifact. To generate a
fresh redacted snapshot (new aliases each time):

```sh
python -m capsule demo > private-fixture-status.json
python -m capsule.viewer --status private-fixture-status.json --output preview.html
```

The first command emits private invented fixture metadata; do not externally
share that intermediate. The generated HTML projects only approved public
fields.

## Scope and remaining limits

The index and the chunk/link components are trusted single-process fixture
models, not integrated deployment authority. Raw private fixture metadata is
not bundled as a generated artifact. Only exact tested redacted standalone
HTML preview is intended for public review. No real user content, credentials,
provider, remote shell, process launch, external messaging or shared links.
Live remote transfer and safe arbitrary document preview remain NOT READY.
Real deployment must establish authenticated, owner-approved exact
host/recipient pairing, protected manifest authority and durable resume,
generation fencing, authenticated transport and replay/rollback protection,
safe bounded format handling/isolation and explicit authorization for each
external share. A hash alone never grants a permission.

For current v0.2 reproduction and local verification see [VERIFICATION.md](VERIFICATION.md).
