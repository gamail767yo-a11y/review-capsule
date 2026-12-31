# Review Capsule v0.2 — actual local restart/resume fixture

This is a new isolated extension of the separately SHA-pinned v0.1 prototype.
All v0.1 source/test/docs files are preserved byte-for-byte; the new entry
point does not change the old offline index or simulated ACK/relay behavior.

## Run the local fixture

Python 3.12+ on the tested cloud POSIX/Linux environment, no third-party
dependency or external service. All output directories must be new; the
program never overwrites an existing import/export destination.

```sh
python -m capsule.loopback export --output ./fixture-export
python -m capsule.loopback import --source ./fixture-export --output ./fixture-import
# or both in a single isolated demonstration:
python -m capsule.loopback demo --output ./fixture-demo
```

The import intentionally interrupts a connection after three verified chunks
(default). `--interrupt-after N` selects a valid whole-chunk prefix of the
same closed fixture inventory. These commands only work with this program's
own original generated artifacts (two small UTF-8 text files and an 8 × 8
synthetic PNG). A matching exact export manifest/metadata and each exact
known original byte stream are required. Unsupported/arbitrary user files,
paths from manifests, symlink/nonregular input files, alternate manifests
and arbitrary URLs are not accepted. No folder scan or file sharing.
The final import contains `received/` with the three verified original
artifact files, `report.json` with the safe local outcome, and
`preview.html` with a responsive offline review of integrity and preview
readiness. PNG is metadata-only, not an assertion of rendering or arbitrary
PDF/Office document preview support. The HTML uses no scripts or external
assets/network, and contains no raw source IDs, digests, tokens or contents.

## What is real

The sender is the parent process; the receiver is a disposable real Python
subprocess that binds an OS-assigned port **only on numeric IPv4 127.0.0.1**.
The parent connects only to that numeric address. No DNS lookup, externally
reachable listener, relay, remote shell or fallback. One short-lived
connection at a time, bounded reads/timeouts/frame sizes, no retries on
malformed data. The first receiver receives whole verified chunks, then a
real EOF partway through the next frame. That partial frame is rejected.
The new process independently validates and rehashes the retained checkpoint,
then accepts only missing chunks from a new generation. The parent checks
that both receiver PIDs are different from each other and from the sender;
a process restart is not a simulated flag.

A fresh per-run 32-byte random pairing secret and random run identity pass
through local process IPC, not command-line arguments, files or public
output. Expiry is a bounded 30-second monotonic local lifetime and binds
the exact connection and checkpoint. Each connection uses fresh server
and client challenges, mutual HMAC possession checks and a separate
derived session key; frame context includes the selected manifest, pair,
generation, connection, pinned retained-prefix checkpoint and expiry.
Per-frame exact length, ordinal, content SHA and HMAC, and per-chunk
checkpoint acknowledgments are checked before a chunk can count. The
old generation's exact next-ordinal frame is not accepted by a new
connection. Wrong pairing, truncated/corrupt frame, modified claimed length,
old frame and wrong checkpoint remain rejected.

The private workspace is an owner-local temporary directory, not an output
file belonging to the user. A checkpoint is written with a fresh temporary
file, flush/fsync and atomic replacement after each whole verified chunk,
then acknowledged. It is bounded, HMAC sealed and independently pinned
by the parent to the last exact acknowledged file SHA; the new receiver
checks that pin, the same manifest/pair/expiry, previous generation and
connection, contiguous exact inventory, and rehashes every retained
payload. An older still-valid sealed checkpoint cannot replace the newer
pinned receipt. The new in-memory chunk ledger independently requires final
ordered SHA and size for every artifact. The parent rechecks the actual
receiver-written bytes against all original selected fixture bytes before
publishing the import. The checkpoint is removed with the private workspace
after the run; the key is not retained/reused by another import.

## Boundaries

This is a working **same-computer** demonstration, not Internet/P2P/relay
transfer, a production transport or cross-device/owner identity. The pairing
check demonstrates possession of this fresh fixture key passed to our own
processes. It does not prove real recipient or source authentication,
authorization, encryption/confidentiality, real device identity, hostile
same-user machine/process security, a durable anti-rollback trust anchor,
or remote access. A new external program invocation is not a persistent
resume capability: the private parent/key must remain alive during this
demonstrated receiver restart, and the pairing expires. No automatic
retries/account switching/sharing/uploads. A hostile local process may
cause a denial of service; no production authentication or remote listener
is exposed. All fixtures and counts refer to our selected generated
bytes, not actual user artifacts. No claim about arbitrary PDF/OOXML
rendering, safety or content validation.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python -B -m unittest discover -s tests -v
```

New tests exercise the actual two-process CLI export/import and independent
receiver restart; wrong pair, modified claimed length and a genuine
prior-generation frame with the *same next ordinal* are rejected on actual
loopback sockets. Corrupted/older still-sealed checkpoint and modified
pair expiry fail before resume. Exact original fixture restriction and
non-overwrite behavior are tested. The original v0.1 tests run unchanged.
Reports distinguish retained verified bytes, partial initial attempted
payload, resumed payload bytes, whole verified bytes and measured elapsed
time. Counts exclude wire framing/ACK overhead; no network speed claim.
