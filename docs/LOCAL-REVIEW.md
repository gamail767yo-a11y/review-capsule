# Local file review v0.3 candidate

The `capsule.local_review` CLI is a new bounded, local-only workflow distinct
from the older loopback fixture. The input is whatever ordinary file bytes
the caller explicitly chooses; it does not interpret archives, scripts, media
formats, links, metadata other than the file status needed for the bounded
read, or any embedded instructions. It does not import the source into the
original transfer APIs. Do not run it against untrusted mounts or special
filesystems, or treat it as an OS security sandbox.

## What runs

1. Select an existing physical root and repeat `--file` for each relative
   path. The list is ordered. Absolute paths, traversal, backslashes, empty
   path components and duplicate paths are rejected; there is no recursive
   directory walk or wildcard expansion by the program. Quote paths containing
   spaces. Use `--file=literal-name` for a name beginning with a hyphen.
2. On POSIX, open each path relative to directory descriptors with
   `O_DIRECTORY | O_NOFOLLOW` for directory components and check that the
   selected leaf is a single-link regular file before reading. Verify fitted
   size, inode, device, link count, mode, size and nanosecond change/modification
   timestamps before and after the read, including the final leaf status. The
   byte stream is SHA-256 hashed in bounded chunks (max 256 KiB).
3. Recheck hashes against a previously generated receipt **only** when the
   caller supplies the exact independently retained receipt digest. This
   verifies the receipt bytes, not its author or truth; callers are responsible
   for keeping a trusted pin. Reordered selections are compared positionally,
   not guessed by filename. The list length must match exactly.
4. Save `receipt.json`, `report.json`, and `review.html` in a new private
   output directory. Output creation is exclusive. No overwrite or execution,
   no network, no input changes, no names/paths/content in the report. An I/O
   failure may leave partial output and returns rejection; do not treat partial
   files as a successful run. Only a successful exit 0 or complete changed
   exit 1 is an emitted result.

The program cannot guarantee a simultaneous multi-file snapshot, adversarial
filesystem stability or a file's contents after it was observed. It does not
trust file paths supplied by an outside agent automatically; the caller must
choose ordinary files in locally controlled directories. Symlinks and
multi-link leaves are conservatively rejected. On macOS, use a physical
root and output parent (e.g. `pwd -P`), not paths traversing `/tmp` or `/var`
symlinks. Windows is unsupported. Linux is the tested reference platform.

## CLI behavior

```text
snapshot --root ROOT --file FILE [--file FILE ...] --output NEW_DIRECTORY
recheck --root ROOT --file FILE [--file FILE ...] --receipt RECEIPT_PATH
        --expected-sha256 RECEIPT_PIN --output NEW_DIRECTORY
```

| Exit | Result | Meaning |
|---:|---|---|
| 0 | RECORDED | Receipt emitted for stable observed selected bytes |
| 0 | UNCHANGED | Each supplied ordered slot matches baseline length + SHA-256 |
| 1 | CHANGED | At least one slot differs; report emitted, including new receipt |
| 2 | REJECTED | Invalid selection, unsafe/unavailable source, malformed/pin-mismatched receipt or output failure |

Limits: 1–64 files, 16 MiB each, 64 MiB across selection, 64 KiB receipt.
Recheck aborts rather than guessing when a selected path cannot be read. An
empty regular file is supported. Input names and data aren't emitted, but
digests and sizes can still fingerprint known files; keep outputs private.

## Example and competitor research

The checked-in initial/revised text fixtures are original, with one same-size
revision. The CLI outputs one changed slot, one unchanged slot (51 total bytes);
the reports contain only numbered slots and byte identity. The two files do not
establish support for arbitrary document rendering.

The [LocalSend protocol](https://github.com/localsend/protocol/blob/main/README.md)
describes explicit file selection and receipt verification for network transfers.
[Happier issue #203](https://github.com/happier-dev/happier/issues/203) reports
a mismatch between paths available in an agent session and at a preview
boundary. These are motivation, not claims about current defects or copied
implementations. This project intentionally avoids automatic path translation
and remote transfers, focusing on a small reproducible local integrity receipt.

Run independently: `python -B -m unittest discover -s tests -p test_local_review.py -v`.
