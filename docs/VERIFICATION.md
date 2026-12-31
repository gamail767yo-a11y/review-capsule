# Verification — v0.2

This repository packages original generated fixture bytes, reviewed source,
and the accompanying offline review output. It does not package in-run
checkpoint state, pairing secrets, a browser profile, or user artifacts.

## Reproduction

With Python 3.12+ on a POSIX platform and Node.js for the optional DOM harness:

```sh
python -B -m unittest discover -s tests -v
python -B -m capsule.loopback demo --output ./fixture-demo
python -B -m capsule.loopback export --output ./fixture-export
python -B -m capsule.loopback import --source ./fixture-export --output ./fixture-import
python -B -m capsule.loopback demo --output ./fixture-demo-alt --interrupt-after 10
```

All paths must be new. `CODE-v0.2.SHA256SUMS` identifies the reviewed
program/test bytes carried forward without modification.
`EXAMPLES-v0.2.SHA256SUMS` identifies the included original fixture example.
On a POSIX system with `sha256sum`, use `sha256sum -c` with either manifest.

## Observed local regression

The release staging copy was exercised using Python 3.12.16 and Node.js
24.24.0 on Linux. **119 tests ran and passed**, including the Node DOM test.
Independently reviewed prior v0.2 source and tests additionally demonstrated
receiver restarts at retained prefixes 1, 19 and 20; invalid pairing,
modified claimed length, same-next-ordinal older-generation frames, corrupt
and older valid sealed checkpoints and modified expiry were rejected.

| CLI run | Retained bytes | Resumed payload bytes | Final verified bytes | Local observed elapsed time |
|---|---:|---:|---:|---:|
| Fresh default demo | 24,576 | 129,183 | 153,759 | 568 ms |
| Separate fresh export/import | 24,576 | 129,183 | 153,759 | 482 ms |
| Alternate interruption after ten chunks | 81,920 | 71,839 | 153,759 | 436 ms |

Each import verified **21/21** chunks in three artifacts. Each also confirmed
distinct receiver processes, rejection of the torn frame and checkpoint
rehash. These elapsed times are individual local observations, not benchmarks,
network throughput, or expected performance on another machine. Wire
framing/ACK overhead is excluded from payload counts.

The exact default HTML preview remained byte-identical to the previously
verified standalone screenshot source. That independent actual Chrome
159.0.8154.113 pass checked 1440, 390 and 320 pixel viewports (3/3), with no
horizontal overflow, external page requests or JavaScript errors. The screenshot
included in this repository is the actual 1440-pixel fixture view.

## Status boundaries

The old offline model and selected local IPC test are separate from the
v0.2 receiver process restart. Neither validates external transport,
cross-device identity, actual remote sharing, authorization, confidential
storage, arbitrary document rendering or production security. PNG is verified
selected bytes and structural metadata only. No operating-system credential
access, external service or account is required. CI has been prepared to run
these local checks; hosted CI outcome is not claimed before it runs.
