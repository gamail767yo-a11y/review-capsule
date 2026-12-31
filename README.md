# Review Capsule

**Interrupted. Resumed. Verified.**

> A same-computer artifact review and transfer continuity prototype. Real localhost restart/resume, explicit integrity evidence, and an offline review page. No account or API key required.

`v0.2 • Local prototype`  `Python 3.12+`  `Standard library runtime`

## Why it exists

A transfer that looks connected is not necessarily a transfer that finished. Review Capsule makes that distinction explicit: what was declared, what was actually received and verified, what survived an interrupted connection, and what is still missing. It does not equate a byte hash with the identity of a sender or the safety of a document.

### What works in v0.2

- **Actual restart/resume:** two receiver processes, an intentional torn TCP frame, and a new localhost connection after the first receiver exits.
- **Exact selected bytes:** per-chunk and final ordered size/SHA-256 checks; a sealed, independently pinned retained-prefix checkpoint.
- **Bounded local pairing:** fresh per-run secret and challenge-response, with expiry and generation binding. Old-generation frames, wrong pairing and invalid checkpoints are rejected.
- **Review without overclaiming:** a responsive standalone HTML report with verified/retained counts, text readiness and PNG metadata. No raw key or source identity in the page.
- **Original offline model:** separate index, link-state, chunk integrity, privacy projection and preview eligibility components. P2P/relay states in this model are simulations, not real remote links.

![Actual local review page showing verified and retained bytes](docs/assets/review-capsule-preview.png)

[**Watch the 40-second local demo (MP4)**](docs/media/Review-Capsule-v0.2-Demo.mp4) · [English captions (SRT)](docs/media/Review-Capsule-v0.2-Demo.en.srt)

## Quickstart

Clone or unpack this repository, then run the following from its root. Tested on Linux/POSIX with Python 3.12.16, no Python packages to install. Node.js is used only by the optional deterministic DOM regression.

```sh
python -m capsule.loopback demo --output ./fixture-demo
```

Choose a **new** output directory for each run. The command generates its own three artifacts, interrupts the first receiver, starts a distinct receiver, verifies the retained prefix and completes only the missing chunks. It writes:

```text
fixture-demo/
  export/           # exact original generated fixture inventory
  import/
    received/       # three fully verified artifacts
    report.json     # local restart/resume evidence
    preview.html    # offline, responsive review
```

Open `fixture-demo/import/preview.html` in a browser. No server, login, upload or external network is required.

**Separate export and import** (the importer accepts only this closed fixture inventory):

```sh
python -m capsule.loopback export --output ./fixture-export
python -m capsule.loopback import --source ./fixture-export --output ./fixture-import
```

The first run accepts three whole chunks before the torn frame by default. To test a different valid prefix of the fixed 21-chunk inventory, choose an integer from 1 to 20:

```sh
python -m capsule.loopback demo --output ./fixture-demo-alt --interrupt-after 10
```

## A real local run

The [packaged report](examples/loopback-v02/import/report.json) comes from an actual original fixture run, not a simulated transport. Counts below are payload bytes, not TCP overhead.

| Observation | Result |
|---|---:|
| Selected artifacts | 3 |
| Complete verified chunks | 21 / 21 |
| Total verified bytes | 153,759 |
| Retained and independently rehashed | 24,576 |
| Missing-only payload resumed | 129,183 |
| Distinct receiver processes | 2 |
| Torn frame rejected | Yes |

[Open the example preview offline](examples/loopback-v02/import/preview.html) after downloading it, or generate a fresh one with the quickstart.

See [loopback contract](docs/LOOPBACK-V02.md) for exact wire and checkpoint boundaries and [verification notes](docs/VERIFICATION.md) for reproducible local measurements.

## Architecture

```text
Selected original fixture → manifest + chunk inventory
                         → first local receiver → torn frame
                         → sealed retained prefix
                         → fresh local receiver → rehash prefix
                         → transfer only missing chunks
                         → exact whole-artifact verification → redacted HTML
```

- `capsule/manifest.py`, `chunks.py`, `index.py`: immutable selection, chunk integrity, and state.
- `capsule/loopback.py`: bounded real local TCP test transport, pairing, restart and resume (v0.2).
- `capsule/link.py`: separate modeled link freshness and explicit transition logic.
- `capsule/preview.py`, `privacy.py`, `viewer.py`: conservative metadata/preview readiness and redacted presentation.

## Tests

```sh
python -B -m unittest discover -s tests -v
```

The regression suite includes real localhost socket and process tests for the fixed fixture plus offline state/preview/projection tests. With Node.js on PATH, the deterministic DOM harness also runs. Run only in an environment permitting local loopback and disposable temporary files/processes.

## Safety and limits

This is a **local prototype**, not a remote sharing product:

| Available | Not established |
|---|---|
| Real TCP on numeric 127.0.0.1 | Internet/LAN/P2P/relay transport |
| Fresh local fixture-key possession checks | Remote owner, device or source authentication |
| Receiver restart while the original parent/key remains alive | Resume across parent restart or durable deployment trust anchor |
| Exact original fixture byte verification | Arbitrary file sharing, access authorization, confidentiality or malware safety |
| UTF-8 readiness and PNG metadata | Actual image rendering or PDF/Office document preview |

No arbitrary user files are imported; there is no external listener, external fallback, credentials, upload, deployment, automated share or live action. A matching hash never grants access or proves an artifact harmless. Do not expose the fixture transport to another machine. Security boundaries are documented in [SECURITY.md](SECURITY.md).

## Motivation and provenance

Public developer reports about [missing image previews](https://github.com/ccch1mneyyy/dsh-Go/issues/4490), [cross-client Office/PDF behavior](https://github.com/ccch1mneyyy/dsh-Go/issues/4615), [document viewing](https://github.com/ccch1mneyyy/dsh-Go/issues/4676) and [reconnection state](https://github.com/ccch1mneyyy/dsh-Go/issues/4671) helped identify the product problem. These are reports, not our reproductions or assertions that every current version is affected. Review Capsule is an independently written implementation, not a fork and does not contain upstream code/assets.

## Contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. Useful improvements include malformed-input regressions, stricter local state invariants, bounded preview metadata and clearer truthful user-facing states. Keep live transport and access-control work separate from this fixture.

[MIT License](LICENSE) · [Security policy](SECURITY.md) · [Technical documentation](docs/LOOPBACK-V02.md)
