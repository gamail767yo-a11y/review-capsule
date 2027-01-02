# Review Capsule

**Know exactly which reviewed artifacts changed.**

A local-first CLI that records the byte identity of explicitly selected files and
compares them against an independently pinned receipt — no upload, account, API
key, directory scanning or server. Includes a separate same-computer interrupted
TCP transfer experiment on generated fixtures.

`v0.3 candidate • Local file integrity` · `Python 3.12+` · `Standard library` · `MIT`

[Try the demo](#try-the-demo) · [Quickstart](#quickstart) · [Local review contract](docs/LOCAL-REVIEW.md) · [Transfer experiment](#interrupted-transfer-experiment-v02) · [Security](SECURITY.md)

## Try the demo

Did a reviewed file change even though its size stayed the same? Run the real
comparison on two bundled files. On Linux/POSIX with Python 3.12+, from a fresh
clone:

```sh
git clone https://github.com/gamail767yo-a11y/review-capsule.git
cd review-capsule
python3 examples/local-review/demo.py
```

```text
Slot 1: CHANGED (28 -> 28 bytes)
Slot 2: UNCHANGED (23 -> 23 bytes)
```

Rerun the last command freely. It uses only temporary output, needs no packages
or network, and exits successfully when the comparison completes, including
when a fixture changed. To keep the actual HTML report, run
`python3 examples/local-review/demo.py --html > demo-review.html` and open
that file in your browser.

The demo pin belongs **only** to the bundled example. For your own files,
[record a new baseline and retain its pin independently](#quickstart).

## Why it exists

An agent says a report is finished; later a file silently changes or the similarly
named version is different. Review Capsule lets you manually select the exact
local files, pin the receipt and verify the corresponding slots again. It reports
changed and unchanged bytes without confusing an open path, transfer status or
successful exit code with evidence of a finished artifact.

- **Actual local selections:** regular files only, chosen individually by the
  caller under an explicit root; no traversal, globbing, symlink following or
  document decoding.
- **Pinned receipts:** SHA-256 and exact length for every ordered selected slot;
  recheck with an independently retained receipt digest.
- **Privacy by default:** local JSON and responsive HTML report with no source
  paths, filenames or file contents. Reports still contain digests; keep them private.
- **Fail closed:** missing, unstable, linked, nonregular, over-capacity inputs,
  invalid pin or existing output are rejected. No input is modified.
- **Deterministic CLI:** 0 = recorded/unchanged, 1 = changed, 2 = rejected.

### Quickstart

Run from the repository root with Python 3.12+ on Linux/POSIX. This exact example
uses two original included text fixtures and demonstrates a same-length change.
No dependencies to install.

```sh
git clone https://github.com/gamail767yo-a11y/review-capsule.git
cd review-capsule
python -m capsule.local_review snapshot \
  --root examples/local-review/initial \
  --file render-summary.txt --file checklist.txt --output review-baseline
```

Copy the printed `current_receipt_sha256` into a separately trusted local note. To
recheck the revised example, replace `<PIN>` with that exact 64-character digest:

```sh
python -m capsule.local_review recheck \
  --root examples/local-review/revised \
  --file render-summary.txt --file checklist.txt \
  --receipt review-baseline/receipt.json --expected-sha256 '<PIN>' \
  --output review-comparison
```

Use new output directories. Open `review-comparison/review.html` in your browser.
In the included run, one of two files changed without changing its size; the
CLI exits 1 and reports **CHANGED**, while the other slot stays UNCHANGED.

| Sample slot | Baseline | Revised | Result |
|---|---:|---:|---|
| #01 | 28 bytes | 28 bytes | CHANGED |
| #02 | 23 bytes | 23 bytes | UNCHANGED |

[Recorded JSON comparison](examples/local-review/comparison/report.json) ·
[Offline HTML review (download and open locally)](examples/local-review/comparison/review.html) ·
[Full workflow, limits and exit codes](docs/LOCAL-REVIEW.md).

To review your own local outputs, use a physical source root and repeat
`--file relative/name.ext` for explicitly selected ordinary files. Recheck slots
in the **same order**; each invocation reads at most 64 files, 16 MiB per file,
and 64 MiB total. Do not select sensitive files or untrusted special filesystems.

> Local byte identity is the only verdict. This is not a document viewer,
> remote sharing product, signature, malware scanner, approval or source
> authentication. A matching receipt cannot prove a later file is unchanged.

## Interrupted transfer experiment (v0.2)

A transfer that looks connected is not necessarily a transfer that finished. Review Capsule makes that distinction explicit: what was declared, what was actually received and verified, what survived an interrupted connection, and what is still missing. It does not equate a byte hash with the identity of a sender or the safety of a document.

### What works in the separate v0.2 fixture

- **Actual restart/resume:** two receiver processes, an intentional torn TCP frame, and a new localhost connection after the first receiver exits.
- **Exact selected bytes:** per-chunk and final ordered size/SHA-256 checks; a sealed, independently pinned retained-prefix checkpoint.
- **Bounded local pairing:** fresh per-run secret and challenge-response, with expiry and generation binding. Old-generation frames, wrong pairing and invalid checkpoints are rejected.
- **Review without overclaiming:** a responsive standalone HTML report with verified/retained counts, text readiness and PNG metadata. No raw key or source identity in the page.
- **Original offline model:** separate index, link-state, chunk integrity, privacy projection and preview eligibility components. P2P/relay states in this model are simulations, not real remote links.

![Actual local review page showing verified and retained bytes](docs/assets/review-capsule-preview.png)

[**Watch the 40-second local demo (MP4)**](docs/media/Review-Capsule-v0.2-Demo.mp4) · [English captions (SRT)](docs/media/Review-Capsule-v0.2-Demo.en.srt)

### Run the transfer demo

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

### A real localhost run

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

- `capsule/local_review.py`: independent local receipt/recheck CLI, no transfer or content parsing.
- `capsule/manifest.py`, `chunks.py`, `index.py`: immutable selection, chunk integrity, and state.
- `capsule/loopback.py`: bounded real local TCP test transport, pairing, restart and resume (v0.2).
- `capsule/link.py`: separate modeled link freshness and explicit transition logic.
- `capsule/preview.py`, `privacy.py`, `viewer.py`: conservative metadata/preview readiness and redacted presentation.

## Tests

```sh
python -B -m unittest discover -s tests -v
```

The regression suite includes real local file selection/recheck tests, real localhost socket and process tests for the fixed fixture, plus offline state/preview/projection tests. With Node.js on PATH, the deterministic DOM harness also runs. Run only in an environment permitting local loopback and disposable temporary files/processes.

## Safety and limits

This is a **local prototype**, not a remote sharing product:

| Available | Not established |
|---|---|
| Real TCP on numeric 127.0.0.1 | Internet/LAN/P2P/relay transport |
| Fresh local fixture-key possession checks | Remote owner, device or source authentication |
| Receiver restart while the original parent/key remains alive | Resume across parent restart or durable deployment trust anchor |
| Explicit local file byte receipts and comparison; exact original fixture byte verification | Arbitrary file sharing, access authorization, confidentiality or malware safety |
| UTF-8 readiness and PNG metadata | Actual image rendering or PDF/Office document preview |

The new review CLI reads explicitly chosen local ordinary files to hash their bytes, but does not import, copy or render their contents. The existing transport still accepts only its original generated fixture inventory. There is no external listener, external fallback, credentials, upload, deployment, automated share or live action. A matching hash never grants access or proves an artifact harmless. Do not expose the fixture transport to another machine. Security boundaries are documented in [SECURITY.md](SECURITY.md).

## Motivation and provenance

The [LocalSend protocol](https://github.com/localsend/protocol/blob/main/README.md) demonstrates why explicit selection and a byte-integrity check matter; [Happier issue #203](https://github.com/happier-dev/happier/issues/203) describes an artifact path resolution mismatch. We chose explicit local roots and pinned receipts rather than guessing paths or introducing unverified remote sharing. Public developer reports about [missing image previews](https://github.com/ccch1mneyyy/dsh-Go/issues/4490), [cross-client Office/PDF behavior](https://github.com/ccch1mneyyy/dsh-Go/issues/4615), [document viewing](https://github.com/ccch1mneyyy/dsh-Go/issues/4676) and [reconnection state](https://github.com/ccch1mneyyy/dsh-Go/issues/4671) helped identify the product problem. These are reports, not our reproductions or assertions that every current version is affected. Review Capsule is an independently written implementation, not a fork and does not contain upstream code/assets.

## Contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. Useful improvements include malformed-input regressions, stricter local state invariants, bounded preview metadata and clearer truthful user-facing states. Keep the local review CLI separate from the closed fixture transport; adding real remote or access-control behavior needs separate review.

[MIT License](LICENSE) · [Security policy](SECURITY.md) · [Technical documentation](docs/LOOPBACK-V02.md)
