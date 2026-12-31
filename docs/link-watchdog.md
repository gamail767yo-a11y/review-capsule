# Review Capsule: fixture transfer-link continuity

**Clean-room, offline policy candidate only.** The code previews a synthetic heartbeat challenge, accepts typed synthetic observations and reports their freshness. It never sends the challenge, opens sockets, scans processes, calls a model/provider, issues a session command, executes Capsule actions, or claims an authenticated remote connection. `direct` is the name for a local IPC fixture path, alongside explicit `p2p` and `relay` fixtures. No actual P2P, relay, background mobile transport or device pairing is implemented here.

## Provenance and problem

The parent research verified the DSH Go repository [`ccch1mneyyy/dsh-Go`](https://github.com/ccch1mneyyy/dsh-Go) and primary user reports on 2026-12-31:

- [#4671](https://github.com/ccch1mneyyy/dsh-Go/issues/4671): replaced connection still appeared connected. Motivate an exact new connection/generation fence, not cached UI state.
- [#4616](https://github.com/ccch1mneyyy/dsh-Go/issues/4616): Android background/P2P connection delays. Motivate virtual three-minute background silence and explicit unavailable/relay transitions without falsely claiming delivery.
- [#4628](https://github.com/ccch1mneyyy/dsh-Go/issues/4628): stale cached Codex status. Motivate separation of cached presentation and observed freshness; this watchdog does not infer whether an agent is active, asleep or idle.
- [#4659](https://github.com/ccch1mneyyy/dsh-Go/issues/4659): host switching. Motivate exact selected host/device/run/capsule/epoch scope, not name similarity.

These are user-reported problems, not independently reproduced DSH Go bugs, benchmark numbers, or a claim of fixing that project. No upstream code was copied. All timing below is declared synthetic local input, all tests run without transport I/O.

## Public API

`LinkScope(host_id, device_id, run_id, capsule_id, host_epoch)` binds the exact selected sender, receiver, run, capsule and externally supplied host monotonic epoch. Distinct generation (canonical manifest range 1..2^53−1), opaque connection ID and transport are part of every probe, ACK and event. Each ID is bounded canonical ASCII, not a secret/path/command. The policy assumes a trusted serialized fixture owner: it cannot authenticate a caller, verify a device, or defend against a malicious process modifying local state. Do not recreate state after a restart to hide old evidence or reset the retry cap. Durable state/anti-rollback, cryptographic pairing, protected native transport and secure local clock mapping are separate future integration boundaries.

```python
from capsule.link import (
    LinkScope, Transport, AckKind, HeartbeatAck,
    create_link, issue_probe, observe_ack, inspect,
)
scope = LinkScope("host", "device", "run", "capsule", "host-epoch")
s = create_link(scope, generation=1, connection_id="connection-1",
                transport=Transport.DIRECT, now_ms=0)
p = issue_probe(s, now_ms=0)
# No transport operation occurs. This is an invented test ACK for the exact probe.
a = HeartbeatAck(scope, 1, "connection-1", Transport.DIRECT,
                 p.probe.probe_sequence, p.probe.challenge_sha256, 1, 1,
                 AckKind.COMPLETE)
r = observe_ack(p.state, a, now_ms=1)
assert r.view.connected_observed and not r.view.live_ready and not r.view.authorized
r = inspect(r.state, now_ms=180_001)
assert r.view.status.value == "stale" and not r.view.connected_observed
```

All operations return `LinkResult(state, accepted, reason, view, probe=None)`, retaining the updated state even when input was rejected (a timeout may have advanced). `accepted` means the **fixture transition** was accepted; it is not link/transfer success or authority. `inspect` must use current same-epoch monotonic time. Invalid clock or state has no view. `LinkView` carries exact scope, generation, connection and path, status, connected flag, last complete ACK age, retry count/deadline and stop reason, with `mode="offline_fixture",live_ready=False,authorized=False`. Callers must never use an old snapshot as current; inspect fresh then compare all exact identities. No state here establishes capsule bytes received, validated manifest, user authorization, merge eligibility, or agent state.

### State transitions and timing

- Initial and newly switched/reconnected path is `unknown`. A single pending `Probe` may be previewed when due. Probe SHA256 includes scope, generation, connection ID, path, sequence, issue/deadline. It correlates fixture messages, **not** a cryptographic authentication token or secret. No unsolicited ACK creates connectivity. Accept only exact current pending challenge, increasing peer sequence and same-epoch local receipt timestamp within deadline and freshness. Deadline is exclusive; late replies after timeout are rejected even if they claim arrival earlier. A valid `COMPLETE` gives `connected_observed` only, never an actual live claim. Retain the exact most recent complete probe/ACK witness in the current generation and check its structural correlation/counters before any view; a bare connected status or timestamp cannot make an impossible state display connected. This still does not authenticate a local state writer.
- `CACHED_CONNECTED` and `AVAILABLE_ONLY` convey presentation/availability, never positive roundtrip. Cached events do not renew ACK age. Available-only can show `partial` where no current complete ACK exists. A prior valid recent ACK may remain observed until its expiry or explicit loss; rejected/cached events do not create new observations. `PARTIAL` and `UNAVAILABLE` ACK differ from complete; explicit transport loss invalidates pending probe and prevents a late ACK from reviving the old link.
- Default synthetic policy: 15s heartbeat interval, 5s ACK timeout, 30s freshness cutoff, 5s observed-event TTL. At 30s since last complete ACK status becomes `stale`. Three-minute silence with no actual probe does not invent 12 missed heartbeats, retries or a definitive native disconnect. Only explicit typed loss gives `disconnected_observed`. A pending challenge times out once even if the observer wakes minutes later; absent probe → absent failure accounting. No busy wait, heartbeat is a preview only and must be driven by honest observations.
- Timeout or negative/partial ACK increments consecutive failures; explicit new loss counts once, repeated status notifications do not drain retry budget. Cooldown is 1s, 2s, 4s, … bounded at 15s. Four failed attempts stop previewing (`retry_stopped`), no hidden reconnect/switch reset. The next exact fresh complete ACK resets consecutive failures only before stop. Generation change cap (8 by default) prevents infinite switch/reconnect loops even if pending probes are repeatedly abandoned. Backoff/stop survive a path switch, no automatic P2P→relay fallback. New explicit connection ID cannot reuse any previous ID in the same state history.
- `reconnect` and `switch_transport` require exact current generation and connection ID, increment generation, clear pending/ACK/event evidence and fence old messages. They are pure fixture transitions, never actual transport actions. A different selected host, device or capsule is a different scope; process ownership/auth and explicit switching are outside this module. Status of an old scope must not be forwarded as status of the new one.
- `TransportEvent` uses strictly increasing event sequence and nondecreasing observed time in current generation; ACK uses increasing peer sequence and exact probe challenge. Older observations cannot overwrite later evidence. Clock rollback/invalid timestamp and malformed types fail closed. Bounds are constant-size state (one pending probe, ≤65 connection IDs, finite counters and integer ranges), no unbounded history or external input iterators.

### Deliberate limitations

No authenticated peer/session/capsule binding outside the synthetic typed inputs, no durable replay watermark across lost process state, no remote agent commands or runtime authority, no actual network, no app-background lifecycle test, no real mobile UI, no transfer correctness or privacy guarantee. An adapter must distinguish local observed receive time from untrusted remote timestamp, persist scope/generation/sequence and use independent authentication before claiming live delivery. Stale silence is intentionally not proof of disconnection; the policy may conservatively hold on delayed legitimate ACKs and never automatically bypass stop. This is advisory synthetic state, not production-ready security.

## Verification and timing

```sh
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v
```

21/21 tests passed (R2 local run ~0.046s), including 250 seeded wrong-scope ACK variations, three-minute background silence, explicit disconnect vs cache, P2P→relay old-message fence, direct/P2P/relay labels, 4-failure backoff stop, generation cap, malformed inputs, exact timestamps and replay, impossible connected state/witness tampering, canonical generation cap. Source and tests frozen for independent review.

Measured local pure-Python transition timing (Linux x86_64, Python 3.12.16; 20 warmups, 1000 samples, `perf_counter_ns`; not networking latency or app performance):

| Decision | p50 | p95 | max |
|---|---:|---:|---:|
| Issue one probe preview | 0.0200 ms | 0.0528 ms | 2.7883 ms |
| Exact complete ACK | 0.0292 ms | 0.0759 ms | 2.4872 ms |
| 3-minute stale inspection | 0.0241 ms | 0.0375 ms | 4.7976 ms |
| Wrong-scope ACK rejection | 0.0223 ms | 0.0373 ms | 4.8834 ms |

These are one environment's computation measurements including scheduler noise; do not infer network throughput, reconnect time or an observed mobile connection.
