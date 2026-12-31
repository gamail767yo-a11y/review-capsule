"""Pure, fixture-only transfer-link continuity; never transport or authorization.

A recently observed, exact challenge ACK is a synthetic round-trip witness,
not a claim of an actual network, authenticated peer, transferred/verified
capsule, background liveness, or execution permission. One serialized owner
must retain each returned state. No sockets, subprocesses, clock reads, sleeps.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from hashlib import sha256
import json
import re

MAX = (1 << 63) - 1
MAX_GENERATION = (1 << 53) - 1  # canonical Capsule manifest integer bound
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z", re.ASCII)
_HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


def _id(v: object) -> bool:
    return type(v) is str and len(v) <= 96 and _ID.fullmatch(v) is not None


def _int(v: object, low: int = 0, high: int = MAX) -> bool:
    return type(v) is int and low <= v <= high


def _digest(v: object) -> bool:
    return type(v) is str and len(v) == 64 and _HEX.fullmatch(v) is not None


class Transport(str, Enum):
    DIRECT = "direct"  # local IPC in fixtures, not a claim of direct external network
    P2P = "p2p"
    RELAY = "relay"


class LinkStatus(str, Enum):
    UNKNOWN = "unknown"
    PROBING = "probing"
    CONNECTED_OBSERVED = "connected_observed"
    PARTIAL = "partial"
    STALE = "stale"
    DISCONNECTED_OBSERVED = "disconnected_observed"
    RETRY_STOPPED = "retry_stopped"


class AckKind(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class EventKind(str, Enum):
    CACHED_CONNECTED = "cached_connected"
    AVAILABLE_ONLY = "available_only"
    PARTIAL = "partial"
    DISCONNECTED = "disconnected"


@dataclass(frozen=True, slots=True)
class LinkScope:
    host_id: str       # selected sender
    device_id: str     # selected receiver
    run_id: str
    capsule_id: str
    host_epoch: str    # externally bound monotonic incarnation


def _scope(v: object) -> bool:
    return type(v) is LinkScope and all(_id(x) for x in (
        v.host_id, v.device_id, v.run_id, v.capsule_id, v.host_epoch))


@dataclass(frozen=True, slots=True)
class LinkPolicy:
    heartbeat_interval_ms: int = 15_000
    ack_timeout_ms: int = 5_000
    freshness_ms: int = 30_000
    observation_ttl_ms: int = 5_000
    initial_backoff_ms: int = 1_000
    max_backoff_ms: int = 15_000
    max_failures: int = 4
    max_generation_changes: int = 8


def _policy(v: object) -> bool:
    return (type(v) is LinkPolicy
            and all(_int(x, 1, 3_600_000) for x in (
                v.heartbeat_interval_ms, v.ack_timeout_ms, v.freshness_ms,
                v.observation_ttl_ms, v.initial_backoff_ms, v.max_backoff_ms))
            and v.heartbeat_interval_ms + v.ack_timeout_ms <= v.freshness_ms
            and v.initial_backoff_ms <= v.max_backoff_ms
            and _int(v.max_failures, 1, 16)
            and _int(v.max_generation_changes, 0, 64))


@dataclass(frozen=True, slots=True)
class Probe:
    scope: LinkScope
    generation: int
    connection_id: str
    transport: Transport
    probe_sequence: int
    issued_ms: int
    deadline_ms: int
    challenge_sha256: str  # deterministic fixture correlation, NOT a secret/authenticator


@dataclass(frozen=True, slots=True)
class HeartbeatAck:
    scope: LinkScope
    generation: int
    connection_id: str
    transport: Transport
    probe_sequence: int
    challenge_sha256: str
    peer_sequence: int
    observed_ms: int  # observer's same-epoch receive time, not peer wall clock
    kind: AckKind
    source_kind: str = "synthetic_fixture"


@dataclass(frozen=True, slots=True)
class TransportEvent:
    scope: LinkScope
    generation: int
    connection_id: str
    transport: Transport
    event_sequence: int
    observed_ms: int  # observer's same-epoch monotonic event timestamp
    kind: EventKind
    source_kind: str = "synthetic_fixture"


@dataclass(frozen=True, slots=True)
class LinkState:
    scope: LinkScope
    generation: int
    connection_id: str
    transport: Transport
    initial_generation: int
    generation_started_ms: int
    used_connection_ids: tuple[str, ...]
    policy: LinkPolicy = field(default_factory=LinkPolicy)
    clock_floor_ms: int = 0
    status: LinkStatus = LinkStatus.UNKNOWN
    next_probe_not_before_ms: int = 0
    pending: Probe | None = None
    probe_sequence: int = 0  # globally monotone within this immutable state history
    peer_sequence: int = 0  # monotone within current generation
    event_sequence: int = 0  # monotone within current generation
    last_event_ms: int | None = None
    last_evidence_change_ms: int = 0  # invalidates older delayed transport events
    last_ack_ms: int | None = None  # last COMPLETE of *this* generation, not a UI flag
    last_complete_probe: Probe | None = None
    last_complete_ack: HeartbeatAck | None = None  # retained structural fixture witness; not auth
    failures: int = 0
    stop_reason: str | None = None


@dataclass(frozen=True, slots=True)
class LinkView:
    scope: LinkScope
    generation: int
    connection_id: str
    transport: Transport
    status: LinkStatus
    connected_observed: bool
    last_ack_age_ms: int | None
    pending_probe: bool
    failures: int
    next_probe_not_before_ms: int
    retry_stop_reason: str | None
    mode: str = field(default="offline_fixture", init=False)
    live_ready: bool = field(default=False, init=False)
    authorized: bool = field(default=False, init=False)


@dataclass(frozen=True, slots=True)
class LinkResult:
    state: LinkState
    accepted: bool  # fixture transition accepted; not an authorization
    reason: str
    view: LinkView | None
    probe: Probe | None = None  # fixture preview; this code never sends it


class LinkInputError(ValueError):
    pass


def _challenge(scope, generation, connection_id, transport, sequence, issued, deadline):
    v = ["review-capsule-probe-v1", scope.host_id, scope.device_id, scope.run_id,
         scope.capsule_id, scope.host_epoch, generation, connection_id, transport.value,
         sequence, issued, deadline]
    return sha256(json.dumps(v, ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest()


def _binding_valid(scope, generation, connection_id, transport):
    return (_scope(scope) and _int(generation, 1, MAX_GENERATION) and _id(connection_id)
            and type(transport) is Transport)


def _same_link(s, x):
    return (_binding_valid(x.scope, x.generation, x.connection_id, x.transport)
            and (x.scope, x.generation, x.connection_id, x.transport)
                == (s.scope, s.generation, s.connection_id, s.transport))


def _state(s: object) -> bool:
    # Structural validation only; not authenticity or rollback protection across owners.
    if (type(s) is not LinkState or not _binding_valid(s.scope,s.generation,s.connection_id,s.transport)
            or not _policy(s.policy) or not _int(s.initial_generation,1,s.generation)
            or s.generation-s.initial_generation > s.policy.max_generation_changes
            or type(s.used_connection_ids) is not tuple
            or len(s.used_connection_ids) != s.generation-s.initial_generation+1
            or not all(_id(x) for x in s.used_connection_ids)
            or len(set(s.used_connection_ids)) != len(s.used_connection_ids)
            or s.used_connection_ids[-1] != s.connection_id
            or not _int(s.clock_floor_ms) or not _int(s.generation_started_ms,0,s.clock_floor_ms)
            or not _int(s.last_evidence_change_ms,s.generation_started_ms,s.clock_floor_ms)
            or not _int(s.next_probe_not_before_ms,s.generation_started_ms)
            or not _int(s.probe_sequence) or not _int(s.peer_sequence) or not _int(s.event_sequence)
            or (s.last_event_ms is not None and not _int(s.last_event_ms,s.generation_started_ms,s.clock_floor_ms))
            or (s.event_sequence==0) != (s.last_event_ms is None)
            or (s.last_ack_ms is not None and not _int(s.last_ack_ms,s.generation_started_ms,s.last_evidence_change_ms))
            or type(s.status) is not LinkStatus or not _int(s.failures,0,s.policy.max_failures)
            or (s.stop_reason is not None and (type(s.stop_reason) is not str or s.stop_reason not in
                ("retry_budget_exhausted","generation_budget_exhausted","clock_or_sequence_exhausted")))
            or (s.status is LinkStatus.RETRY_STOPPED) != (s.stop_reason is not None)
            or (s.failures>=s.policy.max_failures and s.status is not LinkStatus.RETRY_STOPPED)):
        return False
    # A bare status/timestamp cannot substitute for an actual prior probe/ACK
    # relation. The witness remains structural trusted fixture data, not crypto.
    if s.last_ack_ms is None:
        if s.last_complete_probe is not None or s.last_complete_ack is not None:
            return False
    else:
        p,a=s.last_complete_probe,s.last_complete_ack
        if (type(p) is not Probe or not _same_link(s,p)
                or not _int(p.probe_sequence,1,s.probe_sequence)
                or not _int(p.issued_ms,s.generation_started_ms,s.last_ack_ms)
                or not _int(p.deadline_ms,p.issued_ms+1) or p.deadline_ms-p.issued_ms!=s.policy.ack_timeout_ms
                or not _digest(p.challenge_sha256)
                or p.challenge_sha256!=_challenge(p.scope,p.generation,p.connection_id,p.transport,
                                                 p.probe_sequence,p.issued_ms,p.deadline_ms)
                or type(a) is not HeartbeatAck or not _same_link(s,a)
                or type(a.source_kind) is not str or a.source_kind!="synthetic_fixture"
                or a.kind is not AckKind.COMPLETE or not _int(a.probe_sequence,1)
                or a.probe_sequence!=p.probe_sequence or not _digest(a.challenge_sha256)
                or a.challenge_sha256!=p.challenge_sha256 or not _int(a.peer_sequence,1,s.peer_sequence)
                or not _int(a.observed_ms,p.issued_ms,p.deadline_ms-1) or a.observed_ms!=s.last_ack_ms):
            return False
    if s.status is LinkStatus.CONNECTED_OBSERVED:
        if (s.last_ack_ms is None or s.failures != 0 or s.last_evidence_change_ms!=s.last_ack_ms
                or s.last_complete_ack.peer_sequence!=s.peer_sequence
                or s.probe_sequence!=s.last_complete_probe.probe_sequence+int(s.pending is not None)):
            return False
    if s.pending is not None:
        p=s.pending
        if (s.status in (LinkStatus.RETRY_STOPPED,LinkStatus.DISCONNECTED_OBSERVED)
                or type(p) is not Probe or not _same_link(s,p)
                or not _int(p.probe_sequence,1) or p.probe_sequence!=s.probe_sequence
                or not _int(p.issued_ms,s.generation_started_ms,s.clock_floor_ms)
                or not _int(p.deadline_ms,p.issued_ms+1) or p.deadline_ms-p.issued_ms!=s.policy.ack_timeout_ms
                or not _digest(p.challenge_sha256)
                or p.challenge_sha256!=_challenge(p.scope,p.generation,p.connection_id,p.transport,
                                                 p.probe_sequence,p.issued_ms,p.deadline_ms)):
            return False
    return True


def create_link(scope: LinkScope, *, generation: int, connection_id: str,
                transport: Transport, now_ms: int, policy: LinkPolicy = LinkPolicy()) -> LinkState:
    """Explicit initial fixture state only: not a way to recover/reset a live link."""
    if not _binding_valid(scope,generation,connection_id,transport) or not _policy(policy) or not _int(now_ms):
        raise LinkInputError("invalid fixture link input")
    return LinkState(scope,generation,connection_id,transport,generation,now_ms,(connection_id,),
                     policy,now_ms,next_probe_not_before_ms=now_ms,last_evidence_change_ms=now_ms)


def _view(s):
    return LinkView(s.scope,s.generation,s.connection_id,s.transport,s.status,
                    s.status is LinkStatus.CONNECTED_OBSERVED,
                    None if s.last_ack_ms is None else s.clock_floor_ms-s.last_ack_ms,
                    s.pending is not None,s.failures,s.next_probe_not_before_ms,s.stop_reason)


def _result(s, accepted, reason, probe=None):
    return LinkResult(s,accepted,reason,_view(s),probe)


def _backoff(s, failures):
    return min(s.policy.max_backoff_ms,s.policy.initial_backoff_ms * (1 << max(0,failures-1)))


def _stop(s, reason, *, time):
    return replace(s, status=LinkStatus.RETRY_STOPPED, stop_reason=reason, pending=None,
                   last_evidence_change_ms=max(s.last_evidence_change_ms,time))


def _fail(s, status, *, time, count=True):
    """Count an actual failed probe or a new loss, not repeated poll/cache flags."""
    n=min(s.policy.max_failures,s.failures+int(count))
    new=replace(s,status=status,pending=None,failures=n,
                last_evidence_change_ms=max(s.last_evidence_change_ms,time))
    if n>=s.policy.max_failures:
        return _stop(new,"retry_budget_exhausted",time=time)
    if count:
        new=replace(new,next_probe_not_before_ms=min(MAX,time+_backoff(s,n)))
    return new


def _advance(s, now):
    if not _state(s):
        return None, LinkResult(s,False,"invalid_state",None)
    if not _int(now) or now<s.clock_floor_ms:
        # No connected claim from an invalid time observation.
        return None, LinkResult(s,False,"clock_rollback_or_invalid",None)
    s=replace(s,clock_floor_ms=now)
    if s.pending is not None and now>=s.pending.deadline_ms:
        # Exactly one timed-out probe; do not invent retries during background silence.
        s=_fail(s,LinkStatus.STALE,time=s.pending.deadline_ms)
    if (s.status is LinkStatus.CONNECTED_OBSERVED and s.last_ack_ms is not None
            and now-s.last_ack_ms>=s.policy.freshness_ms):
        # Silence is stale/unknown, not proof of explicit native disconnect.
        s=replace(s,status=LinkStatus.STALE,
                  last_evidence_change_ms=max(s.last_evidence_change_ms,s.last_ack_ms+s.policy.freshness_ms))
    return s,None


def inspect(state: LinkState, *, now_ms: int) -> LinkResult:
    """Observe freshness without polling, waiting, sending or creating a retry."""
    s,err=_advance(state,now_ms)
    return err if err else _result(s,True,"fixture_snapshot")


def issue_probe(state: LinkState, *, now_ms: int) -> LinkResult:
    """Preview at most one correlated challenge, only when permitted by budget/time."""
    s,err=_advance(state,now_ms)
    if err:return err
    if s.status is LinkStatus.RETRY_STOPPED:return _result(s,False,"retry_stopped")
    if s.status is LinkStatus.DISCONNECTED_OBSERVED:return _result(s,False,"explicit_reconnect_required")
    if s.pending is not None:return _result(s,False,"probe_already_pending")
    if now_ms<s.next_probe_not_before_ms:return _result(s,False,"backoff_or_heartbeat_interval")
    if s.probe_sequence==MAX or now_ms>MAX-s.policy.ack_timeout_ms:
        return _result(_stop(s,"clock_or_sequence_exhausted",time=now_ms),False,"clock_or_sequence_exhausted")
    seq=s.probe_sequence+1;deadline=now_ms+s.policy.ack_timeout_ms
    probe=Probe(s.scope,s.generation,s.connection_id,s.transport,seq,now_ms,deadline,
                _challenge(s.scope,s.generation,s.connection_id,s.transport,seq,now_ms,deadline))
    status=LinkStatus.PROBING if s.status is LinkStatus.UNKNOWN else s.status
    s=replace(s,pending=probe,probe_sequence=seq,status=status)
    return _result(s,True,"fixture_probe_preview",probe)


def observe_ack(state: LinkState, ack: HeartbeatAck, *, now_ms: int) -> LinkResult:
    """Trust only a fresh exact typed ACK of the current pending fixture probe."""
    s,err=_advance(state,now_ms)
    if err:return err
    if (type(ack) is not HeartbeatAck or not _same_link(s,ack)
            or type(ack.source_kind) is not str or ack.source_kind!="synthetic_fixture"
            or type(ack.kind) is not AckKind or not _int(ack.probe_sequence,1)
            or not _digest(ack.challenge_sha256) or not _int(ack.peer_sequence,1)
            or not _int(ack.observed_ms,s.generation_started_ms,now_ms)):
        return _result(s,False,"ack_invalid_or_wrong_link")
    p=s.pending
    if p is None:return _result(s,False,"no_pending_probe")
    if (ack.probe_sequence!=p.probe_sequence or ack.challenge_sha256!=p.challenge_sha256
            or ack.peer_sequence<=s.peer_sequence):
        return _result(s,False,"ack_replay_or_challenge_mismatch")
    if (ack.observed_ms<p.issued_ms or ack.observed_ms<s.last_evidence_change_ms
            or ack.observed_ms>=p.deadline_ms or now_ms-ack.observed_ms>s.policy.observation_ttl_ms):
        return _result(s,False,"ack_stale_or_out_of_order")
    s=replace(s,pending=None,peer_sequence=ack.peer_sequence,last_evidence_change_ms=ack.observed_ms)
    if ack.kind is AckKind.COMPLETE:
        s=replace(s,status=LinkStatus.CONNECTED_OBSERVED,last_ack_ms=ack.observed_ms,failures=0,
                  last_complete_probe=p,last_complete_ack=ack,
                  next_probe_not_before_ms=max(now_ms,min(MAX,ack.observed_ms+s.policy.heartbeat_interval_ms)))
        return _result(s,True,"complete_fixture_roundtrip_observed")
    if ack.kind is AckKind.PARTIAL:
        return _result(_fail(s,LinkStatus.PARTIAL,time=ack.observed_ms),True,"partial_fixture_ack")
    return _result(_fail(s,LinkStatus.DISCONNECTED_OBSERVED,time=ack.observed_ms),True,"fixture_peer_unavailable")


def observe_transport(state: LinkState, event: TransportEvent, *, now_ms: int) -> LinkResult:
    """Typed availability/loss event; cached/available-only flags cannot connect."""
    s,err=_advance(state,now_ms)
    if err:return err
    if (type(event) is not TransportEvent or not _same_link(s,event)
            or type(event.source_kind) is not str or event.source_kind!="synthetic_fixture"
            or type(event.kind) is not EventKind or not _int(event.event_sequence,1)
            or not _int(event.observed_ms,s.generation_started_ms,now_ms)):
        return _result(s,False,"event_invalid_or_wrong_link")
    if (event.event_sequence<=s.event_sequence or
            (s.last_event_ms is not None and event.observed_ms<s.last_event_ms)):
        return _result(s,False,"event_replayed_or_out_of_order")
    if now_ms-event.observed_ms>s.policy.observation_ttl_ms or event.observed_ms<s.last_evidence_change_ms:
        return _result(s,False,"event_stale_or_out_of_order")
    s=replace(s,event_sequence=event.event_sequence,last_event_ms=event.observed_ms)
    if s.status is LinkStatus.RETRY_STOPPED:
        return _result(s,True,"retry_stopped_event_observed")
    if event.kind is EventKind.CACHED_CONNECTED:
        return _result(s,True,"cache_flag_not_roundtrip_evidence")
    if event.kind is EventKind.AVAILABLE_ONLY:
        if s.status in (LinkStatus.UNKNOWN,LinkStatus.PROBING,LinkStatus.STALE):
            s=replace(s,status=LinkStatus.PARTIAL,last_evidence_change_ms=event.observed_ms)
        return _result(s,True,"availability_only_not_roundtrip_evidence")
    # One failure for a new explicit loss/probe, not each repeated status event.
    count=s.pending is not None or s.failures==0
    if event.kind is EventKind.DISCONNECTED:
        return _result(_fail(s,LinkStatus.DISCONNECTED_OBSERVED,time=event.observed_ms,count=count),
                       True,"fixture_transport_disconnected")
    # PARTIAL does not clear an explicit disconnect; that needs reconnect.
    target=LinkStatus.DISCONNECTED_OBSERVED if s.status is LinkStatus.DISCONNECTED_OBSERVED else LinkStatus.PARTIAL
    return _result(_fail(s,target,time=event.observed_ms,count=count),True,"fixture_transport_partial")


def _new_attempt(state, *, expected_generation, expected_connection_id, new_connection_id, transport, now_ms):
    s,err=_advance(state,now_ms)
    if err:return err
    if (not _int(expected_generation,1,MAX_GENERATION) or expected_generation!=s.generation
            or not _id(expected_connection_id) or expected_connection_id!=s.connection_id
            or not _id(new_connection_id) or new_connection_id in s.used_connection_ids
            or type(transport) is not Transport):
        return _result(s,False,"attempt_identity_mismatch_or_reused_connection")
    if s.status is LinkStatus.RETRY_STOPPED:return _result(s,False,"retry_stopped")
    if s.failures and now_ms<s.next_probe_not_before_ms:return _result(s,False,"backoff_or_heartbeat_interval")
    if s.generation-s.initial_generation>=s.policy.max_generation_changes:
        return _result(_stop(s,"generation_budget_exhausted",time=now_ms),False,"generation_budget_exhausted")
    if s.generation==MAX_GENERATION:
        return _result(_stop(s,"clock_or_sequence_exhausted",time=now_ms),False,"clock_or_sequence_exhausted")
    # Explicit transition: old connection/path challenge and identity fenced; no automatic fallback.
    s=replace(s,generation=s.generation+1,connection_id=new_connection_id,transport=transport,
              used_connection_ids=s.used_connection_ids+(new_connection_id,),generation_started_ms=now_ms,
              status=LinkStatus.UNKNOWN,pending=None,peer_sequence=0,event_sequence=0,last_event_ms=None,
              last_ack_ms=None,last_complete_probe=None,last_complete_ack=None,
              last_evidence_change_ms=now_ms,next_probe_not_before_ms=now_ms)
    return _result(s,True,"fixture_new_connection_generation")


def reconnect(state:LinkState, *, expected_generation:int, expected_connection_id:str,
              new_connection_id:str, now_ms:int)->LinkResult:
    transport=state.transport if type(state) is LinkState else None
    return _new_attempt(state,expected_generation=expected_generation,expected_connection_id=expected_connection_id,
                        new_connection_id=new_connection_id,transport=transport,now_ms=now_ms)


def switch_transport(state:LinkState, *, expected_generation:int, expected_connection_id:str,
                     new_connection_id:str, new_transport:Transport, now_ms:int)->LinkResult:
    if type(state) is LinkState and type(new_transport) is Transport and new_transport is state.transport:
        s,err=_advance(state,now_ms)
        return err if err else _result(s,False,"same_transport_use_reconnect")
    return _new_attempt(state,expected_generation=expected_generation,expected_connection_id=expected_connection_id,
                        new_connection_id=new_connection_id,transport=new_transport,now_ms=now_ms)
