"""Virtual time fixtures only: no network, process, sleep, or remote commands."""
from dataclasses import replace
import random
import unittest

from capsule.link import (MAX, MAX_GENERATION, AckKind, EventKind, HeartbeatAck, LinkInputError, LinkPolicy,
    LinkScope, LinkStatus, Transport, TransportEvent, create_link, inspect, issue_probe,
    observe_ack, observe_transport, reconnect, switch_transport)

SCOPE=LinkScope("selected-host","selected-device","run-1","capsule-1","host-epoch-1")


def link(*,transport=Transport.DIRECT,policy=LinkPolicy(),now=0):
    return create_link(SCOPE,generation=1,connection_id="conn-1",transport=transport,now_ms=now,policy=policy)


def ack(probe,now,*,peer=1,kind=AckKind.COMPLETE):
    return HeartbeatAck(probe.scope,probe.generation,probe.connection_id,probe.transport,
                        probe.probe_sequence,probe.challenge_sha256,peer,now,kind)


def event(s,now,*,seq=1,kind=EventKind.CACHED_CONNECTED):
    return TransportEvent(s.scope,s.generation,s.connection_id,s.transport,seq,now,kind)


def connected(*,transport=Transport.DIRECT):
    p=issue_probe(link(transport=transport),now_ms=0)
    a=observe_ack(p.state,ack(p.probe,1),now_ms=1)
    assert a.view.connected_observed
    return a.state


class LinkTests(unittest.TestCase):
    def test_background_3_minutes_not_connected_no_invented_polls(self):
        s=connected()
        v=inspect(s,now_ms=179_999)
        self.assertEqual(v.view.status,LinkStatus.STALE)
        self.assertFalse(v.view.connected_observed)
        self.assertEqual(v.view.last_ack_age_ms,179_998)
        self.assertEqual(v.state.probe_sequence,1)
        self.assertEqual(v.state.failures,0)
        # A freshly UI-reported old cached connection is still not roundtrip evidence.
        r=observe_transport(v.state,event(v.state,180_000),now_ms=180_000)
        self.assertFalse(r.view.connected_observed)
        self.assertEqual(r.view.status,LinkStatus.STALE)
        self.assertFalse(r.view.live_ready);self.assertFalse(r.view.authorized)
        self.assertEqual(r.view.mode,"offline_fixture")

    def test_explicit_background_disconnection_and_cache(self):
        s=connected()
        r=observe_transport(s,event(s,180_000,kind=EventKind.DISCONNECTED),now_ms=180_000)
        self.assertEqual(r.view.status,LinkStatus.DISCONNECTED_OBSERVED)
        self.assertFalse(r.view.connected_observed)
        r2=observe_transport(r.state,event(r.state,180_001,seq=2),now_ms=180_001)
        self.assertEqual(r2.view.status,LinkStatus.DISCONNECTED_OBSERVED)
        self.assertEqual(issue_probe(r2.state,now_ms=190_000).reason,"explicit_reconnect_required")

    def test_cached_and_available_only_never_connect_initial_link(self):
        s=link()
        r=observe_transport(s,event(s,0),now_ms=0)
        self.assertEqual(r.view.status,LinkStatus.UNKNOWN)
        r=observe_transport(r.state,event(r.state,1,seq=2,kind=EventKind.AVAILABLE_ONLY),now_ms=1)
        self.assertEqual(r.view.status,LinkStatus.PARTIAL)
        self.assertFalse(r.view.connected_observed)
        p=issue_probe(r.state,now_ms=1)
        a=observe_ack(p.state,ack(p.probe,2),now_ms=2)
        self.assertEqual(a.view.status,LinkStatus.CONNECTED_OBSERVED)
        self.assertEqual(a.view.last_ack_age_ms,0)

    def test_direct_p2p_relay_explicit_path_roundtrip(self):
        for transport in Transport:
            with self.subTest(transport=transport):
                p=issue_probe(link(transport=transport),now_ms=0)
                a=observe_ack(p.state,ack(p.probe,1),now_ms=10)
                self.assertTrue(a.view.connected_observed)
                self.assertIs(a.view.transport,transport)
                self.assertEqual(a.view.scope,SCOPE)
                self.assertEqual(a.view.generation,1)
                self.assertEqual(a.view.connection_id,"conn-1")
                self.assertEqual(a.view.last_ack_age_ms,9)

    def test_exact_scope_each_field_and_path(self):
        p=issue_probe(link(),now_ms=0); good=ack(p.probe,1)
        bad=[replace(good,scope=replace(SCOPE,**{field:"other"})) for field in
             ("host_id","device_id","run_id","capsule_id","host_epoch")]
        bad.extend([replace(good,generation=2),replace(good,connection_id="wrong"),
                    replace(good,transport=Transport.RELAY),replace(good,transport="direct"),
                    replace(good,source_kind="live"),replace(good,kind="complete"),
                    replace(good,generation=True),replace(good,peer_sequence=True)])
        for b in bad:
            with self.subTest(b=b):
                out=observe_ack(p.state,b,now_ms=1)
                self.assertFalse(out.accepted);self.assertFalse(out.view.connected_observed)
                self.assertEqual(out.state.pending,p.probe)
        self.assertTrue(observe_ack(p.state,good,now_ms=1).view.connected_observed)

    def test_challenge_and_sequence_replay(self):
        p=issue_probe(link(),now_ms=0);good=ack(p.probe,1)
        for b in (replace(good,challenge_sha256="0"*64),replace(good,probe_sequence=2)):
            self.assertEqual(observe_ack(p.state,b,now_ms=1).reason,"ack_replay_or_challenge_mismatch")
        a=observe_ack(p.state,good,now_ms=1)
        replay=observe_ack(a.state,good,now_ms=2)
        self.assertFalse(replay.accepted)
        self.assertEqual(replay.reason,"no_pending_probe")
        self.assertEqual(replay.view.last_ack_age_ms,1)
        p2=issue_probe(replay.state,now_ms=15_001)
        self.assertNotEqual(p.probe.challenge_sha256,p2.probe.challenge_sha256)
        old=observe_ack(p2.state,replace(good,observed_ms=15_002),now_ms=15_002)
        self.assertFalse(old.accepted);self.assertEqual(old.state.pending,p2.probe)
        bad_peer=observe_ack(old.state,ack(p2.probe,15_002,peer=1),now_ms=15_002)
        self.assertFalse(bad_peer.accepted)
        self.assertTrue(observe_ack(bad_peer.state,ack(p2.probe,15_002,peer=2),now_ms=15_002).accepted)

    def test_expired_ack_cannot_revive_background_link(self):
        p=issue_probe(link(),now_ms=0)
        late=observe_ack(p.state,ack(p.probe,4_999),now_ms=180_000)
        self.assertFalse(late.accepted)
        self.assertEqual(late.reason,"no_pending_probe")
        self.assertEqual(late.view.status,LinkStatus.STALE)
        self.assertFalse(late.view.connected_observed)
        self.assertEqual(late.state.failures,1)
        self.assertEqual(late.state.probe_sequence,1)
        # One retry may be previewed explicitly, not 3 minutes of phantom retries.
        p2=issue_probe(late.state,now_ms=180_000)
        self.assertTrue(p2.accepted)
        self.assertEqual(p2.probe.probe_sequence,2)

    def test_ack_before_issue_future_and_boundary(self):
        p=issue_probe(link(now=100),now_ms=100)
        a=observe_ack(p.state,ack(p.probe,99),now_ms=100)
        self.assertFalse(a.accepted)
        a=observe_ack(p.state,ack(p.probe,101),now_ms=100)
        self.assertFalse(a.accepted)
        mid=observe_ack(p.state,ack(p.probe,5099),now_ms=5099)
        self.assertTrue(mid.accepted)
        expired=observe_ack(p.state,ack(p.probe,5100),now_ms=5100)
        self.assertFalse(expired.accepted)
        self.assertEqual(expired.view.status,LinkStatus.STALE)

    def test_partial_ack_and_explicit_unavailable_not_connected(self):
        p=issue_probe(link(),now_ms=0)
        a=observe_ack(p.state,ack(p.probe,1,kind=AckKind.PARTIAL),now_ms=1)
        self.assertTrue(a.accepted);self.assertEqual(a.view.status,LinkStatus.PARTIAL)
        self.assertFalse(a.view.connected_observed);self.assertEqual(a.view.failures,1)
        early=issue_probe(a.state,now_ms=1000)
        self.assertFalse(early.accepted)
        p2=issue_probe(early.state,now_ms=1001)
        lost=observe_ack(p2.state,ack(p2.probe,1002,peer=2,kind=AckKind.UNAVAILABLE),now_ms=1002)
        self.assertEqual(lost.view.status,LinkStatus.DISCONNECTED_OBSERVED)
        self.assertFalse(lost.view.connected_observed);self.assertEqual(lost.view.failures,2)

    def test_retry_backoff_and_stop_no_auto_restart(self):
        s=link(policy=LinkPolicy(max_failures=4,initial_backoff_ms=1000,max_backoff_ms=2500))
        now=0
        for n,delay in enumerate((1000,2000,2500),1):
            p=issue_probe(s,now_ms=now);self.assertTrue(p.accepted)
            again=issue_probe(p.state,now_ms=now)
            self.assertEqual(again.reason,"probe_already_pending")
            due=p.probe.deadline_ms
            timeout=inspect(p.state,now_ms=due)
            self.assertEqual(timeout.view.failures,n)
            self.assertEqual(timeout.view.next_probe_not_before_ms,due+delay)
            early=issue_probe(timeout.state,now_ms=due+delay-1)
            self.assertEqual(early.reason,"backoff_or_heartbeat_interval")
            self.assertEqual(early.state.failures,n)
            s=early.state;now=due+delay
        p=issue_probe(s,now_ms=now)
        stop=inspect(p.state,now_ms=p.probe.deadline_ms)
        self.assertEqual(stop.view.status,LinkStatus.RETRY_STOPPED)
        self.assertEqual(stop.view.retry_stop_reason,"retry_budget_exhausted")
        self.assertEqual(stop.view.failures,4)
        self.assertEqual(issue_probe(stop.state,now_ms=100_000).reason,"retry_stopped")
        self.assertEqual(reconnect(stop.state,expected_generation=1,expected_connection_id="conn-1",
                                   new_connection_id="conn2",now_ms=100_000).reason,"retry_stopped")
        self.assertEqual(switch_transport(stop.state,expected_generation=1,expected_connection_id="conn-1",
                                   new_connection_id="conn2",new_transport=Transport.RELAY,now_ms=100_000).reason,"retry_stopped")

    def test_success_resets_consecutive_failures_only_after_exact_ack(self):
        p=issue_probe(link(),now_ms=0)
        t=inspect(p.state,now_ms=5000);p2=issue_probe(t.state,now_ms=6000)
        self.assertEqual(p2.state.failures,1)
        a=observe_ack(p2.state,ack(p2.probe,6001),now_ms=6001)
        self.assertTrue(a.view.connected_observed);self.assertEqual(a.view.failures,0)
        self.assertEqual(a.view.next_probe_not_before_ms,21_001)

    def test_switch_fences_pending_and_cached_connections(self):
        p=issue_probe(link(transport=Transport.P2P),now_ms=0)
        changed=switch_transport(p.state,expected_generation=1,expected_connection_id="conn-1",
                         new_connection_id="conn-2",new_transport=Transport.RELAY,now_ms=1)
        self.assertTrue(changed.accepted);self.assertEqual(changed.view.generation,2)
        self.assertIsNone(changed.state.pending);self.assertFalse(changed.view.connected_observed)
        old=observe_ack(changed.state,ack(p.probe,2),now_ms=2)
        self.assertFalse(old.accepted);self.assertEqual(old.reason,"ack_invalid_or_wrong_link")
        old_event=observe_transport(old.state,event(p.state,2,kind=EventKind.AVAILABLE_ONLY),now_ms=2)
        self.assertFalse(old_event.accepted)
        q=issue_probe(old_event.state,now_ms=2)
        self.assertNotEqual(q.probe.challenge_sha256,p.probe.challenge_sha256)
        self.assertTrue(observe_ack(q.state,ack(q.probe,3),now_ms=3).view.connected_observed)

    def test_reconnect_after_explicit_disconnect_waits_and_fences(self):
        s=connected()
        lost=observe_transport(s,event(s,2,kind=EventKind.DISCONNECTED),now_ms=2)
        early=reconnect(lost.state,expected_generation=1,expected_connection_id="conn-1",new_connection_id="conn-2",now_ms=1001)
        self.assertEqual(early.reason,"backoff_or_heartbeat_interval")
        good=reconnect(early.state,expected_generation=1,expected_connection_id="conn-1",new_connection_id="conn-2",now_ms=1002)
        self.assertEqual(good.view.generation,2);self.assertEqual(good.view.status,LinkStatus.UNKNOWN)
        self.assertEqual(good.view.failures,1);self.assertIsNone(good.state.last_ack_ms)
        self.assertFalse(reconnect(good.state,expected_generation=1,expected_connection_id="conn-1",new_connection_id="conn-3",now_ms=1002).accepted)
        self.assertFalse(reconnect(good.state,expected_generation=2,expected_connection_id="conn-2",new_connection_id="conn-1",now_ms=1002).accepted)

    def test_generation_changes_bounded_even_intentional_switch(self):
        s=link(policy=LinkPolicy(max_generation_changes=1))
        a=reconnect(s,expected_generation=1,expected_connection_id="conn-1",new_connection_id="conn-2",now_ms=1)
        b=switch_transport(a.state,expected_generation=2,expected_connection_id="conn-2",new_connection_id="conn-3",new_transport=Transport.P2P,now_ms=2)
        self.assertFalse(b.accepted);self.assertEqual(b.view.retry_stop_reason,"generation_budget_exhausted")
        self.assertEqual(issue_probe(b.state,now_ms=1000).reason,"retry_stopped")

    def test_stale_cache_other_path_delayed_event_and_duplicates(self):
        s=connected()
        disconnected=observe_transport(s,event(s,0,kind=EventKind.DISCONNECTED),now_ms=2)
        self.assertFalse(disconnected.accepted)  # predates accepted ACK
        self.assertTrue(disconnected.view.connected_observed)  # current fresh ACK unchanged
        e=event(s,2,kind=EventKind.CACHED_CONNECTED)
        r=observe_transport(disconnected.state,e,now_ms=2)
        for b in (e,replace(e,event_sequence=2,observed_ms=1),replace(e,event_sequence=2,transport=Transport.RELAY),
                  replace(e,event_sequence=2,source_kind="live")):
            self.assertFalse(observe_transport(r.state,b,now_ms=3).accepted)
        stale=observe_transport(r.state,replace(e,event_sequence=2),now_ms=8000)
        self.assertFalse(stale.accepted)

    def test_transport_loss_invalidates_pending_and_partial_cannot_revive(self):
        p=issue_probe(link(),now_ms=0)
        lost=observe_transport(p.state,event(p.state,2,kind=EventKind.DISCONNECTED),now_ms=2)
        self.assertIsNone(lost.state.pending)
        old=observe_ack(lost.state,ack(p.probe,3),now_ms=3)
        self.assertFalse(old.accepted);self.assertEqual(old.view.status,LinkStatus.DISCONNECTED_OBSERVED)
        partial=observe_transport(old.state,event(old.state,4,seq=2,kind=EventKind.PARTIAL),now_ms=4)
        self.assertEqual(partial.view.status,LinkStatus.DISCONNECTED_OBSERVED)
        self.assertEqual(partial.view.failures,1)  # not one retry per status event

    def test_freshness_boundary_and_invalid_clock_no_view(self):
        s=connected()
        self.assertTrue(inspect(s,now_ms=30_000).view.connected_observed)
        stale=inspect(s,now_ms=30_001)
        self.assertFalse(stale.view.connected_observed)
        self.assertEqual(stale.view.status,LinkStatus.STALE)
        for now in (0,True,-1,MAX+1,float("nan")):
            out=inspect(stale.state,now_ms=now)
            self.assertFalse(out.accepted);self.assertIsNone(out.view)

    def test_pathological_inputs_and_no_unbounded_counter(self):
        for bad in (replace(SCOPE,device_id="x"*100_000),replace(SCOPE,host_id=True),
                    replace(SCOPE,capsule_id="/private/file")):
            with self.assertRaises(LinkInputError):
                create_link(bad,generation=1,connection_id="conn",transport=Transport.DIRECT,now_ms=0)
        for policy in (LinkPolicy(max_failures=10000),LinkPolicy(heartbeat_interval_ms=30_000),
                       LinkPolicy(max_generation_changes=True)):
            with self.assertRaises(LinkInputError):link(policy=policy)
        extreme=issue_probe(link(now=MAX),now_ms=MAX)
        self.assertEqual(extreme.view.retry_stop_reason,"clock_or_sequence_exhausted")
        s=link();bad=replace(s,used_connection_ids=("conn-1",)*100000)
        self.assertEqual(inspect(bad,now_ms=0).reason,"invalid_state")
        p=issue_probe(s,now_ms=0)
        enormous=replace(ack(p.probe,1),challenge_sha256="a"*1000000)
        self.assertFalse(observe_ack(p.state,enormous,now_ms=1).accepted)

    def test_impossible_connected_without_exact_prior_witness_has_no_view(self):
        s=link(now=10)
        bogus=replace(s,status=LinkStatus.CONNECTED_OBSERVED,last_ack_ms=10)
        for b in (bogus,replace(bogus,probe_sequence=1,peer_sequence=1)):
            v=inspect(b,now_ms=10)
            self.assertFalse(v.accepted);self.assertIsNone(v.view)
            self.assertEqual(v.reason,"invalid_state")
        good=connected()
        for b in (replace(good,probe_sequence=0),replace(good,peer_sequence=0),
                  replace(good,last_complete_ack=None),replace(good,last_complete_probe=None),
                  replace(good,last_ack_ms=0),replace(good,last_complete_ack=replace(good.last_complete_ack,kind=AckKind.PARTIAL)),
                  replace(good,last_complete_ack=replace(good.last_complete_ack,challenge_sha256="0"*64)),
                  replace(good,last_complete_ack=replace(good.last_complete_ack,scope=replace(SCOPE,device_id="foreign")))):
            self.assertEqual(inspect(b,now_ms=2).reason,"invalid_state")
        self.assertTrue(inspect(good,now_ms=2).view.connected_observed)
        p=issue_probe(good,now_ms=15001)
        self.assertTrue(inspect(p.state,now_ms=15001).view.connected_observed)

    def test_generation_matches_manifest_safe_integer_cap(self):
        with self.assertRaises(LinkInputError):
            create_link(SCOPE,generation=MAX_GENERATION+1,connection_id="conn",transport=Transport.DIRECT,now_ms=0)
        s=create_link(SCOPE,generation=MAX_GENERATION,connection_id="conn-1",transport=Transport.DIRECT,now_ms=0)
        self.assertFalse(inspect(replace(s,generation=MAX_GENERATION+1),now_ms=0).accepted)
        out=reconnect(s,expected_generation=MAX_GENERATION,expected_connection_id="conn-1",new_connection_id="conn-2",now_ms=1)
        self.assertEqual(out.view.retry_stop_reason,"clock_or_sequence_exhausted")
        self.assertEqual(out.view.generation,MAX_GENERATION)

    def test_random_wrong_scope_acks_never_connect(self):
        p=issue_probe(link(),now_ms=0);rng=random.Random(4671)
        for i in range(250):
            good=ack(p.probe,1)
            field=rng.choice(("host_id","device_id","run_id","capsule_id","host_epoch"))
            bad=replace(good,scope=replace(SCOPE,**{field:f"wrong-{i}"}))
            self.assertFalse(observe_ack(p.state,bad,now_ms=1).view.connected_observed)


if __name__=="__main__":unittest.main()
