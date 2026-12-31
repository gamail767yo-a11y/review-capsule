"""All Review Capsule IDs, media/digests and recipients are invented fixtures."""
from dataclasses import replace
from copy import deepcopy
from hashlib import sha256
from concurrent.futures import ThreadPoolExecutor
import json
import unittest

from capsule.privacy import (Scope, Recipient, SelectedArtifact, PrivacyError,
                             SharePreviewLedger, public_selection, public_status)

KEY=b"k"*32


def scope(host="host-a",epoch="epoch-a",generation=1,device="device-a",run="run-a",capsule="cap-a"):
    return Scope(host,device,run,capsule,epoch,generation)


def artifact(name="artifact-a",payload=b"x"*16,media="text/plain",chunk_size=8):
    return SelectedArtifact(name,media,len(payload),sha256(payload).hexdigest(),chunk_size,
                            tuple(sha256(payload[i:i+chunk_size]).hexdigest()
                                  for i in range(0,len(payload),chunk_size)))


def recipient(host="target-host",device="target-device",name="recipient-a"):
    return Recipient(host,device,name)


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.s=scope()
        self.artifacts=(artifact(),artifact("artifact-b",b"two",media="application/pdf"))
        self.r=recipient()
        self.l=SharePreviewLedger(alias_key=KEY)
        self.now=100
        self.selection=self.l.declare_selection(self.s,self.artifacts,now=self.now)

    def offer(self,*,s=None,r=None,id="offer-a",selection=None,choices=None,ttl=10,transport="direct"):
        selection=self.selection if selection is None else selection
        return self.l.prepare_offer(self.s if s is None else s,self.r if r is None else r,
            offer_id=id,selection_alias=selection["selection_alias"],
            artifact_aliases=[selection["artifacts"][0]["artifact_alias"]] if choices is None else choices,
            transport=transport,ttl=ttl,now=self.now)

    def review(self,offer,*,s=None,r=None,id="offer-a",alias=None):
        return self.l.review_offer(self.s if s is None else s,self.r if r is None else r,
            offer_id=id,expected_receipt_alias=offer["receipt_alias"] if alias is None else alias,now=self.now)

    def flags(self,out):
        self.assertTrue(out["simulated"]);self.assertTrue(out["read_only"])
        for field in ("shared","action_authorized","executed","recipient_authenticated",
                      "integrity_verified","privacy_verified","content_inspected",
                      "active_content_assessed","rendered","transport_verified"):
            self.assertIs(out[field],False,field)

    def test_explicit_subset_only_and_no_active_claims(self):
        self.assertEqual(self.selection["artifact_count"],2)
        self.flags(self.selection)
        o=self.offer()
        self.assertEqual(o["artifact_count"],1)
        self.assertEqual(o["artifacts"][0]["artifact_alias"],self.selection["artifacts"][0]["artifact_alias"])
        self.assertNotIn(self.selection["artifacts"][1]["artifact_alias"],json.dumps(o))
        self.flags(o)
        result=self.review(o)
        self.assertEqual(result["status"],"receipt_preview")
        self.flags(result)
        self.assertFalse(result["duplicate"])
        self.assertTrue(self.review(o)["duplicate"])
        self.assertTrue(self.offer()["duplicate"])

    def test_foreign_host_recipient_device_and_receipt_no_metadata(self):
        o=self.offer()
        for s,r in ((scope(host="foreign-host"),self.r),
                    (self.s,recipient(host="foreign-recipient-host")),
                    (self.s,recipient(device="other-device")),
                    (self.s,recipient(name="other-recipient"))):
            with self.subTest(s=s,r=r):
                d=self.review(o,s=s,r=r)
                self.assertEqual(d["status"],"hold")
                self.assertNotIn("artifacts",d);self.assertNotIn("recipient_alias",d)
                self.flags(d)
        d=self.review(o,alias="receipt:"+"1"*32)
        self.assertEqual(d["status"],"hold")
        self.assertNotIn("receipt_alias",d)
        self.assertEqual(self.review(o)["status"],"receipt_preview")

    def test_same_raw_ids_across_hosts_devices_generations_never_collide(self):
        s2=scope(host="host-b")
        other=self.l.declare_selection(s2,self.artifacts,now=100)
        self.assertNotEqual(other["scope_alias"],self.selection["scope_alias"])
        self.assertNotEqual(other["selection_alias"],self.selection["selection_alias"])
        self.assertNotEqual(other["artifacts"][0]["artifact_alias"],self.selection["artifacts"][0]["artifact_alias"])
        first=self.offer()
        second=self.offer(s=s2,selection=other)
        self.assertNotEqual(first["offer_alias"],second["offer_alias"])
        self.assertNotEqual(first["receipt_alias"],second["receipt_alias"])
        self.assertEqual(self.offer(s=s2,selection=other,choices=[self.selection["artifacts"][0]["artifact_alias"]])["status"],"hold")
        self.assertEqual(self.review(first,s=s2)["status"],"hold")
        self.assertEqual(self.review(second,s=s2)["status"],"receipt_preview")

    def test_foreign_artifact_alias_and_hidden_selection_denied(self):
        foreign=self.l.declare_selection(scope(host="host-b"),self.artifacts,now=100)
        d=self.offer(choices=[foreign["artifacts"][0]["artifact_alias"]])
        self.assertEqual(d["reason"],"selection_not_allowlisted")
        for choices in ([],["*"],["/tmp/hidden"],["artifact-a"],
                        [self.selection["artifacts"][0]["artifact_alias"]]*2,
                        [{"artifact_alias":self.selection["artifacts"][0]["artifact_alias"],"hidden":True}]):
            with self.subTest(choices=choices),self.assertRaises(PrivacyError): self.offer(choices=choices)
        self.assertEqual(self.offer()["artifact_count"],1)

    def test_exact_offer_replay_different_scope_recipient_items_ttl_conflict(self):
        o=self.offer()
        for kwargs in ({"r":recipient(name="new")},{"ttl":11},{"transport":"p2p"},
                       {"choices":[self.selection["artifacts"][1]["artifact_alias"]]}):
            with self.subTest(kwargs=kwargs):
                out=self.offer(**kwargs)
                self.assertEqual(out["status"],"hold")
                self.assertNotIn("artifacts",out)
        self.assertEqual(self.offer()["receipt_alias"],o["receipt_alias"])

    def test_revoke_exact_scope_then_no_resurrection(self):
        o=self.offer()
        foreign=self.l.revoke_offer(self.s,recipient(name="other"),offer_id="offer-a",
                         expected_receipt_alias=o["receipt_alias"],now=100)
        self.assertEqual(foreign["status"],"hold")
        revoked=self.l.revoke_offer(self.s,self.r,offer_id="offer-a",
                         expected_receipt_alias=o["receipt_alias"],now=100)
        self.assertEqual(revoked["status"],"revoked_preview")
        self.flags(revoked)
        self.assertEqual(self.review(o)["status"],"hold")
        self.assertEqual(self.offer()["status"],"hold")
        self.assertTrue(self.l.revoke_offer(self.s,self.r,offer_id="offer-a",
                         expected_receipt_alias=o["receipt_alias"],now=100)["duplicate"])

    def test_expired_offer_and_clock_rollback(self):
        o=self.offer()
        self.now=110
        self.assertEqual(self.review(o)["reason"],"stale_or_revoked_offer")
        self.now=109
        with self.assertRaisesRegex(PrivacyError,"clock_rollback"):self.review(o)
        self.now=111
        self.assertEqual(self.offer()["status"],"hold")

    def test_manifest_generation_and_host_epoch_invalidate_old_offer(self):
        o=self.offer()
        newer=replace(self.s,generation=2)
        self.now=101
        self.assertEqual(self.l.declare_selection(newer,self.artifacts,now=101)["status"],"hold")
        fresh=self.l.replace_selection(self.s,newer,self.artifacts,
                  expected_selection_alias=self.selection["selection_alias"],now=101)
        self.assertNotEqual(fresh["selection_alias"],self.selection["selection_alias"])
        self.assertNotEqual(fresh["artifacts"][0]["artifact_alias"],self.selection["artifacts"][0]["artifact_alias"])
        self.assertEqual(self.review(o)["status"],"hold")
        self.assertEqual(self.offer(s=newer,selection=fresh,id="offer-a")["status"],"hold")
        newoffer=self.offer(s=newer,selection=fresh,id="offer-b")
        self.assertEqual(newoffer["status"],"offer_preview")
        self.assertEqual(self.review(newoffer,s=newer,id="offer-b")["status"],"receipt_preview")
        reset=replace(newer,host_epoch="epoch-b",generation=1)
        reset_view=self.l.replace_selection(newer,reset,self.artifacts,
                         expected_selection_alias=fresh["selection_alias"],now=101)
        self.assertEqual(reset_view["status"],"selection_preview")
        old_return=replace(reset,host_epoch="epoch-a",generation=3)
        self.assertEqual(self.l.replace_selection(reset,old_return,self.artifacts,
                         expected_selection_alias=reset_view["selection_alias"],now=101)["status"],"hold")
        self.assertEqual(self.review(newoffer,s=newer,id="offer-b")["status"],"hold")

    def test_replaced_manifest_same_ids_different_content_no_silent_selection(self):
        changed=(artifact("artifact-a",b"changed"),self.artifacts[1])
        self.assertEqual(self.l.declare_selection(self.s,changed,now=100)["status"],"hold")
        self.assertEqual(self.l.replace_selection(self.s,self.s,changed,
                         expected_selection_alias=self.selection["selection_alias"],now=100)["status"],"hold")
        new=replace(self.s,generation=2)
        out=self.l.replace_selection(self.s,new,changed,
                         expected_selection_alias=self.selection["selection_alias"],now=100)
        self.assertNotEqual(out["artifacts"][0]["artifact_alias"],self.selection["artifacts"][0]["artifact_alias"])
        self.assertEqual(self.offer(s=new,selection=out,
                   choices=[self.selection["artifacts"][0]["artifact_alias"]])["status"],"hold")

    def test_no_raw_token_metadata_hash_path_or_nested_value_leak(self):
        raw_ids=("123456:tokenLikeSecret","device:rawSecret","run:rawSecret","cap:rawSecret","epoch:rawSecret")
        s=Scope(*raw_ids,1)
        a=artifact("rawArtifact:token",b"declared")
        r=Recipient("rawTargetHost","rawTargetDevice","rawRecipient:token")
        select=self.l.declare_selection(s,(a,),now=100)
        offer=self.offer(s=s,r=r,id="rawOffer:token",selection=select)
        rev=self.review(offer,s=s,r=r,id="rawOffer:token")
        serialized=json.dumps([select,offer,rev])
        for raw in (*raw_ids,a.artifact_id,a.sha256,*a.chunk_sha256,*r.fields(),"rawOffer:token"):
            self.assertNotIn(raw,serialized)
        forged=replace(a)
        object.__setattr__(forged,"size_bytes","secretNumericValue")
        with self.assertRaises(PrivacyError) as caught: public_selection(s,(forged,),alias_key=KEY)
        self.assertNotIn("secretNumericValue",str(caught.exception))
        fields=dict(artifact_id=a.artifact_id,media_type=a.media_type,size_bytes=a.size_bytes,
                    sha256=a.sha256,chunk_size=a.chunk_size,chunk_sha256=list(a.chunk_sha256))
        self.assertEqual(SelectedArtifact.from_manifest(fields),a)
        for payload in ({**fields,"path":"/private/hidden"}, {**fields,"metadata":{"token":"private"}},
                        {**fields,"media_type":{"nested":"secret"}}, {**fields,"size_bytes":True}):
            with self.assertRaises(PrivacyError): SelectedArtifact.from_manifest(payload)
        for identifier in ("/private/path","C:\\private\\file","https://host/path","*"):
            with self.assertRaises(PrivacyError): artifact(identifier)

    def test_alias_key_scope_and_neutral_supported_unsupported_media(self):
        a=artifact("bin",b"opaque",media="application/octet-stream")
        one=public_selection(self.s,(a,),alias_key=KEY)
        two=public_selection(self.s,(a,),alias_key=b"q"*32)
        self.assertNotEqual(one["artifacts"][0]["artifact_alias"],two["artifacts"][0]["artifact_alias"])
        self.assertEqual(one["artifacts"][0]["preview_kind"],"unavailable")
        self.assertFalse(one["artifacts"][0]["active_content_assessed"])
        with self.assertRaises(PrivacyError): public_selection(self.s,(a,),alias_key=b"short")

    def test_manifest_bounds_and_duplicate_ids_no_hidden_partial(self):
        z=artifact("empty",b"")
        self.assertEqual(z.chunk_sha256,())
        with self.assertRaises(PrivacyError):
            SelectedArtifact("bad-empty","text/plain",0,"0"*64,1,())
        with self.assertRaises(PrivacyError):
            SelectedArtifact("bad-chunks","text/plain",2,"a"*64,1,("b"*64,))
        with self.assertRaises(PrivacyError): public_selection(self.s,(artifact(),artifact()),alias_key=KEY)
        with self.assertRaises(PrivacyError): public_selection(self.s,(),alias_key=KEY)
        with self.assertRaises(PrivacyError): public_selection(self.s,[artifact(str(i)) for i in range(65)],alias_key=KEY)
        bounded=SharePreviewLedger(alias_key=KEY,max_scopes=1,max_versions=1,max_offers=1,
                                   max_manifest_artifacts=2,max_manifest_chunks=8)
        declared=bounded.declare_selection(self.s,self.artifacts,now=100)
        self.assertEqual(bounded.declare_selection(scope(host="other"),self.artifacts,now=100)["reason"],"selection_capacity")
        self.assertTrue(bounded.declare_selection(self.s,self.artifacts,now=100)["duplicate"])
        self.assertEqual(bounded.prepare_offer(self.s,self.r,offer_id="o1",selection_alias=declared["selection_alias"],
                artifact_aliases=[declared["artifacts"][0]["artifact_alias"]],transport="direct",ttl=10,now=100)["status"],"offer_preview")
        self.assertEqual(bounded.prepare_offer(self.s,self.r,offer_id="o2",selection_alias=declared["selection_alias"],
                artifact_aliases=[declared["artifacts"][0]["artifact_alias"]],transport="direct",ttl=10,now=100)["reason"],"offer_capacity")

    def test_concurrent_offer_and_review_idempotent_no_effect(self):
        with ThreadPoolExecutor(max_workers=8) as p:
            offers=list(p.map(lambda _:self.offer(),range(12)))
        self.assertEqual(sum(not o["duplicate"] for o in offers),1)
        self.assertEqual(len({o["receipt_alias"] for o in offers}),1)
        with ThreadPoolExecutor(max_workers=8) as p:
            reviews=list(p.map(lambda _:self.review(offers[0]),range(12)))
        self.assertEqual(sum(not o["duplicate"] for o in reviews),1)
        self.assertTrue(all(not o["shared"] and not o["executed"] for o in reviews))


def fixture_status(s, artifacts, *, link="connected", generation=1, connection="fixture-conn",
                   transport="p2p", progress=None):
    """Independent core shape witness; manifest SHA calculated from full declaration."""
    scope_data=dict(zip(("host_id","device_id","run_id","capsule_id","host_epoch"),s.fields()[:5]))
    fields=("artifact_id","media_type","size_bytes","sha256","chunk_size","chunk_sha256")
    manifest=sha256(json.dumps({"schema":"review-capsule.manifest.v1","scope":scope_data,
                   "artifacts":[dict(zip(fields,a.fields())) for a in artifacts]},
                   ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    stale=link=="stale" or generation is not None and link!="connected"
    rows=[]
    for i,a in enumerate(artifacts):
        state,received,verified=("verified",len(a.chunk_sha256),a.size_bytes) if progress is None else progress[i]
        rows.append({"artifact_id":a.artifact_id,"media_type":a.media_type,"size_bytes":a.size_bytes,
           "sha256":a.sha256,"chunk_size":a.chunk_size,"chunk_count":len(a.chunk_sha256),
           "received_chunks":received,"verified_bytes":verified,"integrity_state":state,
           "state":"stale" if stale else state,"preview_kind":"unavailable"})
    state="verified" if all(a["integrity_state"]=="verified" for a in rows) else (
           "partial" if any(a["integrity_state"]!="selected" for a in rows) else "selected")
    return {**scope_data,"manifest_sha256":manifest,"generation":generation,
        "connection_id":connection,"transport":transport,"link_state":link,
        "state":"stale" if stale else state,"artifact_count":len(rows),
        "size_bytes":sum(a["size_bytes"] for a in rows),
        "verified_bytes":sum(a["verified_bytes"] for a in rows),"artifacts":rows}


def status_doc(*capsules):
    return {"schema":"review-capsule.status.v1","mode":"offline_fixture","sequence":12,
            "authorized":False,"shared":False,"live_ready":False,"capsules":list(capsules)}


class StatusProjectionTests(unittest.TestCase):
    def test_exact_core_projection_alias_matches_selected_manifest(self):
        s=scope(host="host:rawTokenSecret")
        a=artifact("rawArtifact:token",b"abcde",chunk_size=3)
        raw=status_doc(fixture_status(s,(a,)))
        selected=public_selection(s,(a,),alias_key=KEY)
        projected=public_status(raw,alias_key=KEY)
        self.assertEqual(set(projected),{"schema","mode","sequence","live_ready","authorized","shared","capsules"})
        self.assertEqual(projected["schema"],"review-capsule.public-status.v1")
        row=projected["capsules"][0]
        self.assertEqual(set(row),{"source_alias","capsule_alias","manifest_alias","generation","transport",
            "link_state","state","artifact_count","size_bytes","verified_bytes","artifacts"})
        self.assertEqual(row["artifacts"][0]["artifact_alias"],selected["artifacts"][0]["artifact_alias"])
        self.assertEqual(row["manifest_alias"],selected["manifest_alias"])
        self.assertEqual((row["state"],row["verified_bytes"]),("verified",5))
        serialized=json.dumps(projected)
        for hidden in (s.host_id,s.device_id,s.run_id,s.capsule_id,s.host_epoch,
                       raw["capsules"][0]["manifest_sha256"],a.artifact_id,a.sha256,"fixture-conn"):
            self.assertNotIn(hidden,serialized)
        self.assertFalse(projected["authorized"]);self.assertFalse(projected["shared"])

    def test_status_descriptor_change_cannot_reuse_manifest_or_selected_artifact_alias(self):
        s=scope()
        a=artifact()
        ledger=SharePreviewLedger(alias_key=KEY)
        selected=ledger.declare_selection(s,(a,),now=100)
        raw=status_doc(fixture_status(s,(a,)))
        baseline=public_status(raw,alias_key=KEY)["capsules"][0]
        self.assertEqual(baseline["manifest_alias"],selected["manifest_alias"])
        altered=deepcopy(raw)
        # Status alone cannot validate a claimed manifest digest (no chunk SHA
        # list), so bind visible descriptor as well. A consistent-looking but
        # changed MIME declaration must not reuse the selected alias.
        altered["capsules"][0]["artifacts"][0]["media_type"]="image/png"
        projected=public_status(altered,alias_key=KEY)["capsules"][0]
        alias=projected["artifacts"][0]["artifact_alias"]
        self.assertNotEqual(alias,selected["artifacts"][0]["artifact_alias"])
        self.assertNotEqual(projected["manifest_alias"],selected["manifest_alias"])
        refused=ledger.prepare_offer(s,recipient(),offer_id="changed",selection_alias=selected["selection_alias"],
                  artifact_aliases=[alias],transport="direct",ttl=10,now=100)
        self.assertEqual(refused["reason"],"selection_not_allowlisted")

    def test_stale_link_preserves_fixture_integrity_without_live_claim(self):
        s=scope()
        a=artifact(payload=b"abcde",chunk_size=3)
        stale=fixture_status(s,(a,),link="disconnected",progress=[("partial",1,2)])
        view=public_status(status_doc(stale),alias_key=KEY)["capsules"][0]
        self.assertEqual((view["state"],view["link_state"],view["verified_bytes"]),("stale","disconnected",2))
        self.assertEqual(view["artifacts"][0]["integrity_state"],"partial")
        self.assertEqual(view["artifacts"][0]["state"],"stale")
        full_unverified=fixture_status(s,(a,),progress=[("partial",2,5)])
        view=public_status(status_doc(full_unverified),alias_key=KEY)["capsules"][0]
        self.assertEqual(view["state"],"partial")
        unbound=fixture_status(s,(a,),link="disconnected",generation=None,connection=None,transport=None,
                              progress=[("selected",0,0)])
        self.assertIsNone(public_status(status_doc(unbound),alias_key=KEY)["capsules"][0]["generation"])

    def test_reject_nested_unknown_fields_forged_scalar_or_counts_without_leak(self):
        a=artifact(payload=b"abcde",chunk_size=3)
        pristine=status_doc(fixture_status(scope(),(a,)))
        secret="fakeNestedTokenSecret"
        mutations=[
            lambda x:x.update(raw_prompt=secret),
            lambda x:x.update(sequence=secret),
            lambda x:x.update(sequence=True),
            lambda x:x.update(shared=True),
            lambda x:x["capsules"][0].update(path=secret),
            lambda x:x["capsules"][0].update(generation=secret),
            lambda x:x["capsules"][0].update(transport=secret),
            lambda x:x["capsules"][0].update(link_state="disconnected"),
            lambda x:x["capsules"][0].update(verified_bytes=4),
            lambda x:x["capsules"][0]["artifacts"][0].update(title={"nested":secret}),
            lambda x:x["capsules"][0]["artifacts"][0].update(size_bytes=True),
            lambda x:x["capsules"][0]["artifacts"][0].update(media_type=secret),
            lambda x:x["capsules"][0]["artifacts"][0].update(preview_kind="safe_to_open"),
            lambda x:x["capsules"][0]["artifacts"][0].update(received_chunks=1),
            lambda x:x["capsules"][0]["artifacts"][0].update(verified_bytes=4),
            lambda x:x["capsules"][0]["artifacts"][0].update(artifact_id="/hidden/file"),
        ]
        for mutate in mutations:
            altered=deepcopy(pristine); mutate(altered)
            with self.subTest(mutate=mutate),self.assertRaises(PrivacyError) as caught:
                public_status(altered,alias_key=KEY)
            self.assertNotIn(secret,str(caught.exception))
        self.assertEqual(public_status(pristine,alias_key=KEY)["sequence"],12)

    def test_status_no_two_nonstale_host_epochs_for_same_capsule_base(self):
        a=artifact()
        first=fixture_status(scope(epoch="epoch-old"),(a,))
        second=fixture_status(scope(epoch="epoch-new"),(a,))
        with self.assertRaisesRegex(PrivacyError,"conflicting_current_fixture_epochs"):
            public_status(status_doc(first,second),alias_key=KEY)
        retired=fixture_status(scope(epoch="epoch-old"),(a,),link="stale")
        rows=public_status(status_doc(retired,second),alias_key=KEY)["capsules"]
        self.assertEqual([r["link_state"] for r in rows],["stale","connected"])
        self.assertNotEqual(rows[0]["capsule_alias"],rows[1]["capsule_alias"])

    def test_status_scope_generation_and_duplicate_capsule_bound(self):
        a=artifact()
        first=fixture_status(scope(),(a,))
        second=fixture_status(scope(host="other-host"),(a,))
        rows=public_status(status_doc(first,second),alias_key=KEY)["capsules"]
        for field in ("source_alias","capsule_alias","manifest_alias"):
            self.assertNotEqual(rows[0][field],rows[1][field])
        self.assertNotEqual(rows[0]["artifacts"][0]["artifact_alias"],rows[1]["artifacts"][0]["artifact_alias"])
        new=fixture_status(scope(generation=2),(a,),generation=2)
        row=public_status(status_doc(new),alias_key=KEY)["capsules"][0]
        self.assertNotEqual(rows[0]["capsule_alias"],row["capsule_alias"])
        self.assertNotEqual(rows[0]["artifacts"][0]["artifact_alias"],row["artifacts"][0]["artifact_alias"])
        with self.assertRaises(PrivacyError): public_status(status_doc(first,first),alias_key=KEY)
        with self.assertRaises(PrivacyError): public_status(status_doc(*([first]*129)),alias_key=KEY)
        with self.assertRaises(PrivacyError): public_status(status_doc(first))


if __name__=="__main__":
    unittest.main()
