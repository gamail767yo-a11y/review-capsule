import base64
import copy
import hashlib
import json
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from capsule.viewer import _viewer_model,_render_projected,render_viewer,STATIC,PUBLIC_SCHEMA


def alias(kind,n):
    return f"{kind}:{n:032x}"


def item(n,media,size,count,recv,verified,state,recorded=None,chunk=32):
    return {"artifact_alias":alias("artifact",n),"media_type":media,"size_bytes":size,
            "chunk_size":chunk,"chunk_count":count,"received_chunks":recv,
            "verified_bytes":verified,"integrity_state":state,"state":recorded or state,"preview_kind":"unavailable"}


def caps(n,state,link,artifacts):
    return {"source_alias":alias("source",n),"capsule_alias":alias("capsule",n),"manifest_alias":alias("manifest",n),
            "generation":2,"transport":"relay","link_state":link,"state":state,"artifact_count":len(artifacts),
            "size_bytes":sum(a["size_bytes"] for a in artifacts),"verified_bytes":sum(a["verified_bytes"] for a in artifacts),
            "artifacts":artifacts}


def fixture():
    complete=caps(1,"verified","connected",[item(1,"text/plain",66,3,3,66,"verified")])
    interrupted=caps(2,"stale","disconnected",[
        item(2,"image/png",65,3,3,65,"verified","stale"),
        item(3,"text/plain",78,3,1,32,"partial","stale"),
        item(4,"application/pdf",95,3,0,0,"selected","stale"),
        item(5,"application/vnd.openxmlformats-officedocument.wordprocessingml.document",70,3,0,0,"selected","stale")])
    return {"schema":PUBLIC_SCHEMA,"mode":"offline_fixture","sequence":24,
            "live_ready":False,"authorized":False,"shared":False,"capsules":[complete,interrupted]}


def model(html):
    return json.loads(html.split('<script id="capsule-model" type="application/json">',1)[1].split("</script>",1)[0])


def raw_fixture():
    # Selected-only synthetic record, never a representation of user data.
    a={"artifact_id":"123456:fixtureArtifactToken","media_type":"application/pdf",
       "size_bytes":17,"sha256":"a"*64,"chunk_size":32,"chunk_count":1,
       "received_chunks":0,"verified_bytes":0,"integrity_state":"selected",
       "state":"selected","preview_kind":"unavailable"}
    c={"host_id":"123456:fixtureHostToken","device_id":"123456:fixtureDeviceToken",
       "run_id":"123456:fixtureRunToken","capsule_id":"123456:fixtureCapsuleToken",
       "host_epoch":"123456:fixtureEpochToken","manifest_sha256":"b"*64,
       "generation":None,"connection_id":None,"transport":None,"link_state":"disconnected",
       "state":"selected","artifact_count":1,"size_bytes":17,"verified_bytes":0,"artifacts":[a]}
    return {"schema":"review-capsule.status.v1","mode":"offline_fixture","sequence":1,
            "live_ready":False,"authorized":False,"shared":False,"capsules":[c]}


HAS_PRIVACY=importlib.util.find_spec("capsule.privacy") is not None


class ViewerTests(unittest.TestCase):
    def test_exact_counts_and_privacy(self):
        data=fixture()
        data["private"]="very-private-value-no-include"
        data["capsules"][0]["host_id"]="123456:fixtureTokenSecret"
        data["capsules"][0]["manifest_sha256"]="0"*64
        data["capsules"][1]["artifacts"][0]["filename"]="/private/secret.png"
        page=_render_projected(data);result=model(page)
        for secret in ("very-private-value-no-include","123456:fixtureTokenSecret","0"*64,"/private/secret.png"):
            self.assertNotIn(secret,page)
        self.assertEqual(result["capsules"][1]["verified_bytes"],97)
        self.assertEqual(result["capsules"][1]["size_bytes"],308)
        self.assertFalse(result["live_ready"])
        self.assertFalse(result["authorized"])
        self.assertFalse(result["shared"])

    def test_offline_only_fail_closed(self):
        for replacement in ({"mode":"live"},{"schema":"unknown"},{"shared":True},{"authorized":True},{"live_ready":True},{"shared":None}):
            s=fixture();s.update(replacement)
            with self.assertRaises(ValueError):_render_projected(s)

    def test_invalid_alias_count_and_claims_rejected(self):
        bad=(
            lambda s:s["capsules"][0].update(source_alias="123456:privateToken"),
            lambda s:s["capsules"][0].update(capsule_alias=s["capsules"][1]["capsule_alias"]),
            lambda s:s["capsules"][0].update(artifact_count=2),
            lambda s:s["capsules"][0].update(verified_bytes=0),
            lambda s:s["capsules"][0]["artifacts"][0].update(artifact_alias=s["capsules"][1]["artifacts"][0]["artifact_alias"]),
            lambda s:s["capsules"][0]["artifacts"][0].update(media_type="javascript:alert(1)"),
            lambda s:s["capsules"][0]["artifacts"][0].update(received_chunks=2),
            lambda s:s["capsules"][0]["artifacts"][0].update(preview_kind="html"),
            lambda s:s["capsules"][1]["artifacts"][1].update(verified_bytes=77),
            lambda s:s["capsules"][1]["artifacts"][2].update(integrity_state="verified"),
        )
        for mutate in bad:
            with self.subTest(mutate=mutate):
                s=fixture();mutate(s)
                with self.assertRaises(ValueError):_render_projected(s)

    def test_zero_byte_artifact_totals(self):
        s=fixture()
        c=caps(3,"verified","connected",[item(10,"text/plain",0,0,0,0,"verified")])
        s["capsules"]=[c];r=_viewer_model(s)
        self.assertEqual(r["capsules"][0]["size_bytes"],0)
        self.assertEqual(r["capsules"][0]["verified_bytes"],0)

    @unittest.skipUnless(HAS_PRIVACY,"trusted privacy projection not yet integrated")
    def test_raw_projection_api_and_cli(self):
        raw=raw_fixture();key=bytes(range(32))
        html=render_viewer(raw,alias_key=key)
        self.assertEqual(html,render_viewer(raw,alias_key=key))
        self.assertNotEqual(html,render_viewer(raw,alias_key=bytes(reversed(range(32)))))
        for raw_string in [*raw["capsules"][0].values(),*raw["capsules"][0]["artifacts"][0].values()]:
            if isinstance(raw_string,str) and (raw_string.startswith("123456:") or len(raw_string)==64):
                self.assertNotIn(raw_string,html)
        self.assertNotIn(key.hex(),html)
        self.assertNotIn(base64.b64encode(key).decode(),html)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);status=p/"input.json";status.write_text(json.dumps(raw));dest=p/"output.html"
            args=[sys.executable,"-B","-m","capsule.viewer","--status",str(status),"--output",str(dest)]
            r=subprocess.run(args,capture_output=True,text=True)
            self.assertEqual(r.returncode,0,r.stderr)
            before=dest.read_bytes()
            self.assertEqual(model(dest.read_text())["capsules"][0]["size_bytes"],17)
            r=subprocess.run(args,capture_output=True,text=True)
            self.assertNotEqual(r.returncode,0)
            self.assertEqual(before,dest.read_bytes())
            raw["capsules"][0]["host_id"]="123456:do-not-echo secret"
            status.write_text(json.dumps(raw))
            bad=p/"invalid.html";r=subprocess.run(args[:-1]+[str(bad)],capture_output=True,text=True)
            self.assertNotEqual(r.returncode,0)
            self.assertFalse(bad.exists())
            self.assertNotIn("do-not-echo",r.stderr)

    def test_freshness_and_metadata_only_csp(self):
        page=_render_projected(fixture())
        self.assertIn("No current source reachability",page)
        self.assertIn("Metadata only",page)
        digest=base64.b64encode(hashlib.sha256((STATIC/"capsule.js").read_bytes()).digest()).decode()
        self.assertIn("script-src 'sha256-"+digest+"'",page)
        self.assertIn("connect-src 'none'",page)
        self.assertIn("img-src 'none'",page)
        self.assertIn("form-action 'none'",page)
        self.assertNotIn("href=\"http",page)
        self.assertNotIn("src=\"http",page)

    @unittest.skipUnless(shutil.which("node"),"Node required for deterministic DOM execution")
    def test_actual_dom_metadata_and_stale(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"public.json";p.write_text(json.dumps(_viewer_model(fixture())))
            result=subprocess.run(["node",str(Path(__file__).with_name("capsule_dom_harness.js")),str(p),str(STATIC/"capsule.js"),"pdf-required"],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn("DOM PASS",result.stdout)


if __name__=="__main__":unittest.main()
