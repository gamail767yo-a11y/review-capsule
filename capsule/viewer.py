"""Render a self-contained metadata-only Review Capsule fixture.

The trusted privacy adapter converts raw selected status to HMAC aliases before
the viewer receives it. The HTML contains no original artifact bytes, raw
metadata, digest, paths, names, secrets, network or action capability.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets

PUBLIC_SCHEMA = "review-capsule.public-status.v1"
STATIC = Path(__file__).with_name("static")
MAX_JSON = 2 * 1024 * 1024
MAX_INT = 2**53 - 1
MAX_CAPSULES = 128
MAX_STATUS_ARTIFACTS = 1024
MAX_STATUS_CHUNKS = 32768
MAX_ARTIFACTS = 64
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_CHUNK_BYTES = 1024 * 1024
MAX_CHUNKS = 4096
INTEGRITY = {"selected","partial","verified"}
STATES = INTEGRITY | {"stale"}
LINKS = {"disconnected","connecting","resync_required","connected","stale","unknown"}
TRANSPORTS = {"direct","p2p","relay"}
MEDIA = {"text/plain","image/png","image/jpeg","application/pdf",
         "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
         "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
         "application/vnd.openxmlformats-officedocument.presentationml.presentation",
         "application/octet-stream","unknown"}


def _integer(x,name,*,low=0,high=MAX_INT):
    if type(x) is not int or not low<=x<=high:
        raise ValueError(f"invalid public {name}")
    return x


def _rows(x,name,max_count):
    if type(x) is not list or len(x)>max_count or any(type(row) is not dict for row in x):
        raise ValueError(f"invalid public {name}")
    return x


def _enum(x,choices,name):
    if type(x) is not str or x not in choices:
        raise ValueError(f"invalid public {name}")
    return x


def _alias(x,prefix):
    if type(x) is not str or not re.fullmatch(re.escape(prefix)+r":[0-9a-f]{32}",x,re.ASCII):
        raise ValueError("invalid projected alias")
    return x


def _viewer_model(public):
    """Validate and reproject only expected public fields, ignoring no secrets.

    This is an internal boundary after the trusted privacy adapter, not a raw
    snapshot API and not a guarantee that arbitrary input was anonymized.
    """
    if (type(public) is not dict or public.get("schema")!=PUBLIC_SCHEMA or public.get("mode")!="offline_fixture" or
        public.get("live_ready") is not False or public.get("authorized") is not False or public.get("shared") is not False):
        raise ValueError("expected private adapter's public offline fixture status")
    sequence=_integer(public.get("sequence"),"sequence")
    capsules=[]
    seen_capsules,seen_artifacts=set(),set()
    total_chunks=0
    for item in _rows(public.get("capsules"),"capsules",MAX_CAPSULES):
        c={k:_alias(item.get(k),p) for k,p in (("source_alias","source"),("capsule_alias","capsule"),("manifest_alias","manifest"))}
        if c["capsule_alias"] in seen_capsules:
            raise ValueError("duplicate public capsule alias")
        seen_capsules.add(c["capsule_alias"])
        c["generation"]=None if item.get("generation") is None else _integer(item["generation"],"generation",low=1)
        c["transport"]=None if item.get("transport") is None else _enum(item["transport"],TRANSPORTS,"transport")
        c["link_state"]=_enum(item.get("link_state"),LINKS,"link state")
        c["state"]=_enum(item.get("state"),STATES,"capsule state")
        c["artifact_count"]=_integer(item.get("artifact_count"),"artifact count",low=1,high=MAX_ARTIFACTS)
        c["size_bytes"]=_integer(item.get("size_bytes"),"selected size",high=MAX_TOTAL_BYTES)
        c["verified_bytes"]=_integer(item.get("verified_bytes"),"verified chunks",high=c["size_bytes"])
        c["artifacts"]=[]
        for a in _rows(item.get("artifacts"),"artifacts",MAX_ARTIFACTS):
            out={"artifact_alias":_alias(a.get("artifact_alias"),"artifact"),
                 "media_type":_enum(a.get("media_type"),MEDIA,"declared media type")}
            if out["artifact_alias"] in seen_artifacts:
                raise ValueError("duplicate public artifact alias")
            seen_artifacts.add(out["artifact_alias"])
            out["size_bytes"]=_integer(a.get("size_bytes"),"artifact size",high=MAX_ARTIFACT_BYTES)
            out["chunk_size"]=_integer(a.get("chunk_size"),"chunk size",low=1,high=MAX_CHUNK_BYTES)
            out["chunk_count"]=_integer(a.get("chunk_count"),"chunk count",high=MAX_CHUNKS)
            expected=(out["size_bytes"]+out["chunk_size"]-1)//out["chunk_size"]
            if out["chunk_count"]!=expected:
                raise ValueError("chunk count inconsistent with declared size")
            out["received_chunks"]=_integer(a.get("received_chunks"),"received chunks",high=out["chunk_count"])
            out["verified_bytes"]=_integer(a.get("verified_bytes"),"artifact verified bytes",high=out["size_bytes"])
            n=out["received_chunks"]
            full=out["chunk_size"]*n
            if n==0:
                possible={0}
            elif n==out["chunk_count"]:
                possible={out["size_bytes"]}
            else:
                last=out["size_bytes"]-(out["chunk_count"]-1)*out["chunk_size"]
                possible={full,(n-1)*out["chunk_size"]+last}
            if out["verified_bytes"] not in possible:
                raise ValueError("verified chunk bytes outside recorded inventory")
            out["integrity_state"]=_enum(a.get("integrity_state"),INTEGRITY,"artifact integrity state")
            out["state"]=_enum(a.get("state"),STATES,"artifact state")
            if out["state"] not in {out["integrity_state"],"stale"}:
                raise ValueError("recorded artifact state is inconsistent")
            if out["integrity_state"]=="verified" and (out["verified_bytes"]!=out["size_bytes"] or n!=out["chunk_count"]):
                raise ValueError("unverified artifact advertised as verified")
            if out["integrity_state"]=="selected" and (out["verified_bytes"] or n):
                raise ValueError("selected artifact carries verified chunk claim")
            if out["integrity_state"]=="partial" and not n:
                raise ValueError("partial artifact lacks a verified chunk")
            total_chunks+=out["chunk_count"]
            if len(seen_artifacts)>MAX_STATUS_ARTIFACTS or total_chunks>MAX_STATUS_CHUNKS:
                raise ValueError("public status capacity exceeded")
            # No projection or fixture may opt into an active renderer.
            if a.get("preview_kind")!="unavailable":
                raise ValueError("preview rendering is not supported")
            out["preview_kind"]="unavailable"
            c["artifacts"].append(out)
        if (c["artifact_count"]!=len(c["artifacts"]) or
            c["size_bytes"]!=sum(a["size_bytes"] for a in c["artifacts"]) or
            c["verified_bytes"]!=sum(a["verified_bytes"] for a in c["artifacts"])):
            raise ValueError("public capsule totals inconsistent")
        # Link/manifest state remains distinct from per-artifact integrity.
        if c["generation"] is None:
            if c["transport"] is not None or c["link_state"] not in {"disconnected","stale"}:
                raise ValueError("public link binding inconsistent")
        elif c["transport"] is None:
            raise ValueError("recorded generation lacks transport")
        stale=c["link_state"]=="stale" or c["generation"] is not None and c["link_state"]!="connected"
        integrity=[a["integrity_state"] for a in c["artifacts"]]
        expected="verified" if all(x=="verified" for x in integrity) else "partial" if any(x!="selected" for x in integrity) else "selected"
        if (c["state"]!=("stale" if stale else expected) or
            any(a["state"]!=("stale" if stale else a["integrity_state"]) for a in c["artifacts"]) or
            c["generation"] is None and expected!="selected"):
            raise ValueError("public manifest state inconsistent")
        capsules.append(c)
    return {"schema":PUBLIC_SCHEMA,"mode":"offline_fixture","sequence":sequence,
            "live_ready":False,"authorized":False,"shared":False,"capsules":capsules}


def _render_projected(public):
    model=_viewer_model(public)
    data=json.dumps(model,ensure_ascii=True,allow_nan=False,separators=(",",":"))
    data=data.replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
    script=(STATIC/"capsule.js").read_text(encoding="utf-8")
    css=(STATIC/"capsule.css").read_text(encoding="utf-8")
    template=(STATIC/"capsule.html").read_text(encoding="utf-8")
    digest=base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    return template.replace("{{HASH}}",digest).replace("{{CSS}}",css).replace("{{SCRIPT}}",script).replace("{{MODEL}}",data)


def render_viewer(snapshot, *, alias_key=None):
    """Use only the trusted privacy projection of a raw fixture snapshot."""
    from .privacy import public_status
    key=secrets.token_bytes(32) if alias_key is None else alias_key
    return _render_projected(public_status(snapshot,alias_key=key))


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status",required=True,type=Path,help="explicit raw offline fixture status file")
    parser.add_argument("--output",required=True,type=Path,help="new standalone HTML, existing output never overwritten")
    a=parser.parse_args(argv)
    try:
        with a.status.open("rb") as stream: blob=stream.read(MAX_JSON+1)
        if len(blob)>MAX_JSON: raise ValueError("status snapshot too large")
        status=json.loads(blob)
        html=render_viewer(status)
        with a.output.open("x",encoding="utf-8") as stream: stream.write(html)
    except (OSError,ValueError,ImportError) as exc:
        # Only stable, generic message; no raw metadata or input text.
        parser.exit(2,"review capsule viewer: invalid or unavailable offline fixture projection\n")
    print("Offline selected-output preview written.")
    return 0


if __name__=="__main__":raise SystemExit(main())
