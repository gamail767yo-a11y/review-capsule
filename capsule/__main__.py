"""Deterministic offline fixture; no real artifact sharing or network."""
import argparse
import json
from .manifest import ArtifactSpec,Manifest,Scope,TransferBinding
from .index import CapsuleIndex,LinkObservation,RetainedChunk
from .fixtures import sample_png,sample_pdf,sample_docx


def demo():
    """Three synthetic capsules: verified, interrupted, and partially resumed."""
    idx=CapsuleIndex()
    for i in range(3):
        scope=Scope("fixture-host","fixture-device",f"run-{i}",f"capsule-{i}","fixture-epoch")
        data=(b"Fixture report: no real user content. "*(i+2))
        a=ArtifactSpec.from_bytes(f"artifact-{i}","text/plain",data,chunk_size=32)
        selected=[(a,data)]
        if i==0:
            image=sample_png()
            selected.append((ArtifactSpec.from_bytes("image-fixture","image/png",image,chunk_size=32),image))
        if i==1:
            note=b"Invented completed fixture note."
            pdf=sample_pdf(); doc=sample_docx()
            selected.extend(((ArtifactSpec.from_bytes("note-fixture","text/plain",note,chunk_size=32),note),
                (ArtifactSpec.from_bytes("pdf-fixture","application/pdf",pdf,chunk_size=128),pdf),
                (ArtifactSpec.from_bytes("office-fixture","application/vnd.openxmlformats-officedocument.wordprocessingml.document",doc,chunk_size=256),doc)))
        m=Manifest(scope,tuple(x for x,_ in selected)); idx.register(m)
        b=TransferBinding(scope,1,f"connection-{i}-one","p2p")
        idx.begin(b,now_ms=i*100)
        idx.observe(LinkObservation(b,1,i*100,"connected",True),now_ms=i*100)
        idx.confirm_manifest(b,m.manifest_sha256,now_ms=i*100)
        if i==0:
            for spec,payload in selected:
                for n in range(spec.chunk_count): idx.record_chunk(b,spec.artifact_id,n,payload[n*spec.chunk_size:(n+1)*spec.chunk_size],now_ms=i*100)
                idx.verify_artifact(b,spec.artifact_id,payload,now_ms=i*100)
        else:
            if i==1:
                spec,payload=selected[1]
                for n in range(spec.chunk_count):idx.record_chunk(b,spec.artifact_id,n,payload[n*spec.chunk_size:(n+1)*spec.chunk_size],now_ms=i*100)
                idx.verify_artifact(b,spec.artifact_id,payload,now_ms=i*100)
            # Declared PDF/Office artifacts have no received bytes, no active preview.
            first=data[:32]; idx.record_chunk(b,a.artifact_id,0,first,now_ms=i*100)
            idx.observe(LinkObservation(b,2,i*100+1,"disconnected",False),now_ms=i*100+1)
            if i==2:
                next_binding=TransferBinding(scope,2,f"connection-{i}-two","relay")
                idx.begin(next_binding,now_ms=i*100+2)
                idx.observe(LinkObservation(next_binding,1,i*100+2,"connected",True),now_ms=i*100+2)
                idx.confirm_manifest(next_binding,m.manifest_sha256,(RetainedChunk(a.artifact_id,0,first),),now_ms=i*100+2)
                idx.record_chunk(next_binding,a.artifact_id,1,data[32:64],now_ms=i*100+2)
    return idx.snapshot(now_ms=202)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    commands=p.add_subparsers(dest="command",required=True)
    commands.add_parser("demo",help="print private synthetic fixture metadata only")
    args=p.parse_args(argv)
    if args.command=="demo": print(json.dumps(demo(),sort_keys=True,indent=2))
    return 0


if __name__=="__main__": raise SystemExit(main())
