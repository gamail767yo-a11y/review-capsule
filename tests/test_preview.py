from dataclasses import replace
import hashlib
import unittest
import zlib

from capsule.preview import (
    ArtifactDeclaration, DownloadSelection, PreviewLimits, PreviewScope,
    PreviewStatus, SelectedArtifact, inspect_artifact, inspect_batch, select_export,
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def spec(art, mime, data, chunk_size=8):
    return ArtifactDeclaration(
        art,mime,len(data),digest(data),chunk_size,
        tuple(digest(data[i:i+chunk_size]) for i in range(0,len(data),chunk_size)),
    )


def png_chunk(kind,payload):
    return len(payload).to_bytes(4,"big")+kind+payload+(zlib.crc32(kind+payload)&0xffffffff).to_bytes(4,"big")


def png(w=1,h=1,header_only=False):
    ihdr=w.to_bytes(4,"big")+h.to_bytes(4,"big")+bytes([8,2,0,0,0])
    # Our known synthetic tiny RGB scanline; wrong dimensions still header-only
    # metadata fixtures, never decoded by this candidate.
    data=b"\x89PNG\r\n\x1a\n"+png_chunk(b"IHDR",ihdr)
    if header_only:return data
    return data+png_chunk(b"IDAT",zlib.compress(b"\0\x11\x22\x33"))+png_chunk(b"IEND",b"")


def jpeg_header(w=2,h=3):
    # Synthetic SOF/SOS envelope fixture, deliberately NOT a decoded/renderable
    # JPEG. This candidate must not imply it decoded entropy.
    sof=bytes([8])+h.to_bytes(2,"big")+w.to_bytes(2,"big")+bytes([1,1,0x11,0])
    sos=bytes([1,1,0,0,63,0])
    seg=lambda marker,x: bytes([0xff,marker])+(len(x)+2).to_bytes(2,"big")+x
    return b"\xff\xd8"+seg(0xc0,sof)+seg(0xda,sos)+b"\x12\xff\xd9"


class PreviewTests(unittest.TestCase):
    def setUp(self):
        self.scope=PreviewScope("fixture-host","fixture-device","fixture-run","fixture-capsule","fixture-epoch")

    def item(self,data,mime="text/plain",art="a",chunk_size=8,selected=True):
        return SelectedArtifact(self.scope,spec(art,mime,data,chunk_size),data,selected)

    def inspect(self,item,limits=PreviewLimits()):
        return inspect_artifact(item,expected_scope=self.scope,limits=limits)

    def rejected(self,item,limits=PreviewLimits()):
        out=self.inspect(item,limits)
        self.assertIs(out.status,PreviewStatus.REJECTED)
        self.assertFalse(out.synthetic_export_eligible)
        self.assertFalse(out.bytes_match_declaration)
        self.assertIsNone(out.text_preview)
        self.assertFalse(out.actual_rendered)
        return out

    def test_text_bytes_exact_and_inert(self):
        item=self.item("Привет! literal text 2 < 3\n".encode())
        out=self.inspect(item)
        self.assertIs(out.status,PreviewStatus.TEXT)
        self.assertTrue(out.bytes_match_declaration)
        self.assertEqual(out.text_preview,item.data.decode())
        self.assertTrue(out.synthetic_export_eligible)
        self.assertFalse(out.actual_rendered)
        self.assertFalse(out.authenticated_sender)

    def test_text_truncation_budget(self):
        item=self.item(b"123456789")
        out=self.inspect(item,replace(PreviewLimits(),text_preview_chars=4))
        self.assertEqual(out.text_preview,"1234")
        self.assertTrue(out.text_truncated)
        self.assertEqual(self.rejected(item,replace(PreviewLimits(),text_bytes=8,text_preview_chars=4)).reason,
                         "text_budget_exceeded")

    def test_empty_text_and_empty_chunk_list(self):
        item=self.item(b"")
        self.assertEqual(item.declaration.chunk_sha256,())
        out=self.inspect(item)
        self.assertIs(out.status,PreviewStatus.TEXT)
        self.assertEqual(out.text_preview,"")

    def test_scope_and_selection_not_inferred(self):
        item=self.item(b"ready")
        for field in ("host_id","device_id","run_id","capsule_id","host_epoch"):
            self.rejected(replace(item,scope=replace(self.scope,**{field:"other"})))
        self.rejected(replace(item,explicitly_selected=False))
        self.rejected(replace(item,explicitly_selected=1))
        self.rejected(replace(item,source_kind="live"))
        self.rejected(replace(item,data=bytearray(item.data)))

    def test_tamper_size_whole_and_chunk_digest(self):
        item=self.item(b"0123456789")
        self.assertEqual(self.rejected(replace(item,data=b"0123456788")).reason,"digest_mismatch")
        self.assertEqual(self.rejected(replace(item,data=item.data+b"x")).reason,"size_mismatch")
        wrong=replace(item.declaration,chunk_sha256=(digest(b"bad"),item.declaration.chunk_sha256[1]))
        self.assertEqual(self.rejected(replace(item,declaration=wrong)).reason,"chunk_digest_mismatch")
        self.rejected(replace(item,declaration=replace(item.declaration,chunk_sha256=())))
        self.rejected(replace(item,declaration=replace(item.declaration,sha256="x"*64)))

    def test_type_spoof_active_and_opaque_disallowed(self):
        cases=[
            (b"<html><script>alert(1)</script></html>","text/plain"),
            (b"  \xef\xbb\xbf<script>x</script>","text/plain"),
            (b"#!/bin/sh\necho x","text/plain"),
            (b"javascript:example","text/plain"),
            (b"\x00binary","text/plain"),
            (b"x\xe2\x80\xaey","text/plain"),
            (b"\xffinvalid","text/plain"),
            (b"%PDF-1.4\n%%EOF","text/plain"),
            (b"<svg onload='x'/>","image/svg+xml"),
            (b"<html/>","text/html"),
            (b"alert(1)","application/javascript"),
            (b"PK\x03\x04payload","application/vnd.ms-word.document.macroenabled.12"),
            (b"anything","application/octet-stream"),
            (b"anything","application/x-unknown"),
            (b"anything","text/plain;charset=utf-8"),
        ]
        for data,mime in cases:
            with self.subTest(mime=mime):
                self.rejected(self.item(data,mime))
        self.rejected(self.item(png(),"text/plain"))

    def test_png_metadata_no_decode(self):
        item=self.item(png(),"image/png",chunk_size=64)
        out=self.inspect(item)
        self.assertIs(out.status,PreviewStatus.IMAGE_METADATA)
        self.assertEqual((out.width,out.height),(1,1))
        self.assertFalse(out.actual_rendered)
        self.assertIsNone(out.text_preview)
        self.assertTrue(out.synthetic_export_eligible)

    def test_png_mismatched_header_trailer_crc_and_oversize(self):
        img=png()
        self.rejected(self.item(jpeg_header(),"image/png"))
        self.rejected(self.item(b"fake","image/png"))
        self.rejected(self.item(png(header_only=True),"image/png"))
        self.rejected(self.item(img+b"<script>x</script>","image/png"))
        self.rejected(self.item(img[:-1]+bytes([img[-1]^1]),"image/png"))
        self.rejected(self.item(png(w=8193),"image/png"))
        self.rejected(self.item(png(w=5000,h=5000),"image/png"))
        self.rejected(self.item(png(w=2),"image/png"),replace(PreviewLimits(),image_dimension=1))

    def test_jpeg_metadata_and_mismatch(self):
        out=self.inspect(self.item(jpeg_header(),"image/jpeg"))
        self.assertIs(out.status,PreviewStatus.IMAGE_METADATA)
        self.assertEqual((out.width,out.height),(2,3))
        self.assertFalse(out.actual_rendered)
        self.rejected(self.item(png(),"image/jpeg"))
        self.rejected(self.item(jpeg_header()[:-2],"image/jpeg"))
        self.rejected(self.item(jpeg_header()+b"fake\xff\xd9","image/jpeg"))
        self.rejected(self.item(jpeg_header(w=65535),"image/jpeg"))
        self.rejected(self.item(jpeg_header(w=5000,h=5000),"image/jpeg"))
        self.rejected(self.item(b"\xff\xd8\xff\xc0\xff\xff\xff\xd9","image/jpeg"))

    def test_jpeg_reserved_marker_foreign_selector_and_fill_budget(self):
        raw=jpeg_header()
        cases=[raw[:2]+b"\xff\x02\x00\x02"+raw[2:],
               raw[:2]+b"\xff"*17+raw[3:],
               raw[:2]+b"\xff\xdb\x00\x02"+raw[2:],
               raw[:2]+b"\xff\xc4\x00\x02"+raw[2:]]
        sos=raw.index(b"\xff\xda")
        bad=bytearray(raw);bad[sos+5]=99;cases.append(bytes(bad))
        bad=bytearray(raw);bad[sos+6]=0x44;cases.append(bytes(bad))
        bad=bytearray(raw);bad[sos+7]=1;cases.append(bytes(bad))
        sof=raw.index(b"\xff\xc0")
        bad=bytearray(raw);bad[sof+11]=0x00;cases.append(bytes(bad))
        bad=bytearray(raw);bad[sof+12]=4;cases.append(bytes(bad))
        for witness in cases:
            item=self.item(witness,"image/jpeg",chunk_size=64)
            self.rejected(item)
            out=select_export(item,DownloadSelection(self.scope,item.declaration,True),expected_scope=self.scope)
            self.assertFalse(out.returned)
            self.assertIsNone(out.data)
        # Long FF fill must hit fixed header budget, not parse megabytes.
        witness=raw[:2]+b"\xff"*(4*1024*1024)+raw[3:]
        self.rejected(self.item(witness,"image/jpeg",chunk_size=1024*1024))

    def test_jpeg_table_count_payload_and_duplicate_ids_bounded(self):
        raw=jpeg_header()
        def segment(marker,payload):
            return bytes([0xff,marker])+(len(payload)+2).to_bytes(2,"big")+payload
        q=b"\x00"+b"\x01"*64
        h=b"\x00"+bytes([1])+bytes(15)+b"\x00"  # one valid-length symbol
        good=raw[:2]+segment(0xdb,q)+segment(0xc4,h)+raw[2:]
        self.assertIs(self.inspect(self.item(good,"image/jpeg",chunk_size=1024)).status,PreviewStatus.IMAGE_METADATA)
        for headers in (segment(0xdb,q*2),segment(0xdb,q)*2,segment(0xc4,h*2),segment(0xc4,h)*2,
                        segment(0xdb,q*1000)*64,segment(0xc4,h*1000)):
            value=raw[:2]+headers+raw[2:]
            item=self.item(value,"image/jpeg",chunk_size=1024*1024)
            self.rejected(item)
            export=select_export(item,DownloadSelection(self.scope,item.declaration,True),expected_scope=self.scope)
            self.assertFalse(export.returned)
            self.assertIsNone(export.data)

    def test_pdf_matches_header_but_explicitly_unsupported(self):
        item=self.item(b"%PDF-1.4\nsynthetic envelope not parsed\n%%EOF\n","application/pdf")
        out=self.inspect(item)
        self.assertIs(out.status,PreviewStatus.UNSUPPORTED)
        self.assertTrue(out.bytes_match_declaration)
        self.assertFalse(out.synthetic_export_eligible)
        self.assertFalse(out.actual_rendered)
        self.assertIsNone(out.text_preview)
        self.rejected(self.item(b"not pdf","application/pdf"))
        self.rejected(self.item(b"%PDF-1.4\nmissing eof","application/pdf"))

    def test_office_zip_envelope_never_verified_as_macro_free_or_exported(self):
        office="application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        # This deliberately is not a valid or examined Office archive.
        item=self.item(b"PK\x03\x04vbaProject.bin",""+office)
        out=self.inspect(item)
        self.assertIs(out.status,PreviewStatus.UNSUPPORTED)
        self.assertEqual(out.reason,"office_container_unverified_no_preview_or_export")
        self.assertFalse(out.synthetic_export_eligible)
        self.rejected(self.item(b"not zip",office))

    def test_artifact_budget_and_exact_numeric_types(self):
        lim=PreviewLimits(artifact_bytes=8,total_bytes=16,artifacts=2,text_bytes=8,text_preview_chars=4)
        self.assertEqual(self.rejected(self.item(b"9"*9),lim).reason,"artifact_budget_exceeded")
        item=self.item(b"x")
        for decl in (replace(item.declaration,size_bytes=True),replace(item.declaration,chunk_size=True),
                     replace(item.declaration,chunk_size=0),replace(item.declaration,artifact_id="../raw-path")):
            self.rejected(replace(item,declaration=decl))
        self.rejected(item,replace(PreviewLimits(),artifact_bytes=17*1024*1024))

    def test_batch_preflight_size_count_chunk_and_duplicate_scope(self):
        lim=PreviewLimits(artifact_bytes=8,total_bytes=10,artifacts=2,text_bytes=8,text_preview_chars=4)
        a,b=self.item(b"123456",art="a"),self.item(b"abcdef",art="b")
        out=inspect_batch((a,b),expected_scope=self.scope,limits=lim)
        self.assertFalse(out.evaluated)
        self.assertEqual(out.items,())
        self.assertFalse(inspect_batch((),expected_scope=self.scope,limits=lim).evaluated)
        self.assertFalse(inspect_batch((a,a),expected_scope=self.scope,limits=lim).evaluated)
        self.assertFalse(inspect_batch((a,b,b),expected_scope=self.scope,limits=lim).evaluated)
        self.assertFalse(inspect_batch([a,b],expected_scope=self.scope,limits=lim).evaluated)
        self.assertFalse(inspect_batch((a,replace(b,scope=replace(self.scope,run_id="different"))),
                                      expected_scope=self.scope,limits=lim).evaluated)
        # Individual 4096-chunk cap and aggregate 8192 cap.
        c,d,e=(self.item(b"x"*4096,art=f"c{i}",chunk_size=1) for i in range(3))
        self.assertFalse(inspect_batch((c,d,e),expected_scope=self.scope).evaluated)
        self.rejected(self.item(b"x"*4097,chunk_size=1))

    def test_batch_valid_with_explicit_unsupported_per_item(self):
        a=self.item(b"ready",art="a")
        b=self.item(b"%PDF-1.4\n%%EOF","application/pdf",art="b")
        out=inspect_batch((a,b),expected_scope=self.scope)
        self.assertTrue(out.evaluated)
        self.assertEqual(tuple(x.status for x in out.items),(PreviewStatus.TEXT,PreviewStatus.UNSUPPORTED))

    def test_download_requires_fresh_revalidation_and_exact_binding(self):
        item=self.item(b"hello")
        req=DownloadSelection(self.scope,item.declaration,True)
        result=select_export(item,req,expected_scope=self.scope)
        self.assertTrue(result.returned)
        self.assertEqual(result.data,item.data)
        self.assertEqual(result.sha256,item.declaration.sha256)
        self.assertTrue(result.synthetic_only)
        self.assertFalse(result.actual_download)
        for ii,rr in (
            (replace(item,data=b"jello"),req),
            (item,replace(req,explicitly_selected=False)),
            (item,replace(req,source_kind="live")),
            (item,replace(req,scope=replace(self.scope,device_id="other"))),
            (item,replace(req,declaration=replace(item.declaration,artifact_id="other"))),
        ):
            failed=select_export(ii,rr,expected_scope=self.scope)
            self.assertFalse(failed.returned)
            self.assertIsNone(failed.data)

    def test_download_blocks_unsupported_and_rejected(self):
        for data,mime in (
            (b"%PDF-2.0\n%%EOF","application/pdf"),
            (b"PK\x03\x04vbaProject.bin","application/vnd.openxmlformats-officedocument.presentationml.presentation"),
            (b"<html/>","text/plain"),
            (b"unknown","application/octet-stream"),
        ):
            item=self.item(data,mime)
            out=select_export(item,DownloadSelection(self.scope,item.declaration,True),expected_scope=self.scope)
            self.assertFalse(out.returned)
            self.assertIsNone(out.data)


if __name__=="__main__":
    unittest.main()
