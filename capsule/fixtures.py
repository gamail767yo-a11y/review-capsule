"""Small invented local artifact bytes, never user content or remote sources."""
from io import BytesIO
import struct
import zlib
import zipfile


def sample_png():
    """An actual tiny RGB PNG generated from simple checkerboard geometry."""
    width=height=8
    rows=b"".join(b"\0"+b"".join(bytes((38,138,172)) if (x+y)%2 else bytes((14,34,53)) for x in range(width)) for y in range(height))
    def chunk(kind,payload):
        return struct.pack(">I",len(payload))+kind+payload+struct.pack(">I",zlib.crc32(kind+payload)&0xffffffff)
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",width,height,8,2,0,0,0))+
            chunk(b"IDAT",zlib.compress(rows))+chunk(b"IEND",b""))


def sample_pdf():
    """Invented, non-active minimal one-page PDF; not rendered by this app."""
    objects=(b"<< /Type /Catalog /Pages 2 0 R >>",
             b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
             b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
             b"<< /Length 0 >>\nstream\nendstream")
    out=bytearray(b"%PDF-1.4\n"); offsets=[0]
    for i,obj in enumerate(objects,1):
        offsets.append(len(out));out.extend(str(i).encode()+b" 0 obj\n"+obj+b"\nendobj\n")
    start=len(out); out.extend(b"xref\n0 5\n0000000000 65535 f \n")
    for offset in offsets[1:]: out.extend(f"{offset:010d} 00000 n \n".encode())
    out.extend(f"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
    return bytes(out)


def sample_docx():
    """Minimal inert OOXML Word package, only selected metadata in demo."""
    files={
      "[Content_Types].xml":b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
      "_rels/.rels":b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
      "word/document.xml":b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Invented fixture note</w:t></w:r></w:p></w:body></w:document>'
    }
    output=BytesIO()
    with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_STORED) as z:
        for name,data in sorted(files.items()):
            z.writestr(zipfile.ZipInfo(name,date_time=(2026,12,31,0,0,0)),data)
    return output.getvalue()
