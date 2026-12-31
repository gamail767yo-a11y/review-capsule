"""Clean-room, synthetic-only byte classification for Review Capsule.

There is NO file opening, OS/path lookup, archive expansion, image decoding,
PDF/Office rendering, network transfer, script evaluation or provider action.
A metadata result is not proof a compressed media stream decodes, is harmless,
or came from an authenticated sender. Bytes are supplied by an explicit fixture
selection; the expected declaration is supplied by a separate trusted caller.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import re
import unicodedata
import zlib

MIB = 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * MIB
MAX_BATCH_BYTES = 64 * MIB
MAX_ARTIFACTS = 64
MAX_CHUNK_BYTES = MIB
MAX_CHUNKS_PER_ARTIFACT = 4096
MAX_BATCH_CHUNKS = 8192
MAX_TEXT_BYTES = 256 * 1024
MAX_TEXT_PREVIEW_CHARS = 4096
MAX_IMAGE_DIMENSION = 8192
MAX_IMAGE_PIXELS = 16 * MIB
MAX_PNG_CHUNKS = 2048
MAX_JPEG_SEGMENTS = 256
MAX_JPEG_FILL_BYTES = 16
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}")
_SHA = re.compile(r"[0-9a-f]{64}")
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
JPEG_MAGIC = b"\xff\xd8"
OFFICE_MEDIA = frozenset({
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
})
ALLOWED_DECLARATIONS = frozenset({
    "text/plain", "image/png", "image/jpeg", "application/pdf",
    "application/octet-stream", *OFFICE_MEDIA,
})
# Conservative rejection of obvious active content mislabeled as text. This is
# not a malware scanner. All accepted text MUST remain inert literal text.
_ACTIVE_TEXT = re.compile(
    r"<\s*(?:!\s*doctype|\?\s*(?:xml|php)|/?\s*(?:html|head|body|script|svg|iframe|object|embed|"
    r"style|link|meta|form|input|img|video|audio|math|canvas)\b)|"
    r"javascript\s*:|vbscript\s*:|data\s*:\s*text/html",
    re.IGNORECASE,
)
_PDF_HEADER = re.compile(rb"\A%PDF-(?:1\.[0-7]|2\.0)(?:\r\n|\r|\n)")
_UNSAFE_BIDI = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


class PreviewStatus(str, Enum):
    TEXT = "literal_text"
    IMAGE_METADATA = "image_metadata_only"
    UNSUPPORTED = "unsupported"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class PreviewScope:
    host_id: str
    device_id: str
    run_id: str
    capsule_id: str
    host_epoch: str


@dataclass(frozen=True, slots=True)
class ArtifactDeclaration:
    artifact_id: str
    media_type: str
    size_bytes: int
    sha256: str
    chunk_size: int
    chunk_sha256: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SelectedArtifact:
    scope: PreviewScope
    declaration: ArtifactDeclaration
    data: bytes
    explicitly_selected: bool
    source_kind: str = "synthetic_fixture"


@dataclass(frozen=True, slots=True)
class PreviewLimits:
    artifact_bytes: int = MAX_ARTIFACT_BYTES
    total_bytes: int = MAX_BATCH_BYTES
    artifacts: int = MAX_ARTIFACTS
    text_bytes: int = MAX_TEXT_BYTES
    text_preview_chars: int = MAX_TEXT_PREVIEW_CHARS
    image_dimension: int = MAX_IMAGE_DIMENSION
    image_pixels: int = MAX_IMAGE_PIXELS


@dataclass(frozen=True, slots=True)
class PreviewResult:
    status: PreviewStatus
    reason: str
    artifact_id: str | None = None
    media_type: str | None = None
    size_bytes: int | None = None
    sha256: str | None = None
    bytes_match_declaration: bool = False
    text_preview: str | None = None
    text_truncated: bool = False
    width: int | None = None
    height: int | None = None
    # Not a UI permission or authorization. A *separate* exact fixture
    # DownloadSelection and re-validation are required to obtain the bytes.
    synthetic_export_eligible: bool = False
    actual_rendered: bool = False
    authenticated_sender: bool = False


@dataclass(frozen=True, slots=True)
class BatchResult:
    evaluated: bool
    reason: str
    items: tuple[PreviewResult, ...] = ()


@dataclass(frozen=True, slots=True)
class DownloadSelection:
    scope: PreviewScope
    declaration: ArtifactDeclaration
    explicitly_selected: bool
    source_kind: str = "synthetic_fixture"


@dataclass(frozen=True, slots=True)
class DownloadResult:
    returned: bool
    reason: str
    # Synthetic bytes returned to the local caller only, never opened or sent.
    data: bytes | None = None
    media_type: str | None = None
    sha256: str | None = None
    synthetic_only: bool = True
    actual_download: bool = False


def _integer(value: object, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _id(value: object) -> bool:
    return type(value) is str and _ID.fullmatch(value) is not None


def _sha(value: object) -> bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def _scope_valid(value: object) -> bool:
    return type(value) is PreviewScope and all(
        _id(getattr(value, field))
        for field in ("host_id", "device_id", "run_id", "capsule_id", "host_epoch")
    )


def _limits_valid(lim: object) -> bool:
    return (
        type(lim) is PreviewLimits
        and _integer(lim.artifact_bytes, 1, MAX_ARTIFACT_BYTES)
        and _integer(lim.total_bytes, 1, MAX_BATCH_BYTES)
        and _integer(lim.artifacts, 1, MAX_ARTIFACTS)
        and _integer(lim.text_bytes, 1, min(MAX_TEXT_BYTES, lim.artifact_bytes))
        and _integer(lim.text_preview_chars, 1, min(MAX_TEXT_PREVIEW_CHARS, lim.text_bytes))
        and _integer(lim.image_dimension, 1, MAX_IMAGE_DIMENSION)
        and _integer(lim.image_pixels, 1, MAX_IMAGE_PIXELS)
    )


def _declaration_valid(decl: object, lim: PreviewLimits) -> bool:
    if (
        type(decl) is not ArtifactDeclaration
        or not _id(decl.artifact_id)
        or type(decl.media_type) is not str
        or decl.media_type not in ALLOWED_DECLARATIONS
        or not _integer(decl.size_bytes, 0, lim.artifact_bytes)
        or not _sha(decl.sha256)
        or not _integer(decl.chunk_size, 1, MAX_CHUNK_BYTES)
        or type(decl.chunk_sha256) is not tuple
    ):
        return False
    count = (decl.size_bytes + decl.chunk_size - 1) // decl.chunk_size
    return (
        len(decl.chunk_sha256) == count <= MAX_CHUNKS_PER_ARTIFACT
        and all(_sha(x) for x in decl.chunk_sha256)
    )


def _binding_valid(item: object, expected: PreviewScope) -> bool:
    return (
        type(item) is SelectedArtifact
        and _scope_valid(item.scope)
        and item.scope == expected
        and item.explicitly_selected is True
        and type(item.source_kind) is str
        and item.source_kind == "synthetic_fixture"
        and type(item.data) is bytes
    )


def _rejected(reason: str) -> PreviewResult:
    return PreviewResult(PreviewStatus.REJECTED, reason)


def _verified(decl: ArtifactDeclaration, status: PreviewStatus, reason: str, **extra: object) -> PreviewResult:
    return PreviewResult(
        status, reason, artifact_id=decl.artifact_id,
        media_type=decl.media_type, size_bytes=decl.size_bytes, sha256=decl.sha256,
        bytes_match_declaration=True, **extra,
    )


def _check_integrity(decl: ArtifactDeclaration, data: bytes) -> str | None:
    if len(data) != decl.size_bytes:
        return "size_mismatch"
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), decl.sha256):
        return "digest_mismatch"
    view = memoryview(data)
    for i, chunk_digest in enumerate(decl.chunk_sha256):
        start = i * decl.chunk_size
        got = hashlib.sha256(view[start:start + decl.chunk_size]).hexdigest()
        if not hmac.compare_digest(got, chunk_digest):
            return "chunk_digest_mismatch"
    return None


def _image_dimensions_ok(w: int, h: int, lim: PreviewLimits) -> bool:
    return 0 < w <= lim.image_dimension and 0 < h <= lim.image_dimension and w * h <= lim.image_pixels


def _png_dimensions(data: bytes, lim: PreviewLimits) -> tuple[int, int] | None:
    """Inspect bounded PNG envelope/chunks, never inflate or decode IDAT."""
    if not data.startswith(PNG_MAGIC):
        return None
    view = memoryview(data)
    i, chunks = len(PNG_MAGIC), 0
    size: tuple[int, int] | None = None
    color: int | None = None
    bit_depth: int | None = None
    has_plte = False
    idat_bytes = 0
    began_idat = False
    ended_idat = False
    while i < len(data):
        chunks += 1
        if chunks > MAX_PNG_CHUNKS or len(data) - i < 12:
            return None
        length = int.from_bytes(view[i:i+4], "big")
        ctype = data[i+4:i+8]
        if (
            len(ctype) != 4 or any(not (65 <= x <= 90 or 97 <= x <= 122) for x in ctype)
            or not 65 <= ctype[2] <= 90  # reserved flag must be uppercase
            or length > len(data) - i - 12
        ):
            return None
        start, end = i+8, i+8+length
        crc = int.from_bytes(view[end:end+4], "big")
        if zlib.crc32(view[i+4:end]) & 0xFFFFFFFF != crc:
            return None
        i = end + 4
        if chunks == 1:
            if ctype != b"IHDR" or length != 13:
                return None
            w, h = int.from_bytes(view[start:start+4], "big"), int.from_bytes(view[start+4:start+8], "big")
            bit_depth, color, comp, filt, interlace = view[start+8:start+13]
            legal_depth = {0:{1,2,4,8,16},2:{8,16},3:{1,2,4,8},4:{8,16},6:{8,16}}
            if (
                not _image_dimensions_ok(w, h, lim)
                or bit_depth not in legal_depth.get(color, ())
                or comp != 0 or filt != 0 or interlace not in (0,1)
            ):
                return None
            size = (w,h)
            continue
        if ctype == b"IHDR":
            return None
        if ctype == b"IDAT":
            if ended_idat or (color == 3 and not has_plte):
                return None
            began_idat = True
            idat_bytes += length
        else:
            if began_idat:
                ended_idat = True
            if ctype == b"PLTE":
                if began_idat or has_plte or color in (0,4) or length < 3 or length > 768 or length % 3:
                    return None
                if color == 3 and length // 3 > 1 << bit_depth:
                    return None
                has_plte = True
            elif ctype == b"IEND":
                if length != 0 or i != len(data) or not began_idat or idat_bytes == 0:
                    return None
                return size
            elif 65 <= ctype[0] <= 90:
                return None  # unknown critical chunk; no parser/decoder fallback
    return None


# Only baseline and progressive common 8-bit frame headers. The entropy
# stream is NOT decoded and may still be invalid. Return dimensions only.
_JPEG_SOF = frozenset({0xC0,0xC2})
# Supported ordinary metadata/codec header segments, plus SOS. Other JPEG
# extensions, arithmetic/lossless frame types, reserved markers and standalone
# entropy markers are out of scope for this conservative envelope inspector.
_JPEG_HEADER_MARKERS = frozenset({0xC0,0xC2,0xC4,0xDA,0xDB,0xDD,0xFE,*range(0xE0,0xF0)})


def _jpeg_dqt_ok(data: memoryview, seen: set[int]) -> bool:
    # Four table IDs; cap segment payload before per-entry scanning.
    if not 1<=len(data)<=4*(1+128):
        return False
    i=0
    while i<len(data):
        p,t=data[i]>>4,data[i]&15
        if p not in (0,1) or t>3 or t in seen:
            return False
        seen.add(t)
        step=1 if p==0 else 2
        end=i+1+64*step
        if end>len(data):
            return False
        if any(int.from_bytes(data[k:k+step],"big")==0 for k in range(i+1,end,step)):
            return False
        i=end
    return i>0 and i==len(data)


def _jpeg_dht_ok(data: memoryview, seen: set[tuple[int,int]]) -> bool:
    # Two classes with four IDs each. No duplicate table definitions before SOS.
    if not 1<=len(data)<=8*(17+256):
        return False
    i=0
    while i<len(data):
        if len(data)-i<17:
            return False
        c,t=data[i]>>4,data[i]&15
        if c not in (0,1) or t>3 or (c,t) in seen:
            return False
        seen.add((c,t))
        counts=data[i+1:i+17]
        symbols=sum(counts)
        if not 1<=symbols<=256 or i+17+symbols>len(data):
            return False
        # Reject oversubscribed prefix-code trees from header lengths only.
        space=1
        for count in counts:
            space=space*2-count
            if space<0:
                return False
        i+=17+symbols
    return i>0 and i==len(data)


def _jpeg_dimensions(data: bytes, lim: PreviewLimits) -> tuple[int, int] | None:
    if not data.startswith(JPEG_MAGIC) or not data.endswith(b"\xff\xd9"):
        return None
    view=memoryview(data)
    i, seen=2,0
    size: tuple[int,int] | None=None
    component_ids: frozenset[int] | None=None
    frame_marker: int | None=None
    quant_tables: set[int]=set()
    huffman_tables: set[tuple[int,int]]=set()
    while i<len(data)-2:
        seen+=1
        if seen>MAX_JPEG_SEGMENTS or data[i]!=0xff:
            return None
        fill=0
        while i<len(data) and data[i]==0xff:
            fill+=1
            if fill>MAX_JPEG_FILL_BYTES:
                return None
            i+=1
        if i>=len(data)-2:
            return None
        marker=data[i];i+=1
        if marker not in _JPEG_HEADER_MARKERS or i+2>len(data):
            return None
        length=int.from_bytes(view[i:i+2],"big")
        if length<2 or length>len(data)-i:
            return None
        start,end=i+2,i+length
        if marker in _JPEG_SOF:
            if size is not None or length<11:
                return None
            precision=data[start]
            h,w=int.from_bytes(view[start+1:start+3],"big"),int.from_bytes(view[start+3:start+5],"big")
            components=data[start+5]
            if (precision!=8 or components not in (1,3,4)
                    or length!=8+3*components or not _image_dimensions_ok(w,h,lim)):
                return None
            ids=set()
            for n in range(components):
                ident,sampling,table=data[start+6+3*n:start+9+3*n]
                if (ident in ids or not 1<=sampling>>4<=4
                        or not 1<=sampling&15<=4 or table>3):
                    return None
                ids.add(ident)
            size=(w,h);component_ids=frozenset(ids);frame_marker=marker
        elif marker==0xdb and not _jpeg_dqt_ok(view[start:end],quant_tables):
            return None
        elif marker==0xc4 and not _jpeg_dht_ok(view[start:end],huffman_tables):
            return None
        elif marker==0xdd and length!=4:
            return None
        elif marker==0xda:
            if size is None or component_ids is None or length<8:
                return None
            count=data[start]
            if not 1<=count<=len(component_ids) or length!=6+2*count or end>=len(data)-2:
                return None
            selectors=set()
            for n in range(count):
                ident,tables=data[start+1+2*n:start+3+2*n]
                if ident not in component_ids or ident in selectors or tables>>4>3 or tables&15>3:
                    return None
                selectors.add(ident)
            ss,se,successive=data[end-3:end]
            if frame_marker==0xc0:
                if (ss,se,successive)!=(0,63,0):
                    return None
            elif (ss>se or se>63 or (ss==0 and se!=0)
                  or (ss>0 and count!=1) or successive>>4>13 or successive&15>13
                  or (successive>>4 and successive>>4!=(successive&15)+1)):
                return None
            # The entropy stream is deliberately not decoded. An early EOI
            # followed by bytes is outside this simple metadata envelope.
            if data.find(b"\xff\xd9",end)!=len(data)-2:
                return None
            return size
        i=end
    return None


def _classify_text(decl: ArtifactDeclaration, data: bytes, lim: PreviewLimits) -> PreviewResult:
    if len(data) > lim.text_bytes:
        return _rejected("text_budget_exceeded")
    try:
        value = data.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError:
        return _rejected("not_utf8_literal_text")
    if (
        any((unicodedata.category(c) == "Cc" and c not in "\n\r\t") or c in _UNSAFE_BIDI for c in value)
        or value.lstrip().startswith("#!")
        or _ACTIVE_TEXT.search(value)
        or value.lstrip().startswith(("%PDF-", "PK\x03\x04"))
    ):
        return _rejected("active_or_nonliteral_text")
    # This string is DATA. A UI must use a text node, never innerHTML/Markdown.
    return _verified(
        decl, PreviewStatus.TEXT, "literal_text_only",
        text_preview=value[:lim.text_preview_chars], text_truncated=len(value)>lim.text_preview_chars,
        synthetic_export_eligible=True,
    )


def inspect_artifact(
    item: SelectedArtifact,
    *,
    expected_scope: PreviewScope,
    limits: PreviewLimits = PreviewLimits(),
) -> PreviewResult:
    """Classify selected fixture bytes against a trusted scoped declaration."""
    if not _scope_valid(expected_scope) or not _limits_valid(limits):
        return _rejected("invalid_expected_scope_or_limits")
    if not _binding_valid(item, expected_scope):
        return _rejected("unselected_or_scope_mismatch")
    decl, data = item.declaration, item.data
    if len(data) > limits.artifact_bytes:
        return _rejected("artifact_budget_exceeded")
    if not _declaration_valid(decl, limits):
        return _rejected("invalid_or_disallowed_declaration")
    failed = _check_integrity(decl, data)
    if failed:
        return _rejected(failed)
    if decl.media_type == "text/plain":
        return _classify_text(decl, data, limits)
    if decl.media_type in ("image/png","image/jpeg"):
        dims = _png_dimensions(data,limits) if decl.media_type == "image/png" else _jpeg_dimensions(data,limits)
        if dims is None:
            return _rejected("invalid_image_envelope_or_budget")
        return _verified(decl, PreviewStatus.IMAGE_METADATA, "image_header_metadata_not_decoded",
                         width=dims[0],height=dims[1],synthetic_export_eligible=True)
    if decl.media_type == "application/pdf":
        if _PDF_HEADER.match(data) is None or not data.rstrip(b"\r\n \t").endswith(b"%%EOF"):
            return _rejected("pdf_header_mismatch")
        return _verified(decl, PreviewStatus.UNSUPPORTED, "pdf_unparsed_no_preview_or_export")
    if decl.media_type in OFFICE_MEDIA:
        # An OOXML declaration and ZIP header do not prove the kind or absence
        # of macros. Never list ZIP entries, expand, sniff XML, render, or export.
        if not data.startswith(b"PK\x03\x04"):
            return _rejected("office_container_header_mismatch")
        return _verified(decl, PreviewStatus.UNSUPPORTED, "office_container_unverified_no_preview_or_export")
    # Core may transport opaque bytes with this declaration, but preview and
    # export must never guess a safe type for unknown content.
    return _rejected("opaque_type_not_previewable")


def inspect_batch(
    selected: tuple[SelectedArtifact, ...],
    *,
    expected_scope: PreviewScope,
    limits: PreviewLimits = PreviewLimits(),
) -> BatchResult:
    """Preflight batch budgets first; do not yield partial results over a limit."""
    if not _scope_valid(expected_scope) or not _limits_valid(limits):
        return BatchResult(False,"invalid_expected_scope_or_limits")
    if type(selected) is not tuple or not 1<=len(selected)<=limits.artifacts:
        return BatchResult(False,"batch_count_or_type_invalid")
    seen: set[str] = set()
    total = chunks = 0
    for item in selected:
        if not _binding_valid(item,expected_scope):
            return BatchResult(False,"unselected_or_scope_mismatch")
        decl = item.declaration
        if type(decl) is not ArtifactDeclaration or not _id(decl.artifact_id) or not _integer(decl.size_bytes,0,limits.artifact_bytes):
            return BatchResult(False,"invalid_batch_declaration")
        if decl.artifact_id in seen:
            return BatchResult(False,"duplicate_artifact")
        seen.add(decl.artifact_id)
        if len(item.data)>limits.artifact_bytes or type(decl.chunk_sha256) is not tuple:
            return BatchResult(False,"artifact_budget_or_chunk_type_invalid")
        total += max(len(item.data),decl.size_bytes)
        chunks += len(decl.chunk_sha256)
        if total>limits.total_bytes or chunks>MAX_BATCH_CHUNKS:
            return BatchResult(False,"batch_budget_exceeded")
    return BatchResult(
        True,"batch_classified_synthetic_only",
        tuple(inspect_artifact(x,expected_scope=expected_scope,limits=limits) for x in selected),
    )


def select_export(
    item: SelectedArtifact,
    request: DownloadSelection,
    *,
    expected_scope: PreviewScope,
    limits: PreviewLimits = PreviewLimits(),
) -> DownloadResult:
    """Return exact supported local *fixture* bytes only after explicit selection.

    This is not an HTTP response, saved file, real user export or opening action.
    PDF, Office, opaque and rejected media cannot be returned by this MVP.
    Re-inspection ensures a preview result cannot be reused on altered bytes.
    """
    if (
        not _scope_valid(expected_scope) or not _limits_valid(limits)
        or not _binding_valid(item,expected_scope)
        or type(request) is not DownloadSelection
        or not _scope_valid(request.scope)
        or request.scope != expected_scope
        or request.explicitly_selected is not True
        or type(request.source_kind) is not str or request.source_kind != "synthetic_fixture"
        or not _declaration_valid(item.declaration,limits)
        or not _declaration_valid(request.declaration,limits)
        or request.declaration != item.declaration
    ):
        return DownloadResult(False,"download_binding_or_selection_mismatch")
    result=inspect_artifact(item,expected_scope=expected_scope,limits=limits)
    if not result.synthetic_export_eligible:
        return DownloadResult(False,"download_not_supported_or_integrity_failed")
    return DownloadResult(True,"fixture_bytes_only",item.data,item.declaration.media_type,item.declaration.sha256)
