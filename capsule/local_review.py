"""Explicit, read-only local file receipts and comparison; no transfer or rendering.

Every path is selected by the local caller. The original loopback/preview
fixture APIs remain unchanged. No content, names or source paths enter reports.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import hmac
import html
import json
import os
import re
import stat
import sys
from typing import Iterator

from .manifest import MAX_ARTIFACTS, MAX_ARTIFACT_BYTES, MAX_TOTAL_BYTES

RECEIPT_SCHEMA = "review-capsule.local-receipt.v1"
REPORT_SCHEMA = "review-capsule.local-review.v1"
MAX_RECEIPT_BYTES = 64 * 1024
BLOCK_BYTES = 256 * 1024
_SHA = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class ReviewError(ValueError):
    """Stable public diagnostic; never contains a selected path or raw bytes."""


def _canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def _platform_check() -> None:
    if (os.name != "posix" or not all(hasattr(os, x) for x in
                                      ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")) or
            not all(f in os.supports_dir_fd for f in (os.open, os.stat, os.mkdir)) or
            os.stat not in os.supports_follow_symlinks):
        raise ReviewError("unsupported_platform")


def _pieces(path: str) -> tuple[str, ...]:
    if (type(path) is not str or not path or path.startswith("/") or
            "\x00" in path or "\\" in path):
        raise ReviewError("invalid_relative_path")
    segments = tuple(path.split("/"))
    if any(p in ("", ".", "..") for p in segments):
        raise ReviewError("invalid_relative_path")
    return segments


def _absolute(path: str) -> tuple[str, ...]:
    if path == ".":
        path = os.getcwd()
    elif not path.startswith("/"):
        # Accept ordinary relative paths but never collapse traversal or links.
        _pieces(path)
        path = os.getcwd().rstrip("/") + "/" + path
    if path == "/":
        return ()
    return _pieces(path[1:])


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def _directory(root: int, parts: tuple[str, ...]) -> Iterator[int]:
    fd = os.dup(root)
    try:
        for part in parts:
            child = os.open(part, _directory_flags(), dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _absolute_directory(path: str) -> Iterator[int]:
    root = os.open("/", _directory_flags())
    try:
        with _directory(root, _absolute(path)) as fd:
            yield fd
    finally:
        os.close(root)


def _signature(s: os.stat_result) -> tuple[int, ...]:
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size,
            s.st_mtime_ns, s.st_ctime_ns)


def _read_selected(root: int, parts: tuple[str, ...], limit: int,
                   *, keep_bytes: bool = False) -> tuple[int, str, tuple[int, int], bytes | None]:
    """Observe bounded stable bytes through a no-symlink descriptor walk."""
    try:
        with _directory(root, parts[:-1]) as parent:
            # Check before open, not only after; this avoids ordinary devices,
            # FIFOs and sockets. O_NONBLOCK also protects a raced-in FIFO.
            initial = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1:
                raise ReviewError("not_single_link_regular_file")
            if initial.st_size > limit or initial.st_size < 0:
                raise ReviewError("file_or_batch_capacity_exceeded")
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=parent)
            try:
                before = os.fstat(fd)
                if _signature(initial) != _signature(before):
                    raise ReviewError("source_changed")
                digest = hashlib.sha256()
                count = 0
                retained = bytearray() if keep_bytes else None
                while True:
                    data = os.read(fd, min(BLOCK_BYTES, limit - count + 1))
                    if not data:
                        break
                    count += len(data)
                    if count > limit:
                        raise ReviewError("file_or_batch_capacity_exceeded")
                    digest.update(data)
                    if retained is not None:
                        retained.extend(data)
                after = os.fstat(fd)
                at_path = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                if (count != before.st_size or _signature(before) != _signature(after) or
                        _signature(before) != _signature(at_path)):
                    raise ReviewError("source_changed")
                return count, digest.hexdigest(), (before.st_dev, before.st_ino), (
                    bytes(retained) if retained is not None else None)
            finally:
                os.close(fd)
    except OSError:
        raise ReviewError("selected_file_unavailable_or_unsafe") from None


def collect(root: str, selected: list[str]) -> dict:
    """Hash only explicit regular files, preserving selection order."""
    _platform_check()
    if not 1 <= len(selected) <= MAX_ARTIFACTS:
        raise ReviewError("selection_count_out_of_range")
    paths = [_pieces(x) for x in selected]
    if len(set(paths)) != len(paths):
        raise ReviewError("duplicate_selected_path")
    items, identities = [], set()
    total = 0
    try:
        with _absolute_directory(root) as fd:
            for i, parts in enumerate(paths, 1):
                size, digest, identity, _ = _read_selected(
                    fd, parts, min(MAX_ARTIFACT_BYTES, MAX_TOTAL_BYTES - total))
                if identity in identities:
                    raise ReviewError("duplicate_selected_identity")
                identities.add(identity)
                total += size
                items.append({"slot": i, "size_bytes": size, "sha256": digest})
    except OSError:
        raise ReviewError("source_root_unavailable_or_unsafe") from None
    return {"schema": RECEIPT_SCHEMA, "items": items}


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReviewError("duplicate_receipt_field")
        result[key] = value
    return result


def _bounded_int(token: str) -> int:
    # Receipt numeric fields never exceed MAX_ARTIFACT_BYTES (eight digits).
    # Avoid interpreter-dependent integer conversion limits and reject negative
    # or unreasonably large numeric tokens before attempting conversion.
    if len(token) > len(str(MAX_ARTIFACT_BYTES)) or not token.isascii() or not token.isdigit():
        raise ReviewError("invalid_receipt_integer")
    return int(token)


def _validate_receipt(data: bytes, expected_sha: str) -> dict:
    # Independently supplied pin protects exact selected receipt bytes, not
    # authenticity, approval or freshness.
    if not isinstance(expected_sha, str) or not _SHA.fullmatch(expected_sha):
        raise ReviewError("invalid_receipt_pin")
    if len(data) > MAX_RECEIPT_BYTES:
        raise ReviewError("receipt_capacity_exceeded")
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected_sha):
        raise ReviewError("receipt_pin_mismatch")
    try:
        obj = json.loads(data.decode("ascii"), object_pairs_hook=_unique_pairs,
                         parse_int=_bounded_int)
    except ReviewError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise ReviewError("invalid_receipt_format") from None
    if (type(obj) is not dict or set(obj) != {"schema", "items"} or
            obj["schema"] != RECEIPT_SCHEMA or type(obj["items"]) is not list or
            not 1 <= len(obj["items"]) <= MAX_ARTIFACTS):
        raise ReviewError("invalid_receipt_format")
    total = 0
    for i, item in enumerate(obj["items"], 1):
        if (type(item) is not dict or set(item) != {"slot", "size_bytes", "sha256"} or
                type(item["slot"]) is not int or item["slot"] != i or
                type(item["size_bytes"]) is not int or
                not 0 <= item["size_bytes"] <= MAX_ARTIFACT_BYTES or
                type(item["sha256"]) is not str or not _SHA.fullmatch(item["sha256"])):
            raise ReviewError("invalid_receipt_item")
        total += item["size_bytes"]
    if total > MAX_TOTAL_BYTES or _canonical(obj) != data:
        raise ReviewError("invalid_receipt_format")
    return obj


def load_receipt(path: str, expected_sha: str) -> dict:
    _platform_check()
    if type(expected_sha) is not str or not _SHA.fullmatch(expected_sha):
        raise ReviewError("invalid_receipt_pin")
    parts = _absolute(path)
    if not parts:
        raise ReviewError("invalid_receipt_path")
    root = os.open("/", _directory_flags())
    try:
        _, _, _, data = _read_selected(root, parts, MAX_RECEIPT_BYTES, keep_bytes=True)
    finally:
        os.close(root)
    assert data is not None
    return _validate_receipt(data, expected_sha)


def build_report(current: dict, baseline: dict | None = None,
                 baseline_sha256: str | None = None) -> dict:
    if baseline is not None and len(baseline["items"]) != len(current["items"]):
        raise ReviewError("selection_count_mismatch")
    rows = []
    for item in current["items"]:
        old = None if baseline is None else baseline["items"][item["slot"] - 1]
        status = "RECORDED" if old is None else (
            "UNCHANGED" if old["sha256"] == item["sha256"] and
            old["size_bytes"] == item["size_bytes"] else "CHANGED")
        rows.append({"slot": item["slot"], "status": status, "current": item,
                     "baseline": old})
    changed = sum(row["status"] == "CHANGED" for row in rows)
    return {
        "schema": REPORT_SCHEMA,
        "mode": "snapshot" if baseline is None else "recheck",
        "result": "RECORDED" if baseline is None else ("CHANGED" if changed else "UNCHANGED"),
        "baseline_receipt_sha256": baseline_sha256,
        "current_receipt_sha256": hashlib.sha256(_canonical(current)).hexdigest(),
        "selection_count": len(rows),
        "current_bytes": sum(item["size_bytes"] for item in current["items"]),
        "changed_slots": changed,
        "rows": rows,
        "scope": "local explicitly selected stable bytes; no transfer or authenticity",
    }


def render_report(report: dict) -> bytes:
    e = html.escape
    def cell(item: dict | None) -> str:
        if item is None:
            return '<span class="muted">Not compared</span>'
        return f'{item["size_bytes"]:,} B<br><code>{e(item["sha256"])}</code>'
    rows = "\n".join(
        f'<tr><th scope="row">#{r["slot"]:02d}</th>'
        f'<td><span class="pill {r["status"].lower()}">{e(r["status"])}</span></td>'
        f'<td>{cell(r["baseline"])}</td><td>{cell(r["current"])}</td></tr>'
        for r in report["rows"])
    out = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Review Capsule · Local review</title>
<style>
:root{{color-scheme:dark;--bg:#101820;--card:#1b2731;--ink:#f1f5f8;--soft:#aabdc8;--line:#364854}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}}
main{{max-width:1000px;margin:auto;padding:clamp(16px,4vw,36px)}}p{{margin:0 0 1rem}}
small,.muted{{color:var(--soft)}}h1{{font-size:clamp(26px,5vw,44px);line-height:1.15;margin:.3rem 0 1rem}}
h2{{font-size:20px}}.eyebrow{{letter-spacing:.1em;text-transform:uppercase;color:#7ddbcf;font-size:12px;font-weight:700}}
.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:20px 0}}
.card,.panel{{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;min-width:0}}
.value{{display:block;font-weight:750;font-size:clamp(19px,4vw,27px);overflow-wrap:anywhere}}
.table-scroll{{overflow:auto;max-width:100%;margin:12px 0}}.table-scroll:focus-visible{{outline:3px solid #7ddbcf;outline-offset:3px}}
table{{width:100%;border-collapse:collapse;min-width:560px}}th,td{{padding:12px 8px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}}
thead th{{color:var(--soft);font-size:13px}}code{{font-family:ui-monospace,monospace;font-size:11px;overflow-wrap:anywhere;word-break:break-all}}
.pill{{display:inline-block;border:1px solid currentColor;border-radius:20px;padding:3px 8px;font-size:12px;font-weight:750;white-space:nowrap}}
.changed{{color:#ffc081}}.unchanged{{color:#8ce4b5}}.recorded{{color:#91d7f0}}
footer{{margin-top:20px;color:var(--soft);font-size:13px}}
</style></head>
<body><main><p class="eyebrow">Review Capsule / local integrity</p><h1>{e(report["result"])}</h1>
<p>Byte comparison of manually selected local artifacts. Slots correspond to the caller’s selection order.</p>
<div class="metrics">
<div class="card"><small>Mode</small><span class="value">{e(report["mode"])}</span></div>
<div class="card"><small>Selected files</small><span class="value">{report["selection_count"]}</span></div>
<div class="card"><small>Selected bytes</small><span class="value">{report["current_bytes"]:,}</span></div>
<div class="card"><small>Changed slots</small><span class="value">{report["changed_slots"]}</span></div></div>
<section class="panel"><h2>Artifact evidence</h2><div class="table-scroll" tabindex="0" role="region" aria-label="Artifact comparison table">
<table><thead><tr><th scope="col">Slot</th><th scope="col">Status</th><th scope="col">Baseline</th><th scope="col">Current</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<p class="muted">Baseline receipt pin: <code>{e(report["baseline_receipt_sha256"] or "Not compared")}</code></p>
<p class="muted">Current receipt pin: <code>{e(report["current_receipt_sha256"])}</code></p></section>
<footer>No source names, paths, or file contents are included. Digests may fingerprint known data, so keep reports private. A matching digest does not establish file safety, sender identity, authorization, remote delivery or future freshness.</footer></main></body></html>"""
    return out.encode("utf-8")


def _write_new_directory(path: str, files: dict[str, bytes]) -> None:
    parts = _absolute(path)
    if not parts:
        raise ReviewError("invalid_output_path")
    root = os.open("/", _directory_flags())
    try:
        with _directory(root, parts[:-1]) as parent:
            try:
                os.mkdir(parts[-1], 0o700, dir_fd=parent)
            except FileExistsError:
                raise ReviewError("output_already_exists") from None
            created = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            with _directory(parent, (parts[-1],)) as dst:
                opened = os.fstat(dst)
                if (not stat.S_ISDIR(created.st_mode) or
                        (created.st_dev, created.st_ino) != (opened.st_dev, opened.st_ino) or
                        opened.st_uid != os.geteuid() or opened.st_mode & 0o077):
                    raise ReviewError("output_directory_untrusted")
                for name, data in files.items():
                    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                                 os.O_NOFOLLOW, 0o600, dir_fd=dst)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(data)
                present = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                if (present.st_dev, present.st_ino) != (opened.st_dev, opened.st_ino):
                    raise ReviewError("output_directory_changed")
    except OSError:
        # Never try to remove or overwrite another path on I/O failure.
        raise ReviewError("output_unavailable_or_incomplete") from None
    finally:
        os.close(root)


def run(mode: str, root: str, selected: list[str], output: str,
        receipt: str | None = None, expected_sha: str | None = None) -> dict:
    baseline = None
    if mode == "recheck":
        if receipt is None or expected_sha is None:
            raise ReviewError("receipt_and_pin_required")
        baseline = load_receipt(receipt, expected_sha)
        if len(selected) != len(baseline["items"]):
            raise ReviewError("selection_count_mismatch")
    current = collect(root, selected)
    report = build_report(current, baseline, expected_sha if baseline else None)
    _write_new_directory(output, {"receipt.json": _canonical(current),
                                  "report.json": _canonical(report),
                                  "review.html": render_report(report)})
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ("snapshot", "recheck"):
        cmd = sub.add_parser(mode, help="Record bytes" if mode == "snapshot"
                             else "Compare bytes with a pinned receipt")
        cmd.add_argument("--root", required=True, help="Explicit local source root")
        cmd.add_argument("--file", action="append", required=True, help="One literal relative file path; repeat in the same order")
        cmd.add_argument("--output", required=True, help="New output directory under an existing parent")
        if mode == "recheck":
            cmd.add_argument("--receipt", required=True, help="Explicit baseline receipt path")
            cmd.add_argument("--expected-sha256", required=True, help="Independently retained receipt SHA-256")
    args = parser.parse_args(argv)
    try:
        result = run(args.mode, args.root, args.file, args.output,
                     getattr(args, "receipt", None), getattr(args, "expected_sha256", None))
    except (ReviewError, OSError) as error:
        # OSError details may contain private paths. Only our stable diagnostic
        # can be printed; generic OS failures get an inert fallback.
        code = str(error) if isinstance(error, ReviewError) else "local_io_error"
        print(json.dumps({"result": "REJECTED", "reason": code}), file=sys.stderr)
        return 2
    print(json.dumps({key: result[key] for key in ("result", "selection_count",
                                                   "changed_slots", "current_receipt_sha256")}))
    return 1 if result["result"] == "CHANGED" else 0


if __name__ == "__main__":
    raise SystemExit(main())
