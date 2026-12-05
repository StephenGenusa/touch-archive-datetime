"""Tests for the 7-Zip and RAR handlers."""

from __future__ import annotations

import gzip
import io
import logging
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

import py7zr
import pytest
from conftest import NEW_TS, OLD_TS, assert_robust, make_source, write_file

from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY
from touch_archive.handlers.modern import (
    RarHandler,
    SevenZipHandler,
    WarcHandler,
    ZpaqHandler,
)
from touch_archive.models import FileType

if TYPE_CHECKING:
    from _typeshed import Buffer


def build_7z(
    tmp_path: Path, password: str | None = None, encrypt_header: bool = False
) -> bytes:
    """Build a 7z holding ``old.txt`` and ``new.txt`` with canonical mtimes."""
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    out = tmp_path / "built.7z"
    with py7zr.SevenZipFile(
        out, "w", password=password, header_encryption=encrypt_header
    ) as archive:
        for name, ts in (("old.txt", OLD_TS), ("new.txt", NEW_TS)):
            member = src / name
            member.write_text(name, encoding="utf-8")
            os.utime(member, (ts, ts))
            archive.write(member, arcname=name)
    return out.read_bytes()


def test_registered() -> None:
    assert isinstance(REGISTRY.get(FileType.SEVENZIP), SevenZipHandler)
    assert isinstance(REGISTRY.get(FileType.RAR), RarHandler)


def test_7z_newest_member(tmp_path: Path) -> None:
    path = write_file(tmp_path, "a.7z", build_7z(tmp_path))
    result = SevenZipHandler().newest_timestamp(make_source(path, FileType.SEVENZIP))
    assert result == pytest.approx(NEW_TS, abs=1.0)


def test_7z_encrypted_content_still_reports_header_dates(tmp_path: Path) -> None:
    data = build_7z(tmp_path, password="secret")
    path = write_file(tmp_path, "p.7z", data)
    result = SevenZipHandler().newest_timestamp(make_source(path, FileType.SEVENZIP))
    assert result == pytest.approx(NEW_TS, abs=1.0)


def test_7z_encrypted_header_is_none(tmp_path: Path) -> None:
    data = build_7z(tmp_path, password="secret", encrypt_header=True)
    path = write_file(tmp_path, "p.7z", data)
    handler = SevenZipHandler()
    assert handler.newest_timestamp(make_source(path, FileType.SEVENZIP)) is None


def test_7z_corrupt_body_raises(tmp_path: Path) -> None:
    data = bytearray(build_7z(tmp_path))
    data[-12:] = b"\xff" * 12
    path = write_file(tmp_path, "c.7z", bytes(data))
    with pytest.raises(CorruptArchiveError):
        SevenZipHandler().newest_timestamp(make_source(path, FileType.SEVENZIP))


def test_7z_signature_only_raises(tmp_path: Path) -> None:
    path = write_file(tmp_path, "s.7z", b"7z\xbc\xaf\x27\x1c" + b"\x00" * 30)
    with pytest.raises(CorruptArchiveError):
        SevenZipHandler().newest_timestamp(make_source(path, FileType.SEVENZIP))


def test_7z_missing_file_propagates_oserror(tmp_path: Path) -> None:
    path = write_file(tmp_path, "m.7z", b"x")
    source = make_source(path, FileType.SEVENZIP)
    path.unlink()
    with pytest.raises(OSError):
        SevenZipHandler().newest_timestamp(source)


def test_7z_robust(tmp_path: Path) -> None:
    data = build_7z(tmp_path)
    assert_robust(SevenZipHandler(), FileType.SEVENZIP, data, tmp_path, name="r.7z")


def test_rar5_garbage_body_raises(tmp_path: Path) -> None:
    path = write_file(tmp_path, "b.rar", b"Rar!\x1a\x07\x01\x00" + b"truncated")
    with pytest.raises(CorruptArchiveError):
        RarHandler().newest_timestamp(make_source(path, FileType.RAR))


def test_rar4_garbage_body_raises(tmp_path: Path) -> None:
    path = write_file(tmp_path, "b.rar", b"Rar!\x1a\x07\x00" + b"\x00" * 20)
    with pytest.raises(CorruptArchiveError):
        RarHandler().newest_timestamp(make_source(path, FileType.RAR))


def test_rar_missing_file_propagates_oserror(tmp_path: Path) -> None:
    path = write_file(tmp_path, "m.rar", b"Rar!\x1a\x07\x01\x00")
    source = make_source(path, FileType.RAR)
    path.unlink()
    with pytest.raises(OSError):
        RarHandler().newest_timestamp(source)


def test_rar_robust(tmp_path: Path) -> None:
    data = b"Rar!\x1a\x07\x01\x00" + bytes(range(64))
    assert_robust(RarHandler(), FileType.RAR, data, tmp_path, name="r.rar")


def test_build_helper_is_valid_7z(tmp_path: Path) -> None:
    assert py7zr.is_7zfile(io.BytesIO(build_7z(tmp_path)))


# --- WARC ------------------------------------------------------------------


def warc_record(
    date: str | None,
    payload: bytes = b"",
    *,
    length: str | None = None,
    eol: bytes = b"\r\n",
    version: bytes = b"WARC/1.0",
) -> bytes:
    """Build one hand-written WARC record (``length=None`` means correct)."""
    lines = [version, b"WARC-Type: resource"]
    if date is not None:
        lines.append(b"WARC-Date: " + date.encode())
    lines.append(b"WARC-Record-ID: <urn:uuid:00000000-0000-0000-0000-000000000000>")
    lines.append(
        b"Content-Length: " + (str(len(payload)) if length is None else length).encode()
    )
    return eol.join(lines) + eol + eol + payload + eol + eol


OLD_DATE = "2001-02-03T04:05:06Z"
MID_DATE = "2010-01-01T00:00:00Z"
NEW_DATE = "2015-06-07T08:09:10Z"
BIG = 1024 * 1024


def three_records(payload: bytes = b"x") -> bytes:
    """Return three records with the newest in the middle."""
    return (
        warc_record(OLD_DATE, b"a")
        + warc_record(NEW_DATE, payload)
        + warc_record(MID_DATE, b"c")
    )


class CountingFile(io.RawIOBase):
    """Seekable file wrapper recording bytes read and the largest read."""

    def __init__(self, data: bytes, *, seekable: bool = True) -> None:
        self._buf = io.BytesIO(data)
        self._seekable = seekable
        self.bytes_read = 0
        self.max_read = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return self._seekable

    def seek(self, offset: int, whence: int = 0) -> int:
        if not self._seekable:
            raise io.UnsupportedOperation("seek")
        return self._buf.seek(offset, whence)

    def tell(self) -> int:
        return self._buf.tell()

    def readinto(self, buffer: Buffer) -> int:
        view = memoryview(buffer)
        count = self._buf.readinto(view) or 0
        self.bytes_read += count
        self.max_read = max(self.max_read, len(view))
        return count


def test_warc_registered_and_matches() -> None:
    handler = REGISTRY.get(FileType.WARC)
    assert isinstance(handler, WarcHandler)
    assert handler.matches_stream(b"WARC/1.1\r\n")
    assert not handler.matches_stream(b"PK\x03\x04")


def test_warc_newest_of_three(tmp_path: Path) -> None:
    path = write_file(tmp_path, "a.warc", three_records())
    result = WarcHandler().newest_timestamp(make_source(path, FileType.WARC))
    assert result == pytest.approx(NEW_TS)


def test_warc_empty_file_is_none(tmp_path: Path) -> None:
    path = write_file(tmp_path, "a.warc", b"")
    assert WarcHandler().newest_timestamp(make_source(path, FileType.WARC)) is None


def test_warc_bare_lf_and_offsets_and_warc_1_1() -> None:
    data = warc_record(
        "2015-06-07T10:09:10+02:00", b"abc", eol=b"\n", version=b"WARC/1.1"
    )
    assert WarcHandler().newest_from_stream(io.BytesIO(data)) == pytest.approx(NEW_TS)


class CountingFileIO(io.FileIO):
    """Plain file recording the bytes read through it."""

    bytes_read = 0

    def readinto(self, buffer: Buffer) -> int:
        count = super().readinto(buffer) or 0
        self.bytes_read += count
        return count


def test_warc_does_not_read_payload_on_plain_file(tmp_path: Path) -> None:
    payload = b"\0" * BIG
    data = three_records(payload)
    headers_total = len(data) - len(payload)
    path = write_file(tmp_path, "p.warc", data)
    raw = CountingFileIO(path, "rb")
    with io.BufferedReader(raw, buffer_size=128) as stream:
        assert WarcHandler().newest_from_stream(stream) == pytest.approx(NEW_TS)
    assert raw.bytes_read < headers_total + 1024


def test_warc_nonseekable_reads_are_bounded() -> None:
    payload = b"\0" * BIG
    raw = CountingFile(three_records(payload), seekable=False)
    stream = io.BufferedReader(raw, buffer_size=4096)
    assert WarcHandler().newest_from_stream(stream) == pytest.approx(NEW_TS)
    assert raw.max_read <= 64 * 1024


def test_warc_multi_member_gzip_end_to_end(tmp_path: Path) -> None:
    members = [
        warc_record(OLD_DATE, b"a"),
        warc_record(NEW_DATE, b"b" * 5000),
        warc_record(MID_DATE, b"c"),
    ]
    data = b"".join(gzip.compress(m) for m in members)
    path = write_file(tmp_path, "crawl.warc.gz", data)
    handler = REGISTRY.get(FileType.GZIP)
    assert handler is not None
    result = handler.newest_timestamp(make_source(path, FileType.GZIP))
    assert result == pytest.approx(NEW_TS)


def test_warc_missing_content_length_is_corrupt() -> None:
    data = b"WARC/1.0\r\nWARC-Date: " + NEW_DATE.encode() + b"\r\n\r\n"
    with pytest.raises(CorruptArchiveError):
        WarcHandler().newest_from_stream(io.BytesIO(data))


@pytest.mark.parametrize("length", ["abc", "-1", "1.5", "", "\u0663"])
def test_warc_bad_content_length_is_corrupt(length: str) -> None:
    data = warc_record(NEW_DATE, b"", length=length)
    with pytest.raises(CorruptArchiveError):
        WarcHandler().newest_from_stream(io.BytesIO(data))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d[:-1],  # terminator cut
        lambda d: d[: len(d) // 2],  # inside a record
        lambda d: d + b"junk",  # garbage between records
        lambda d: d.replace(b"Content-Length: 1", b"Content-Length: 9999", 1),
    ],
)
def test_warc_truncated_or_garbled_is_corrupt(
    mutate: Callable[[bytes], bytes],
) -> None:
    data = mutate(three_records())
    for stream in (
        io.BytesIO(data),
        io.BufferedReader(CountingFile(data, seekable=False)),
    ):
        with pytest.raises(CorruptArchiveError):
            WarcHandler().newest_from_stream(stream)


def test_warc_header_caps() -> None:
    long_line = b"WARC/1.0\r\nX: " + b"a" * (64 * 1024) + b"\r\n\r\n"
    with pytest.raises(CorruptArchiveError):
        WarcHandler().newest_from_stream(io.BytesIO(long_line))
    many = b"WARC/1.0\r\n" + b"X: " + b"a" * 1000 + b"\r\n"
    block = many.replace(b"WARC/1.0\r\n", b"") * 1100
    with pytest.raises(CorruptArchiveError):
        WarcHandler().newest_from_stream(io.BytesIO(b"WARC/1.0\r\n" + block))


def test_warc_missing_file_propagates_oserror(tmp_path: Path) -> None:
    source = make_source(write_file(tmp_path, "a.warc", b"x"), FileType.WARC)
    source.path.unlink()
    with pytest.raises(FileNotFoundError):
        WarcHandler().newest_timestamp(source)


def test_warc_robust(tmp_path: Path) -> None:
    assert_robust(
        WarcHandler(), FileType.WARC, three_records(b"p" * 300), tmp_path, name="r.warc"
    )


# --- ZPAQ ------------------------------------------------------------------

# libzpaq "min.cfg" model (Compressor::startBlock level 1): hsize, then body.
ZPAQ_MODEL = bytes(
    [26, 0, 1, 2, 0, 0, 2, 3, 16, 8, 19, 0, 0, 96, 4, 28]
    + [59, 10, 59, 112, 25, 10, 59, 10, 59, 112, 56, 0]
)
ZPAQ_DATES = {
    "old": "20010203040506",
    "mid": "20100101000000",
    "new": "20150607080910",
}


def zpaq_block(name: str, *, level: int = 1, payload: bytes = b"\x55" * 40) -> bytes:
    """Build one block: header, one segment, 4 zero bytes, end markers."""
    return (
        b"zPQ"
        + bytes([level, 1])
        + ZPAQ_MODEL
        + b"\x01"
        + name.encode()
        + b"\x00jDC\x01\x00\x00"
        + payload
        + b"\x00\x00\x00\x00\xfe"
        + b"\xab" * 20
        + b"\xff"
    )


def journal(date: str, kind: str = "d", num: int = 0) -> str:
    """Return a journaling segment name."""
    return f"jDC{date}{kind}{num:010d}"


def zpaq_archive() -> bytes:
    """Build a journaling archive of three transactions, newest in the middle."""
    return (
        zpaq_block(journal(ZPAQ_DATES["old"], "c"))
        + zpaq_block(journal(ZPAQ_DATES["old"], "d", 1), level=2)
        + zpaq_block(journal(ZPAQ_DATES["old"], "h", 1))
        + zpaq_block(journal(ZPAQ_DATES["new"], "c"))
        + zpaq_block(journal(ZPAQ_DATES["new"], "i", 2))
        + zpaq_block(journal(ZPAQ_DATES["mid"], "h", 3))
    )


def zpaq_newest(tmp_path: Path, data: bytes) -> float | None:
    path = write_file(tmp_path, "a.zpaq", data)
    return ZpaqHandler().newest_timestamp(make_source(path, FileType.ZPAQ))


def test_zpaq_registered() -> None:
    assert isinstance(REGISTRY.get(FileType.ZPAQ), ZpaqHandler)


def test_zpaq_newest_transaction(tmp_path: Path) -> None:
    assert zpaq_newest(tmp_path, zpaq_archive()) == pytest.approx(NEW_TS)


def test_zpaq_streaming_archive_is_none(tmp_path: Path) -> None:
    data = zpaq_block("file.txt") + zpaq_block("")
    assert zpaq_newest(tmp_path, data) is None


def test_zpaq_ignores_marker_inside_data_and_bad_dates(tmp_path: Path) -> None:
    fake = b"zPQ\x01\x01\x1a\x00" + b"\x01" + journal("20991231235959").encode()
    data = (
        zpaq_block(journal(ZPAQ_DATES["old"], "c"), payload=fake + b"\x33" * 50)
        + zpaq_block(journal("20151301000000", "c"))  # month 13
        + zpaq_block("jdc20990101000000c0000000001")  # wrong case
        + zpaq_block(journal("2099010100000x", "c"))
    )
    assert zpaq_newest(tmp_path, data) == pytest.approx(OLD_TS)


def test_zpaq_block_straddling_scan_chunk(tmp_path: Path) -> None:
    for pad in (BIG - 3, BIG - 1, BIG, BIG + 2):
        data = b"\x11" * pad + zpaq_block(journal(ZPAQ_DATES["new"], "c"))
        assert zpaq_newest(tmp_path, data) == pytest.approx(NEW_TS), pad


def test_zpaq_oversized_hsize_is_ignored(tmp_path: Path) -> None:
    data = b"zPQ\x01\x01\xff\xff" + b"\x00" * 10
    data += zpaq_block(journal(ZPAQ_DATES["mid"], "c"))
    assert zpaq_newest(tmp_path, data) == pytest.approx(struct_ts(ZPAQ_DATES["mid"]))


def struct_ts(text: str) -> float:
    """Return the UTC timestamp of a compact ``YYYYMMDDHHMMSS`` date."""
    return datetime.strptime(text, "%Y%m%d%H%M%S").replace(tzinfo=UTC).timestamp()


def test_zpaq_no_block_is_corrupt(tmp_path: Path) -> None:
    with pytest.raises(CorruptArchiveError):
        zpaq_newest(tmp_path, b"not a zpaq file at all")


def test_zpaq_missing_file_propagates_oserror(tmp_path: Path) -> None:
    source = make_source(write_file(tmp_path, "a.zpaq", b"x"), FileType.ZPAQ)
    source.path.unlink()
    with pytest.raises(FileNotFoundError):
        ZpaqHandler().newest_timestamp(source)


def test_zpaq_robust(tmp_path: Path) -> None:
    assert_robust(ZpaqHandler(), FileType.ZPAQ, zpaq_archive(), tmp_path, name="r.zpaq")


HOSTILE_LENGTHS = ["9" * 5000, str(10**30), str(2**63), "+5", "9" * 20, "1e3"]


@pytest.mark.parametrize("length", HOSTILE_LENGTHS)
def test_warc_hostile_content_length_is_corrupt(length: str, tmp_path: Path) -> None:
    data = warc_record(NEW_DATE, b"hi", length=length)
    with pytest.raises(CorruptArchiveError):
        WarcHandler().newest_from_stream(io.BytesIO(data))
    raw = CountingFile(data, seekable=False)
    with pytest.raises(CorruptArchiveError):
        WarcHandler().newest_from_stream(io.BufferedReader(raw))
    path = write_file(tmp_path, "h.warc", data)
    with pytest.raises(CorruptArchiveError):
        WarcHandler().newest_timestamp(make_source(path, FileType.WARC))


def test_warc_length_longer_than_plain_file_is_corrupt(tmp_path: Path) -> None:
    path = write_file(tmp_path, "l.warc", warc_record(NEW_DATE, b"hi", length="500"))
    with pytest.raises(CorruptArchiveError):
        WarcHandler().newest_timestamp(make_source(path, FileType.WARC))


def test_warc_space_padded_length_is_accepted() -> None:
    data = warc_record(NEW_DATE, b"hi", length="  2  ")
    assert WarcHandler().newest_from_stream(io.BytesIO(data)) == pytest.approx(NEW_TS)


def test_warc_record_cap_stops_without_corruption(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import touch_archive.handlers.modern as modern

    monkeypatch.setattr(modern, "MAX_ARCHIVE_ENTRIES", 2)
    data = (
        warc_record(OLD_DATE, b"a")
        + warc_record(MID_DATE, b"b")
        + warc_record(NEW_DATE, b"c")
    )
    with caplog.at_level(logging.DEBUG, logger="touch_archive"):
        result = WarcHandler().newest_from_stream(io.BytesIO(data))
    assert result == pytest.approx(struct_ts("20100101000000"))
    assert "limit" in caplog.text


def test_warc_missing_or_bad_date_is_skipped() -> None:
    data = (
        warc_record(None, b"a")
        + warc_record("not a date", b"b")
        + warc_record(OLD_DATE, b"c")
    )
    assert WarcHandler().newest_from_stream(io.BytesIO(data)) == pytest.approx(OLD_TS)
    only_bad = warc_record(None, b"a") + warc_record("garbage", b"b")
    assert WarcHandler().newest_from_stream(io.BytesIO(only_bad)) is None


def test_zpaq_hit_cap_stops_without_corruption(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import touch_archive.handlers.modern as modern

    monkeypatch.setattr(modern, "MAX_ARCHIVE_ENTRIES", 1)
    with caplog.at_level(logging.DEBUG, logger="touch_archive"):
        result = zpaq_newest(tmp_path, zpaq_archive())
    assert result == pytest.approx(OLD_TS)
    assert "limit" in caplog.text


def test_zpaq_name_split_across_chunk_boundary(tmp_path: Path) -> None:
    block = zpaq_block(journal(ZPAQ_DATES["new"], "c"))
    name_at = block.index(b"jDC")
    for split in (name_at + 1, name_at + 10, name_at + 20, name_at + 28):
        data = b"\x11" * (BIG - split) + block
        assert zpaq_newest(tmp_path, data) == pytest.approx(NEW_TS), split


def spec_block(name: str, level: int) -> bytes:
    """Build a block field by field from the ZPAQ level 2 specification.

    Shares no code or constants with the handler. Section numbers refer to
    the ZPAQ Level 2 specification (v2.02).
    """
    # 2.1 Block header: components and hcomp, after the "zPQ" tag.
    comp = bytes([1, 0x20])  # 2.2 component list: one CONST (type 1), arg 32
    comp += bytes([0])  # 2.2 list terminated by a 0 byte
    hcomp = bytes([56, 0])  # 2.3 HCOMP: HALT (56) then end-of-section 0
    sizes = bytes([0, 0, 0, 0])  # 2.1 hh, hm, ph, pm
    count = bytes([1])  # 2.1 n, number of components
    body = sizes + count + comp + hcomp
    header = b"zPQ" + bytes([level]) + bytes([1])  # 2.1 tag, level, type 1
    header += len(body).to_bytes(2, "little")  # 2.1 hsize, little endian
    header += body
    # 2.4 Segment: start marker 1, NUL-terminated name and comment, reserved 0.
    segment = bytes([1]) + name.encode("ascii") + bytes([0])
    segment += b"comment" + bytes([0]) + bytes([0])
    # 2.5 compressed data, 4 zero bytes, end-of-segment 255, end-of-block 255.
    return header + segment + b"\x7e\x7f\x80" + bytes(4) + bytes([255, 255])


@pytest.mark.parametrize("level", [1, 2])
def test_zpaq_spec_built_blocks(tmp_path: Path, level: int) -> None:
    data = (
        spec_block("jDC20010203040506c0000000001", level)
        + spec_block("jDC20150607080910d0000000002", level)
        + spec_block("jDC20100101000000h0000000003", level)
    )
    assert zpaq_newest(tmp_path, data) == pytest.approx(NEW_TS)
