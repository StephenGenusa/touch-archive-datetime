"""Tests for the legacy archiver handlers (LZH, ARJ, ACE, ARC, ZOO, SIT, ALZ)."""

from __future__ import annotations

import struct
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import (
    MAX_CALL_SECONDS,
    NEW_TS,
    OLD_TS,
    assert_robust,
    data_path,
    make_source,
    write_file,
)

from touch_archive.binary import BinaryReader
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, ArchiveHandler
from touch_archive.handlers.legacy import (
    AceHandler,
    AlzHandler,
    ArcHandler,
    ArjHandler,
    LzhHandler,
    StuffItHandler,
    ZooHandler,
)
from touch_archive.models import FileType

OLD_DT = datetime(2001, 2, 3, 4, 5, 6)
NEW_DT = datetime(2015, 6, 7, 8, 9, 10)
OLD_LOCAL = OLD_DT.timestamp()
NEW_LOCAL = NEW_DT.timestamp()
HFS_DELTA = 2082844800


def local(*parts: int) -> float:
    """Return the POSIX time of a naive local datetime."""
    return datetime(*parts).timestamp()  # type: ignore[arg-type]


def utc(*parts: int) -> float:
    """Return the POSIX time of a UTC datetime."""
    return datetime(*parts, tzinfo=UTC).timestamp()  # type: ignore[arg-type,misc]


def dos_pair(moment: datetime) -> tuple[int, int]:
    """Pack a naive datetime as an MS-DOS ``(date, time)`` pair."""
    date = ((moment.year - 1980) << 9) | (moment.month << 5) | moment.day
    clock = (moment.hour << 11) | (moment.minute << 5) | (moment.second // 2)
    return date, clock


def dos_u32(moment: datetime) -> int:
    """Pack a naive datetime as a 32-bit DOS value, date in the high word."""
    date, clock = dos_pair(moment)
    return (date << 16) | clock


def run(
    handler: ArchiveHandler,
    file_type: FileType,
    tmp_path: Path,
    data: bytes,
    name: str = "a.bin",
) -> float | None:
    """Write ``data`` and run ``handler`` on it."""
    path = write_file(tmp_path, name, data)
    return handler.newest_timestamp(make_source(path, file_type))


def run_fixture(
    handler: ArchiveHandler, file_type: FileType, name: str
) -> float | None:
    """Run ``handler`` on a committed fixture."""
    return handler.newest_timestamp(make_source(data_path(name), file_type))


def entry_times(handler: LzhHandler, name: str) -> set[float | None]:
    """Return the per-entry times the LZH handler reads from a fixture."""
    with BinaryReader.open(data_path(name)) as reader:
        return set(handler.scan(reader).entries)


def timed(
    handler: ArchiveHandler,
    file_type: FileType,
    tmp_path: Path,
    data: bytes,
) -> tuple[float | None, bool]:
    """Run a handler, returning ``(result, raised_corrupt)`` within the limit."""
    start = time.monotonic()
    try:
        result, raised = run(handler, file_type, tmp_path, data), False
    except CorruptArchiveError:
        result, raised = None, True
    assert time.monotonic() - start < MAX_CALL_SECONDS
    return result, raised


# --------------------------------------------------------------------- LZH


def lzh_level0(
    name: bytes, moment: datetime, payload: bytes, unix: int | None = None
) -> bytes:
    """Build a level-0 LZH header and payload."""
    ext = b"" if unix is None else b"U\x00" + struct.pack("<IHHH", unix, 0o644, 1, 1)
    body = (
        b"-lh0-"
        + struct.pack("<IIIBB", len(payload), len(payload), dos_u32(moment), 0x20, 0)
        + bytes([len(name)])
        + name
        + b"\x00\x00"
        + ext
    )
    return bytes([len(body), 0]) + body + payload


def lzh_level1(
    name: bytes, moment: datetime, payload: bytes, ext54: int | None = None
) -> bytes:
    """Build a level-1 LZH header, extended headers and payload."""
    exts = b""
    if ext54 is not None:
        exts += struct.pack("<BI", 0x54, ext54) + b"\x00\x00"
        first_size = 7
    else:
        first_size = 0
    body = (
        b"-lh0-"
        + struct.pack(
            "<IIIBB", len(exts) + len(payload), len(payload), dos_u32(moment), 0x20, 1
        )
        + bytes([len(name)])
        + name
        + b"\x00\x00"
        + b"U"
    )
    header = bytes([len(body) + 2, 0]) + body + struct.pack("<H", first_size)
    return header + exts + payload


def lzh_level2(name: bytes, unix: int, payload: bytes) -> bytes:
    """Build a level-2 LZH header (with a filename extension) and payload."""
    ext = struct.pack("<HB", 3 + len(name), 1) + name
    total = 24 + len(ext) + 2
    head = (
        struct.pack("<H", total)
        + b"-lh0-"
        + struct.pack("<IIIBB", len(payload), len(payload), unix, 0x20, 2)
        + b"\x00\x00U"
    )
    assert len(head) == 24
    return head + ext[:2] + ext[2:] + b"\x00\x00" + payload


def lzh_level3(name: bytes, unix: int, payload: bytes) -> bytes:
    """Build a level-3 LZH header (with a filename extension) and payload."""
    ext = struct.pack("<IB", 5 + len(name), 1) + name
    total = 32 + len(ext)
    head = (
        struct.pack("<H", 4)
        + b"-lh0-"
        + struct.pack("<IIIBB", len(payload), len(payload), unix, 0x20, 3)
        + b"\x00\x00U"
        + struct.pack("<I", total)
    )
    assert len(head) == 28
    return head + ext[:4] + ext[4:] + b"\x00\x00\x00\x00" + payload


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("fruits_lvl0.lzh", local(2021, 12, 9, 14, 23, 10)),
        ("fruits_lvl1.lzh", local(2021, 12, 9, 14, 23, 10)),
        ("fruits_lvl2.lzh", 1639056190.0),
    ],
)
def test_lzh_real_fixtures(name: str, expected: float) -> None:
    assert run_fixture(LzhHandler(), FileType.LZH, name) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("lha_header0.lzh", {86401.0, 172802.0}),
        ("lha_header1.lzh", {86401.0, 172802.0}),
        ("lha_header2.lzh", {86401.0, 172802.0}),
        ("lha_header3.lzh", {86401.0}),  # made on Windows: no symlinks
    ],
)
def test_lzh_libarchive_levels_read_unix_times(name: str, expected: set[float]) -> None:
    # Oracle: libarchive asserts 86401 (dirs, files) and 172802 (symlinks).
    assert entry_times(LzhHandler(), name) == expected
    # Both are before MIN_VALID_TIMESTAMP, so the file is not touched.
    assert run_fixture(LzhHandler(), FileType.LZH, name) is None


def test_lzh_level0_dos_time(tmp_path: Path) -> None:
    data = lzh_level0(b"new.txt", NEW_DT, b"n") + lzh_level0(b"old.txt", OLD_DT, b"o")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data + b"\x00") == NEW_LOCAL


def test_lzh_level0_unix_extension_overrides_dos(tmp_path: Path) -> None:
    data = lzh_level0(b"old.txt", NEW_DT, b"o", unix=OLD_TS) + b"\x00"
    assert run(LzhHandler(), FileType.LZH, tmp_path, data) == float(OLD_TS)


def test_lzh_level1_without_extension_uses_dos(tmp_path: Path) -> None:
    data = lzh_level1(b"old.txt", OLD_DT, b"o") + lzh_level1(b"new.txt", NEW_DT, b"n")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data + b"\x00") == NEW_LOCAL


def test_lzh_level1_unix_extension_overrides_dos(tmp_path: Path) -> None:
    data = lzh_level1(b"a.txt", NEW_DT, b"abc", ext54=OLD_TS) + b"\x00"
    assert run(LzhHandler(), FileType.LZH, tmp_path, data) == float(OLD_TS)


def test_lzh_level2_unix_time(tmp_path: Path) -> None:
    data = lzh_level2(b"new.txt", NEW_TS, b"n") + lzh_level2(b"old.txt", OLD_TS, b"o")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data + b"\x00") == float(NEW_TS)


def test_lzh_level3_unix_time(tmp_path: Path) -> None:
    data = lzh_level3(b"old.txt", OLD_TS, b"o") + lzh_level3(b"new.txt", NEW_TS, b"n")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data + b"\x00") == float(NEW_TS)


def test_lzh_mixed_levels_without_end_marker(tmp_path: Path) -> None:
    data = lzh_level0(b"old.txt", OLD_DT, b"o") + lzh_level2(b"new.txt", NEW_TS, b"n")
    assert run(LzhHandler(), FileType.LZH, tmp_path, data) == float(NEW_TS)


def test_lzh_zero_header_length_mid_file_ends_walk(tmp_path: Path) -> None:
    data = lzh_level2(b"old.txt", OLD_TS, b"o") + b"\x00" + b"\xff" * 40
    result, raised = timed(LzhHandler(), FileType.LZH, tmp_path, data)
    assert not raised
    assert result == float(OLD_TS)


def test_lzh_truncated_payload_is_corrupt(tmp_path: Path) -> None:
    data = lzh_level2(b"old.txt", OLD_TS, b"o") + lzh_level2(b"n", NEW_TS, b"x" * 50)
    with pytest.raises(CorruptArchiveError):
        run(LzhHandler(), FileType.LZH, tmp_path, data[:-10])


def test_lzh_unknown_level_is_corrupt(tmp_path: Path) -> None:
    data = bytearray(lzh_level2(b"old.txt", OLD_TS, b"o"))
    data[20] = 7
    with pytest.raises(CorruptArchiveError):
        run(LzhHandler(), FileType.LZH, tmp_path, bytes(data))


# --------------------------------------------------------------------- ARJ

ARJ_DOS = 0
ARJ_UNIX = 2


def arj_header(basic: bytes, name: bytes) -> bytes:
    """Wrap a basic header with magic, size, CRC and an empty extended chain."""
    body = basic + name + b"\x00" + b"\x00"
    return b"\x60\xea" + struct.pack("<H", len(body)) + body + b"\x00" * 4 + b"\x00\x00"


def arj_main(host: int, created: int, modified: int) -> bytes:
    """Build an ARJ main header."""
    basic = bytes([30, 11, 1, host, 0x10, 0, 2, 0]) + struct.pack(
        "<IIIIHHH", created, modified, 0, 0, 0, 0, 0
    )
    return arj_header(basic, b"t.arj")


def arj_file(host: int, stamp: int, payload: bytes, flags: int = 0) -> bytes:
    """Build an ARJ local file header plus payload."""
    basic = bytes([30, 11, 1, host, flags, 0, 0, 0]) + struct.pack(
        "<IIIIHHBB", stamp, len(payload), len(payload), 0, 0, 0o644, 0, 0
    )
    return arj_header(basic, b"f.txt") + payload


ARJ_END = b"\x60\xea\x00\x00"


def test_arj_real_unix_host_fixture() -> None:
    # Oracle: `arj v` (7-Zip misreads UNIX-host ARJ times as DOS).
    assert run_fixture(ArjHandler(), FileType.ARJ, "hello.arj") == float(NEW_TS)


def test_arj_real_dos_host_encrypted_fixture() -> None:
    # Oracle: `7z l -slt` and `arj v`: LICENSE 2025-12-16 16:18:58 (local).
    expected = local(2025, 12, 16, 16, 18, 58)
    assert run_fixture(ArjHandler(), FileType.ARJ, "license_crypted.arj") == expected


def test_arj_dos_host_newest_file(tmp_path: Path) -> None:
    data = (
        arj_main(ARJ_DOS, dos_u32(OLD_DT), dos_u32(OLD_DT))
        + arj_file(ARJ_DOS, dos_u32(NEW_DT), b"new")
        + arj_file(ARJ_DOS, dos_u32(OLD_DT), b"old", flags=0x01)
        + ARJ_END
    )
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == NEW_LOCAL


def test_arj_unix_host_reads_unix_seconds(tmp_path: Path) -> None:
    data = (
        arj_main(ARJ_UNIX, OLD_TS, OLD_TS)
        + arj_file(ARJ_UNIX, OLD_TS, b"old")
        + arj_file(ARJ_UNIX, NEW_TS, b"new")
        + ARJ_END
    )
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == float(NEW_TS)


def test_arj_main_header_date_only(tmp_path: Path) -> None:
    data = arj_main(ARJ_DOS, dos_u32(OLD_DT), dos_u32(NEW_DT)) + ARJ_END
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == NEW_LOCAL


def test_arj_file_date_preferred_over_main(tmp_path: Path) -> None:
    data = (
        arj_main(ARJ_DOS, dos_u32(NEW_DT), dos_u32(NEW_DT))
        + arj_file(ARJ_DOS, dos_u32(OLD_DT), b"old")
        + ARJ_END
    )
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == OLD_LOCAL


def test_arj_extended_headers_are_skipped(tmp_path: Path) -> None:
    entry = bytearray(arj_file(ARJ_DOS, dos_u32(OLD_DT), b"old"))
    # Replace the empty extended-header chain with one 3-byte header.
    ext = struct.pack("<H", 3) + b"abc" + b"\x00" * 4 + b"\x00\x00"
    split = len(entry) - 3 - 2
    patched = bytes(entry[:split]) + ext + bytes(entry[split + 2 :])
    data = (
        arj_main(ARJ_DOS, 0, 0)
        + patched
        + arj_file(ARJ_DOS, dos_u32(NEW_DT), b"new")
        + ARJ_END
    )
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == NEW_LOCAL


def test_arj_basic_header_larger_than_file(tmp_path: Path) -> None:
    data = bytearray(arj_main(ARJ_DOS, dos_u32(OLD_DT), dos_u32(OLD_DT)) + ARJ_END)
    data[2:4] = struct.pack("<H", 2600)
    result, raised = timed(ArjHandler(), FileType.ARJ, tmp_path, bytes(data))
    assert raised


def test_arj_truncated_entry_is_corrupt(tmp_path: Path) -> None:
    data = (
        arj_main(ARJ_DOS, 0, 0)
        + arj_file(ARJ_DOS, dos_u32(OLD_DT), b"old")
        + arj_file(ARJ_DOS, dos_u32(NEW_DT), b"new" * 10)
    )
    with pytest.raises(CorruptArchiveError):
        run(ArjHandler(), FileType.ARJ, tmp_path, data[:-5])


def test_arj_missing_end_marker_at_boundary(tmp_path: Path) -> None:
    data = arj_main(ARJ_DOS, 0, 0) + arj_file(ARJ_DOS, dos_u32(NEW_DT), b"new")
    assert run(ArjHandler(), FileType.ARJ, tmp_path, data) == NEW_LOCAL


# --------------------------------------------------------------------- ACE


def ace_block(body: bytes, add: bytes = b"") -> bytes:
    """Wrap a block body (type onwards) with CRC and size, then ``add``."""
    return struct.pack("<HH", 0, len(body)) + body + add


def ace_main(created: int) -> bytes:
    """Build an ACE main header block."""
    body = (
        struct.pack("<BH", 0, 0)
        + b"**ACE**"
        + bytes([20, 20, 2, 0])
        + struct.pack("<I", created)
        + b"\x00" * 8
        + b"\x00"
    )
    return ace_block(body)


def ace_file32(stamp: int, payload: bytes, flags: int = 0x0001) -> bytes:
    """Build a 32-bit ACE file header block plus payload."""
    name = b"f.txt"
    body = (
        struct.pack("<BH", 1, flags)
        + struct.pack("<II", len(payload), len(payload))
        + struct.pack("<IIIBBHHH", stamp, 0x20, 0, 0, 0, 0, 0, len(name))
        + name
    )
    return ace_block(body, payload)


def ace_file64(stamp: int, payload: bytes) -> bytes:
    """Build a 64-bit ACE file header block plus payload."""
    name = b"g.txt"
    body = (
        struct.pack("<BH", 3, 0x0005)
        + struct.pack("<QQ", len(payload), len(payload))
        + struct.pack("<IIIBBHHH", stamp, 0x20, 0, 0, 0, 0, 0, len(name))
        + name
    )
    return ace_block(body, payload)


def test_ace_real_fixture() -> None:
    # Oracle: `uv run --with acefile`: LICENSE 2024-05-16 23:08:26 (local).
    expected = local(2024, 5, 16, 23, 8, 26)
    assert run_fixture(AceHandler(), FileType.ACE, "license1.ace") == expected


def test_ace_newest_file_over_main(tmp_path: Path) -> None:
    data = (
        ace_main(dos_u32(datetime(2020, 1, 1)))
        + ace_file32(dos_u32(NEW_DT), b"new")
        + ace_file32(dos_u32(OLD_DT), b"old", flags=0x4001)
    )
    assert run(AceHandler(), FileType.ACE, tmp_path, data) == NEW_LOCAL


def test_ace_file64_header(tmp_path: Path) -> None:
    data = (
        ace_main(dos_u32(OLD_DT))
        + ace_file32(dos_u32(OLD_DT), b"old")
        + ace_file64(dos_u32(NEW_DT), b"newer")
    )
    assert run(AceHandler(), FileType.ACE, tmp_path, data) == NEW_LOCAL


def test_ace_main_header_fallback(tmp_path: Path) -> None:
    data = ace_main(dos_u32(NEW_DT))
    assert run(AceHandler(), FileType.ACE, tmp_path, data) == NEW_LOCAL


def test_ace_zero_head_size(tmp_path: Path) -> None:
    data = ace_main(dos_u32(OLD_DT)) + struct.pack("<HH", 0, 0) + b"\x00" * 20
    result, raised = timed(AceHandler(), FileType.ACE, tmp_path, data)
    assert raised


def test_ace_truncated_payload_is_corrupt(tmp_path: Path) -> None:
    data = ace_main(dos_u32(OLD_DT)) + ace_file32(dos_u32(NEW_DT), b"x" * 40)
    with pytest.raises(CorruptArchiveError):
        run(AceHandler(), FileType.ACE, tmp_path, data[:-1])


# --------------------------------------------------------------------- ARC


def arc_entry(method: int, moment: datetime, payload: bytes) -> bytes:
    """Build an ARC entry; method 1 uses the 25-byte header."""
    date, clock = dos_pair(moment)
    head = b"\x1a" + bytes([method]) + b"f.txt".ljust(13, b"\x00")
    head += struct.pack("<IHHH", len(payload), date, clock, 0)
    if method != 1:
        head += struct.pack("<I", len(payload))
    return head + payload


ARC_END = b"\x1a\x00"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("fruits.arc", local(2021, 11, 25, 14, 57, 46)),
        ("fruits_old.arc", local(2021, 11, 25, 13, 39, 30)),
    ],
)
def test_arc_real_fixtures(name: str, expected: float) -> None:
    assert run_fixture(ArcHandler(), FileType.ARC, name) == expected


def test_arc_method1_and_method2_entries(tmp_path: Path) -> None:
    data = arc_entry(1, NEW_DT, b"new") + arc_entry(2, OLD_DT, b"old") + ARC_END
    assert run(ArcHandler(), FileType.ARC, tmp_path, data, "a.arc") == NEW_LOCAL
    data = arc_entry(1, OLD_DT, b"old") + arc_entry(8, NEW_DT, b"new") + ARC_END
    assert run(ArcHandler(), FileType.ARC, tmp_path, data, "a.arc") == NEW_LOCAL


def test_arc_missing_end_marker_at_boundary(tmp_path: Path) -> None:
    data = arc_entry(2, NEW_DT, b"new")
    assert run(ArcHandler(), FileType.ARC, tmp_path, data, "a.arc") == NEW_LOCAL


def test_arc_bad_marker_is_corrupt(tmp_path: Path) -> None:
    data = arc_entry(2, OLD_DT, b"old") + b"\x00\x02" + b"\x00" * 30
    with pytest.raises(CorruptArchiveError):
        run(ArcHandler(), FileType.ARC, tmp_path, data, "a.arc")


def test_arc_truncated_payload_is_corrupt(tmp_path: Path) -> None:
    data = arc_entry(2, OLD_DT, b"old") + arc_entry(2, NEW_DT, b"n" * 30)
    with pytest.raises(CorruptArchiveError):
        run(ArcHandler(), FileType.ARC, tmp_path, data[:-3], "a.arc")


# --------------------------------------------------------------------- ZOO

ZOO_TAG = 0xFDC4A7DC
ZOO_ENTRY = 51


def zoo_entry(next_offset: int, moment: datetime | None, deleted: int = 0) -> bytes:
    """Build a 51-byte ZOO directory entry."""
    date, clock = dos_pair(moment) if moment else (0, 0)
    return struct.pack(
        "<IBBIIHHHIIBBBBIH13s",
        ZOO_TAG,
        1,
        0,
        next_offset,
        0,
        date,
        clock,
        0,
        0,
        0,
        2,
        0,
        deleted,
        0,
        0,
        0,
        b"f.txt",
    )


def build_zoo(entries: list[tuple[datetime, int]]) -> bytes:
    """Build a ZOO archive whose entries are ``(moment, deleted)`` pairs."""
    start = 34
    header = b"ZOO 2.10 Archive.\x1a\x00\x00" + struct.pack(
        "<IIiBB", ZOO_TAG, start, -start, 2, 0
    )
    body = b""
    for index, (moment, deleted) in enumerate(entries):
        body += zoo_entry(start + (index + 1) * ZOO_ENTRY, moment, deleted)
    return header + body + zoo_entry(0, None)


def test_zoo_real_fixture() -> None:
    # Oracle: hex dump checked against unarc-rs zoo/dirent.rs field list.
    expected = local(2024, 5, 16, 23, 8, 26)
    assert run_fixture(ZooHandler(), FileType.ZOO, "default.zoo") == expected


def test_zoo_newest_live_entry(tmp_path: Path) -> None:
    data = build_zoo([(OLD_DT, 0), (NEW_DT, 0)])
    assert run(ZooHandler(), FileType.ZOO, tmp_path, data) == NEW_LOCAL


def test_zoo_deleted_newest_entry_is_ignored(tmp_path: Path) -> None:
    data = build_zoo([(OLD_DT, 0), (NEW_DT, 1)])
    assert run(ZooHandler(), FileType.ZOO, tmp_path, data) == OLD_LOCAL


def test_zoo_short_dummy_end_entry(tmp_path: Path) -> None:
    data = build_zoo([(NEW_DT, 0)])
    data = data[: -ZOO_ENTRY + 10]
    assert run(ZooHandler(), FileType.ZOO, tmp_path, data) == NEW_LOCAL


def test_zoo_inconsistent_start_is_corrupt(tmp_path: Path) -> None:
    data = bytearray(build_zoo([(NEW_DT, 0)]))
    data[28:32] = struct.pack("<i", -5)
    with pytest.raises(CorruptArchiveError):
        run(ZooHandler(), FileType.ZOO, tmp_path, bytes(data))


def test_zoo_entry_pointing_at_itself(tmp_path: Path) -> None:
    data = bytearray(build_zoo([(OLD_DT, 0), (NEW_DT, 0)]))
    second = 34 + ZOO_ENTRY
    data[second + 6 : second + 10] = struct.pack("<I", second)
    result, raised = timed(ZooHandler(), FileType.ZOO, tmp_path, bytes(data))
    assert raised


def test_zoo_entry_pointing_at_earlier_entry(tmp_path: Path) -> None:
    data = bytearray(build_zoo([(OLD_DT, 0), (NEW_DT, 0)]))
    second = 34 + ZOO_ENTRY
    data[second + 6 : second + 10] = struct.pack("<I", 34)
    result, raised = timed(ZooHandler(), FileType.ZOO, tmp_path, bytes(data))
    assert raised


# ---------------------------------------------------------------- StuffIt


def sit_entry(
    modified: int,
    *,
    created: int = 0,
    rsrc: bytes = b"",
    data: bytes = b"",
    method: int = 0,
) -> bytes:
    """Build a classic StuffIt 112-byte entry header plus fork data."""
    head = bytearray(112)
    head[0] = method
    head[1] = method
    head[2] = 5
    head[3:8] = b"f.txt"
    struct.pack_into(">II", head, 76, created, modified)
    struct.pack_into(">IIII", head, 84, len(rsrc), len(data), len(rsrc), len(data))
    return bytes(head) + rsrc + data


def build_sit(entries: list[bytes]) -> bytes:
    """Build a classic StuffIt archive."""
    body = b"".join(entries)
    total = 22 + len(body)
    header = b"SIT!" + struct.pack(">HI", len(entries), total) + b"rLau"
    header += bytes([2, 0]) + struct.pack(">IH", 22, 0)
    return header + body


def sit5_entry(
    *,
    modified: int,
    created: int = 0,
    next_offset: int = 0,
    child: int = 0,
    flags: int = 0,
) -> bytes:
    """Build a 48-byte StuffIt 5 entry header (no name, no data)."""
    head = bytearray(48)
    struct.pack_into(">IBBHBB", head, 0, 0xA5A5A5A5, 3, 0, 48, 0, flags)
    struct.pack_into(">IIIII", head, 10, created, modified, 0, next_offset, 0)
    struct.pack_into(">I", head, 34, child)
    return bytes(head)


def build_sit5(entries: list[bytes], first: int = 100) -> bytes:
    """Build a StuffIt 5 archive with entries laid out from offset 100."""
    header = bytearray(b"StuffIt (c)1997-2001 Aladdin Systems".ljust(80, b" "))
    header += b"\x1a\x00" + bytes([5, 0])
    body = b"".join(entries)
    header += struct.pack(">IIHIH", 100 + len(body), first, 1, first, 0)
    assert len(header) == 100
    return bytes(header) + body


def mac(moment: float) -> int:
    """Return HFS seconds for a POSIX time."""
    return int(moment) + HFS_DELTA


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("stuffit45_mac9.sit", 1675464355.0),
        ("stuffit45_mac9_password.sit", 1675464355.0),
        ("stuffit651_mac9.sit", 1675464355.0),
        ("stuffit7_win.sit", 1631920737.0),
    ],
)
def test_sit_real_fixtures(name: str, expected: float) -> None:
    # Oracle: hex dump checked against XADMaster's parser field lists.
    assert run_fixture(StuffItHandler(), FileType.SIT, name) == expected


def test_sit_classic_newest_entry(tmp_path: Path) -> None:
    data = build_sit(
        [
            sit_entry(mac(OLD_TS), rsrc=b"r" * 7, data=b"d" * 3),
            sit_entry(mac(NEW_TS), data=b"x"),
        ]
    )
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit_classic_folder_markers_have_no_payload(tmp_path: Path) -> None:
    start = bytearray(sit_entry(mac(OLD_TS), method=0x20))
    struct.pack_into(">II", start, 92, 999, 999)  # sizes ignored for folders
    end = bytearray(sit_entry(0, method=0x21))
    data = build_sit([bytes(start), sit_entry(mac(NEW_TS), data=b"x"), bytes(end)])
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit_classic_creation_date_fallback(tmp_path: Path) -> None:
    data = build_sit([sit_entry(0, created=mac(NEW_TS))])
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit_classic_truncated_is_corrupt(tmp_path: Path) -> None:
    data = build_sit([sit_entry(mac(OLD_TS), data=b"x" * 40)])
    with pytest.raises(CorruptArchiveError):
        run(StuffItHandler(), FileType.SIT, tmp_path, data[:-10])


def test_sit5_siblings_and_children(tmp_path: Path) -> None:
    # 100: folder (child 148, next 196); 148: child file; 196: root file.
    data = build_sit5(
        [
            sit5_entry(modified=mac(OLD_TS), next_offset=196, child=148, flags=0x40),
            sit5_entry(modified=mac(NEW_TS)),
            sit5_entry(modified=mac(OLD_TS)),
        ]
    )
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit5_folder_end_marker_child_ignored(tmp_path: Path) -> None:
    data = build_sit5(
        [
            sit5_entry(modified=mac(NEW_TS), next_offset=148),
            sit5_entry(modified=0, child=0xFFFFFFFF, flags=0x40),
        ]
    )
    assert run(StuffItHandler(), FileType.SIT, tmp_path, data) == float(NEW_TS)


def test_sit5_sibling_cycle(tmp_path: Path) -> None:
    data = build_sit5(
        [
            sit5_entry(modified=mac(OLD_TS), next_offset=148),
            sit5_entry(modified=mac(NEW_TS), next_offset=100),
        ]
    )
    result, raised = timed(StuffItHandler(), FileType.SIT, tmp_path, data)
    assert raised


def test_sit5_bad_signature_is_corrupt(tmp_path: Path) -> None:
    data = bytearray(build_sit5([sit5_entry(modified=mac(NEW_TS))]))
    data[100] = 0
    with pytest.raises(CorruptArchiveError):
        run(StuffItHandler(), FileType.SIT, tmp_path, bytes(data))


# --------------------------------------------------------------------- ALZ


def alz_entry(
    moment: datetime, payload: bytes, width: int, *, encrypted: bool = False
) -> bytes:
    """Build an ALZ local file header with the given size-field width."""
    name = b"f.txt"
    descriptor = {0: 0x00, 1: 0x10, 2: 0x20, 4: 0x40, 8: 0x80}[width]
    descriptor |= 0x01 if encrypted else 0
    head = b"BLZ\x01" + struct.pack(
        "<HBIBB", len(name), 0x20, dos_u32(moment), descriptor, 0
    )
    if width:
        head += bytes([2, 0]) + struct.pack("<I", 0)
        head += len(payload).to_bytes(width, "little") * 2
    else:
        assert payload == b""
    head += name
    if encrypted:
        head += b"\xee" * 12
    return head + payload


ALZ_HEAD = b"ALZ\x01\x0a\x00\x00\x00"
ALZ_TAIL = b"CLZ\x01" + b"\x00" * 12 + b"CLZ\x02"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("alz_dir_tree.alz", local(2026, 7, 27, 1, 50, 6)),
        ("alz_enc_store.alz", local(2026, 7, 27, 3, 37, 48)),
    ],
)
def test_alz_real_fixtures(name: str, expected: float) -> None:
    # Oracle: hex dump checked against alkegi/unalz src/archive.rs.
    assert run_fixture(AlzHandler(), FileType.ALZ, name) == expected


@pytest.mark.parametrize("width", [1, 2, 4, 8])
def test_alz_size_field_widths(tmp_path: Path, width: int) -> None:
    data = (
        ALZ_HEAD
        + alz_entry(OLD_DT, b"old", width)
        + alz_entry(NEW_DT, b"newer", width)
        + alz_entry(OLD_DT, b"", 0)
        + ALZ_TAIL
    )
    assert run(AlzHandler(), FileType.ALZ, tmp_path, data) == NEW_LOCAL


def test_alz_encrypted_entry_header_skipped(tmp_path: Path) -> None:
    data = (
        ALZ_HEAD
        + alz_entry(OLD_DT, b"old", 2, encrypted=True)
        + alz_entry(NEW_DT, b"new", 2, encrypted=True)
        + ALZ_TAIL
    )
    assert run(AlzHandler(), FileType.ALZ, tmp_path, data) == NEW_LOCAL


def test_alz_bad_width_is_corrupt(tmp_path: Path) -> None:
    data = bytearray(ALZ_HEAD + alz_entry(OLD_DT, b"old", 1) + ALZ_TAIL)
    data[8 + 11] = 0x30
    with pytest.raises(CorruptArchiveError):
        run(AlzHandler(), FileType.ALZ, tmp_path, bytes(data))


def test_alz_unknown_signature_is_corrupt(tmp_path: Path) -> None:
    data = ALZ_HEAD + alz_entry(OLD_DT, b"old", 1) + b"XYZ\x01" + b"\x00" * 20
    with pytest.raises(CorruptArchiveError):
        run(AlzHandler(), FileType.ALZ, tmp_path, data)


def test_alz_eof_at_boundary(tmp_path: Path) -> None:
    data = ALZ_HEAD + alz_entry(NEW_DT, b"new", 4)
    assert run(AlzHandler(), FileType.ALZ, tmp_path, data) == NEW_LOCAL


# ------------------------------------------------------------ registration

HANDLERS: list[tuple[type[ArchiveHandler], FileType]] = [
    (LzhHandler, FileType.LZH),
    (ArjHandler, FileType.ARJ),
    (AceHandler, FileType.ACE),
    (ArcHandler, FileType.ARC),
    (ZooHandler, FileType.ZOO),
    (StuffItHandler, FileType.SIT),
    (AlzHandler, FileType.ALZ),
]


@pytest.mark.parametrize(("handler_cls", "file_type"), HANDLERS)
def test_registry(handler_cls: type[ArchiveHandler], file_type: FileType) -> None:
    assert isinstance(REGISTRY.get(file_type), handler_cls)


@pytest.mark.parametrize(("handler_cls", "file_type"), HANDLERS)
def test_unreadable_file_raises_oserror(
    tmp_path: Path, handler_cls: type[ArchiveHandler], file_type: FileType
) -> None:
    from touch_archive.models import ArchiveSource

    source = ArchiveSource(tmp_path / "missing", ".bin", file_type, 100)
    with pytest.raises(OSError):
        handler_cls().newest_timestamp(source)


FIXTURES: list[tuple[type[ArchiveHandler], FileType, str]] = [
    (LzhHandler, FileType.LZH, "lha_header0.lzh"),
    (LzhHandler, FileType.LZH, "lha_header1.lzh"),
    (LzhHandler, FileType.LZH, "lha_header2.lzh"),
    (LzhHandler, FileType.LZH, "lha_header3.lzh"),
    (LzhHandler, FileType.LZH, "fruits_lvl0.lzh"),
    (LzhHandler, FileType.LZH, "fruits_lvl1.lzh"),
    (LzhHandler, FileType.LZH, "fruits_lvl2.lzh"),
    (ArjHandler, FileType.ARJ, "hello.arj"),
    (ArjHandler, FileType.ARJ, "license_crypted.arj"),
    (AceHandler, FileType.ACE, "license1.ace"),
    (ArcHandler, FileType.ARC, "fruits.arc"),
    (ArcHandler, FileType.ARC, "fruits_old.arc"),
    (ZooHandler, FileType.ZOO, "default.zoo"),
    (StuffItHandler, FileType.SIT, "stuffit45_mac9.sit"),
    (StuffItHandler, FileType.SIT, "stuffit45_mac9_password.sit"),
    (StuffItHandler, FileType.SIT, "stuffit651_mac9.sit"),
    (StuffItHandler, FileType.SIT, "stuffit7_win.sit"),
    (AlzHandler, FileType.ALZ, "alz_dir_tree.alz"),
    (AlzHandler, FileType.ALZ, "alz_enc_store.alz"),
]


@pytest.mark.parametrize(("handler_cls", "file_type", "name"), FIXTURES)
def test_fixtures_are_robust(
    tmp_path: Path, handler_cls: type[ArchiveHandler], file_type: FileType, name: str
) -> None:
    data = data_path(name).read_bytes()
    assert_robust(handler_cls(), file_type, data, tmp_path, name=name)


def test_synthetic_archives_are_robust(tmp_path: Path) -> None:
    cases: list[tuple[ArchiveHandler, FileType, bytes]] = [
        (LzhHandler(), FileType.LZH, lzh_level1(b"a", OLD_DT, b"x", ext54=NEW_TS)),
        (LzhHandler(), FileType.LZH, lzh_level3(b"a", NEW_TS, b"x") + b"\x00"),
        (
            ArjHandler(),
            FileType.ARJ,
            arj_main(0, 0, 0) + arj_file(0, dos_u32(NEW_DT), b"n") + ARJ_END,
        ),
        (AceHandler(), FileType.ACE, ace_main(0) + ace_file64(dos_u32(NEW_DT), b"n")),
        (ZooHandler(), FileType.ZOO, build_zoo([(OLD_DT, 0), (NEW_DT, 1)])),
        (
            StuffItHandler(),
            FileType.SIT,
            build_sit5(
                [
                    sit5_entry(
                        modified=mac(OLD_TS), next_offset=196, child=148, flags=0x40
                    ),
                    sit5_entry(modified=mac(NEW_TS)),
                    sit5_entry(modified=mac(OLD_TS)),
                ]
            ),
        ),
        (AlzHandler(), FileType.ALZ, ALZ_HEAD + alz_entry(NEW_DT, b"n", 8) + ALZ_TAIL),
    ]
    for handler, file_type, data in cases:
        assert_robust(handler, file_type, data, tmp_path)
