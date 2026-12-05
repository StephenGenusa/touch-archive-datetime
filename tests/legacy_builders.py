"""Synthetic archive builders for the legacy-format handler tests."""

from __future__ import annotations

import struct
from datetime import datetime

OLD_DT = datetime(2001, 2, 3, 4, 5, 6)
NEW_DT = datetime(2015, 6, 7, 8, 9, 10)
HFS_DELTA = 2082844800


def dos_pair(moment: datetime) -> tuple[int, int]:
    """Pack a naive datetime as an MS-DOS ``(date, time)`` pair."""
    date = ((moment.year - 1980) << 9) | (moment.month << 5) | moment.day
    clock = (moment.hour << 11) | (moment.minute << 5) | (moment.second // 2)
    return date, clock


def dos_u32(moment: datetime) -> int:
    """Pack a naive datetime as a 32-bit DOS value, date in the high word."""
    date, clock = dos_pair(moment)
    return (date << 16) | clock


def lzh_level0(
    name: bytes,
    moment: datetime,
    payload: bytes,
    unix: int | None = None,
    *,
    method: bytes = b"-lh0-",
    crc: bool = True,
) -> bytes:
    """Build a level-0 LZH header and payload (optionally without CRC16)."""
    ext = b"" if unix is None else b"U\x00" + struct.pack("<IHHH", unix, 0o644, 1, 1)
    body = (
        method
        + struct.pack("<IIIBB", len(payload), len(payload), dos_u32(moment), 0x20, 0)
        + bytes([len(name)])
        + name
        + (b"\x00\x00" if crc else b"")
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


def arc_entry(method: int, moment: datetime, payload: bytes) -> bytes:
    """Build an ARC entry; method 1 uses the 25-byte header."""
    date, clock = dos_pair(moment)
    head = b"\x1a" + bytes([method]) + b"f.txt".ljust(13, b"\x00")
    head += struct.pack("<IHHH", len(payload), date, clock, 0)
    if method != 1:
        head += struct.pack("<I", len(payload))
    return head + payload


ARC_END = b"\x1a\x00"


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
