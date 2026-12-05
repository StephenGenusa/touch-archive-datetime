"""Tests for the CAB, ar/deb, RPM, cpio and xar handlers."""

from __future__ import annotations

import bz2
import errno
import gzip
import io
import lzma
import struct
import tarfile
import tracemalloc
import zlib
from datetime import datetime
from pathlib import Path
from typing import BinaryIO

import pytest
from conftest import (
    NEW_TS,
    OLD_TS,
    assert_robust,
    data_path,
    make_source,
    write_file,
)

import touch_archive.models as models
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY
from touch_archive.handlers.packages import (
    ArHandler,
    CabHandler,
    CpioHandler,
    RpmHandler,
    XarHandler,
)
from touch_archive.models import FileType
from touch_archive.streams import ZSTD_AVAILABLE

CAB_TS = datetime(2010, 12, 17, 20, 42, 12).timestamp()
RPM_BUILD_TS = 1258927645
CPIO_BIN_TS = 1240664175
XAR_TS = 1778696998
PEAK_LIMIT = 80 * 1024 * 1024


def peak_of(handler: object, path: Path, file_type: FileType) -> int:
    """Run a handler expecting corruption and return the tracemalloc peak."""
    tracemalloc.start()
    try:
        with pytest.raises(CorruptArchiveError):
            handler.newest_timestamp(make_source(path, file_type))  # type: ignore[attr-defined]
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return peak


# --- builders ---------------------------------------------------------------


def dos_date(year: int, month: int, day: int) -> int:
    """Pack a DOS date."""
    return ((year - 1980) << 9) | (month << 5) | day


def dos_time(hour: int, minute: int, second: int) -> int:
    """Pack a DOS time."""
    return (hour << 11) | (minute << 5) | (second // 2)


def build_cab(
    files: list[tuple[str, int, int]], *, flags: int = 0, reserve: bytes = b""
) -> bytes:
    """Build a CAB with ``(name, dos_date, dos_time)`` entries and no folders."""
    body = b"".join(
        struct.pack("<IIHHHH", 1, 0, 0, d, t, 0) + name.encode() + b"\0"
        for name, d, t in files
    )
    coff = 36 + len(reserve)
    header = struct.pack(
        "<4sIIIIIBBHHHHH",
        b"MSCF",
        0,
        coff + len(body),
        0,
        coff,
        0,
        3,
        1,
        0,
        len(files),
        flags,
        1,
        0,
    )
    return header + reserve + body


def build_ar(
    members: list[tuple[str, int | None, bytes]], *, bsd: bool = False
) -> bytes:
    """Build an ar archive from ``(name, mtime, data)`` members."""
    out = b"!<arch>\n"
    for name, mtime, data in members:
        raw = name.encode()
        if bsd:
            padded = raw + b"\0" * (-len(raw) % 4)
            ident = f"#1/{len(padded)}".encode()
            payload = padded + data
        else:
            ident = raw + b"/"
            payload = data
        mtime_text = b"" if mtime is None else str(mtime).encode()
        out += (
            ident.ljust(16)
            + mtime_text.ljust(12)
            + b"0     0     100644  "
            + str(len(payload)).encode().ljust(10)
            + b"`\n"
        )
        out += payload + (b"\n" if len(payload) % 2 else b"")
    return out


def build_tar(members: list[tuple[str, int]]) -> bytes:
    """Build a TAR from ``(name, mtime)`` members."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, mtime in members:
            info = tarfile.TarInfo(name)
            info.size = 4
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(b"data"))
    return buffer.getvalue()


def canonical_tar() -> bytes:
    """Return a TAR with the canonical OLD/NEW members."""
    return build_tar([("./old.txt", OLD_TS), ("./new.txt", NEW_TS)])


def rpm_header(entries: list[tuple[int, int, int, bytes]]) -> bytes:
    """Build an RPM header structure from ``(tag, type, count, data)``."""
    index = b""
    store = b""
    for tag, rpm_type, count, data in entries:
        index += struct.pack(">IIII", tag, rpm_type, len(store), count)
        store += data
    return (
        b"\x8e\xad\xe8\x01\0\0\0\0"
        + struct.pack(">II", len(entries), len(store))
        + (index + store)
    )


def build_rpm(
    *, filemtimes: list[int] | None = None, buildtime: int | None = None
) -> bytes:
    """Build an RPM with an empty signature header and the given main tags."""
    sig = rpm_header([])
    entries: list[tuple[int, int, int, bytes]] = []
    if filemtimes is not None:
        entries.append(
            (1034, 4, len(filemtimes), struct.pack(f">{len(filemtimes)}I", *filemtimes))
        )
    if buildtime is not None:
        entries.append((1006, 4, 1, struct.pack(">I", buildtime)))
    return b"\xed\xab\xee\xdb\x03\x00" + b"\0" * 90 + sig + rpm_header(entries)


def cpio_newc(
    entries: list[tuple[str, int, bytes]],
    *,
    magic: bytes = b"070701",
    trailer: bool = True,
) -> bytes:
    """Build a newc or crc cpio from ``(name, mtime, data)``."""
    out = b""
    items = list(entries)
    if trailer:
        items.append(("TRAILER!!!", 0, b""))
    for name, mtime, data in items:
        raw = name.encode() + b"\0"
        fields = (1, 0o100644, 0, 0, 1, mtime, len(data), 0, 0, 0, 0, len(raw), 0)
        out += magic + b"".join(b"%08X" % v for v in fields) + raw
        out += b"\0" * (-(110 + len(raw)) % 4) + data + b"\0" * (-len(data) % 4)
    return out


def cpio_odc(entries: list[tuple[str, int, bytes]]) -> bytes:
    """Build a POSIX odc cpio."""
    out = b""
    for name, mtime, data in [*entries, ("TRAILER!!!", 0, b"")]:
        raw = name.encode() + b"\0"
        out += b"070707" + b"%06o" * 6 % (0, 1, 0o100644, 0, 0, 1)
        out += b"%06o" % 0 + b"%011o" % mtime + b"%06o" % len(raw)
        out += b"%011o" % len(data) + raw + data
    return out


def cpio_bin(entries: list[tuple[str, int, bytes]], *, big: bool) -> bytes:
    """Build an old binary cpio in either byte order."""
    order = ">" if big else "<"
    out = b""
    for name, mtime, data in [*entries, ("TRAILER!!!", 0, b"")]:
        raw = name.encode() + b"\0"
        out += struct.pack(
            f"{order}13H",
            0o070707,
            0,
            1,
            0o100644,
            0,
            0,
            1,
            0,
            mtime >> 16,
            mtime & 0xFFFF,
            len(raw),
            len(data) >> 16,
            len(data) & 0xFFFF,
        )
        out += raw + b"\0" * (len(raw) % 2) + data + b"\0" * (len(data) % 2)
    return out


def build_xar(toc: bytes, *, compressed: bytes | None = None) -> bytes:
    """Build a xar with a zlib TOC and no heap."""
    comp = zlib.compress(toc) if compressed is None else compressed
    return struct.pack(">4sHHQQI", b"xar!", 28, 1, len(comp), len(toc), 0) + comp


def xar_toc(*files: str, creation: str | None = None) -> bytes:
    """Build TOC XML text with the given ``<file>`` bodies."""
    head = f"<creation-time>{creation}</creation-time>" if creation else ""
    body = "".join(f"<file id='{i}'>{f}</file>" for i, f in enumerate(files))
    return f"<?xml version='1.0'?><xar><toc>{head}{body}</toc></xar>".encode()


@pytest.fixture
def cab() -> CabHandler:
    """Return the CAB handler."""
    return CabHandler()


@pytest.fixture
def ar() -> ArHandler:
    """Return the ar handler."""
    return ArHandler()


@pytest.fixture
def rpm() -> RpmHandler:
    """Return the RPM handler."""
    return RpmHandler()


@pytest.fixture
def cpio() -> CpioHandler:
    """Return the cpio handler."""
    return CpioHandler()


@pytest.fixture
def xar() -> XarHandler:
    """Return the xar handler."""
    return XarHandler()


def test_handlers_registered() -> None:
    assert isinstance(REGISTRY.get(FileType.CAB), CabHandler)
    assert isinstance(REGISTRY.get(FileType.AR), ArHandler)
    assert isinstance(REGISTRY.get(FileType.RPM), RpmHandler)
    assert isinstance(REGISTRY.get(FileType.CPIO), CpioHandler)
    assert isinstance(REGISTRY.get(FileType.XAR), XarHandler)


# --- CAB --------------------------------------------------------------------


def test_cab_real_sample(cab: CabHandler, tmp_path: Path) -> None:
    # Oracle: cabextract -l lists 17.12.2010 20:42:12 (local time).
    path = data_path("pkg_cab_1.cab")
    assert cab.newest_timestamp(make_source(path, FileType.CAB)) == CAB_TS
    assert_robust(cab, FileType.CAB, path.read_bytes(), tmp_path, name="r.cab")


def test_cab_newest_of_many(cab: CabHandler, tmp_path: Path) -> None:
    data = build_cab(
        [
            ("a", dos_date(2001, 2, 3), dos_time(4, 5, 6)),
            ("b", dos_date(2015, 6, 7), dos_time(8, 9, 10)),
        ]
    )
    path = write_file(tmp_path, "x.cab", data)
    expected = datetime(2015, 6, 7, 8, 9, 10).timestamp()
    assert cab.newest_timestamp(make_source(path, FileType.CAB)) == expected
    assert_robust(cab, FileType.CAB, data, tmp_path, name="s.cab")


def test_cab_reserve_flag_uses_absolute_offset(cab: CabHandler, tmp_path: Path) -> None:
    data = build_cab(
        [("a", dos_date(2015, 6, 7), dos_time(8, 9, 10))],
        flags=0x0004,
        reserve=b"\x04\x00\x00\x00" + b"\xff" * 4,
    )
    path = write_file(tmp_path, "r.cab", data)
    expected = datetime(2015, 6, 7, 8, 9, 10).timestamp()
    assert cab.newest_timestamp(make_source(path, FileType.CAB)) == expected


def test_cab_zero_files_and_zero_date(cab: CabHandler, tmp_path: Path) -> None:
    empty = write_file(tmp_path, "e.cab", build_cab([]))
    assert cab.newest_timestamp(make_source(empty, FileType.CAB)) is None
    zero = write_file(tmp_path, "z.cab", build_cab([("a", 0, 0)]))
    assert cab.newest_timestamp(make_source(zero, FileType.CAB)) is None


def test_cab_count_exceeds_file(cab: CabHandler, tmp_path: Path) -> None:
    head = struct.pack(
        "<4sIIIIIBBHHHHH", b"MSCF", 0, 100, 0, 36, 0, 3, 1, 0, 65535, 0, 1, 0
    )
    path = write_file(tmp_path, "big.cab", head + b"\0" * 64)
    assert path.stat().st_size == 100
    peak = peak_of(cab, path, FileType.CAB)
    assert peak < PEAK_LIMIT


def test_cab_unterminated_name_is_corrupt(cab: CabHandler, tmp_path: Path) -> None:
    data = build_cab([("a", dos_date(2015, 6, 7), 0)])[:-1] + b"x" * 600
    path = write_file(tmp_path, "n.cab", data)
    with pytest.raises(CorruptArchiveError):
        cab.newest_timestamp(make_source(path, FileType.CAB))


def test_cab_entry_offset_outside_file(cab: CabHandler, tmp_path: Path) -> None:
    data = bytearray(build_cab([("a", dos_date(2015, 6, 7), 0)]))
    struct.pack_into("<I", data, 16, 10_000)
    path = write_file(tmp_path, "o.cab", bytes(data))
    with pytest.raises(CorruptArchiveError):
        cab.newest_timestamp(make_source(path, FileType.CAB))


def test_cab_missing_file_is_oserror(cab: CabHandler, tmp_path: Path) -> None:
    source = make_source(data_path("pkg_cab_1.cab"), FileType.CAB)
    gone = type(source)(tmp_path / "gone.cab", ".cab", FileType.CAB, 10)
    with pytest.raises(FileNotFoundError):
        cab.newest_timestamp(gone)


# --- ar / deb ---------------------------------------------------------------


def test_ar_real_sample(ar: ArHandler, tmp_path: Path) -> None:
    # Oracle: `ar tv` lists old.txt 2001-02-03 04:05 and new.txt 2015-06-07 08:09.
    path = data_path("pkg_hello.a")
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS
    assert_robust(ar, FileType.AR, path.read_bytes(), tmp_path, name="r.a")


def test_deb_real_sample_uses_inner_data_tar(ar: ArHandler, tmp_path: Path) -> None:
    # Oracle: `dpkg-deb -c` lists new.txt 2015-06-07 08:09; the outer ar members
    # carry the build time, which is newer.
    path = data_path("pkg_hello.deb")
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS
    assert_robust(ar, FileType.AR, path.read_bytes(), tmp_path, name="r.deb")


def test_ar_odd_sized_members(ar: ArHandler, tmp_path: Path) -> None:
    data = build_ar([("a", OLD_TS, b"123"), ("b", NEW_TS, b"12345"), ("c", 5, b"")])
    path = write_file(tmp_path, "odd.a", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS
    assert_robust(ar, FileType.AR, data, tmp_path, name="odd2.a")


def test_ar_bsd_names(ar: ArHandler, tmp_path: Path) -> None:
    data = build_ar(
        [("old.txt", OLD_TS, b"abc"), ("a-longer-name.txt", NEW_TS, b"xyz!")],
        bsd=True,
    )
    path = write_file(tmp_path, "bsd.a", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS
    assert_robust(ar, FileType.AR, data, tmp_path, name="bsd2.a")


def test_ar_bsd_name_longer_than_member_is_corrupt(
    ar: ArHandler, tmp_path: Path
) -> None:
    data = bytearray(build_ar([("a", NEW_TS, b"")], bsd=True))
    data[8:24] = b"#1/9999".ljust(16)
    path = write_file(tmp_path, "bad.a", bytes(data))
    with pytest.raises(CorruptArchiveError):
        ar.newest_timestamp(make_source(path, FileType.AR))


def test_ar_gnu_special_members_are_walked(ar: ArHandler, tmp_path: Path) -> None:
    table = b"a-very-long-member-name.txt/\n"
    data = build_ar([("", 0, b"\0\0\0\0"), ("/", OLD_TS, table)])
    data = data.replace(b"//".ljust(16), b"//".ljust(16))
    data += build_ar([("x", NEW_TS, b"zz")])[8:]
    path = write_file(tmp_path, "gnu.a", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS


def test_ar_blank_and_zero_mtime_not_candidates(ar: ArHandler, tmp_path: Path) -> None:
    path = write_file(tmp_path, "z.a", build_ar([("a", 0, b"x"), ("b", None, b"y")]))
    assert ar.newest_timestamp(make_source(path, FileType.AR)) is None


def test_ar_header_terminator_checked(ar: ArHandler, tmp_path: Path) -> None:
    data = bytearray(build_ar([("a", NEW_TS, b"x")]))
    data[8 + 58] = ord("X")
    path = write_file(tmp_path, "t.a", bytes(data))
    with pytest.raises(CorruptArchiveError):
        ar.newest_timestamp(make_source(path, FileType.AR))


def test_ar_member_past_eof_is_corrupt_even_after_good_members(
    ar: ArHandler, tmp_path: Path
) -> None:
    data = build_ar([("a", NEW_TS, b"x")]) + build_ar([("b", NEW_TS, b"x" * 50)])[8:-20]
    path = write_file(tmp_path, "t.a", data)
    with pytest.raises(CorruptArchiveError):
        ar.newest_timestamp(make_source(path, FileType.AR))


def test_ar_partial_trailing_header_is_corrupt(ar: ArHandler, tmp_path: Path) -> None:
    path = write_file(tmp_path, "p.a", build_ar([("a", NEW_TS, b"x")]) + b"junk")
    with pytest.raises(CorruptArchiveError):
        ar.newest_timestamp(make_source(path, FileType.AR))


def test_ar_non_numeric_size_is_corrupt(ar: ArHandler, tmp_path: Path) -> None:
    data = bytearray(build_ar([("a", NEW_TS, b"x")]))
    data[8 + 48 : 8 + 58] = b"abc       "
    path = write_file(tmp_path, "s.a", bytes(data))
    with pytest.raises(CorruptArchiveError):
        ar.newest_timestamp(make_source(path, FileType.AR))


def test_ar_empty_archive(ar: ArHandler, tmp_path: Path) -> None:
    path = write_file(tmp_path, "e.a", b"!<arch>\n")
    assert ar.newest_timestamp(make_source(path, FileType.AR)) is None


def compressors() -> list[object]:
    """Return ``(suffix, compress)`` parameter sets for deb members."""
    params: list[object] = [
        ("", lambda b: b),
        (".gz", gzip.compress),
        (".bz2", bz2.compress),
        (".xz", lzma.compress),
        (".lzma", lambda b: lzma.compress(b, format=lzma.FORMAT_ALONE)),
    ]
    return params


@pytest.mark.parametrize(("suffix", "compress"), compressors())
def test_deb_inner_formats(
    ar: ArHandler, tmp_path: Path, suffix: str, compress: object
) -> None:
    assert callable(compress)
    outer_now = NEW_TS + 10**8
    data = build_ar(
        [
            ("debian-binary", outer_now, b"2.0\n"),
            ("data.tar" + suffix, outer_now, compress(canonical_tar())),
        ]
    )
    path = write_file(tmp_path, "x.deb", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS


@pytest.mark.skipif(not ZSTD_AVAILABLE, reason="zstd unavailable")
def test_deb_inner_zstd(ar: ArHandler, tmp_path: Path) -> None:
    import importlib

    module = None
    for name in ("compression.zstd", "backports.zstd"):
        try:
            module = importlib.import_module(name)
            break
        except ImportError:
            continue
    assert module is not None
    data = build_ar(
        [("data.tar.zst", NEW_TS + 10**8, module.compress(canonical_tar()))]
    )
    path = write_file(tmp_path, "z.deb", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS


def test_deb_newest_across_control_and_data(ar: ArHandler, tmp_path: Path) -> None:
    control = build_tar([("./control", NEW_TS)])
    data_tar = build_tar([("./a", OLD_TS)])
    data = build_ar(
        [
            ("control.tar.gz", NEW_TS + 10**8, gzip.compress(control)),
            ("data.tar.gz", NEW_TS + 10**8, gzip.compress(data_tar)),
        ]
    )
    path = write_file(tmp_path, "c.deb", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS


def test_deb_unrecognised_inner_member_falls_back_to_outer(
    ar: ArHandler, tmp_path: Path
) -> None:
    data = build_ar(
        [
            ("debian-binary", OLD_TS, b"2.0\n"),
            ("data.tar.foo", NEW_TS, b"this is not a tar or compressed stream" * 20),
        ]
    )
    path = write_file(tmp_path, "u.deb", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS
    assert_robust(ar, FileType.AR, data, tmp_path, name="u2.deb")


def test_deb_inner_with_no_timestamps_falls_back_to_outer(
    ar: ArHandler, tmp_path: Path
) -> None:
    inner = gzip.compress(build_tar([("./a", 0)]))
    path = write_file(tmp_path, "n.deb", build_ar([("data.tar.gz", OLD_TS, inner)]))
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == OLD_TS


def test_deb_corrupt_inner_stream_is_corrupt(ar: ArHandler, tmp_path: Path) -> None:
    many = build_tar([(f"./f{i}", NEW_TS) for i in range(2000)])
    inner = bytearray(gzip.compress(many))
    del inner[-300:]
    data = build_ar([("data.tar.gz", NEW_TS, bytes(inner))])
    path = write_file(tmp_path, "c.deb", data)
    with pytest.raises(CorruptArchiveError):
        ar.newest_timestamp(make_source(path, FileType.AR))
    assert_robust(ar, FileType.AR, data, tmp_path, name="c2.deb")


def test_deb_inner_member_cannot_read_neighbours(ar: ArHandler, tmp_path: Path) -> None:
    # Gzip stream followed by a second member's bytes inside the same outer file:
    # the window ends at the declared member size.
    tar_bytes = canonical_tar()
    data = build_ar(
        [
            ("data.tar.gz", OLD_TS, gzip.compress(tar_bytes)),
            ("trailer", NEW_TS + 10**8, gzip.compress(build_tar([("z", NEW_TS + 5)]))),
        ]
    )
    path = write_file(tmp_path, "w.deb", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS


def test_closing_inner_window_leaves_outer_file_open(tmp_path: Path) -> None:
    from touch_archive.handlers.packages import _Window
    from touch_archive.streams import open_decompressed

    data = gzip.compress(canonical_tar())
    path = write_file(tmp_path, "w.gz", data)
    with path.open("rb") as handle:
        window = io.BufferedReader(_Window(handle, 0, len(data)))
        open_decompressed(window, FileType.GZIP, len(data)).close()
        assert window.closed
        assert not handle.closed


def test_deb_missing_zstd_skips_member(
    ar: ArHandler, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import touch_archive.handlers.packages as packages

    def no_zstd(
        raw: BinaryIO, file_type: FileType, size: int | None = None
    ) -> BinaryIO:
        raise LookupError("zstd")

    monkeypatch.setattr(packages, "open_decompressed", no_zstd)
    inner = b"\x28\xb5\x2f\xfd" + b"\0" * 40
    path = write_file(tmp_path, "z.deb", build_ar([("data.tar.zst", OLD_TS, inner)]))
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == OLD_TS


# --- RPM --------------------------------------------------------------------


def test_rpm_real_sample(rpm: RpmHandler, tmp_path: Path) -> None:
    # Oracle: rpmfile reports buildtime 1258927645 and filemtimes (86401,)*3,
    # which is below MIN_VALID_TIMESTAMP, so the build time wins; 7z agrees.
    path = data_path("pkg_gzip_cpio.rpm")
    assert rpm.newest_timestamp(make_source(path, FileType.RPM)) == RPM_BUILD_TS
    assert_robust(rpm, FileType.RPM, path.read_bytes(), tmp_path, name="r.rpm")


def test_rpm_filemtimes_max(rpm: RpmHandler, tmp_path: Path) -> None:
    data = build_rpm(filemtimes=[OLD_TS, NEW_TS, 0], buildtime=OLD_TS)
    path = write_file(tmp_path, "f.rpm", data)
    assert rpm.newest_timestamp(make_source(path, FileType.RPM)) == NEW_TS
    assert_robust(rpm, FileType.RPM, data, tmp_path, name="f2.rpm")


def test_rpm_buildtime_only(rpm: RpmHandler, tmp_path: Path) -> None:
    path = write_file(tmp_path, "b.rpm", build_rpm(buildtime=NEW_TS))
    assert rpm.newest_timestamp(make_source(path, FileType.RPM)) == NEW_TS


def test_rpm_no_times(rpm: RpmHandler, tmp_path: Path) -> None:
    path = write_file(tmp_path, "n.rpm", build_rpm())
    assert rpm.newest_timestamp(make_source(path, FileType.RPM)) is None


def test_rpm_wrong_header_magic(rpm: RpmHandler, tmp_path: Path) -> None:
    data = bytearray(build_rpm(buildtime=NEW_TS))
    data[96] = 0
    path = write_file(tmp_path, "m.rpm", bytes(data))
    with pytest.raises(CorruptArchiveError):
        rpm.newest_timestamp(make_source(path, FileType.RPM))


def test_rpm_huge_hsize(rpm: RpmHandler, tmp_path: Path) -> None:
    data = bytearray(build_rpm(buildtime=NEW_TS))
    sig_len = 16
    struct.pack_into(">II", data, 96 + 8, 0, 2**31)
    del sig_len
    path = write_file(tmp_path, "h.rpm", bytes(data))
    assert peak_of(rpm, path, FileType.RPM) < PEAK_LIMIT


def test_rpm_huge_main_hsize_and_nindex(rpm: RpmHandler, tmp_path: Path) -> None:
    data = bytearray(build_rpm(buildtime=NEW_TS))
    main = 96 + 16
    struct.pack_into(">II", data, main + 8, 1, 2**31)
    path = write_file(tmp_path, "h2.rpm", bytes(data))
    assert peak_of(rpm, path, FileType.RPM) < PEAK_LIMIT
    struct.pack_into(">II", data, main + 8, 2**31, 8)
    path = write_file(tmp_path, "h3.rpm", bytes(data))
    assert peak_of(rpm, path, FileType.RPM) < PEAK_LIMIT


def test_rpm_tag_data_outside_store(rpm: RpmHandler, tmp_path: Path) -> None:
    for count in (5, 2**31):
        entry = (1034, 4, count, struct.pack(">I", NEW_TS))
        data = (
            b"\xed\xab\xee\xdb\x03\x00"
            + b"\0" * 90
            + rpm_header([])
            + rpm_header([entry])
        )
        path = write_file(tmp_path, "o.rpm", data)
        with pytest.raises(CorruptArchiveError):
            rpm.newest_timestamp(make_source(path, FileType.RPM))


def test_rpm_tag_offset_outside_store(rpm: RpmHandler, tmp_path: Path) -> None:
    data = bytearray(build_rpm(buildtime=NEW_TS))
    index_start = 96 + 16 + 16
    struct.pack_into(">I", data, index_start + 8, 1000)
    path = write_file(tmp_path, "o2.rpm", bytes(data))
    with pytest.raises(CorruptArchiveError):
        rpm.newest_timestamp(make_source(path, FileType.RPM))


# --- cpio -------------------------------------------------------------------


@pytest.mark.parametrize("name", ["newc", "crc", "odc", "bin"])
def test_cpio_real_samples(cpio: CpioHandler, tmp_path: Path, name: str) -> None:
    # Oracle: `cpio -tv` lists old.txt 2001-02-03 and new.txt 2015-06-07.
    path = data_path(f"pkg_hello_{name}.cpio")
    assert cpio.newest_timestamp(make_source(path, FileType.CPIO)) == NEW_TS
    assert_robust(cpio, FileType.CPIO, path.read_bytes(), tmp_path, name="r.cpio")


@pytest.mark.parametrize("name", ["be", "le"])
def test_cpio_real_binary_byte_orders(
    cpio: CpioHandler, tmp_path: Path, name: str
) -> None:
    # Oracle: 7z l -slt reports Modified 2009-04-25 12:56:15 (UTC).
    path = data_path(f"pkg_cpio_bin_{name}.cpio")
    assert cpio.newest_timestamp(make_source(path, FileType.CPIO)) == CPIO_BIN_TS
    assert_robust(cpio, FileType.CPIO, path.read_bytes(), tmp_path, name="b.cpio")


def synthetic_cpios() -> list[tuple[str, bytes]]:
    """Return ``(id, data)`` for each synthetic cpio flavour."""
    entries = [("old.txt", OLD_TS, b"abc"), ("new.txt", NEW_TS, b"12345")]
    return [
        ("newc", cpio_newc(entries)),
        ("crc", cpio_newc(entries, magic=b"070702")),
        ("odc", cpio_odc(entries)),
        ("le", cpio_bin(entries, big=False)),
        ("be", cpio_bin(entries, big=True)),
    ]


@pytest.mark.parametrize(("label", "data"), synthetic_cpios())
def test_cpio_synthetic_flavours(
    cpio: CpioHandler, tmp_path: Path, label: str, data: bytes
) -> None:
    assert cpio.matches_stream(data[:512])
    assert cpio.newest_from_stream(io.BytesIO(data)) == NEW_TS
    assert_robust(cpio, FileType.CPIO, data, tmp_path, name=f"{label}.cpio")


@pytest.mark.parametrize(("label", "data"), synthetic_cpios())
def test_cpio_missing_trailer_is_corrupt(
    cpio: CpioHandler, label: str, data: bytes
) -> None:
    cut = data.index(b"TRAILER!!!")
    cut = data.rindex(data[:2] if label in ("le", "be") else data[:6], 0, cut)
    with pytest.raises(CorruptArchiveError):
        cpio.newest_from_stream(io.BytesIO(data[:cut]))


def test_cpio_matches_stream(cpio: CpioHandler) -> None:
    assert not cpio.matches_stream(b"")
    assert not cpio.matches_stream(b"ustar" + b"\0" * 600)
    assert not cpio.matches_stream(b"07070")


def test_cpio_namesize_cap(cpio: CpioHandler) -> None:
    header = b"070701" + b"".join(
        b"%08X" % v for v in (1, 0, 0, 0, 1, NEW_TS, 0, 0, 0, 0, 0, 70_000, 0)
    )
    with pytest.raises(CorruptArchiveError):
        cpio.newest_from_stream(io.BytesIO(header + b"a" * 70_000))


def test_cpio_zero_namesize_is_corrupt(cpio: CpioHandler) -> None:
    header = b"070701" + b"".join(
        b"%08X" % v for v in (1, 0, 0, 0, 1, NEW_TS, 0, 0, 0, 0, 0, 0, 0)
    )
    with pytest.raises(CorruptArchiveError):
        cpio.newest_from_stream(io.BytesIO(header))


def test_cpio_non_hex_field_is_corrupt(cpio: CpioHandler) -> None:
    data = bytearray(cpio_newc([("a", NEW_TS, b"x")]))
    data[46:54] = b"+000000G"
    with pytest.raises(CorruptArchiveError):
        cpio.newest_from_stream(io.BytesIO(bytes(data)))


def test_cpio_huge_filesize_does_not_allocate(
    cpio: CpioHandler, tmp_path: Path
) -> None:
    header = b"070701" + b"".join(
        b"%08X" % v for v in (1, 0, 0, 0, 1, NEW_TS, 0xFFFFFFFF, 0, 0, 0, 0, 2, 0)
    )
    path = write_file(tmp_path, "huge.cpio", header + b"a\0\0\0" + b"x" * 5000)
    assert peak_of(cpio, path, FileType.CPIO) < PEAK_LIMIT


def test_cpio_stops_at_trailer(cpio: CpioHandler) -> None:
    data = cpio_newc([("a", OLD_TS, b"x")]) + b"garbage" * 100
    assert cpio.newest_from_stream(io.BytesIO(data)) == OLD_TS


def test_cpio_reads_sequentially_without_seeks(cpio: CpioHandler) -> None:
    class NoSeek(io.RawIOBase):
        def __init__(self, data: bytes) -> None:
            self._buf = io.BytesIO(data)

        def readable(self) -> bool:
            return True

        def seekable(self) -> bool:
            return False

        def readinto(self, buffer: object) -> int:
            view = memoryview(buffer).cast("B")  # type: ignore[arg-type]
            chunk = self._buf.read(min(len(view), 7))
            view[: len(chunk)] = chunk
            return len(chunk)

    data = cpio_newc([("a", OLD_TS, b"x" * 100), ("b", NEW_TS, b"y")])
    stream = io.BufferedReader(NoSeek(data))
    assert cpio.newest_from_stream(stream) == NEW_TS


def test_cpio_oserror_propagates(cpio: CpioHandler) -> None:
    class Failing(io.RawIOBase):
        def readable(self) -> bool:
            return True

        def readinto(self, buffer: object) -> int:
            raise OSError(errno.EIO, "boom")

    with pytest.raises(OSError, match="boom"):
        cpio.newest_from_stream(io.BufferedReader(Failing()))


def test_cpio_gz_end_to_end(tmp_path: Path) -> None:
    data = cpio_newc([("old.txt", OLD_TS, b"abc"), ("new.txt", NEW_TS, b"12345")])
    path = write_file(tmp_path, "x.cpio.gz", gzip.compress(data))
    handler = REGISTRY.get(FileType.GZIP)
    assert handler is not None
    assert handler.newest_timestamp(make_source(path, FileType.GZIP)) == NEW_TS
    assert_robust(
        handler, FileType.GZIP, gzip.compress(data), tmp_path, name="e.cpio.gz"
    )


def test_cpio_xz_end_to_end(tmp_path: Path) -> None:
    data = cpio_odc([("old.txt", OLD_TS, b"abc"), ("new.txt", NEW_TS, b"12345")])
    path = write_file(tmp_path, "x.cpio.xz", lzma.compress(data))
    handler = REGISTRY.get(FileType.XZ)
    assert handler is not None
    assert handler.newest_timestamp(make_source(path, FileType.XZ)) == NEW_TS


# --- xar --------------------------------------------------------------------


def test_xar_real_sample_mtime(xar: XarHandler, tmp_path: Path) -> None:
    # Oracle: 7z l -slt reports Modified 2026-05-13 12:29:58 (local, UTC-6),
    # i.e. 2026-05-13T18:29:58Z, which is also the TOC <mtime>.
    path = data_path("pkg_mtime.xar")
    assert xar.newest_timestamp(make_source(path, FileType.XAR)) == XAR_TS
    assert_robust(xar, FileType.XAR, path.read_bytes(), tmp_path, name="r.xar")


def test_xar_real_sample_without_times(xar: XarHandler, tmp_path: Path) -> None:
    path = data_path("pkg_no_time.xar")
    assert xar.newest_timestamp(make_source(path, FileType.XAR)) is None
    assert_robust(xar, FileType.XAR, path.read_bytes(), tmp_path, name="n.xar")


def test_xar_newest_mtime_ctime_fallback(xar: XarHandler, tmp_path: Path) -> None:
    toc = xar_toc(
        "<mtime>2001-02-03T04:05:06Z</mtime><ctime>2020-01-01T00:00:00Z</ctime>",
        "<ctime>2015-06-07T08:09:10Z</ctime>",
        "<mtime>2010-01-01T00:00:00Z</mtime>",
        creation="2030-01-01T00:00:00",
    )
    path = write_file(tmp_path, "m.xar", build_xar(toc))
    # file 1 uses mtime only (2001); file 2 falls back to ctime (2015); the
    # creation time is used only when no file has a time.
    assert xar.newest_timestamp(make_source(path, FileType.XAR)) == NEW_TS


def test_xar_creation_time_only(xar: XarHandler, tmp_path: Path) -> None:
    toc = xar_toc("<name>a</name>", creation="2015-06-07T08:09:10")
    path = write_file(tmp_path, "c.xar", build_xar(toc))
    assert xar.newest_timestamp(make_source(path, FileType.XAR)) == NEW_TS
    assert_robust(xar, FileType.XAR, path.read_bytes(), tmp_path, name="c2.xar")


def test_xar_huge_toc_compressed_len(xar: XarHandler, tmp_path: Path) -> None:
    data = struct.pack(">4sHHQQI", b"xar!", 28, 1, 2**60, 100, 0) + b"x" * 100
    path = write_file(tmp_path, "h.xar", data)
    assert peak_of(xar, path, FileType.XAR) < PEAK_LIMIT


def test_xar_huge_toc_uncompressed_len(xar: XarHandler, tmp_path: Path) -> None:
    comp = zlib.compress(xar_toc())
    data = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(comp), 2**60, 0) + comp
    path = write_file(tmp_path, "u.xar", data)
    # The TOC fits in the file: an absurd declared size is a limit, not corrupt.
    tracemalloc.start()
    try:
        assert xar.newest_timestamp(make_source(path, FileType.XAR)) is None
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < PEAK_LIMIT


def test_xar_zlib_bomb(xar: XarHandler, tmp_path: Path) -> None:
    text = (
        b"<xar><toc>" + b" " * (models.MAX_HEADER_ALLOC_BYTES + 4096) + b"</toc></xar>"
    )
    bomb = zlib.compress(text, 9)
    del text
    assert len(bomb) < 200_000
    path = write_file(tmp_path, "bomb.xar", build_xar(b"x", compressed=bomb))
    assert peak_of(xar, path, FileType.XAR) < PEAK_LIMIT


def test_xar_toc_exactly_at_cap_is_not_a_bomb(
    xar: XarHandler, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(models, "MAX_HEADER_ALLOC_BYTES", 4096)
    import touch_archive.handlers.packages as packages

    monkeypatch.setattr(packages, "MAX_HEADER_ALLOC_BYTES", 4096)
    toc = xar_toc("<mtime>2015-06-07T08:09:10Z</mtime>")
    toc += b" " * (4096 - len(toc))
    path = write_file(tmp_path, "cap.xar", build_xar(toc))
    assert xar.newest_timestamp(make_source(path, FileType.XAR)) == NEW_TS
    toc += b" "
    path = write_file(tmp_path, "cap2.xar", build_xar(toc))
    # Over the cap but within the file: a size limit, not corruption.
    assert xar.newest_timestamp(make_source(path, FileType.XAR)) is None


def test_xar_entity_expansion_rejected(xar: XarHandler, tmp_path: Path) -> None:
    for marker in (b"<!DOCTYPE xar [<!ENTITY a 'b'>]>", b"<!ENTITY a 'b'>"):
        toc = marker + xar_toc("<mtime>2015-06-07T08:09:10Z</mtime>")
        path = write_file(tmp_path, "e.xar", build_xar(toc))
        with pytest.raises(CorruptArchiveError):
            xar.newest_timestamp(make_source(path, FileType.XAR))


def test_xar_bad_xml_and_bad_zlib_and_truncated(
    xar: XarHandler, tmp_path: Path
) -> None:
    for data in (
        build_xar(b"<xar><toc>"),
        build_xar(b"x", compressed=b"not zlib data at all"),
        build_xar(xar_toc("<name>a</name>"))[:-6],
        build_xar(b"<other/>"),
    ):
        path = write_file(tmp_path, "b.xar", data)
        with pytest.raises(CorruptArchiveError):
            xar.newest_timestamp(make_source(path, FileType.XAR))


def test_xar_header_size_too_small(xar: XarHandler, tmp_path: Path) -> None:
    data = bytearray(build_xar(xar_toc()))
    struct.pack_into(">H", data, 4, 8)
    path = write_file(tmp_path, "s.xar", bytes(data))
    with pytest.raises(CorruptArchiveError):
        xar.newest_timestamp(make_source(path, FileType.XAR))


def raw_ar(members: list[tuple[bytes, bytes, int]]) -> bytes:
    """Build ar bytes as `ar` does: ``(name field, payload, mtime)``.

    The payload already includes any BSD name; the padding byte is ``\\n`` when
    the size field is odd.
    """
    out = b"!<arch>\n"
    for ident, payload, mtime in members:
        out += (
            ident.ljust(16)
            + str(mtime).encode().ljust(12)
            + b"0     0     100644  "
            + str(len(payload)).encode().ljust(10)
            + b"`\n"
            + payload
            + (b"\n" if len(payload) % 2 else b"")
        )
    return out


def test_ar_bsd_odd_name_length_even_member(ar: ArHandler, tmp_path: Path) -> None:
    data = raw_ar(
        [(b"#1/3", b"abc" + b"1234", OLD_TS), (b"#1/3", b"xyz" + b"12", NEW_TS)]
    )
    # sizes 7 (odd, padded) and 5 (odd, padded at EOF)
    path = write_file(tmp_path, "a.a", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS


def test_ar_bsd_name_and_data_sizes_mixed(ar: ArHandler, tmp_path: Path) -> None:
    data = raw_ar(
        [
            (b"#1/3", b"abc" + b"1234", OLD_TS),
            (b"#1/3", b"xyz" + b"12", OLD_TS),
            (b"#1/5", b"hello" + b"123", NEW_TS),
            (b"#1/4", b"four" + b"1", OLD_TS),
        ]
    )
    path = write_file(tmp_path, "b.a", data)
    assert ar.newest_timestamp(make_source(path, FileType.AR)) == NEW_TS


def test_xar_utf16_doctype_toc_is_corrupt(xar: XarHandler, tmp_path: Path) -> None:
    text = (
        "<?xml version='1.0'?><!DOCTYPE xar [<!ENTITY a 'b'>]>"
        "<xar><toc><file><mtime>2015-06-07T08:09:10Z</mtime></file></toc></xar>"
    )
    path = write_file(tmp_path, "u16.xar", build_xar(text.encode("utf-16")))
    with pytest.raises(CorruptArchiveError):
        xar.newest_timestamp(make_source(path, FileType.XAR))


def test_xar_inflate_stops_at_declared_length(xar: XarHandler, tmp_path: Path) -> None:
    toc = xar_toc("<mtime>2015-06-07T08:09:10Z</mtime>") + b" " * 5000
    comp = zlib.compress(toc)
    data = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(comp), 100, 0) + comp
    path = write_file(tmp_path, "d.xar", data)
    with pytest.raises(CorruptArchiveError):
        xar.newest_timestamp(make_source(path, FileType.XAR))


def test_cpio_entry_cap_stops_and_returns_newest(
    cpio: CpioHandler, monkeypatch: pytest.MonkeyPatch
) -> None:
    import touch_archive.handlers.packages as packages

    monkeypatch.setattr(packages, "MAX_ARCHIVE_ENTRIES", 1)
    data = cpio_newc([("a", OLD_TS, b"x"), ("b", NEW_TS, b"y")])
    assert cpio.newest_from_stream(io.BytesIO(data)) == pytest.approx(OLD_TS)


def test_cpio_eof_without_trailer_is_corrupt(cpio: CpioHandler) -> None:
    data = cpio_newc([("a", OLD_TS, b"x")])
    cut = data[: data.rindex(b"070701")]
    with pytest.raises(CorruptArchiveError):
        cpio.newest_from_stream(io.BytesIO(cut))
