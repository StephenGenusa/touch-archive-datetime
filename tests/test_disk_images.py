"""Tests for the ISO, UDF, SquashFS, WIM, VHD and DMG handlers."""

from __future__ import annotations

import bz2
import gzip
import io
import os
import plistlib
import struct
import sys
import time
import zlib
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import NEW_TS, OLD_TS, assert_robust, data_path, make_source, write_file

from touch_archive.binary import BinaryReader
from touch_archive.detect import FileTypeDetector
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers import _udf, disk_images
from touch_archive.handlers.base import REGISTRY
from touch_archive.handlers.disk_images import (
    DmgHandler,
    IsoHandler,
    SquashFsHandler,
    UdfHandler,
    VhdHandler,
    WimHandler,
    iso_newest_record,
)
from touch_archive.models import FileType

# Oracle values (see tests/data/SOURCES.md).
DIR_TS = 1262304000  # 2010-01-01T00:00:00Z, the fixture directories.
WIM_TS = 1796446934  # 7z l -slt: Created = 2026-12-05 05:02:14 (UTC).
VHD_TS = 1796446941  # 7z l -slt / footer: Created = 2026-12-05 05:02:21 (UTC).
DMG_HFS_MODIFY_TS = 1491478951  # 7z l -slt 0.hfs: Modified = 2017-04-06 11:42:31.

ISO = IsoHandler()
UDF = UdfHandler()
SQUASH = SquashFsHandler()
WIM = WimHandler()
VHD = VhdHandler()
DMG = DmgHandler()


def run(handler: object, path: Path, file_type: FileType) -> float | None:
    """Call a handler on a file."""
    return handler.newest_timestamp(make_source(path, file_type))  # type: ignore[attr-defined,no-any-return]


def gunzip_fixture(name: str) -> bytes:
    """Return the decompressed bytes of a gzipped fixture."""
    return gzip.decompress(data_path(name).read_bytes())


# --- registry ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("file_type", "cls"),
    [
        (FileType.ISO, IsoHandler),
        (FileType.UDF, UdfHandler),
        (FileType.SQUASHFS, SquashFsHandler),
        (FileType.WIM, WimHandler),
        (FileType.VHD, VhdHandler),
        (FileType.DMG, DmgHandler),
    ],
)
def test_registered(file_type: FileType, cls: type) -> None:
    """Each disk-image type maps to its handler."""
    assert isinstance(REGISTRY.get(file_type), cls)


# --- ISO 9660 ---------------------------------------------------------------


def test_iso_real_fixture() -> None:
    """genisoimage ISO: newest record is sub/new.txt (isoinfo -l, 7z l -slt)."""
    assert run(ISO, data_path("disk_iso9660.iso"), FileType.ISO) == NEW_TS


def test_iso_recursive_record_traversal() -> None:
    """Ported v2 test: nested children newer than their directory count."""
    nested = SimpleNamespace(
        datetime="2023-09-01 10:00:00",
        is_directory=False,
        children=[],
        location=30,
        length=0,
    )
    subdir = SimpleNamespace(
        datetime="2020-01-01 00:00:00",
        is_directory=True,
        children=[nested],
        location=29,
        length=2048,
    )
    root = SimpleNamespace(children=[subdir], location=28, length=2048)
    expected = datetime(2023, 9, 1, 10, 0, 0).timestamp()
    assert iso_newest_record(root) == expected


def _iso_with_self_loop() -> bytes:
    """Point SUB's directory record at the root extent (sector 23)."""
    data = bytearray(data_path("disk_iso9660.iso").read_bytes())
    root = 23 * 2048
    pos = data.index(b"SUB", root, root + 2048) - 33
    assert data[pos + 32] == 3
    struct.pack_into("<I", data, pos + 2, 23)
    struct.pack_into(">I", data, pos + 6, 23)
    return bytes(data)


def test_iso_directory_pointing_at_itself_terminates(tmp_path: Path) -> None:
    """A directory whose extent is its parent's is visited once."""
    path = write_file(tmp_path, "loop.iso", _iso_with_self_loop())
    result = run(ISO, path, FileType.ISO)
    assert result == DIR_TS


def test_iso_parse_error_without_udf_is_none(tmp_path: Path) -> None:
    """isoparser failures map to None when no UDF sequence exists."""
    data = bytearray(40000)
    data[32769:32774] = b"CD001"
    path = write_file(tmp_path, "bad.iso", bytes(data))
    assert run(ISO, path, FileType.ISO) is None


def test_iso_huge_root_extent_is_not_read(tmp_path: Path) -> None:
    """A root directory length above the allocation cap is refused."""
    data = bytearray(data_path("disk_iso9660.iso").read_bytes())
    pvd = 16 * 2048
    struct.pack_into("<I", data, pvd + 156 + 10, 0x7FFFFFFF)
    struct.pack_into(">I", data, pvd + 156 + 14, 0x7FFFFFFF)
    path = write_file(tmp_path, "huge.iso", bytes(data))
    assert run(ISO, path, FileType.ISO) is None


@pytest.mark.parametrize(("terminated", "expected"), [(True, True), (False, False)])
def test_iso_precheck_requires_terminator(terminated: bool, expected: bool) -> None:
    """32 descriptors without a terminator are never handed to isoparser."""
    data = bytearray(50 * 2048)
    for sector in range(16, 48):
        data[sector * 2048 : sector * 2048 + 7] = b"\x02CD001\x01"
    if terminated:
        data[47 * 2048] = 255
    reader = BinaryReader(io.BytesIO(bytes(data)), len(data))
    assert IsoHandler._sizes_are_sane(reader) is expected


def test_iso_entry_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The walk stops at MAX_ARCHIVE_ENTRIES."""
    monkeypatch.setattr(disk_images, "MAX_ARCHIVE_ENTRIES", 1)
    result = run(ISO, data_path("disk_iso9660.iso"), FileType.ISO)
    assert result is not None and result < NEW_TS


def test_iso_falls_back_to_udf_on_hybrid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the ISO 9660 path forced empty the UDF walk answers."""
    path = write_file(tmp_path, "hybrid.iso", gunzip_fixture("disk_hybrid_udf.iso.gz"))
    monkeypatch.setattr(disk_images, "iso_newest_record", lambda root: None)
    assert run(ISO, path, FileType.ISO) == NEW_TS


def _blank_iso9660(data: bytes) -> bytes:
    """Remove every ISO 9660 volume descriptor, leaving pure UDF."""
    out = bytearray(data)
    for sector in range(16, 32):
        if out[sector * 2048 + 1 : sector * 2048 + 6] == b"CD001":
            out[sector * 2048 : (sector + 1) * 2048] = bytes(2048)
    return bytes(out)


def test_iso_parse_failure_falls_back_to_udf(tmp_path: Path) -> None:
    """isoparser raising on a UDF-only image still yields the UDF time."""
    data = _blank_iso9660(gunzip_fixture("disk_hybrid_udf.iso.gz"))
    path = write_file(tmp_path, "udfonly.iso", data)
    assert run(ISO, path, FileType.ISO) == NEW_TS


def test_iso_robust(tmp_path: Path) -> None:
    """The ISO handler survives truncation and corruption."""
    data = data_path("disk_iso9660.iso").read_bytes()
    assert_robust(ISO, FileType.ISO, data, tmp_path, name="r.iso")


def test_iso_hybrid_robust(tmp_path: Path) -> None:
    """The ISO handler survives a damaged hybrid image."""
    data = gunzip_fixture("disk_hybrid_udf.iso.gz")
    assert_robust(ISO, FileType.ISO, data, tmp_path, name="h.iso")


# --- UDF --------------------------------------------------------------------


def ecma_ts(ts: int) -> bytes:
    """Encode a POSIX time as an ECMA-167 UTC timestamp."""
    dt = datetime.fromtimestamp(ts, UTC)
    return struct.pack(
        "<HhBBBBBBBB",
        0x1000,
        dt.year,
        dt.month,
        dt.day,
        dt.hour,
        dt.minute,
        dt.second,
        0,
        0,
        0,
    )


def tagged(ident: int, block: bytearray, location: int) -> bytearray:
    """Write a descriptor tag with a valid checksum into ``block``."""
    struct.pack_into("<HHBBHHHI", block, 0, ident, 2, 0, 0, 0, 0, 0, location)
    block[4] = (sum(block[0:4]) + sum(block[5:16])) & 0xFF
    return block


def fid(chars: int, lbn: int, name: bytes = b"\x08x") -> bytes:
    """Build a File Identifier Descriptor pointing at ``lbn``."""
    body = bytearray(38)
    struct.pack_into("<HBB", body, 16, 1, chars, len(name))
    struct.pack_into("<IIH", body, 20, 2048, lbn, 0)
    raw = bytearray(body + name + bytes(-(38 + len(name)) % 4))
    return bytes(tagged(257, raw, 0))


def file_entry(
    size: int,
    *,
    kind: int = 261,
    file_type: int = 5,
    atime: int = OLD_TS,
    mtime: int = OLD_TS,
    ad_type: int = 3,
    ads: bytes = b"",
    info_len: int = 0,
    strategy: int = 4,
) -> bytes:
    """Build a File Entry (261) or Extended File Entry (266) block."""
    block = bytearray(size)
    struct.pack_into("<H", block, 20, strategy)
    block[27] = file_type
    struct.pack_into("<H", block, 34, ad_type)
    struct.pack_into("<Q", block, 56, info_len)
    if kind == 261:
        block[72:84] = ecma_ts(atime)
        block[84:96] = ecma_ts(mtime)
        struct.pack_into("<II", block, 168, 0, len(ads))
        block[176 : 176 + len(ads)] = ads
    else:
        block[80:92] = ecma_ts(atime)
        block[92:104] = ecma_ts(mtime)
        struct.pack_into("<II", block, 208, 0, len(ads))
        block[216 : 216 + len(ads)] = ads
    return bytes(tagged(kind, block, 0))


def build_udf(
    files: list[tuple[int, int]],
    *,
    kind: int = 261,
    sector: int = 2048,
    dir_ad: int = 3,
    self_loop: bool = False,
    subdir_file: tuple[int, int] | None = None,
    strategy: int = 4,
    metadata_map: bool = False,
    pvd_time: int = OLD_TS,
    deleted: int = 0,
) -> bytes:
    """Build a pure UDF image whose root holds ``(atime, mtime)`` files.

    ``deleted`` deleted FIDs are placed after the first file's FID.

    Partition blocks: 0 FSD, 1 root FE, 2 root directory data (for short_ad and
    long_ad), 3 subdirectory FE, then one block per file entry.
    """
    part_start = 257
    file_blocks = list(range(4, 4 + len(files) + (1 if subdir_file else 0)))
    part_len = 4 + len(file_blocks)
    image = bytearray((part_start + part_len) * sector)

    def put(sec: int, block: bytes) -> None:
        image[sec * sector : sec * sector + len(block)] = block

    for i, ident in enumerate((b"BEA01", b"NSR02", b"TEA01")):
        image[32768 + i * 2048 : 32768 + i * 2048 + 7] = b"\x00" + ident + b"\x01"
    avdp = bytearray(sector)
    struct.pack_into("<II", avdp, 16, 16 * sector, 32)
    put(256, tagged(2, avdp, 256))
    pvd = bytearray(sector)
    pvd[376:388] = ecma_ts(pvd_time)
    put(32, tagged(1, pvd, 32))
    pd = bytearray(sector)
    struct.pack_into("<H", pd, 22, 0)
    struct.pack_into("<II", pd, 188, part_start, part_len)
    put(33, tagged(5, pd, 33))
    lvd = bytearray(sector)
    struct.pack_into("<I", lvd, 212, sector)
    struct.pack_into("<IIH", lvd, 248, sector, 0, 0)
    if metadata_map:
        pmap = bytearray(64)
        pmap[0:2] = b"\x02\x40"
        pmap[5:28] = b"*UDF Metadata Partition"
        struct.pack_into("<H", pmap, 38, 0)
    else:
        pmap = bytearray(struct.pack("<BBHH", 1, 6, 1, 0))
    struct.pack_into("<II", lvd, 264, len(pmap), 1)
    lvd[440 : 440 + len(pmap)] = pmap
    put(34, tagged(6, lvd, 34))
    put(35, tagged(8, bytearray(sector), 35))

    fsd = bytearray(sector)
    struct.pack_into("<IIH", fsd, 400, sector, 1, 0)
    put(part_start, tagged(256, fsd, 0))

    fids = fid(0x0A, 1, b"")
    for index, block_no in enumerate(file_blocks[: len(files)]):
        fids += fid(0x00, block_no)
        if index == 0:
            fids += fid(0x04, 0) * deleted
    if subdir_file:
        fids += fid(0x02, 3)
    if self_loop:
        fids += fid(0x02, 1)
    if dir_ad == 3:
        root = file_entry(
            sector, kind=kind, file_type=4, ads=fids, info_len=len(fids),
            strategy=strategy,
        )  # fmt: skip
    else:
        put(part_start + 2, fids)
        if dir_ad == 0:
            ad = struct.pack("<II", len(fids), 2)
        else:
            ad = struct.pack("<IIH6x", len(fids), 2, 0)
        root = file_entry(
            sector, kind=kind, file_type=4, ad_type=dir_ad, ads=ad,
            info_len=len(fids), strategy=strategy,
        )  # fmt: skip
    put(part_start + 1, root)
    for block_no, (atime, mtime) in zip(file_blocks, files, strict=False):
        put(
            part_start + block_no,
            file_entry(sector, kind=kind, atime=atime, mtime=mtime),
        )
    if subdir_file:
        last = file_blocks[-1]
        sub_fids = fid(0x0A, 1, b"") + fid(0x00, last)
        put(
            part_start + 3,
            file_entry(
                sector, kind=kind, file_type=4, ads=sub_fids,
                info_len=len(sub_fids), mtime=OLD_TS,
            ),
        )  # fmt: skip
        put(
            part_start + last,
            file_entry(sector, kind=kind, atime=subdir_file[0], mtime=subdir_file[1]),
        )
    return bytes(image)


def test_udf_hybrid_with_iso_path_ignored(tmp_path: Path) -> None:
    """genisoimage -udf hybrid read through UDF only (7z l -slt -tudf)."""
    path = write_file(tmp_path, "h.udf", gunzip_fixture("disk_hybrid_udf.iso.gz"))
    assert run(UDF, path, FileType.UDF) == NEW_TS


def test_udf_pure_image_detected_and_read(tmp_path: Path) -> None:
    """The hybrid with its ISO 9660 descriptors removed is pure UDF."""
    data = _blank_iso9660(gunzip_fixture("disk_hybrid_udf.iso.gz"))
    path = write_file(tmp_path, "pure.udf", data)
    assert FileTypeDetector().detect(path) is FileType.UDF
    assert run(UDF, path, FileType.UDF) == NEW_TS


def test_udf_file_entry_modification_time_offset(tmp_path: Path) -> None:
    """FE: access time is at 72, modification time at 84."""
    data = build_udf([(NEW_TS + 86400, NEW_TS), (OLD_TS, OLD_TS)], kind=261)
    path = write_file(tmp_path, "fe.udf", data)
    assert run(UDF, path, FileType.UDF) == NEW_TS


def test_udf_extended_file_entry_modification_time_offset(tmp_path: Path) -> None:
    """EFE: access time is at 80, modification time at 92."""
    data = build_udf([(NEW_TS + 86400, NEW_TS), (OLD_TS, OLD_TS)], kind=266)
    path = write_file(tmp_path, "efe.udf", data)
    assert run(UDF, path, FileType.UDF) == NEW_TS


@pytest.mark.parametrize("dir_ad", [0, 1, 3])
def test_udf_directory_allocation_types(tmp_path: Path, dir_ad: int) -> None:
    """short_ad, long_ad and embedded directory data are all followed."""
    data = build_udf([(OLD_TS, OLD_TS)], dir_ad=dir_ad, subdir_file=(OLD_TS, NEW_TS))
    path = write_file(tmp_path, "ad.udf", data)
    assert run(UDF, path, FileType.UDF) == NEW_TS


def test_udf_512_byte_sectors(tmp_path: Path) -> None:
    """A 512-byte-sector image is found after the 2048 attempt fails."""
    data = build_udf([(OLD_TS, NEW_TS)], sector=512)
    path = write_file(tmp_path, "s512.udf", data)
    assert run(UDF, path, FileType.UDF) == NEW_TS


def test_udf_directory_pointing_at_itself_terminates(tmp_path: Path) -> None:
    """A root FID whose ICB is the root itself is visited once."""
    data = build_udf([(OLD_TS, NEW_TS)], self_loop=True)
    path = write_file(tmp_path, "loop.udf", data)
    assert run(UDF, path, FileType.UDF) == NEW_TS


@pytest.mark.parametrize(
    "kwargs", [{"metadata_map": True}, {"strategy": 4096}], ids=["metadata", "4096"]
)
def test_udf_unsupported_feature_uses_pvd_time(
    tmp_path: Path, kwargs: dict[str, object]
) -> None:
    """An unparsed but valid feature falls back to the PVD recording time."""
    data = build_udf([(OLD_TS, NEW_TS)], pvd_time=OLD_TS, **kwargs)  # type: ignore[arg-type]
    path = write_file(tmp_path, "meta.udf", data)
    assert run(UDF, path, FileType.UDF) == OLD_TS


def test_udf_bad_tag_checksum_in_walk_is_corrupt(tmp_path: Path) -> None:
    """A file entry with a bad tag checksum is corrupt."""
    data = bytearray(build_udf([(OLD_TS, NEW_TS)]))
    data[(257 + 4) * 2048 + 4] ^= 0xFF
    path = write_file(tmp_path, "bad.udf", bytes(data))
    with pytest.raises(CorruptArchiveError):
        run(UDF, path, FileType.UDF)


def test_udf_no_anchor_is_none(tmp_path: Path) -> None:
    """Without a valid anchor the image is not readable as UDF."""
    data = bytearray(build_udf([(OLD_TS, NEW_TS)]))
    data[256 * 2048 : 257 * 2048] = bytes(2048)
    path = write_file(tmp_path, "noavdp.udf", bytes(data))
    assert run(UDF, path, FileType.UDF) is None


def test_udf_deleted_fids_count_toward_entry_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deleted FIDs count toward the cap; reaching it returns what was gathered."""
    monkeypatch.setattr(_udf, "MAX_ARCHIVE_ENTRIES", 5)
    data = build_udf([(OLD_TS, OLD_TS), (OLD_TS, NEW_TS)], dir_ad=0, deleted=10)
    path = write_file(tmp_path, "del.udf", data)
    start = time.monotonic()
    assert run(UDF, path, FileType.UDF) == OLD_TS
    assert time.monotonic() - start < 2


def test_udf_directory_byte_budget_ends_walk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Directory data read across the whole walk shares one byte budget."""
    monkeypatch.setattr(_udf, "MAX_HEADER_ALLOC_BYTES", 120)
    data = build_udf([(OLD_TS, OLD_TS + 5)], subdir_file=(OLD_TS, NEW_TS))
    path = write_file(tmp_path, "budget.udf", data)
    start = time.monotonic()
    assert run(UDF, path, FileType.UDF) == OLD_TS + 5
    assert time.monotonic() - start < 2


def test_udf_extent_beyond_partition_is_skipped(tmp_path: Path) -> None:
    """A directory extent ending past its partition is skipped, not corrupt."""
    data = bytearray(build_udf([(OLD_TS, NEW_TS)], dir_ad=0, pvd_time=OLD_TS))
    root = (257 + 1) * 2048
    struct.pack_into("<Q", data, root + 56, 0x100000)
    struct.pack_into("<I", data, root + 176, 0x100000)
    path = write_file(tmp_path, "far.udf", bytes(data))
    assert run(UDF, path, FileType.UDF) == OLD_TS


def test_udf_robust(tmp_path: Path) -> None:
    """The UDF handler survives truncation and corruption."""
    data = build_udf([(OLD_TS, OLD_TS)], dir_ad=0, subdir_file=(OLD_TS, NEW_TS))
    assert_robust(UDF, FileType.UDF, data, tmp_path, name="r.udf")
    hybrid = gunzip_fixture("disk_hybrid_udf.iso.gz")
    assert_robust(UDF, FileType.UDF, hybrid, tmp_path, name="h.udf")


# --- SquashFS ---------------------------------------------------------------


def test_squashfs_real_fixture() -> None:
    """mksquashfs -mkfs-time NEW_TS (unsquashfs -s)."""
    path = data_path("disk_squashfs.squashfs")
    assert run(SQUASH, path, FileType.SQUASHFS) == NEW_TS


def test_squashfs_major_3_is_none(tmp_path: Path) -> None:
    """Only SquashFS 4 is parsed."""
    data = bytearray(data_path("disk_squashfs.squashfs").read_bytes())
    struct.pack_into("<H", data, 28, 3)
    path = write_file(tmp_path, "v3.squashfs", bytes(data))
    assert run(SQUASH, path, FileType.SQUASHFS) is None


def test_squashfs_big_endian_v3_is_none(tmp_path: Path) -> None:
    """A big-endian ``sqsh`` (version 3 or older) image returns None."""
    data = bytearray(96)
    data[0:4] = b"sqsh"
    struct.pack_into(">IH", data, 8, NEW_TS, 0)
    struct.pack_into(">H", data, 28, 3)
    path = write_file(tmp_path, "be.squashfs", bytes(data))
    assert run(SQUASH, path, FileType.SQUASHFS) is None


def elf_prefix(size: int, *, section_end: int | None = None) -> bytes:
    """Build an ELF64 AppImage-style prefix whose section table ends at ``size``."""
    head = bytearray(size)
    head[0:4] = b"\x7fELF"
    head[4] = 2
    head[5] = 1
    head[8:11] = b"AI\x02"
    end = size if section_end is None else section_end
    struct.pack_into("<Q", head, 40, end - 64 * 4)
    struct.pack_into("<HH", head, 58, 64, 4)
    return bytes(head)


def test_squashfs_appimage_section_table_offset(tmp_path: Path) -> None:
    """AppImage: superblock at the end of the ELF section header table."""
    data = elf_prefix(8192) + data_path("disk_squashfs.squashfs").read_bytes()
    path = write_file(tmp_path, "app.AppImage", data)
    assert FileTypeDetector().detect(path) is FileType.SQUASHFS
    assert run(SQUASH, path, FileType.SQUASHFS) == NEW_TS


def test_squashfs_appimage_scan_fallback(tmp_path: Path) -> None:
    """AppImage: a wrong section table falls back to the bounded scan."""
    prefix = elf_prefix(8192, section_end=5000)
    data = prefix + data_path("disk_squashfs.squashfs").read_bytes()
    path = write_file(tmp_path, "scan.AppImage", data)
    assert run(SQUASH, path, FileType.SQUASHFS) == NEW_TS


def test_squashfs_impossible_block_size_is_corrupt(tmp_path: Path) -> None:
    """block_size must equal 1 << block_log."""
    data = bytearray(data_path("disk_squashfs.squashfs").read_bytes())
    struct.pack_into("<I", data, 12, 5000)
    path = write_file(tmp_path, "bs.squashfs", bytes(data))
    with pytest.raises(CorruptArchiveError):
        run(SQUASH, path, FileType.SQUASHFS)


def test_squashfs_truncated_is_corrupt(tmp_path: Path) -> None:
    """bytes_used beyond the end of the file is truncation."""
    data = data_path("disk_squashfs.squashfs").read_bytes()[:200]
    path = write_file(tmp_path, "t.squashfs", data)
    with pytest.raises(CorruptArchiveError):
        run(SQUASH, path, FileType.SQUASHFS)


def test_squashfs_robust(tmp_path: Path) -> None:
    """The SquashFS handler survives truncation and corruption."""
    data = data_path("disk_squashfs.squashfs").read_bytes()
    assert_robust(SQUASH, FileType.SQUASHFS, data, tmp_path, name="r.squashfs")
    app = elf_prefix(8192) + data
    assert_robust(SQUASH, FileType.SQUASHFS, app, tmp_path, name="r.AppImage")


# --- WIM --------------------------------------------------------------------


def filetime_parts(ts: int) -> tuple[str, str]:
    """Return the WIM HIGHPART and LOWPART hex strings for a POSIX time."""
    ft = ts * 10_000_000 + 116444736000000000
    return f"0x{ft >> 32:08X}", f"0x{ft & 0xFFFFFFFF:08X}"


def wim_xml(times: list[tuple[int, int]], *, doctype: str = "") -> bytes:
    """Build a UTF-16LE WIM XML document with ``(created, modified)`` images."""
    images = ""
    for index, (created, modified) in enumerate(times, 1):
        ch, cl = filetime_parts(created)
        mh, ml = filetime_parts(modified)
        images += (
            f'<IMAGE INDEX="{index}"><CREATIONTIME><HIGHPART>{ch}</HIGHPART>'
            f"<LOWPART>{cl}</LOWPART></CREATIONTIME><LASTMODIFICATIONTIME>"
            f"<HIGHPART>{mh}</HIGHPART><LOWPART>{ml}</LOWPART>"
            "</LASTMODIFICATIONTIME></IMAGE>"
        )
    return f"﻿{doctype}<WIM>{images}</WIM>".encode("utf-16-le")


def build_wim(xml: bytes, *, magic: bytes = b"MSWIM\0\0\0", flags: int = 0x02) -> bytes:
    """Build a WIM whose XML resource follows the 208-byte header."""
    header = bytearray(208)
    header[0:8] = magic
    struct.pack_into("<III", header, 8, 208, 0x10D00, 0)
    struct.pack_into("<HHI", header, 40, 1, 1, 1)
    struct.pack_into("<QQQ", header, 0x48, len(xml) | (flags << 56), 208, len(xml))
    return bytes(header) + xml


def test_wim_real_fixture() -> None:
    """7z a -twim: image time from the XML (7z l -slt archive Created)."""
    result = run(WIM, data_path("disk_7z.wim"), FileType.WIM)
    assert result is not None and abs(result - WIM_TS) < 1


def test_wim_two_images_newest(tmp_path: Path) -> None:
    """The newest time across every image's creation and modification wins."""
    xml = wim_xml([(OLD_TS, OLD_TS + 10), (OLD_TS, NEW_TS)])
    path = write_file(tmp_path, "two.wim", build_wim(xml))
    assert run(WIM, path, FileType.WIM) == NEW_TS


def test_wim_compressed_xml_is_none(tmp_path: Path) -> None:
    """A compressed XML resource is not parsed."""
    data = build_wim(wim_xml([(OLD_TS, NEW_TS)]), flags=0x04)
    path = write_file(tmp_path, "c.wim", data)
    assert run(WIM, path, FileType.WIM) is None


def test_wim_pipable_is_none(tmp_path: Path) -> None:
    """A pipable (WLPWM) WIM is not parsed."""
    data = build_wim(wim_xml([(OLD_TS, NEW_TS)]), magic=b"WLPWM\0\0\0")
    path = write_file(tmp_path, "p.wim", data)
    assert run(WIM, path, FileType.WIM) is None


def test_wim_doctype_is_corrupt(tmp_path: Path) -> None:
    """A DTD in the XML resource is refused."""
    xml = wim_xml([(OLD_TS, NEW_TS)], doctype='<!DOCTYPE WIM [<!ENTITY a "b">]>')
    path = write_file(tmp_path, "dtd.wim", build_wim(xml))
    with pytest.raises(CorruptArchiveError):
        run(WIM, path, FileType.WIM)


def test_wim_xml_beyond_file_is_corrupt(tmp_path: Path) -> None:
    """An XML resource past the end of the file is truncation."""
    data = bytearray(build_wim(wim_xml([(OLD_TS, NEW_TS)])))
    struct.pack_into("<Q", data, 0x50, 10_000)
    path = write_file(tmp_path, "far.wim", bytes(data))
    with pytest.raises(CorruptArchiveError):
        run(WIM, path, FileType.WIM)


def test_wim_bad_hex_is_corrupt(tmp_path: Path) -> None:
    """A non-hex HIGHPART is corrupt."""
    xml = wim_xml([(OLD_TS, NEW_TS)]).replace(
        "0x".encode("utf-16-le"), "zz".encode("utf-16-le"), 1
    )
    path = write_file(tmp_path, "hex.wim", build_wim(xml))
    with pytest.raises(CorruptArchiveError):
        run(WIM, path, FileType.WIM)


def test_wim_robust(tmp_path: Path) -> None:
    """The WIM handler survives truncation and corruption."""
    data = data_path("disk_7z.wim").read_bytes()
    assert_robust(WIM, FileType.WIM, data, tmp_path, name="r.wim")


# --- VHD --------------------------------------------------------------------


def test_vhd_dynamic_real_fixture() -> None:
    """qemu-img create -f vpc (dynamic): footer timestamp (qemu-img, 7z)."""
    assert run(VHD, data_path("disk_dynamic.vhd"), FileType.VHD) == VHD_TS


def test_vhd_fixed_real_fixture(tmp_path: Path) -> None:
    """qemu-img create -f vpc -o subformat=fixed: footer only."""
    path = write_file(tmp_path, "fixed.vhd", gunzip_fixture("disk_fixed.vhd.gz"))
    assert run(VHD, path, FileType.VHD) == VHD_TS


def test_vhd_dynamic_uses_head_copy(tmp_path: Path) -> None:
    """A damaged trailing footer falls back to the copy at offset 0."""
    data = bytearray(data_path("disk_dynamic.vhd").read_bytes())
    data[-512 + 30] ^= 0xFF
    path = write_file(tmp_path, "head.vhd", bytes(data))
    assert run(VHD, path, FileType.VHD) == VHD_TS


def test_vhd_511_byte_footer(tmp_path: Path) -> None:
    """Old tools wrote a 511-byte footer."""
    fixed = gunzip_fixture("disk_fixed.vhd.gz")
    data = fixed[:-1024] + fixed[-512:-1]
    path = write_file(tmp_path, "old.vhd", data)
    assert run(VHD, path, FileType.VHD) == VHD_TS


def test_vhd_no_valid_footer_is_corrupt(tmp_path: Path) -> None:
    """A footer that fails its checksum everywhere is corrupt."""
    data = bytearray(gunzip_fixture("disk_fixed.vhd.gz"))
    data[-512 + 24] ^= 0xFF
    path = write_file(tmp_path, "bad.vhd", bytes(data))
    with pytest.raises(CorruptArchiveError):
        run(VHD, path, FileType.VHD)


def test_vhd_robust(tmp_path: Path) -> None:
    """The VHD handler survives truncation and corruption."""
    data = data_path("disk_dynamic.vhd").read_bytes()
    assert_robust(VHD, FileType.VHD, data, tmp_path, name="r.vhd")
    fixed = gunzip_fixture("disk_fixed.vhd.gz")
    assert_robust(VHD, FileType.VHD, fixed, tmp_path, name="f.vhd")


# --- DMG --------------------------------------------------------------------


def hfs_partition(*, create: int, modify: int, signature: bytes = b"H+") -> bytes:
    """Build a 4 KiB partition holding an HFS+ volume header."""
    part = bytearray(4096)
    part[1024:1026] = signature
    struct.pack_into(">H", part, 1026, 4)
    struct.pack_into(">II", part, 1040, create + 2082844800, modify + 2082844800)
    return bytes(part)


def apfs_partition() -> bytes:
    """Build a 4 KiB partition holding an APFS container superblock magic."""
    part = bytearray(4096)
    part[32:36] = b"NXSB"
    return bytes(part)


def mish(sectors: int, chunk_type: int, packed: int) -> bytes:
    """Build a ``mish`` block with one chunk covering the partition."""
    head = struct.pack(">4sIQQQII", b"mish", 1, 0, sectors, 0, 0, 0)
    head += bytes(24) + bytes(136)
    chunks = struct.pack(">IIQQQQ", chunk_type, 0, 0, sectors, 0, packed)
    chunks += struct.pack(">IIQQQQ", 0xFFFFFFFF, 0, sectors, 0, packed, 0)
    return head + struct.pack(">I", 2) + chunks


def build_dmg(
    partition: bytes,
    *,
    name: str = "disk image (Apple_HFS : 1)",
    codec: str = "bz2",
    xml_length: int | None = None,
    plist: bytes | None = None,
) -> bytes:
    """Build a UDIF image from one partition, laid out like ``gpt.dmg``."""
    sectors = len(partition) // 512
    if codec == "bz2":
        packed, kind = bz2.compress(partition), 0x80000006
    elif codec == "zlib":
        packed, kind = zlib.compress(partition), 0x80000005
    elif codec == "lzfse":
        packed, kind = b"bvx2" + bytes(60), 0x80000007
    else:
        packed, kind = partition, 0x00000001
    if plist is None:
        entry = {"Name": name, "ID": "0", "Attributes": "0x0050"}
        entry["Data"] = mish(sectors, kind, len(packed))  # type: ignore[assignment]
        plist = plistlib.dumps({"resource-fork": {"blkx": [entry]}})
    koly = bytearray(512)
    koly[0:4] = b"koly"
    struct.pack_into(">III", koly, 4, 4, 512, 1)
    struct.pack_into(">QQ", koly, 24, 0, len(packed))
    length = len(plist) if xml_length is None else xml_length
    struct.pack_into(">QQ", koly, 216, len(packed), length)
    struct.pack_into(">Q", koly, 492, sectors)
    return packed + plist + bytes(koly)


def test_dmg_real_hfsplus_zlib() -> None:
    """node-udif gpt.dmg: HFS+ modifyDate (7z l -slt 0.hfs Modified)."""
    path = data_path("dmg_hfsplus_zlib.dmg")
    assert run(DMG, path, FileType.DMG) == DMG_HFS_MODIFY_TS


@pytest.mark.parametrize("name", ["dmg_fat_bzip2.dmg", "dmg_fat_lzfse.dmg"])
def test_dmg_real_without_hfs_is_none(name: str) -> None:
    """FAT16 images (bzip2 and LZFSE chunks) have no HFS+ volume header."""
    assert run(DMG, data_path(name), FileType.DMG) is None


@pytest.mark.parametrize("codec", ["bz2", "zlib", "raw"])
def test_dmg_synthetic_hfsplus_uses_modify_date(tmp_path: Path, codec: str) -> None:
    """modifyDate (UTC) is used, not createDate (local time)."""
    part = hfs_partition(create=NEW_TS + 86400, modify=NEW_TS)
    path = write_file(tmp_path, "h.dmg", build_dmg(part, codec=codec))
    assert run(DMG, path, FileType.DMG) == NEW_TS


def test_dmg_hfsx_on_unnamed_partition(tmp_path: Path) -> None:
    """Partitions without an HFS name are checked too."""
    part = hfs_partition(create=OLD_TS, modify=NEW_TS, signature=b"HX")
    path = write_file(tmp_path, "x.dmg", build_dmg(part, name="whole disk"))
    assert run(DMG, path, FileType.DMG) == NEW_TS


def test_dmg_apfs_is_none(tmp_path: Path) -> None:
    """APFS: no HFS+ header, so None and not corrupt."""
    data = build_dmg(apfs_partition(), name="disk image (Apple_APFS : 1)")
    path = write_file(tmp_path, "a.dmg", data)
    assert run(DMG, path, FileType.DMG) is None


def test_dmg_lzfse_chunk_is_none(tmp_path: Path) -> None:
    """An LZFSE chunk over the volume header is unsupported, not corrupt."""
    part = hfs_partition(create=OLD_TS, modify=NEW_TS)
    path = write_file(tmp_path, "l.dmg", build_dmg(part, codec="lzfse"))
    assert run(DMG, path, FileType.DMG) is None


def test_dmg_huge_xml_length_is_corrupt(tmp_path: Path) -> None:
    """xml_length = 2**40 is refused before any allocation."""
    part = hfs_partition(create=OLD_TS, modify=NEW_TS)
    path = write_file(tmp_path, "big.dmg", build_dmg(part, xml_length=2**40))
    with pytest.raises(CorruptArchiveError):
        run(DMG, path, FileType.DMG)


def test_dmg_plist_entity_is_corrupt(tmp_path: Path) -> None:
    """plistlib refuses entity declarations."""
    plist = (
        b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY a "b">]>'
        b'<plist version="1.0"><dict><key>k</key><string>&a;</string></dict></plist>'
    )
    part = hfs_partition(create=OLD_TS, modify=NEW_TS)
    path = write_file(tmp_path, "ent.dmg", build_dmg(part, plist=plist))
    with pytest.raises(CorruptArchiveError):
        run(DMG, path, FileType.DMG)


def test_dmg_bad_mish_is_corrupt(tmp_path: Path) -> None:
    """A ``blkx`` entry whose data is not a ``mish`` block is corrupt."""
    plist = plistlib.dumps(
        {"resource-fork": {"blkx": [{"Name": "Apple_HFS", "Data": b"nope"}]}}
    )
    part = hfs_partition(create=OLD_TS, modify=NEW_TS)
    path = write_file(tmp_path, "m.dmg", build_dmg(part, plist=plist))
    with pytest.raises(CorruptArchiveError):
        run(DMG, path, FileType.DMG)


@pytest.mark.parametrize(
    "plist",
    [
        b'<plist version="1.0"><key>a</key></plist>',
        b'<plist version="1.0"><date>x</date></plist>',
        plistlib.dumps({"resource-fork": ["blkx"]}),
        plistlib.dumps({"resource-fork": {"blkx": {"Data": b"mish"}}}),
        plistlib.dumps({"resource-fork": {"blkx": ["entry"]}}),
        plistlib.dumps(["resource-fork"]),
    ],
    ids=["lone-key", "bad-date", "fork-list", "blkx-dict", "entry-str", "root-list"],
)
def test_dmg_malformed_plist_is_corrupt(tmp_path: Path, plist: bytes) -> None:
    """Every plistlib failure and wrong-typed structure maps to corrupt."""
    part = hfs_partition(create=OLD_TS, modify=NEW_TS)
    path = write_file(tmp_path, "p.dmg", build_dmg(part, plist=plist))
    with pytest.raises(CorruptArchiveError):
        run(DMG, path, FileType.DMG)


def test_dmg_many_partitions_on_one_chunk_is_fast(tmp_path: Path) -> None:
    """1,000 blkx entries sharing one non-HFS zlib chunk: bounded work."""
    part = bytes(4096)
    packed = zlib.compress(part)
    entry = {"Name": "Apple_HFS", "Data": mish(8, 0x80000005, len(packed))}
    plist = plistlib.dumps({"resource-fork": {"blkx": [entry] * 1000}})
    path = write_file(tmp_path, "many.dmg", build_dmg(part, codec="zlib", plist=plist))
    start = time.monotonic()
    assert run(DMG, path, FileType.DMG) is None
    assert time.monotonic() - start < 2


def test_dmg_large_raw_chunk_is_not_corrupt(tmp_path: Path) -> None:
    """A raw chunk declaring 1 GiB of sectors reads only the header sectors."""
    size = 2**30
    part = hfs_partition(create=OLD_TS, modify=NEW_TS)
    entry = {"Name": "Apple_HFS", "Data": mish(size // 512, 0x00000001, size)}
    plist = plistlib.dumps({"resource-fork": {"blkx": [entry]}})
    koly = bytearray(512)
    koly[0:4] = b"koly"
    struct.pack_into(">III", koly, 4, 4, 512, 1)
    struct.pack_into(">QQ", koly, 24, 0, size)
    struct.pack_into(">QQ", koly, 216, size, len(plist))
    path = tmp_path / "sparse.dmg"
    with path.open("wb") as handle:
        handle.write(part)
        handle.seek(size)
        handle.write(plist + bytes(koly))
    assert run(DMG, path, FileType.DMG) == NEW_TS


def test_dmg_zlib_chunk_is_read_in_pieces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the compressed prefix needed for the header sectors is read."""
    part = hfs_partition(create=OLD_TS, modify=NEW_TS) + os.urandom(4 * 1024 * 1024)
    path = write_file(tmp_path, "big.dmg", build_dmg(part, codec="zlib"))
    reads: list[int] = []
    original = BinaryReader.read_exact

    def spy(self: BinaryReader, count: int) -> bytes:
        reads.append(count)
        return original(self, count)

    monkeypatch.setattr(BinaryReader, "read_exact", spy)
    assert run(DMG, path, FileType.DMG) == NEW_TS
    assert max(reads) <= 1024 * 1024


def test_dmg_robust(tmp_path: Path) -> None:
    """The DMG handler survives truncation and corruption."""
    for name in ("dmg_hfsplus_zlib.dmg", "dmg_fat_bzip2.dmg", "dmg_fat_lzfse.dmg"):
        data = data_path(name).read_bytes()
        assert_robust(DMG, FileType.DMG, data, tmp_path, name=name)
    synthetic = build_dmg(hfs_partition(create=OLD_TS, modify=NEW_TS))
    assert_robust(DMG, FileType.DMG, synthetic, tmp_path, name="s.dmg")


# --- unreadable is not corrupt ----------------------------------------------

# Evaluated at import on every platform: os.geteuid does not exist on Windows,
# where chmod(0) does not make a file unreadable anyway.
_NEEDS_POSIX_USER = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permissions and a non-root user",
)


@_NEEDS_POSIX_USER
@pytest.mark.parametrize(
    ("handler", "file_type", "name"),
    [
        (ISO, FileType.ISO, "disk_iso9660.iso"),
        (SQUASH, FileType.SQUASHFS, "disk_squashfs.squashfs"),
        (WIM, FileType.WIM, "disk_7z.wim"),
        (VHD, FileType.VHD, "disk_dynamic.vhd"),
        (DMG, FileType.DMG, "dmg_hfsplus_zlib.dmg"),
    ],
)
def test_unreadable_propagates_oserror(
    tmp_path: Path, handler: object, file_type: FileType, name: str
) -> None:
    """Permission errors are not turned into CorruptArchiveError or None."""
    path = write_file(tmp_path, name, data_path(name).read_bytes())
    source = make_source(path, file_type)
    path.chmod(0)
    try:
        with pytest.raises(PermissionError):
            handler.newest_timestamp(source)  # type: ignore[attr-defined]
    finally:
        path.chmod(0o600)


@_NEEDS_POSIX_USER
def test_unreadable_udf_propagates_oserror(tmp_path: Path) -> None:
    """The UDF handler lets permission errors through."""
    path = write_file(tmp_path, "u.udf", gunzip_fixture("disk_hybrid_udf.iso.gz"))
    source = make_source(path, FileType.UDF)
    path.chmod(0)
    try:
        with pytest.raises(PermissionError):
            UDF.newest_timestamp(source)
    finally:
        path.chmod(0o600)
