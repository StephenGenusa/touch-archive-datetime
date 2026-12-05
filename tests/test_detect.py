"""Tests for header-based file-type detection."""

import gzip
import io
import os
import struct
import zipfile
from pathlib import Path

import pytest

from touch_archive.detect import FileTypeDetector, SignatureRule, split_extension
from touch_archive.models import FileType


def _detect(tmp_path: Path, data: bytes, name: str = "sample.bin") -> FileType | None:
    path = tmp_path / name
    path.write_bytes(data)
    return FileTypeDetector().detect(path)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("A.TAR.GZ", ("A", ".TAR.GZ")),
        ("x.pkg.tar.zst", ("x", ".pkg.tar.zst")),
        ("x.cpio.lz4", ("x", ".cpio.lz4")),
        ("x.txt", ("x", ".txt")),
        ("noext", ("noext", "")),
        ("dir.d/x.tar.xz", ("dir.d/x", ".tar.xz")),
    ],
)
def test_split_extension(name: str, expected: tuple[str, str]) -> None:
    assert split_extension(name) == expected


def _tar() -> bytes:
    return b"\x00" * 257 + b"ustar\x0000"


def _squash(magic: bytes = b"hsqs", major: int = 4) -> bytes:
    fmt = "<H" if magic == b"hsqs" else ">H"
    return magic + b"\x00" * 24 + struct.pack(fmt, major) + b"\x00" * 8


def _vhd_footer(version: int = 0x00010000) -> bytes:
    return b"conectix" + b"\x00\x00\x00\x02" + struct.pack(">I", version) + bytes(496)


def _koly(version: int = 4, header_size: int = 512) -> bytes:
    return b"koly" + struct.pack(">II", version, header_size) + bytes(500)


def _arj() -> bytes:
    return b"\x60\xea" + struct.pack("<H", 40) + bytes([34]) + b"\x00" * 40


def _arc() -> bytes:
    return b"\x1a\x08" + b"NAME.TXT".ljust(13, b"\x00") + b"\x00" * 20


MAGIC_CASES: list[tuple[FileType, bytes]] = [
    (FileType.ZIP, b"PK\x03\x04" + b"\x00" * 20),
    (FileType.ZIP, b"PK\x05\x06" + b"\x00" * 18),
    (FileType.ZIP, b"PK\x07\x08" + b"\x00" * 20),
    (FileType.CRX, b"Cr24\x03\x00\x00\x00"),
    (FileType.JMOD, b"JM\x01\x00PK\x03\x04"),
    (FileType.SEVENZIP, b"7z\xbc\xaf\x27\x1c\x00\x04"),
    (FileType.RAR, b"Rar!\x1a\x07\x00" + b"\x00" * 10),
    (FileType.RAR, b"Rar!\x1a\x07\x01\x00" + b"\x00" * 10),
    (FileType.GZIP, b"\x1f\x8b\x08\x00"),
    (FileType.BZIP2, b"BZh9" + b"\x00" * 8),
    (FileType.XZ, b"\xfd7zXZ\x00\x00\x04"),
    (FileType.ZSTD, b"\x28\xb5\x2f\xfd\x00"),
    (FileType.LZIP, b"LZIP\x01\x0c"),
    (FileType.LZ4, b"\x04\x22\x4d\x18\x64"),
    (FileType.COMPRESS_Z, b"\x1f\x9d\x90"),
    (FileType.TAR, _tar()),
    (FileType.CAB, b"MSCF\x00\x00\x00\x00" + b"\x00" * 20),
    (FileType.AR, b"!<arch>\n" + b"\x00" * 20),
    (FileType.RPM, b"\xed\xab\xee\xdb\x03\x00"),
    (FileType.XAR, b"xar!" + struct.pack(">H", 28) + b"\x00" * 30),
    (FileType.CPIO, b"070701" + b"0" * 100),
    (FileType.CPIO, b"070702" + b"0" * 100),
    (FileType.CPIO, b"070707" + b"0" * 100),
    (
        FileType.CPIO,
        b"\xc7\x71"
        + struct.pack("<HHH", 0, 1, 0o100644)
        + b"\x00" * 12
        + struct.pack("<H", 8)
        + b"\x00" * 8,
    ),
    (
        FileType.CPIO,
        b"\x71\xc7"
        + struct.pack(">HHH", 0, 1, 0o100644)
        + b"\x00" * 12
        + struct.pack(">H", 8)
        + b"\x00" * 8,
    ),
    (FileType.WIM, b"MSWIM\x00\x00\x00" + b"\x00" * 20),
    (FileType.WIM, b"WLPWM\x00\x00\x00" + b"\x00" * 20),
    (FileType.SQUASHFS, _squash()),
    (FileType.SQUASHFS, _squash(b"sqsh")),
    (FileType.ZPAQ, b"7kSt\x00\x00"),
    (FileType.ZPAQ, b"zPQ\x01\x00"),
    (FileType.WARC, b"WARC/1.0\r\n"),
    (FileType.ACE, b"\x00" * 7 + b"**ACE**" + b"\x00" * 8),
    (FileType.ARJ, _arj()),
    (FileType.ALZ, b"ALZ\x01\x00\x00"),
    (FileType.ZOO, b"ZOO 2.10 Archive.\x1a\x00\x00\xdc\xa7\xc4\xfd" + b"\x00" * 8),
    (FileType.SIT, b"SIT!\x00\x01\x00\x00\x00\x00rLau" + b"\x00" * 8),
    (FileType.SIT, b"StuffIt (c)1997-2000 Aladdin"),
    (FileType.LZH, b"\x1b\x00-lh5-" + b"\x00" * 20),
    (FileType.LZH, b"\x1b\x00-lzs-" + b"\x00" * 20),
    (FileType.LZH, b"\x1b\x00-pm2-" + b"\x00" * 20),
    (FileType.PDF, b"%PDF-1.7\n"),
    (FileType.IMAGE_EXIF, b"\xff\xd8\xff\xe1" + b"\x00" * 8),
    (FileType.IMAGE_EXIF, b"II\x2a\x00" + b"\x00" * 8),
    (FileType.IMAGE_EXIF, b"MM\x00\x2a" + b"\x00" * 8),
    (FileType.IMAGE_EXIF, b"\x89PNG\r\n\x1a\n" + b"\x00" * 8),
    (FileType.IMAGE_EXIF, b"RIFF\x00\x00\x00\x00WEBPVP8 "),
    (FileType.IMAGE_EXIF, b"\x00\x00\x00\x18ftypheic" + b"\x00" * 8),
    (FileType.IOC, b'<?xml version="1.0"?><ioc xmlns="openioc">'),
    (FileType.VHD, _vhd_footer()),
]


@pytest.mark.parametrize(
    ("expected", "data"),
    MAGIC_CASES,
    ids=[f"{ft.name}-{i}" for i, (ft, _) in enumerate(MAGIC_CASES)],
)
def test_strong_magic(tmp_path: Path, expected: FileType, data: bytes) -> None:
    assert _detect(tmp_path, data) is expected
    assert FileTypeDetector().sniff(data) is expected


@pytest.mark.parametrize(
    "data",
    [
        b"\x1a" + b"This is plain text, not an archive.\n",
        b"\x60\xea" + b"\x00" * 64,
        b"\x1f\x9d\x00",
        _squash(major=5),
        b"LZIP\x02" + b"\x00" * 8,
        b"\x00" * 4096,
        b"",
    ],
    ids=[
        "ascii-1a",
        "arj-zeros",
        "z-bad-flags",
        "squash-v5",
        "lzip-v2",
        "zeros",
        "empty",
    ],
)
def test_negative(tmp_path: Path, data: bytes) -> None:
    assert _detect(tmp_path, data) is None


def test_nonexistent_path(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        FileTypeDetector().detect(tmp_path / "missing.bin")


def test_ioc_plain_xml_needs_extension_or_marker(tmp_path: Path) -> None:
    data = b"<?xml version='1.0'?><root/>"
    assert _detect(tmp_path, data) is None
    assert _detect(tmp_path, data, "x.ioc") is FileType.IOC


def test_iso(tmp_path: Path) -> None:
    data = bytearray(40 * 1024)
    data[32769:32774] = b"CD001"
    assert _detect(tmp_path, bytes(data)) is FileType.ISO


def test_udf(tmp_path: Path) -> None:
    data = bytearray(40 * 1024)
    data[32769:32774] = b"BEA01"
    data[34817:34822] = b"NSR02"
    assert _detect(tmp_path, bytes(data)) is FileType.UDF


def test_udf_requires_nsr(tmp_path: Path) -> None:
    data = bytearray(40 * 1024)
    data[32769:32774] = b"BEA01"
    assert _detect(tmp_path, bytes(data)) is None


def test_iso_wins_over_udf(tmp_path: Path) -> None:
    data = bytearray(40 * 1024)
    data[32769:32774] = b"CD001"
    data[34817:34822] = b"NSR02"
    assert _detect(tmp_path, bytes(data)) is FileType.ISO


def test_vhd_footer(tmp_path: Path) -> None:
    data = b"\x00" * 512 + _vhd_footer()
    assert _detect(tmp_path, data) is FileType.VHD


def test_dmg_trailer(tmp_path: Path) -> None:
    data = b"\x00" * 512 + _koly()
    assert _detect(tmp_path, data) is FileType.DMG


def test_dmg_wrong_version(tmp_path: Path) -> None:
    data = b"\x00" * 512 + _koly(version=3)
    assert _detect(tmp_path, data) is None


def _zip_bytes(comment: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "hello")
        zf.comment = comment
    return buf.getvalue()


def test_zip_sfx(tmp_path: Path) -> None:
    data = b"MZ" + b"\x00" * 200 + _zip_bytes()
    assert _detect(tmp_path, data, "x.exe") is FileType.ZIP_SFX


def test_zip_sfx_with_comment(tmp_path: Path) -> None:
    data = b"MZ" + b"\x00" * 200 + _zip_bytes(b"a comment")
    assert _detect(tmp_path, data, "x.exe") is FileType.ZIP_SFX


def test_zip_sfx_comment_length_mismatch(tmp_path: Path) -> None:
    data = b"MZ" + b"\x00" * 200 + _zip_bytes() + b"trailing junk"
    assert _detect(tmp_path, data, "x.exe") is None


def test_mz_without_eocd(tmp_path: Path) -> None:
    assert _detect(tmp_path, b"MZ" + b"\x00" * 300, "x.exe") is None


def _elf(
    *, bits: int = 64, big: bool = False, appimage: bool = True, shoff: int = 0x200
) -> bytearray:
    end = ">" if big else "<"
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2 if bits == 64 else 1
    hdr[5] = 2 if big else 1
    hdr[6] = 1
    if appimage:
        hdr[8:11] = b"AI\x02"
    if bits == 64:
        struct.pack_into(f"{end}Q", hdr, 40, shoff)
        struct.pack_into(f"{end}HH", hdr, 58, 64, 2)
    else:
        struct.pack_into(f"{end}I", hdr, 32, shoff)
        struct.pack_into(f"{end}HH", hdr, 46, 40, 2)
    return hdr


@pytest.mark.parametrize(
    ("bits", "big", "entsize"),
    [(64, False, 64), (64, True, 64), (32, False, 40), (32, True, 40)],
)
def test_appimage(tmp_path: Path, bits: int, big: bool, entsize: int) -> None:
    hdr = _elf(bits=bits, big=big)
    target = 0x200 + entsize * 2
    data = bytes(hdr) + b"\x00" * (target - len(hdr)) + _squash() + b"\x00" * 64
    assert _detect(tmp_path, data, "x.AppImage") is FileType.SQUASHFS


def test_appimage_offset_out_of_range_falls_back_to_scan(tmp_path: Path) -> None:
    hdr = _elf(shoff=10**9)
    data = bytes(hdr) + b"\x00" * 3000 + _squash() + b"\x00" * 64
    assert _detect(tmp_path, data) is FileType.SQUASHFS


def test_appimage_fallback_rejects_bad_version(tmp_path: Path) -> None:
    hdr = _elf(shoff=10**9)
    data = bytes(hdr) + b"\x00" * 3000 + _squash(major=3) + b"\x00" * 64
    assert _detect(tmp_path, data) is None


def test_plain_elf_is_not_appimage(tmp_path: Path) -> None:
    hdr = _elf(appimage=False)
    data = bytes(hdr) + b"\x00" * 400 + _squash()
    assert _detect(tmp_path, data) is None


def test_arc_needs_extension(tmp_path: Path) -> None:
    assert _detect(tmp_path, _arc(), "x.arc") is FileType.ARC
    assert _detect(tmp_path, _arc(), "x.txt") is None
    assert FileTypeDetector().sniff(_arc(), ext=".arc") is FileType.ARC
    assert FileTypeDetector().sniff(_arc()) is None


def test_arc_rejects_bad_method_and_name(tmp_path: Path) -> None:
    bad_method = b"\x1a\x63" + _arc()[2:]
    bad_name = b"\x1a\x08" + b"\x01\x02" + b"\x00" * 30
    assert _detect(tmp_path, bad_method, "x.arc") is None
    assert _detect(tmp_path, bad_name, "x.arc") is None


def _lzma_alone() -> bytes:
    return bytes([0x5D]) + struct.pack("<I", 1 << 23) + b"\xff" * 8 + b"\x00" * 8


def test_lzma_needs_extension(tmp_path: Path) -> None:
    assert _detect(tmp_path, _lzma_alone(), "x.tar.lzma") is FileType.LZMA
    assert _detect(tmp_path, _lzma_alone(), "x.tlz") is FileType.LZMA
    assert _detect(tmp_path, _lzma_alone(), "x.bin") is None


def test_lzma_rejects_bad_props(tmp_path: Path) -> None:
    bad = bytes([0xE1]) + _lzma_alone()[1:]
    assert _detect(tmp_path, bad, "x.tar.lzma") is None


def test_sniff_empty_and_zero_buffers_are_none() -> None:
    assert FileTypeDetector().sniff(b"") is None
    assert FileTypeDetector().sniff(b"\x00" * 40000) is None


def test_sniff_ignores_seek_only_formats() -> None:
    iso = bytearray(40 * 1024)
    iso[32769:32774] = b"CD001"
    udf = bytearray(40 * 1024)
    udf[32769:32774] = b"BEA01"
    udf[34817:34822] = b"NSR02"
    vhd = b"\x00" * 512 + _vhd_footer()
    dmg = b"\x00" * 512 + _koly()
    for buf in (bytes(iso), bytes(udf), vhd, dmg):
        assert FileTypeDetector().sniff(buf) is None


def test_pdf_marker_does_not_hide_appimage(tmp_path: Path) -> None:
    hdr = _elf()
    hdr.extend(b"\x00" * 0x200)
    hdr[100:105] = b"%PDF-"
    target = 0x200 + 64 * 2
    data = bytes(hdr) + b"\x00" * (target - len(hdr)) + _squash() + b"\x00" * 64
    assert _detect(tmp_path, data) is FileType.SQUASHFS


def test_pdf_marker_does_not_hide_zip_sfx(tmp_path: Path) -> None:
    stub = bytearray(b"MZ" + b"\x00" * 200)
    stub[100:105] = b"%PDF-"
    assert _detect(tmp_path, bytes(stub) + _zip_bytes(), "x.exe") is FileType.ZIP_SFX


def test_pdf_leading_junk_tolerated() -> None:
    assert FileTypeDetector().sniff(b"junk\n%PDF-1.4") is FileType.PDF


def test_rule_requires_magic_or_validator() -> None:
    with pytest.raises(ValueError, match="magic or a validator"):
        SignatureRule(FileType.ZIP)


@pytest.mark.parametrize(
    ("cls_byte", "data_byte"), [(0, 1), (3, 1), (2, 0), (2, 3), (1, 0)]
)
def test_elf_bad_ident(tmp_path: Path, cls_byte: int, data_byte: int) -> None:
    hdr = _elf()
    hdr[4] = cls_byte
    hdr[5] = data_byte
    data = bytes(hdr) + b"\x00" * 400 + _squash()
    assert _detect(tmp_path, data) is None


def test_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        FileTypeDetector().detect(tmp_path)


def test_short_zero_file(tmp_path: Path) -> None:
    assert _detect(tmp_path, b"\x00" * 100) is None


@pytest.mark.parametrize(
    "data",
    [
        b"xar!" + struct.pack(">H", 27) + b"\x00" * 30,
        b"ZOO 2.10 Archive.\x1a\x00\x00" + b"\x00" * 12,
        b"SIT!" + b"\x00" * 20,
        b"\xc7\x71" + b"\x00" * 30,
    ],
    ids=["xar-small-header", "zoo-no-tag", "sit-no-rlau", "cpio-implausible"],
)
def test_weak_magic_rejected(tmp_path: Path, data: bytes) -> None:
    assert _detect(tmp_path, data) is None


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_unreadable_file(tmp_path: Path) -> None:
    path = tmp_path / "locked.bin"
    path.write_bytes(b"PK\x03\x04")
    path.chmod(0)
    try:
        if os.access(path, os.R_OK):
            pytest.skip("running with permission overrides")
        with pytest.raises(OSError):
            FileTypeDetector().detect(path)
    finally:
        path.chmod(0o600)


DATA = Path(__file__).parent / "data"


@pytest.mark.parametrize("name", sorted(p.name for p in DATA.glob("*.dmg")))
def test_real_dmg_fixtures(name: str) -> None:
    assert FileTypeDetector().detect(DATA / name) is FileType.DMG


def test_real_fixed_vhd(tmp_path: Path) -> None:
    raw = gzip.decompress((DATA / "disk_fixed.vhd.gz").read_bytes())
    assert _detect(tmp_path, raw, "disk.vhd") is FileType.VHD


def test_real_dynamic_vhd() -> None:
    assert FileTypeDetector().detect(DATA / "disk_dynamic.vhd") is FileType.VHD


def test_dmg_trailer_beats_bzip2_header(tmp_path: Path) -> None:
    data = b"BZh9" + b"\x01" * 2000 + _koly()
    assert _detect(tmp_path, data) is FileType.DMG


def test_bzip2_with_non_dmg_koly_tail(tmp_path: Path) -> None:
    data = b"BZh9" + b"\x01" * 2000 + _koly(version=3)
    assert _detect(tmp_path, data) is FileType.BZIP2
    data = b"BZh9" + b"\x01" * 2000 + _koly(header_size=100)
    assert _detect(tmp_path, data) is FileType.BZIP2


def test_vhd_511_byte_footer(tmp_path: Path) -> None:
    raw = gzip.decompress((DATA / "disk_fixed.vhd.gz").read_bytes())
    assert _detect(tmp_path, raw[:-1], "disk.vhd") is FileType.VHD


def test_vhd_footer_wrong_version(tmp_path: Path) -> None:
    data = b"\x00" * 512 + _vhd_footer(version=2)
    assert _detect(tmp_path, data) is None
    assert _detect(tmp_path, _vhd_footer(version=2)) is None


def test_fixed_vhd_wins_over_leading_magic(tmp_path: Path) -> None:
    data = b"PK\x03\x04" + b"\x00" * 1000 + _vhd_footer()
    assert _detect(tmp_path, data) is FileType.VHD


@pytest.mark.parametrize("size", [1, 100, 511])
def test_short_files_still_work(tmp_path: Path, size: int) -> None:
    assert _detect(tmp_path, b"\x00" * size) is None
    assert (
        _detect(
            tmp_path, b"\x1f\x8b" + b"\x00" * (size - 2) if size > 2 else b"\x1f\x8b"
        )
        is FileType.GZIP
    )
