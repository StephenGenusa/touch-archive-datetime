"""Scanner-level tests: valid but unsupported files are never flagged corrupt.

With ``--delete-invalid`` a file recorded invalid is offered for deletion, so
each case here runs the real detector and registry and checks that the file is
neither touched nor recorded invalid (unless the case says otherwise).
"""

from __future__ import annotations

import gzip
import io
import os
import shutil
import struct
import subprocess
import tarfile
import zlib
from pathlib import Path

import pytest
from conftest import NEW_TS, OLD_TS, write_file

from touch_archive.detect import FileTypeDetector
from touch_archive.models import FileType, TouchConfig, TouchStats
from touch_archive.scanner import Scanner

BEFORE = 1_600_000_000.0


def _scan(path: Path, config: TouchConfig | None = None) -> TouchStats:
    """Scan ``path`` with the real detector and registry."""
    os.utime(path, (BEFORE, BEFORE))
    return Scanner(config or TouchConfig(rename_github_archives=False)).scan(path)


def _assert_left_alone(path: Path, stats: TouchStats) -> None:
    """The file is neither recorded invalid nor touched."""
    assert stats.invalid_files == []
    assert path.stat().st_mtime == BEFORE
    assert stats.touched == 0


# --- C2a: .cpio.lzma ----------------------------------------------------------


@pytest.mark.skipif(
    shutil.which("cpio") is None or shutil.which("xz") is None,
    reason="needs cpio and xz",
)
def test_cpio_lzma_is_detected_and_dated(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    member = src / "new.txt"
    member.write_bytes(b"new\n")
    os.utime(member, (NEW_TS, NEW_TS))
    archive = subprocess.run(
        ["cpio", "-o", "-H", "newc", "--quiet"],
        input=b"new.txt\n",
        cwd=src,
        capture_output=True,
        check=True,
    ).stdout
    packed = subprocess.run(
        ["xz", "--format=lzma", "-c"], input=archive, capture_output=True, check=True
    ).stdout
    out = tmp_path / "out"
    out.mkdir()
    path = write_file(out, "initrd.cpio.lzma", packed)
    assert FileTypeDetector().detect(path) is FileType.LZMA
    stats = _scan(path)
    assert stats.invalid_files == []
    assert path.stat().st_mtime == NEW_TS


# --- C2b: InstallShield cabinets ---------------------------------------------


def test_installshield_cab_is_left_alone(tmp_path: Path) -> None:
    data = b"ISc(" + struct.pack("<I", 0x01000004) + b"\x00" * 504
    path = write_file(tmp_path, "data1.cab", data)
    assert FileTypeDetector().detect(path) is FileType.CAB
    _assert_left_alone(path, _scan(path))


# --- C2c: SquashFS versions and vendor magics --------------------------------


def _squash_header(magic: bytes, major: int, *, big: bool = False) -> bytes:
    head = bytearray(magic + b"\x00" * 252)
    struct.pack_into(">H" if big else "<H", head, 28, major)
    return bytes(head)


@pytest.mark.parametrize(
    ("magic", "major", "big"),
    [
        (b"hsqs", 3, False),
        (b"hsqs", 2, False),
        (b"sqsh", 3, True),
        (b"sqsh", 1, True),
        (b"qshs", 3, True),
        (b"shsq", 3, False),
        (b"hsqt", 4, False),
        (b"tqsh", 3, True),
        (b"sqlz", 3, True),
    ],
)
def test_squashfs_other_versions_are_left_alone(
    tmp_path: Path, magic: bytes, major: int, big: bool
) -> None:
    path = write_file(
        tmp_path, "firmware.squashfs", _squash_header(magic, major, big=big)
    )
    assert FileTypeDetector().detect(path) is FileType.SQUASHFS
    _assert_left_alone(path, _scan(path))


@pytest.mark.parametrize("major", [0, 5, 0x0400, 0xFFFF])
def test_squashfs_magic_with_absurd_version_is_not_squashfs(major: int) -> None:
    assert FileTypeDetector().sniff(_squash_header(b"hsqs", major)) is None


# --- C2d: encrypted .zpaq has no magic ---------------------------------------


def test_encrypted_zpaq_is_left_alone(tmp_path: Path) -> None:
    path = write_file(tmp_path, "backup.zpaq", bytes(range(256)) * 8)
    _assert_left_alone(path, _scan(path))


# --- C2e: a tar.gz whose first member is a directory named WARC/ --------------


def _tar_with_warc_dir() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        directory = tarfile.TarInfo("WARC/")
        directory.type = tarfile.DIRTYPE
        directory.mtime = OLD_TS
        tar.addfile(directory)
        info = tarfile.TarInfo("WARC/crawl.warc")
        payload = b"WARC/1.0\r\n\r\n"
        info.size = len(payload)
        info.mtime = NEW_TS
        tar.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def test_tar_gz_with_warc_directory_is_read_as_tar(tmp_path: Path) -> None:
    path = write_file(tmp_path, "crawl.tar.gz", gzip.compress(_tar_with_warc_dir()))
    stats = _scan(path)
    assert stats.invalid_files == []
    assert path.stat().st_mtime == NEW_TS


# --- C2f: password-protected OOXML / ODF is an OLE2 compound file -------------


@pytest.mark.parametrize("name", ["budget.xlsx", "report.docx", "deck.pptx"])
def test_ole2_with_ooxml_extension_is_left_alone(tmp_path: Path, name: str) -> None:
    header = bytearray(512)
    header[:8] = bytes.fromhex("D0CF11E0A1B11AE1")
    struct.pack_into("<HHH", header, 24, 0x3E, 0x3, 0xFFFE)
    path = write_file(tmp_path, name, bytes(header) + b"\x00" * 3584)
    _assert_left_alone(path, _scan(path))


# --- C2g: unknown CRX version -------------------------------------------------


def test_unknown_crx_version_is_left_alone(tmp_path: Path) -> None:
    data = b"Cr24" + struct.pack("<II", 4, 16) + b"\x00" * 64
    path = write_file(tmp_path, "ext.crx", data)
    _assert_left_alone(path, _scan(path))


# --- C2h: RPM header / xar TOC larger than the allocation cap -----------------

_SMALL_CAP = 1024


def _cap(monkeypatch: pytest.MonkeyPatch) -> None:
    import touch_archive.handlers.packages as packages
    import touch_archive.models as models

    monkeypatch.setattr(models, "MAX_HEADER_ALLOC_BYTES", _SMALL_CAP)
    monkeypatch.setattr(packages, "MAX_HEADER_ALLOC_BYTES", _SMALL_CAP)


def _rpm(main_hsize: int, store: int) -> bytes:
    lead = b"\xed\xab\xee\xdb\x03\x00" + b"\0" * 90
    sig = b"\x8e\xad\xe8\x01" + b"\0" * 4 + struct.pack(">II", 0, 0)
    main = b"\x8e\xad\xe8\x01" + b"\0" * 4 + struct.pack(">II", 0, main_hsize)
    return lead + sig + main + b"\0" * store


def test_rpm_header_over_cap_within_file_is_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cap(monkeypatch)
    path = write_file(tmp_path, "big.rpm", _rpm(4 * _SMALL_CAP, 4 * _SMALL_CAP))
    _assert_left_alone(path, _scan(path))


def test_rpm_header_beyond_file_is_still_corrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cap(monkeypatch)
    path = write_file(tmp_path, "cut.rpm", _rpm(4 * _SMALL_CAP, 100))
    assert _scan(path).invalid_files == [path]


def _xar(comp: bytes, uncomp_len: int, tail: int = 0) -> bytes:
    header = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(comp) + tail, uncomp_len, 0)
    return header + comp


def test_xar_toc_over_cap_within_file_is_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cap(monkeypatch)
    toc = b"<?xml version='1.0'?><xar><toc>" + b" " * 4000 + b"</toc></xar>"
    comp = zlib.compress(toc) + os.urandom(2 * _SMALL_CAP)
    path = write_file(tmp_path, "big.xar", _xar(comp, len(toc)))
    _assert_left_alone(path, _scan(path))


def test_xar_toc_beyond_file_is_still_corrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cap(monkeypatch)
    comp = zlib.compress(b"<xar><toc></toc></xar>")
    path = write_file(tmp_path, "cut.xar", _xar(comp, 30, tail=4 * _SMALL_CAP))
    assert _scan(path).invalid_files == [path]


# --- I3: --delete-empty only for flaggable extensions plus .iso and .dmg ------


@pytest.mark.parametrize("name", ["design.vhd", "libfoo.a", "setup.pkg", "notes.arc"])
def test_delete_empty_keeps_ambiguous_extensions(tmp_path: Path, name: str) -> None:
    path = write_file(tmp_path, name, b"")
    stats = Scanner(TouchConfig(delete_empty_files=True)).scan(tmp_path)
    assert path.exists()
    assert stats.deleted_empty == 0
    assert stats.invalid_files == []


@pytest.mark.parametrize("name", ["x.zip", "x.iso", "x.dmg", "x.tar.gz"])
def test_delete_empty_removes_archive_extensions(tmp_path: Path, name: str) -> None:
    path = write_file(tmp_path, name, b"")
    stats = Scanner(TouchConfig(delete_empty_files=True)).scan(tmp_path)
    assert not path.exists()
    assert stats.deleted_empty == 1
