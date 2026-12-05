"""Tests for the 7-Zip and RAR handlers."""

from __future__ import annotations

import io
import os
from pathlib import Path

import py7zr
import pytest
from conftest import NEW_TS, OLD_TS, assert_robust, make_source, write_file

from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY
from touch_archive.handlers.modern import RarHandler, SevenZipHandler
from touch_archive.models import FileType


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
