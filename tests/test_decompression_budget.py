"""Tests for the decompression work budget (ratio limit).

Decompression stops once the output exceeds both
``DECOMPRESSION_RATIO_FLOOR_BYTES`` and ``MAX_DECOMPRESSION_RATIO`` times the
compressed size. The file is then skipped: never recorded invalid, never
touched. The limits are monkeypatched small so the bombs here are tiny.
"""

from __future__ import annotations

import bz2
import io
import logging
import os
import tarfile
import time
from pathlib import Path

import pytest
from conftest import NEW_TS, OLD_TS, data_path, make_source, write_file

import touch_archive.models as models
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.packages import ArHandler
from touch_archive.handlers.tar_family import CompressedStreamHandler
from touch_archive.models import FileType, TouchConfig
from touch_archive.scanner import Scanner
from touch_archive.streams import DecompressionLimitError, open_decompressed

FLOOR = 256 * 1024
BOMB_MEMBER = 8 * 1024 * 1024
BEFORE = 1_600_000_000.0


@pytest.fixture
def small_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shrink the floor to 256 KiB and the ratio to 10."""
    monkeypatch.setattr(models, "DECOMPRESSION_RATIO_FLOOR_BYTES", FLOOR)
    monkeypatch.setattr(models, "MAX_DECOMPRESSION_RATIO", 10)


def bomb_tar() -> bytes:
    """A well-formed tar with one 8 MiB member of zeros, dated NEW_TS."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo("zeros.bin")
        info.size = BOMB_MEMBER
        info.mtime = NEW_TS
        tar.addfile(info, io.BytesIO(bytes(BOMB_MEMBER)))
    return buf.getvalue()


def bomb_tar_bz2() -> bytes:
    """``bomb_tar`` compressed with bzip2 (a few hundred bytes)."""
    return bz2.compress(bomb_tar(), 9)


def build_ar(members: list[tuple[str, int, bytes]]) -> bytes:
    """Build a GNU ar archive from ``(name, mtime, data)``."""
    out = b"!<arch>\n"
    for name, mtime, data in members:
        header = (
            f"{name + '/':<16}{mtime:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n"
        )
        out += header.encode() + data + (b"\n" if len(data) % 2 else b"")
    return out


def test_limit_error_is_not_os_or_corrupt_error() -> None:
    assert not issubclass(DecompressionLimitError, OSError)
    assert not issubclass(DecompressionLimitError, CorruptArchiveError)
    assert not issubclass(DecompressionLimitError, tarfile.TarError)
    assert not issubclass(DecompressionLimitError, (ValueError, EOFError))


@pytest.mark.usefixtures("small_limits")
def test_open_decompressed_stops_past_the_budget() -> None:
    data = bomb_tar_bz2()
    stream = open_decompressed(io.BytesIO(data), FileType.BZIP2, len(data))
    with stream, pytest.raises(DecompressionLimitError):
        while stream.read(64 * 1024):
            pass


@pytest.mark.usefixtures("small_limits")
def test_open_decompressed_within_budget_reads_everything() -> None:
    payload = os.urandom(FLOOR // 2)
    data = bz2.compress(payload)
    stream = open_decompressed(io.BytesIO(data), FileType.BZIP2, len(data))
    with stream:
        assert stream.read() == payload


@pytest.mark.usefixtures("small_limits")
def test_tar_bz2_bomb_is_skipped_not_corrupt(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = write_file(tmp_path, "bomb.tar.bz2", bomb_tar_bz2())
    start = time.monotonic()
    with caplog.at_level(logging.WARNING, logger="touch_archive"):
        result = CompressedStreamHandler().newest_timestamp(
            make_source(path, FileType.BZIP2)
        )
    assert result is None
    assert time.monotonic() - start < 2.0
    assert any(
        "decompression ratio limit" in r.getMessage() and str(path) in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.usefixtures("small_limits")
def test_tar_bz2_bomb_scan_leaves_file_alone(tmp_path: Path) -> None:
    path = write_file(tmp_path, "bomb.tar.bz2", bomb_tar_bz2())
    os.utime(path, (BEFORE, BEFORE))
    stats = Scanner(TouchConfig()).scan(path)
    assert stats.invalid_files == []
    assert stats.touched == 0
    assert path.stat().st_mtime == BEFORE


def test_tar_bz2_without_limits_still_reads(tmp_path: Path) -> None:
    path = write_file(tmp_path, "bomb.tar.bz2", bomb_tar_bz2())
    result = CompressedStreamHandler().newest_timestamp(
        make_source(path, FileType.BZIP2)
    )
    assert result == NEW_TS


@pytest.mark.usefixtures("small_limits")
def test_deb_with_bomb_member_is_skipped_without_partial_time(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    data = build_ar(
        [
            ("debian-binary", OLD_TS, b"2.0\n"),
            ("data.tar.bz2", OLD_TS, bomb_tar_bz2()),
        ]
    )
    path = write_file(tmp_path, "pkg.deb", data)
    with caplog.at_level(logging.WARNING, logger="touch_archive"):
        result = ArHandler().newest_timestamp(make_source(path, FileType.AR))
    assert result is None
    assert any("decompression ratio limit" in r.getMessage() for r in caplog.records)
    os.utime(path, (BEFORE, BEFORE))
    stats = Scanner(TouchConfig()).scan(path)
    assert stats.invalid_files == []
    assert path.stat().st_mtime == BEFORE


def test_pure_python_decoder_is_budgeted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # hello.tar.Z expands well beyond 1x its size; a 1x budget must stop it.
    monkeypatch.setattr(models, "DECOMPRESSION_RATIO_FLOOR_BYTES", 1)
    monkeypatch.setattr(models, "MAX_DECOMPRESSION_RATIO", 1)
    path = data_path("hello.tar.Z")
    result = CompressedStreamHandler().newest_timestamp(
        make_source(path, FileType.COMPRESS_Z)
    )
    assert result is None
