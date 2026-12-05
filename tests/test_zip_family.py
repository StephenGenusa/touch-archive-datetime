"""Tests for the ZIP-family handlers."""

from __future__ import annotations

import io
import os
import struct
import sys
import zipfile
from datetime import datetime
from pathlib import Path

import pytest
from conftest import assert_robust, make_source, write_file

from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY
from touch_archive.handlers.zip_family import (
    CrxHandler,
    ZipHandler,
    ZipSfxHandler,
)
from touch_archive.models import FileType

NEW_LOCAL = datetime(2015, 6, 7, 8, 9, 10).timestamp()
OLD_DT = (2001, 2, 3, 4, 5, 6)
NEW_DT = (2015, 6, 7, 8, 9, 10)


def build_zip(members: list[tuple[str, tuple[int, ...]]]) -> bytes:
    """Build a ZIP with the given ``(name, date_time)`` members."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, date_time in members:
            archive.writestr(zipfile.ZipInfo(name, date_time), b"x")
    return buffer.getvalue()


def canonical_zip() -> bytes:
    """Return a ZIP holding ``old.txt`` and ``new.txt``."""
    return build_zip([("old.txt", OLD_DT), ("new.txt", NEW_DT)])


def zero_dates(data: bytes, name: bytes) -> bytes:
    """Patch the DOS date of member ``name`` to zero in both headers."""
    out = bytearray(data)
    for signature, date_offset, name_offset in (
        (b"PK\x03\x04", 12, 30),
        (b"PK\x01\x02", 14, 46),
    ):
        pos = 0
        while (pos := out.find(signature, pos)) >= 0:
            if out[pos + name_offset : pos + name_offset + len(name)] == name:
                out[pos + date_offset : pos + date_offset + 2] = b"\x00\x00"
            pos += 4
    return bytes(out)


def crx2(zip_bytes: bytes, pubkey: int = 5, sig: int = 7) -> bytes:
    """Prefix a ZIP with a CRX2 header."""
    header = b"Cr24" + struct.pack("<III", 2, pubkey, sig)
    return header + b"k" * pubkey + b"s" * sig + zip_bytes


def crx3(zip_bytes: bytes, header_size: int = 9) -> bytes:
    """Prefix a ZIP with a CRX3 header."""
    header = b"Cr24" + struct.pack("<II", 3, header_size)
    return header + b"h" * header_size + zip_bytes


def run(
    handler: ZipHandler | CrxHandler | ZipSfxHandler,
    file_type: FileType,
    tmp_path: Path,
    data: bytes,
    name: str = "a.bin",
) -> float | None:
    """Write ``data`` and run ``handler`` on it."""
    path = write_file(tmp_path, name, data)
    return handler.newest_timestamp(make_source(path, file_type))


def test_registered() -> None:
    """Every ZIP-family type has a handler."""
    assert isinstance(REGISTRY.get(FileType.ZIP), ZipHandler)
    assert isinstance(REGISTRY.get(FileType.JMOD), ZipHandler)
    assert isinstance(REGISTRY.get(FileType.CRX), CrxHandler)
    sfx = REGISTRY.get(FileType.ZIP_SFX)
    assert isinstance(sfx, ZipSfxHandler)
    assert sfx.hachoir_fallback is True


def test_zip_newest_member(tmp_path: Path) -> None:
    """The newest member wins, in local time."""
    result = run(ZipHandler(), FileType.ZIP, tmp_path, canonical_zip(), "a.zip")
    assert result == NEW_LOCAL


def test_zip_zero_date_member_skipped(tmp_path: Path) -> None:
    """A member dated 1980-00-00 loses to a valid member."""
    data = zero_dates(
        build_zip([("bad.txt", (1980, 1, 1, 0, 0, 0)), ("ok.txt", OLD_DT)]),
        b"bad.txt",
    )
    assert zipfile.ZipFile(io.BytesIO(data)).infolist()[0].date_time[1] == 0
    expected = datetime(*OLD_DT).timestamp()
    assert run(ZipHandler(), FileType.ZIP, tmp_path, data, "a.zip") == expected


def test_zip_future_member_ignored(tmp_path: Path) -> None:
    """A member dated 2107 loses to a valid member."""
    data = build_zip([("far.txt", (2107, 12, 31, 23, 59, 58)), ("ok.txt", OLD_DT)])
    expected = datetime(*OLD_DT).timestamp()
    assert run(ZipHandler(), FileType.ZIP, tmp_path, data, "a.zip") == expected


def test_zip_only_invalid_members(tmp_path: Path) -> None:
    """With no valid member the result is ``None``."""
    data = zero_dates(build_zip([("bad.txt", (1980, 1, 1, 0, 0, 0))]), b"bad.txt")
    assert run(ZipHandler(), FileType.ZIP, tmp_path, data, "a.zip") is None


def test_zip_truncated_is_corrupt(tmp_path: Path) -> None:
    """A truncated ZIP raises ``CorruptArchiveError``."""
    data = canonical_zip()[:-10]
    with pytest.raises(CorruptArchiveError):
        run(ZipHandler(), FileType.ZIP, tmp_path, data, "a.zip")


def test_zip_empty_file_is_corrupt(tmp_path: Path) -> None:
    """An empty file raises ``CorruptArchiveError``."""
    with pytest.raises(CorruptArchiveError):
        run(ZipHandler(), FileType.ZIP, tmp_path, b"", "a.zip")


def test_zip_missing_file_raises_oserror(tmp_path: Path) -> None:
    """A vanished file raises ``OSError``, not ``CorruptArchiveError``."""
    path = tmp_path / "gone.zip"
    source = make_source(write_file(tmp_path, "gone.zip", b""), FileType.ZIP)
    path.unlink()
    with pytest.raises(OSError):
        ZipHandler().newest_timestamp(source)


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permissions and a non-root user",
)
def test_zip_unreadable_raises_permission_error(tmp_path: Path) -> None:
    """A chmod-000 file propagates ``PermissionError``."""
    path = write_file(tmp_path, "a.zip", canonical_zip())
    source = make_source(path, FileType.ZIP)
    path.chmod(0)
    try:
        with pytest.raises(PermissionError):
            ZipHandler().newest_timestamp(source)
    finally:
        path.chmod(0o644)


def test_zip_unsupported_version_returns_none(tmp_path: Path) -> None:
    """A ZIP needing an unsupported version is not corrupt."""
    data = bytearray(canonical_zip())
    pos = data.find(b"PK\x01\x02")
    data[pos + 6 : pos + 8] = struct.pack("<H", 99)
    assert run(ZipHandler(), FileType.ZIP, tmp_path, bytes(data), "a.zip") is None


def test_zip_entry_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only ``MAX_ARCHIVE_ENTRIES`` members are examined."""
    monkeypatch.setattr("touch_archive.handlers.zip_family.MAX_ARCHIVE_ENTRIES", 1)
    result = run(ZipHandler(), FileType.ZIP, tmp_path, canonical_zip(), "a.zip")
    assert result == datetime(*OLD_DT).timestamp()


def test_crx2(tmp_path: Path) -> None:
    """CRX2 header plus ZIP gives the member time."""
    result = run(CrxHandler(), FileType.CRX, tmp_path, crx2(canonical_zip()))
    assert result == NEW_LOCAL


def test_crx3(tmp_path: Path) -> None:
    """CRX3 header plus ZIP gives the member time."""
    result = run(CrxHandler(), FileType.CRX, tmp_path, crx3(canonical_zip()))
    assert result == NEW_LOCAL


def test_crx_unknown_version_is_none(tmp_path: Path) -> None:
    """An unknown CRX version is valid but unsupported: ``None``."""
    data = b"Cr24" + struct.pack("<II", 9, 4) + b"hhhh" + canonical_zip()
    assert run(CrxHandler(), FileType.CRX, tmp_path, data) is None


def test_crx_header_past_end(tmp_path: Path) -> None:
    """A header size pointing outside the file is corrupt."""
    data = b"Cr24" + struct.pack("<II", 3, 10_000_000) + canonical_zip()
    with pytest.raises(CorruptArchiveError):
        run(CrxHandler(), FileType.CRX, tmp_path, data)


def test_crx_start_not_zip(tmp_path: Path) -> None:
    """A computed start without ``PK`` is corrupt."""
    with pytest.raises(CorruptArchiveError):
        run(
            CrxHandler(),
            FileType.CRX,
            tmp_path,
            crx3(canonical_zip().replace(b"PK", b"XX", 1)),
        )


def test_crx_truncated_header(tmp_path: Path) -> None:
    """A CRX shorter than its header is corrupt."""
    with pytest.raises(CorruptArchiveError):
        run(CrxHandler(), FileType.CRX, tmp_path, b"Cr24\x02\x00")


def test_crx_truncated_zip(tmp_path: Path) -> None:
    """A CRX whose ZIP is cut short is corrupt."""
    with pytest.raises(CorruptArchiveError):
        run(CrxHandler(), FileType.CRX, tmp_path, crx3(canonical_zip())[:-10])


def test_jmod(tmp_path: Path) -> None:
    """``JM\\x01\\x00`` prefix plus ZIP gives the member time."""
    data = b"JM\x01\x00" + canonical_zip()
    assert run(ZipHandler(), FileType.JMOD, tmp_path, data, "a.jmod") == NEW_LOCAL


def test_sfx(tmp_path: Path) -> None:
    """An ``MZ`` stub plus ZIP gives the member time."""
    data = b"MZ" + b"\x00" * 200 + canonical_zip()
    assert run(ZipSfxHandler(), FileType.ZIP_SFX, tmp_path, data) == NEW_LOCAL


def test_sfx_broken_tail_returns_none(tmp_path: Path) -> None:
    """A broken ZIP tail yields ``None`` rather than an exception."""
    data = b"MZ" + b"\x00" * 200 + canonical_zip()[:-10]
    assert run(ZipSfxHandler(), FileType.ZIP_SFX, tmp_path, data) is None


def test_robust_zip(tmp_path: Path) -> None:
    """The ZIP handler survives truncated and mutated input."""
    assert_robust(ZipHandler(), FileType.ZIP, canonical_zip(), tmp_path, name="r.zip")


def test_robust_crx3(tmp_path: Path) -> None:
    """The CRX handler survives truncated and mutated input."""
    assert_robust(
        CrxHandler(), FileType.CRX, crx3(canonical_zip()), tmp_path, name="r.crx"
    )
