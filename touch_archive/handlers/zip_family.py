"""ZIP-family handlers: ZIP and ZIP-based packages, CRX, JMOD and ZIP-SFX."""

from __future__ import annotations

import logging
import struct
import zipfile
from datetime import datetime
from itertools import islice
from typing import ClassVar, Final

from touch_archive.binary import BinaryReader
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, ArchiveHandler
from touch_archive.models import MAX_ARCHIVE_ENTRIES, ArchiveSource, FileType
from touch_archive.timestamps import datetime_to_timestamp, newest_valid

logger: Final[logging.Logger] = logging.getLogger("touch_archive")

_CRX_MAGIC = b"Cr24"
_ZIP_LOCAL_MAGIC = b"PK"


def _member_timestamp(date_time: tuple[int, int, int, int, int, int]) -> float | None:
    """Convert a ZIP member's local DOS date tuple to a timestamp.

    Args:
        date_time: ``(year, month, day, hour, minute, second)``.

    Returns:
        POSIX seconds, or ``None`` if the date is invalid.
    """
    try:
        return datetime_to_timestamp(datetime(*date_time))
    except ValueError:
        return None


class ZipScanningHandler(ArchiveHandler):
    """Shared member scanning for handlers backed by ``zipfile``."""

    def _validate_prefix(self, source: ArchiveSource) -> bool:
        """Validate any non-ZIP prefix before opening the archive.

        Args:
            source: The detected archive.

        Returns:
            ``False`` if the prefix is valid but unsupported, else ``True``.

        Raises:
            CorruptArchiveError: If the prefix is invalid.
        """
        return True

    def _scan(self, source: ArchiveSource) -> float | None:
        """Return the newest valid member time of the ZIP in ``source``.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if no member has a valid date.

        Raises:
            CorruptArchiveError: If the ZIP structure is unreadable.
            OSError: If the file cannot be read.
        """
        if not self._validate_prefix(source):
            return None
        try:
            with zipfile.ZipFile(source.path, "r") as archive:
                members = islice(archive.infolist(), MAX_ARCHIVE_ENTRIES)
                return newest_valid(_member_timestamp(m.date_time) for m in members)
        except NotImplementedError:
            return None
        except (
            zipfile.BadZipFile,
            zipfile.LargeZipFile,
            ValueError,
            struct.error,
            EOFError,
            OverflowError,
        ) as exc:
            raise CorruptArchiveError(str(exc)) from exc

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest member timestamp.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if none is available.

        Raises:
            CorruptArchiveError: If the archive is corrupt.
        """
        return self._scan(source)


@REGISTRY.register
class ZipHandler(ZipScanningHandler):
    """Handler for plain ZIP archives and JMOD (ZIP with a 4-byte prefix)."""

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.ZIP, FileType.JMOD})


@REGISTRY.register
class CrxHandler(ZipScanningHandler):
    """Handler for Chrome extensions (CRX2 and CRX3 headers before a ZIP).

    Any other CRX version is valid but unsupported and returns ``None``.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.CRX})

    def _validate_prefix(self, source: ArchiveSource) -> bool:
        """Check the CRX header and that a ZIP starts where it says.

        Args:
            source: The detected archive.

        Returns:
            ``False`` for a CRX version other than 2 or 3 (unsupported).

        Raises:
            CorruptArchiveError: If the header is invalid or inconsistent.
        """
        with BinaryReader.open(source.path) as reader:
            if reader.read_exact(4) != _CRX_MAGIC:
                raise CorruptArchiveError("bad CRX magic")
            (version,) = reader.unpack("<I")
            if version == 2:
                pubkey_len, sig_len = reader.unpack("<II")
                start = 16 + pubkey_len + sig_len
            elif version == 3:
                (header_size,) = reader.unpack("<I")
                start = 12 + header_size
            else:
                logger.debug("Unsupported CRX version %d: %s", version, source.path)
                return False
            if start + len(_ZIP_LOCAL_MAGIC) > reader.size:
                raise CorruptArchiveError("CRX header exceeds file size")
            reader.seek(start)
            if reader.read_exact(len(_ZIP_LOCAL_MAGIC)) != _ZIP_LOCAL_MAGIC:
                raise CorruptArchiveError("no ZIP after CRX header")
        return True


@REGISTRY.register
class ZipSfxHandler(ZipScanningHandler):
    """Handler for self-extracting ZIP executables.

    Any failure to read the ZIP returns ``None`` so the scanner can fall back
    to hachoir PE metadata.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.ZIP_SFX})
    hachoir_fallback: ClassVar[bool] = True

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest member timestamp, or ``None`` on any failure.

        Args:
            source: The detected executable.

        Returns:
            POSIX seconds, or ``None`` if the ZIP part cannot be read.
        """
        try:
            return self._scan(source)
        except CorruptArchiveError:
            return None
