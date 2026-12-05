"""Modern archive handlers: 7-Zip and RAR."""

from __future__ import annotations

import logging
import lzma
import struct
import zlib
from datetime import datetime
from itertools import islice
from typing import ClassVar, Final

import py7zr
import py7zr.exceptions
import rarfile

from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, ArchiveHandler
from touch_archive.models import MAX_ARCHIVE_ENTRIES, ArchiveSource, FileType
from touch_archive.timestamps import datetime_to_timestamp, newest_valid

logger: Final[logging.Logger] = logging.getLogger("touch_archive")


@REGISTRY.register
class SevenZipHandler(ArchiveHandler):
    """Handler for 7-Zip archives, read through ``py7zr`` headers only."""

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.SEVENZIP})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest member modification time.

        Args:
            source: The detected 7-Zip archive.

        Returns:
            POSIX seconds, or ``None`` if password-protected, unsupported or
            without valid dates.

        Raises:
            CorruptArchiveError: If the archive structure is bad.
            OSError: If the file cannot be read.
        """
        try:
            with py7zr.SevenZipFile(source.path, "r") as archive:
                members = islice(archive.files, MAX_ARCHIVE_ENTRIES)
                return newest_valid(
                    None if f.lastwritetime is None else f.lastwritetime.totimestamp()
                    for f in members
                )
        except py7zr.PasswordRequired:
            logger.debug("Skipping password-protected 7z: %s", source.path)
            return None
        except (py7zr.UnsupportedCompressionMethodError, NotImplementedError):
            return None
        except (
            py7zr.Bad7zFile,
            py7zr.DecompressionError,
            py7zr.DecompressionBombError,
            py7zr.exceptions.CrcError,
            lzma.LZMAError,
            zlib.error,
            ValueError,
            KeyError,
            IndexError,
            EOFError,
            OverflowError,
            struct.error,
        ) as exc:
            raise CorruptArchiveError(str(exc)) from exc


@REGISTRY.register
class RarHandler(ArchiveHandler):
    """Handler for RAR 4 and RAR 5 archives, read through ``rarfile`` headers.

    No ``unrar`` binary is needed or run. There is no RAR writer, so the tests
    cover only garbage and signature-only bodies; the positive path (valid
    member dates) is covered by v2 behaviour only.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.RAR})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest member modification time.

        Args:
            source: The detected RAR archive.

        Returns:
            POSIX seconds, or ``None`` if the headers are encrypted, the file
            is a later volume of a multi-volume set, or no member has a date.

        Raises:
            CorruptArchiveError: If the archive structure is bad.
            OSError: If the file cannot be read.
        """
        try:
            with rarfile.RarFile(source.path, errors="strict") as archive:
                members = islice(archive.infolist(), MAX_ARCHIVE_ENTRIES)
                return newest_valid(self._member_time(m) for m in members)
        except (rarfile.PasswordRequired, rarfile.NeedFirstVolume):
            logger.debug("Skipping encrypted or multi-volume RAR: %s", source.path)
            return None
        except (rarfile.BadRarFile, rarfile.NotRarFile) as exc:
            raise CorruptArchiveError(str(exc)) from exc
        except (
            ValueError,
            IndexError,
            EOFError,
            OverflowError,
            struct.error,
        ) as exc:
            raise CorruptArchiveError(str(exc)) from exc
        except rarfile.Error as exc:
            logger.debug("RAR unsupported for %s: %s", source.path, exc)
            return None

    @staticmethod
    def _member_time(info: rarfile.RarInfo) -> float | None:
        """Return a member's time from ``mtime`` or its DOS ``date_time``."""
        ts = datetime_to_timestamp(info.mtime)
        if ts is None and info.date_time:
            try:
                ts = datetime_to_timestamp(datetime(*info.date_time))
            except ValueError:
                ts = None
        return ts
