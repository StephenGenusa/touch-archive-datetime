"""Modern archive handlers: 7-Zip, RAR, WARC and ZPAQ."""

from __future__ import annotations

import io
import logging
import lzma
import os
import re
import struct
import zlib
from datetime import datetime
from itertools import islice
from typing import BinaryIO, ClassVar, Final

import py7zr
import py7zr.exceptions
import rarfile

from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, ArchiveHandler, StreamHandler
from touch_archive.models import MAX_ARCHIVE_ENTRIES, ArchiveSource, FileType
from touch_archive.timestamps import (
    datetime_to_timestamp,
    newest_valid,
    parse_iso_datetime,
)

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


_WARC_LINE_CAP: Final[int] = 64 * 1024
_WARC_VERSION_LINE: Final[re.Pattern[bytes]] = re.compile(rb"WARC/\d+\.\d+\r?\n")
_WARC_HEADER_CAP: Final[int] = 1024 * 1024
_WARC_SKIP_CHUNK: Final[int] = 64 * 1024
_WARC_LENGTH: Final[re.Pattern[bytes]] = re.compile(rb"[0-9]{1,19}")


def _read_full(stream: BinaryIO, count: int) -> bytes:
    """Read up to ``count`` bytes, looping over short reads until EOF.

    Args:
        stream: Stream to read from.
        count: Bytes wanted (header-sized).

    Returns:
        The bytes read; shorter than ``count`` only at end of stream.
    """
    parts: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)


@REGISTRY.register
class WarcHandler(StreamHandler):
    """Handler for WARC web archives (``.warc`` and, via gzip, ``.warc.gz``).

    Each record is a version line, named header fields, a blank line, a
    block of exactly ``Content-Length`` bytes and a trailing blank line
    (``CRLF CRLF``; a bare ``LF LF`` is tolerated). The handler reads the
    headers, keeps ``WARC-Date`` and skips the block without inspecting or
    retaining it: with ``seek`` on plain files (after checking the length
    against the bytes remaining), otherwise by reading and discarding 64 KiB
    chunks, so a decompressor can feed it. A clean end of
    stream at a record boundary ends the walk; end of stream anywhere inside a
    record is corruption. Dates are ISO-8601 UTC as written by the crawler, so
    they are record creation times, not file mtimes. Layouts follow WARC 1.0
    and 1.1; fixtures are hand-written to that layout.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.WARC})
    stream_priority: ClassVar[int] = 10

    def matches_stream(self, head: bytes) -> bool:
        """Return whether ``head`` starts with a WARC version line.

        ``WARC/<digits>.<digits>`` must be followed by CRLF (or LF), so a TAR
        whose first member is a directory named ``WARC/`` does not match.

        Args:
            head: The first 512 bytes of the stream.
        """
        return _WARC_VERSION_LINE.match(head) is not None

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest ``WARC-Date`` in the file.

        Args:
            source: The detected WARC file.

        Returns:
            POSIX seconds, or ``None`` if no record has a valid date.

        Raises:
            CorruptArchiveError: If a record is malformed or truncated.
            OSError: If the file cannot be read.
        """
        with source.path.open("rb") as stream:
            return self.newest_from_stream(stream)

    def newest_from_stream(self, stream: BinaryIO) -> float | None:
        """Return the newest ``WARC-Date`` of a WARC read from ``stream``.

        Args:
            stream: Binary stream positioned at the start of the WARC.

        Returns:
            POSIX seconds, or ``None`` if no record has a valid date.

        Raises:
            CorruptArchiveError: If a record is malformed or truncated.
        """
        dates: list[float | None] = []
        for _ in range(MAX_ARCHIVE_ENTRIES):
            version = stream.readline(_WARC_LINE_CAP + 1)
            if not version:
                return newest_valid(dates)
            if not version.startswith(b"WARC/"):
                raise CorruptArchiveError("bad WARC version line")
            self._require_newline(version)
            date, length = self._read_headers(stream)
            dates.append(date)
            self._skip_block(stream, length)
            self._read_terminator(stream)
        logger.debug("WARC record limit reached; stopping the walk")
        return newest_valid(dates)

    @staticmethod
    def _require_newline(line: bytes) -> None:
        """Raise unless ``line`` is complete and within the line cap."""
        if len(line) > _WARC_LINE_CAP or not line.endswith(b"\n"):
            raise CorruptArchiveError("overlong or truncated WARC header line")

    def _read_headers(self, stream: BinaryIO) -> tuple[float | None, int]:
        """Read one header block.

        Args:
            stream: Stream positioned after the version line.

        Returns:
            The record's ``WARC-Date`` (or ``None``) and its content length.

        Raises:
            CorruptArchiveError: On a bad, truncated or oversized header
                block, or a missing or malformed ``Content-Length``.
        """
        date: float | None = None
        length: int | None = None
        used = 0
        while True:
            line = stream.readline(_WARC_LINE_CAP + 1)
            self._require_newline(line)
            used += len(line)
            if used > _WARC_HEADER_CAP:
                raise CorruptArchiveError("WARC header block too large")
            if line in (b"\r\n", b"\n"):
                break
            name, _, value = line.partition(b":")
            key = name.strip().lower()
            if key == b"warc-date":
                date = parse_iso_datetime(value.decode("latin-1"))
            elif key == b"content-length":
                text = value.strip()
                if _WARC_LENGTH.fullmatch(text) is None:
                    raise CorruptArchiveError("bad WARC Content-Length")
                length = int(text)
        if length is None:
            raise CorruptArchiveError("WARC record without Content-Length")
        return date, length

    @staticmethod
    def _skip_block(stream: BinaryIO, count: int) -> None:
        """Skip a record block without keeping it.

        Args:
            stream: Stream positioned at the block.
            count: Block length in bytes.

        Raises:
            CorruptArchiveError: If the stream ends inside the block.
        """
        if count and isinstance(stream, io.BufferedReader):
            raw = stream.raw
            if isinstance(raw, io.FileIO):
                remaining = os.fstat(raw.fileno()).st_size - stream.tell()
                if count > remaining:
                    raise CorruptArchiveError("WARC block runs past end of file")
                stream.seek(count, 1)
                return
        while count > 0:
            chunk = stream.read(min(count, _WARC_SKIP_CHUNK))
            if not chunk:
                raise CorruptArchiveError("truncated WARC block")
            count -= len(chunk)

    @staticmethod
    def _read_terminator(stream: BinaryIO) -> None:
        """Consume the blank line that ends a record.

        Args:
            stream: Stream positioned after the block.

        Raises:
            CorruptArchiveError: If it is missing or malformed.
        """
        tail = _read_full(stream, 2)
        if tail == b"\r\n":
            tail = _read_full(stream, 2)
            ok = tail == b"\r\n"
        else:
            ok = tail == b"\n\n"
        if not ok:
            raise CorruptArchiveError("missing WARC record terminator")


_ZPAQ_CHUNK: Final[int] = 1024 * 1024
_ZPAQ_MARKER: Final[re.Pattern[bytes]] = re.compile(rb"zPQ[\x01\x02]\x01")
_ZPAQ_NAME: Final[re.Pattern[bytes]] = re.compile(
    rb"\x01jDC([0-9]{14})[cdhi][0-9]{10}\x00"
)
_ZPAQ_NAME_LEN: Final[int] = 30


@REGISTRY.register
class ZpaqHandler(ArchiveHandler):
    """Handler for ZPAQ archives, using journaling transaction names only.

    Nothing is decompressed. A ZPAQ block is ``zPQ``, a level byte (1 or 2),
    a type byte (1), a little-endian ``hsize`` and ``hsize`` model bytes. The
    first segment follows: a ``0x01`` start byte, a NUL-terminated file name,
    a NUL-terminated comment and a reserved zero byte (libzpaq
    ``Compressor::startBlock`` and ``startSegment``). Journaling archives
    (zpaq 6.x and later) name each segment ``jDC`` + 14-digit ``YYYYMMDDHHMMSS``
    UTC + one of ``c``, ``d``, ``h``, ``i`` + a 10-digit number, so the file
    name of a transaction block carries its date uncompressed. The newest such
    date is returned. It is the time the transaction was added to the archive,
    not any file's own mtime. A valid archive with no such segment (a
    streaming archive) yields ``None``.

    Block sizes are not stored in the header, so the blocks cannot be walked
    without decoding the compressed data. The file is instead scanned in 1 MiB
    chunks for the five-byte block marker. A marker can also occur by chance
    inside compressed data, so each hit is accepted only if the ``hsize``-byte
    jump lands on a segment start whose name matches the journaling pattern
    exactly with a valid date. This is a heuristic: only the first segment of
    each block is read (journaling writes one per block, except for ``d``
    blocks, which still lead with a ``jDC`` name), and a forged name inside
    stored data could be accepted. At most ``MAX_ARCHIVE_ENTRIES`` hits are
    examined.

    The layout was confirmed against libzpaq source and the ZPAQ level 2
    specification, not against a real sample: no ``zpaq`` binary could be run
    here, so the layout is validated on synthetic fixtures only.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.ZPAQ})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest journaling transaction date.

        Args:
            source: The detected ZPAQ file.

        Returns:
            POSIX seconds, or ``None`` for a streaming archive without
            journaling names.

        Raises:
            CorruptArchiveError: If no ZPAQ block marker is found at all.
            OSError: If the file cannot be read.
        """
        dates: list[float | None] = []
        hits = 0
        with source.path.open("rb") as stream:
            pos = 0
            while hits < MAX_ARCHIVE_ENTRIES:
                stream.seek(pos)
                buf = stream.read(_ZPAQ_CHUNK + 4)
                final = len(buf) < _ZPAQ_CHUNK + 4
                for match in _ZPAQ_MARKER.finditer(buf):
                    if match.start() >= _ZPAQ_CHUNK and not final:
                        break
                    hits += 1
                    dates.append(self._segment_date(stream, pos + match.end()))
                    if hits >= MAX_ARCHIVE_ENTRIES:
                        break
                if final:
                    break
                pos += _ZPAQ_CHUNK
        if hits == 0:
            raise CorruptArchiveError("no ZPAQ block found")
        if hits >= MAX_ARCHIVE_ENTRIES:
            logger.debug("ZPAQ block limit reached; stopping the scan")
        return newest_valid(dates)

    @staticmethod
    def _segment_date(stream: BinaryIO, after_marker: int) -> float | None:
        """Return the journaling date of the first segment of a block.

        Args:
            stream: Seekable file.
            after_marker: Offset just past the five-byte block marker.

        Returns:
            POSIX seconds, or ``None`` if the candidate is not a journaling
            block with a valid date.
        """
        stream.seek(after_marker)
        raw_size = stream.read(2)
        if len(raw_size) != 2:
            return None
        (hsize,) = struct.unpack("<H", raw_size)
        stream.seek(hsize, 1)
        found = _ZPAQ_NAME.match(stream.read(_ZPAQ_NAME_LEN))
        if found is None:
            return None
        return parse_iso_datetime(found.group(1).decode("ascii"))
