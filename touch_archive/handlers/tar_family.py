"""TAR handler and the dispatcher for compressed-stream wrappers."""

from __future__ import annotations

import io
import logging
import re
import struct
import tarfile
import zlib
from collections.abc import Buffer
from itertools import islice
from typing import BinaryIO, ClassVar, Final

from dateutil import parser as dateutil_parser

import touch_archive.models as models
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import (
    REGISTRY,
    ArchiveHandler,
    HandlerRegistry,
    StreamHandler,
)
from touch_archive.models import MAX_ARCHIVE_ENTRIES, ArchiveSource, FileType
from touch_archive.streams import DecompressionLimitError, open_decompressed
from touch_archive.timestamps import datetime_to_timestamp, newest_valid

logger: Final[logging.Logger] = logging.getLogger("touch_archive")

_BLOCK: Final[int] = 512
_CHECKSUM_FIELD: Final[slice] = slice(148, 156)
_GEM_METADATA: Final[str] = "metadata.gz"
_GEM_DATE: Final[re.Pattern[bytes]] = re.compile(rb"date:(.{0,50}?)\r?\n")
_GZIP_MAGIC: Final[bytes] = b"\x1f\x8b"
_PURE_PYTHON_TYPES: Final[frozenset[FileType]] = frozenset(
    {FileType.LZ4, FileType.LZIP, FileType.COMPRESS_Z}
)


_HEADER_PAYLOAD_TYPES: Final[frozenset[bytes]] = frozenset(
    {
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
    }
)


class _GuardedTarInfo(tarfile.TarInfo):
    """``TarInfo`` that refuses header payloads above the allocation cap.

    ``tarfile`` reads a pax or GNU long-name payload into memory in full
    before parsing it (in 1 MiB chunks on Python 3.13+, in one read before
    that), so an absurd declared size would otherwise be allocated. The size
    is checked in ``_proc_member``, the documented extension point, before any
    payload byte is read; the subclass is used for every following header too.
    """

    def _proc_member(self, archive: tarfile.TarFile) -> tarfile.TarInfo:
        """Reject an oversized header payload, then process as usual.

        Raises:
            CorruptArchiveError: If a pax or GNU long-name header declares
                more than ``MAX_HEADER_ALLOC_BYTES``.
        """
        if (
            self.type in _HEADER_PAYLOAD_TYPES
            and self.size > models.MAX_HEADER_ALLOC_BYTES
        ):
            raise CorruptArchiveError(f"TAR header payload of {self.size} bytes")
        processed: tarfile.TarInfo = super()._proc_member(archive)  # type: ignore[misc]
        return processed


class _PrefixedStream(io.RawIOBase):
    """Replay ``head`` and then continue with ``stream``."""

    def __init__(self, head: bytes, stream: BinaryIO) -> None:
        super().__init__()
        self._head = head
        self._off = 0
        self._stream = stream

    def readable(self) -> bool:
        """Return ``True``."""
        return True

    def readinto(self, buffer: Buffer) -> int:
        """Fill ``buffer`` from the head, then from the stream."""
        view = memoryview(buffer).cast("B")
        if self._off < len(self._head):
            count = min(len(view), len(self._head) - self._off)
            view[:count] = self._head[self._off : self._off + count]
            self._off += count
            return count
        data = self._stream.read(len(view))
        view[: len(data)] = data
        return len(data)


def _read_head(stream: BinaryIO) -> bytes:
    """Read up to 512 bytes, looping over short reads.

    Args:
        stream: Decompressed stream.
    """
    head = b""
    while len(head) < _BLOCK:
        chunk = stream.read(_BLOCK - len(head))
        if not chunk:
            break
        head += chunk
    return head


def _header_checksum_matches(head: bytes) -> bool:
    """Return whether a 512-byte block carries a valid TAR header checksum.

    Args:
        head: At least 512 bytes of data.
    """
    if len(head) < _BLOCK:
        return False
    stored = head[_CHECKSUM_FIELD].strip(b"\0 ")
    try:
        expected = int(stored, 8)
    except ValueError:
        return False
    block = head[:_BLOCK]
    blank = block[:148] + b" " * 8 + block[156:]
    unsigned = sum(blank)
    signed = sum(b - 256 if b > 127 else b for b in blank)
    return expected in (unsigned, signed)


def _gem_date(compressed: bytes) -> float | None:
    """Return the ``date:`` field of a gem's gzipped ``metadata``.

    Args:
        compressed: The ``metadata.gz`` member bytes.

    Returns:
        POSIX seconds, or ``None`` if absent or unreadable.
    """
    decoder = zlib.decompressobj(wbits=31)
    try:
        metadata = decoder.decompress(compressed, models.MAX_HEADER_ALLOC_BYTES)
    except zlib.error as exc:
        logger.debug("bad gem metadata.gz: %s", exc)
        return None
    match = _GEM_DATE.search(metadata)
    if match is None:
        return None
    text = match.group(1).decode("utf-8", errors="replace").strip()
    if not text:
        return None
    try:
        return datetime_to_timestamp(dateutil_parser.parse(text))
    except (ValueError, OverflowError):
        return None


@REGISTRY.register
class TarHandler(StreamHandler):
    """Handler for TAR archives, plain or read from a decompressed stream.

    The archive is read in pure streaming mode (no seeks). When no member has
    a usable mtime, a Ruby gem's ``metadata.gz`` date is used. Data after the
    tar end-of-archive marker is not deliberately read; a decompression error
    that surfaces while reading the archive, including a bad trailer on a small
    stream, is still reported as corrupt.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.TAR})
    stream_priority: ClassVar[int] = 100

    def matches_stream(self, head: bytes) -> bool:
        """Return whether ``head`` is a TAR header block.

        Args:
            head: The first 512 bytes of the stream.
        """
        if head[257:262] == b"ustar":
            return True
        return _header_checksum_matches(head)

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest member mtime.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if none is available.

        Raises:
            CorruptArchiveError: If the TAR structure is bad.
            OSError: If the file cannot be read.
        """
        with source.path.open("rb") as stream:
            return self.newest_from_stream(stream)

    def newest_from_stream(self, stream: BinaryIO) -> float | None:
        """Return the newest member mtime of a TAR read from ``stream``.

        Args:
            stream: Binary stream positioned at the start of the TAR.

        Returns:
            POSIX seconds, or ``None`` if none is available.

        Raises:
            CorruptArchiveError: If the TAR structure is bad or truncated.
        """
        mtimes: list[float] = []
        gem_meta: bytes | None = None
        try:
            with tarfile.open(
                fileobj=stream, mode="r|", tarinfo=_GuardedTarInfo
            ) as archive:
                for member in islice(archive, MAX_ARCHIVE_ENTRIES):
                    mtimes.append(float(member.mtime))
                    if (
                        member.name.removeprefix("./") == _GEM_METADATA
                        and member.isfile()
                        and gem_meta is None
                        and member.size <= models.MAX_HEADER_ALLOC_BYTES
                    ):
                        extracted = archive.extractfile(member)
                        if extracted is not None:
                            gem_meta = extracted.read()
        except (tarfile.TarError, EOFError, ValueError, OverflowError) as exc:
            raise CorruptArchiveError(f"bad TAR stream: {exc}") from exc
        newest = newest_valid(mtimes)
        if newest is None and gem_meta is not None:
            return newest_valid([_gem_date(gem_meta)])
        return newest


@REGISTRY.register
class CompressedStreamHandler(ArchiveHandler):
    """Handler for compressed wrappers around TAR, CPIO, WARC and other data.

    It decompresses in a streaming fashion, peeks the first 512 bytes and hands
    the stream to the registered stream handler that recognises it. A gzip file
    with no recognised content yields the gzip header MTIME. A stream that
    exceeds the decompression ratio budget is skipped (``None``, with a
    warning); it is never reported corrupt.

    Attributes:
        registry: Registry used to find the inner handler; the global one when
            ``None`` was given.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset(
        {
            FileType.GZIP,
            FileType.BZIP2,
            FileType.XZ,
            FileType.ZSTD,
            FileType.LZMA,
            FileType.LZIP,
            FileType.LZ4,
            FileType.COMPRESS_Z,
        }
    )

    def __init__(self, registry: HandlerRegistry | None = None) -> None:
        """Create the handler.

        Args:
            registry: Registry of stream handlers; defaults to ``REGISTRY``.
        """
        self._registry = registry

    @property
    def registry(self) -> HandlerRegistry:
        """The registry searched for inner stream handlers."""
        return self._registry if self._registry is not None else REGISTRY

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest timestamp of the data inside the stream.

        Args:
            source: The detected compressed file.

        Returns:
            POSIX seconds, or ``None`` if none is available or the
            decompression ratio limit was exceeded.

        Raises:
            CorruptArchiveError: If the compressed or inner data is corrupt.
            OSError: If the file cannot be read.
        """
        if (
            source.file_type in _PURE_PYTHON_TYPES
            and source.size > models.MAX_PURE_PYTHON_STREAM_BYTES
        ):
            logger.debug("Skipping oversized %s: %s", source.ext, source.path)
            return None
        try:
            with source.path.open("rb") as raw:
                try:
                    stream = open_decompressed(raw, source.file_type, source.size)
                except LookupError:
                    logger.debug("zstd unavailable, skipping %s", source.path)
                    return None
                with stream:
                    head = _read_head(stream)
                    if not head:
                        return None
                    handler = self.registry.find_stream_handler(head)
                    if handler is not None:
                        replay = io.BufferedReader(_PrefixedStream(head, stream))
                        return handler.newest_from_stream(replay)
        except DecompressionLimitError as exc:
            logger.warning(
                "%s: skipped, decompression ratio limit exceeded (%s)",
                source.path,
                exc,
            )
            return None
        if source.file_type is FileType.GZIP:
            return self._gzip_header_time(source)
        return None

    @staticmethod
    def _gzip_header_time(source: ArchiveSource) -> float | None:
        """Return the gzip header MTIME field.

        Args:
            source: The gzip file.

        Returns:
            POSIX seconds, or ``None`` if zero or invalid.
        """
        with source.path.open("rb") as handle:
            header = handle.read(10)
        if len(header) < 8 or header[:2] != _GZIP_MAGIC:
            return None
        (mtime,) = struct.unpack("<I", header[4:8])
        return newest_valid([float(mtime)])
