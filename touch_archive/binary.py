"""Bounds-checked binary reader for parsing archive headers."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Any, BinaryIO

from touch_archive.errors import CorruptArchiveError
from touch_archive.models import MAX_HEADER_ALLOC_BYTES


class BinaryReader:
    """Wrap a seekable binary stream with checked reads and seeks.

    Attributes:
        size: Total size of the underlying data in bytes.
    """

    def __init__(self, stream: BinaryIO, size: int) -> None:
        """Initialise the reader.

        Args:
            stream: Seekable binary stream.
            size: Total size of the stream in bytes.
        """
        self._stream = stream
        self.size = size

    @classmethod
    def open(cls, path: Path) -> AbstractContextManager[BinaryReader]:
        """Open a file as a reader, closing it on exit.

        Args:
            path: File to open.

        Returns:
            A context manager yielding a ``BinaryReader``.
        """
        return cls._open(path)

    @classmethod
    @contextmanager
    def _open(cls, path: Path) -> Iterator[BinaryReader]:
        with path.open("rb") as handle:
            yield cls(handle, path.stat().st_size)

    def tell(self) -> int:
        """Return the current offset."""
        return self._stream.tell()

    def seek(self, offset: int) -> None:
        """Seek to an absolute offset.

        Args:
            offset: Target offset, within ``0..size``.

        Raises:
            CorruptArchiveError: If the offset is outside the data.
        """
        if offset < 0 or offset > self.size:
            raise CorruptArchiveError(f"seek to {offset} outside 0..{self.size}")
        self._stream.seek(offset)

    def skip(self, count: int) -> None:
        """Skip forward by ``count`` bytes.

        Args:
            count: Number of bytes to skip.

        Raises:
            CorruptArchiveError: If the target is outside the data.
        """
        if count < 0:
            raise CorruptArchiveError(f"negative skip {count}")
        self.seek(self.tell() + count)

    def read_exact(self, count: int) -> bytes:
        """Read exactly ``count`` bytes.

        Args:
            count: Number of bytes to read.

        Returns:
            The bytes read.

        Raises:
            CorruptArchiveError: On a short read, a negative count, or a count
                above ``MAX_HEADER_ALLOC_BYTES``.
        """
        if (
            count < 0
            or count > MAX_HEADER_ALLOC_BYTES
            or count > self.size - self.tell()
        ):
            raise CorruptArchiveError(f"refusing to read {count} bytes")
        data = self._stream.read(count)
        if len(data) != count:
            raise CorruptArchiveError(f"short read: wanted {count}, got {len(data)}")
        return data

    def unpack(self, fmt: str) -> tuple[Any, ...]:
        """Read and unpack a struct.

        Args:
            fmt: A ``struct`` format string.

        Returns:
            The unpacked values.
        """
        return struct.unpack(fmt, self.read_exact(struct.calcsize(fmt)))

    def read_cstring(self, max_length: int = 512) -> bytes:
        """Read a NUL-terminated string.

        Args:
            max_length: Maximum bytes to scan for the terminator.

        Returns:
            The bytes before the NUL.

        Raises:
            CorruptArchiveError: If no NUL is found within ``max_length``.
        """
        start = self.tell()
        limit = min(max_length, self.size - start, MAX_HEADER_ALLOC_BYTES)
        chunk = self._stream.read(max(limit, 0))
        end = chunk.find(b"\x00")
        if end < 0:
            raise CorruptArchiveError("unterminated string")
        self._stream.seek(start + end + 1)
        return chunk[:end]

    def advance_to(self, next_offset: int, *, current: int) -> None:
        """Seek to the next record, requiring strict forward progress.

        Args:
            next_offset: Offset of the next record.
            current: Offset of the current record.

        Raises:
            CorruptArchiveError: Unless ``current < next_offset <= size``.
        """
        if not current < next_offset <= self.size:
            raise CorruptArchiveError(
                f"no forward progress: {current} -> {next_offset} (size {self.size})"
            )
        self._stream.seek(next_offset)
