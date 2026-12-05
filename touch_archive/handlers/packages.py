"""Package format handlers: CAB, ar/deb, RPM, cpio and xar.

Byte layouts were checked against real samples and independent oracles
(``cabextract -l``, ``ar tv``, ``dpkg-deb -c``, ``cpio -tv``, ``7z l -slt`` and
the ``rpmfile`` package). The spec's CAB ``CFHEADER`` struct is
``<4sIIIIIBBHHHHH`` (36 bytes); no other layout needed correcting.
"""

from __future__ import annotations

import io
import logging
import re
import struct
import zlib
from collections.abc import Buffer, Iterator
from typing import BinaryIO, ClassVar, Final

from touch_archive.binary import BinaryReader
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, ArchiveHandler, StreamHandler
from touch_archive.models import (
    MAX_ARCHIVE_ENTRIES,
    MAX_HEADER_ALLOC_BYTES,
    ArchiveSource,
    FileType,
)
from touch_archive.streams import DecompressionLimitError, open_decompressed
from touch_archive.timestamps import (
    dos_datetime_to_timestamp,
    newest_valid,
    parse_iso_datetime,
)
from touch_archive.xmlsafe import parse_xml

logger: Final[logging.Logger] = logging.getLogger("touch_archive")
_CHUNK: Final[int] = 64 * 1024
_HEAD_BYTES: Final[int] = 512


def _skip_stream(stream: BinaryIO, count: int, what: str) -> None:
    """Discard ``count`` bytes from a stream in bounded chunks.

    Args:
        stream: Stream to read from.
        count: Bytes to discard.
        what: Description used in the error message.

    Raises:
        CorruptArchiveError: If the stream ends first.
    """
    while count > 0:
        chunk = stream.read(min(count, _CHUNK))
        if not chunk:
            raise CorruptArchiveError(f"truncated {what}")
        count -= len(chunk)


def _read_stream(stream: BinaryIO, count: int, what: str) -> bytes:
    """Read exactly ``count`` bytes from a stream, looping over short reads.

    Args:
        stream: Stream to read from.
        count: Bytes wanted (small, header-sized).
        what: Description used in the error message.

    Raises:
        CorruptArchiveError: If the stream ends first.
    """
    parts: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise CorruptArchiveError(f"truncated {what}")
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)


# --- CAB --------------------------------------------------------------------


@REGISTRY.register
class CabHandler(ArchiveHandler):
    """Handler for Microsoft Cabinet files (DOS local-time entry dates).

    Fixtures: ``pkg_cab_1.cab`` is a real file from the libarchive test suite
    (BSD licence), verified with ``cabextract -l``. The ``CFHEADER`` is
    ``<4sIIIIIBBHHHHH``; ``coffFiles`` is an absolute offset, so the optional
    reserve fields (flag ``0x0004``) never need parsing.

    InstallShield cabinets (``ISc(`` magic, e.g. ``data1.cab``) are a different,
    undocumented format sharing the extension: they are detected as CAB so they
    are never reported corrupt, and return ``None`` (valid, unsupported).
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.CAB})

    _INSTALLSHIELD_MAGIC: ClassVar[bytes] = b"ISc("

    _HEADER: ClassVar[str] = "<4sIIIIIBBHHHHH"
    _FILE: ClassVar[str] = "<IIHHHH"
    _MAX_NAME: ClassVar[int] = 512

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest file date in the cabinet.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if no entry has a valid date or the
            file is an InstallShield cabinet.

        Raises:
            CorruptArchiveError: If the structure is bad or truncated.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            magic = reader.read_exact(min(4, reader.size))
            if magic == self._INSTALLSHIELD_MAGIC:
                logger.debug("InstallShield cabinet not supported: %s", source.path)
                return None
            reader.seek(0)
            fields = reader.unpack(self._HEADER)
            if fields[0] != b"MSCF":
                raise CorruptArchiveError("bad CAB signature")
            coff_files: int = fields[4]
            count: int = fields[9]
            min_entry = struct.calcsize(self._FILE) + 1
            if (
                coff_files < struct.calcsize(self._HEADER)
                or count > MAX_ARCHIVE_ENTRIES
                or coff_files + count * min_entry > reader.size
            ):
                raise CorruptArchiveError("bad CAB file table")
            reader.seek(coff_files)
            candidates: list[float | None] = []
            for _ in range(count):
                _, _, _, date, time_, _ = reader.unpack(self._FILE)
                reader.read_cstring(self._MAX_NAME)
                candidates.append(dos_datetime_to_timestamp(date, time_))
        return newest_valid(candidates)


# --- ar / deb ---------------------------------------------------------------


class _Window(io.RawIOBase):
    """Read-only view of ``[start, start + size)`` of an open file.

    Closing the window does not close the underlying file.
    """

    def __init__(self, handle: BinaryIO, start: int, size: int) -> None:
        super().__init__()
        self._handle = handle
        self._start = start
        self._size = size
        self._pos = 0

    def readable(self) -> bool:
        """Return ``True``."""
        return True

    def readinto(self, buffer: Buffer) -> int:
        """Fill ``buffer`` from the window, stopping at its end."""
        view = memoryview(buffer).cast("B")
        want = min(len(view), self._size - self._pos)
        if want <= 0:
            return 0
        self._handle.seek(self._start + self._pos)
        data = self._handle.read(want)
        view[: len(data)] = data
        self._pos += len(data)
        return len(data)


class _Replay(io.RawIOBase):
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


_DEB_COMPRESSED: Final[frozenset[FileType]] = frozenset(
    {FileType.GZIP, FileType.BZIP2, FileType.XZ, FileType.ZSTD, FileType.LZMA}
)
_DEB_INNER_PREFIXES: Final[tuple[bytes, ...]] = (b"data.tar", b"control.tar")


@REGISTRY.register
class ArHandler(ArchiveHandler):
    """Handler for ``ar`` archives, including ``.deb`` packages.

    For ``.deb`` files the newest mtime inside the ``data.tar*`` and
    ``control.tar*`` members is preferred; the outer member mtimes are used when
    the inner members yield nothing or cannot be recognised. Inner members are
    read through a bounded window of the open file and decompressed in memory.
    Thin archives are not supported. GNU ``//`` and ``/`` members and BSD
    ``#1/<len>`` names are handled. If an inner member exceeds the
    decompression ratio budget the whole file is skipped (``None``, with a
    warning), so no partial timestamp is applied.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.AR})

    _MAGIC: ClassVar[bytes] = b"!<arch>\n"
    _HEADER_SIZE: ClassVar[int] = 60

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest member mtime.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if none is available or an inner
            stream exceeded the decompression ratio limit.

        Raises:
            CorruptArchiveError: If the structure or an inner stream is bad.
            OSError: If the file cannot be read.
        """
        try:
            return self._scan(source)
        except DecompressionLimitError as exc:
            logger.warning(
                "%s: skipped, decompression ratio limit exceeded (%s)",
                source.path,
                exc,
            )
            return None

    def _scan(self, source: ArchiveSource) -> float | None:
        """Walk the members; see :meth:`newest_timestamp`.

        Raises:
            CorruptArchiveError: If the structure or an inner stream is bad.
            DecompressionLimitError: If an inner stream exceeds its budget.
            OSError: If the file cannot be read.
        """
        outer: list[float | None] = []
        inner: list[float | None] = []
        with source.path.open("rb") as handle:
            reader = BinaryReader(handle, source.size)
            if reader.read_exact(len(self._MAGIC)) != self._MAGIC:
                raise CorruptArchiveError("bad ar signature")
            for _ in range(MAX_ARCHIVE_ENTRIES):
                position = reader.tell()
                remaining = reader.size - position
                if remaining == 0:
                    break
                if remaining < self._HEADER_SIZE:
                    raise CorruptArchiveError("truncated ar member header")
                header = reader.read_exact(self._HEADER_SIZE)
                if header[58:60] != b"`\n":
                    raise CorruptArchiveError("bad ar member terminator")
                mtime = self._decimal(header[16:28], allow_blank=True)
                size = self._decimal(header[48:58], allow_blank=False)
                assert size is not None
                start = position + self._HEADER_SIZE
                if size > reader.size - start:
                    raise CorruptArchiveError("ar member extends past end of file")
                member_size = size
                member_end = start + size
                if mtime:
                    outer.append(float(mtime))
                name = header[:16].rstrip(b" ")
                if name.startswith(b"#1/"):
                    name_len = self._decimal(name[3:], allow_blank=False)
                    assert name_len is not None
                    if name_len > size:
                        raise CorruptArchiveError("ar name longer than member")
                    name = self._read_at(reader, start, name_len)
                    start += name_len
                    size -= name_len
                name = name.rstrip(b"\0").removesuffix(b"/")
                if name.startswith(_DEB_INNER_PREFIXES):
                    ext = ".tar.lzma" if name.endswith(b".lzma") else ""
                    inner.append(self._inner_newest(handle, start, size, ext))
                reader.advance_to(
                    min(member_end + (member_size % 2), reader.size),
                    current=position,
                )
        return newest_valid(inner) or newest_valid(outer)

    @staticmethod
    def _decimal(field: bytes, *, allow_blank: bool) -> int | None:
        """Parse a space-padded decimal ASCII field.

        Args:
            field: Raw field bytes.
            allow_blank: Whether an all-space field means "absent".

        Raises:
            CorruptArchiveError: If the field is not a decimal number.
        """
        text = field.strip(b" ")
        if not text:
            if allow_blank:
                return None
            raise CorruptArchiveError("blank ar size field")
        if not text.isdigit() or not text.isascii() or len(text) > 20:
            raise CorruptArchiveError(f"bad ar numeric field {text!r}")
        return int(text)

    @staticmethod
    def _read_at(reader: BinaryReader, offset: int, count: int) -> bytes:
        """Read ``count`` bytes at ``offset``, leaving the position unchanged."""
        here = reader.tell()
        reader.seek(offset)
        data = reader.read_exact(count)
        reader.seek(here)
        return data

    @staticmethod
    def _inner_newest(
        handle: BinaryIO, start: int, size: int, ext: str
    ) -> float | None:
        """Return the newest mtime of an inner tar member, or ``None``.

        Unrecognised members and an unavailable zstd module yield ``None``.

        Args:
            handle: The open outer file.
            start: Offset of the member data.
            size: Member data length.
            ext: Extension hint for the detector (``.tar.lzma`` members).

        Raises:
            CorruptArchiveError: If the inner stream is corrupt.
        """
        # Imported lazily: the detector module is only needed for .deb members.
        from touch_archive.detect import FileTypeDetector

        window = io.BufferedReader(_Window(handle, start, size))
        with window:
            head = window.peek(4096)[:4096]
            file_type = FileTypeDetector().sniff(head, ext=ext)
            stream: BinaryIO
            if file_type is FileType.TAR:
                stream = window
            elif file_type in _DEB_COMPRESSED:
                try:
                    stream = open_decompressed(window, file_type, size)
                except LookupError:
                    return None
            else:
                return None
            with stream:
                tar_head = b""
                while len(tar_head) < _HEAD_BYTES:
                    chunk = stream.read(_HEAD_BYTES - len(tar_head))
                    if not chunk:
                        break
                    tar_head += chunk
                handler = REGISTRY.find_stream_handler(tar_head)
                if handler is None or handler is not REGISTRY.get(FileType.TAR):
                    return None
                return handler.newest_from_stream(
                    io.BufferedReader(_Replay(tar_head, stream))
                )


# --- RPM --------------------------------------------------------------------


@REGISTRY.register
class RpmHandler(ArchiveHandler):
    """Handler for RPM packages (big-endian header structures).

    The newest valid ``FILEMTIMES`` value wins; when there is none, the
    ``BUILDTIME`` is used. ``pkg_gzip_cpio.rpm`` is a real libarchive test
    sample (BSD licence) whose file mtimes are 86401, so it exercises the
    build-time fallback.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.RPM})

    _LEAD_SIZE: ClassVar[int] = 96
    _HEADER_MAGIC: ClassVar[bytes] = b"\x8e\xad\xe8"
    _TAG_BUILDTIME: ClassVar[int] = 1006
    _TAG_FILEMTIMES: ClassVar[int] = 1034
    _TYPE_INT32: ClassVar[int] = 4
    _BATCH: ClassVar[int] = 65536

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest file mtime, or the build time.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if neither tag is present and valid.

        Raises:
            CorruptArchiveError: If a header structure is bad or truncated.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            if reader.read_exact(4) != b"\xed\xab\xee\xdb":
                raise CorruptArchiveError("bad RPM lead")
            reader.seek(self._LEAD_SIZE)
            dimensions = self._header_dimensions(reader, source)
            if dimensions is None:
                return None
            nindex, hsize = dimensions
            reader.skip(16 * nindex + hsize)
            reader.seek(reader.tell() + (-reader.tell() % 8))
            dimensions = self._header_dimensions(reader, source)
            if dimensions is None:
                return None
            nindex, hsize = dimensions
            index = reader.read_exact(16 * nindex)
            store = memoryview(reader.read_exact(hsize))
        file_times: list[float | None] = []
        build: float | None = None
        for tag, rpm_type, offset, count in struct.iter_unpack(">IIII", index):
            if rpm_type != self._TYPE_INT32 or tag not in (
                self._TAG_FILEMTIMES,
                self._TAG_BUILDTIME,
            ):
                continue
            if count < 1 or offset + 4 * count > len(store):
                raise CorruptArchiveError(f"RPM tag {tag} outside the header store")
            values = store[offset : offset + 4 * count]
            if tag == self._TAG_BUILDTIME:
                build = float(struct.unpack(">I", values[:4])[0])
            else:
                file_times.extend(self._newest_chunks(values))
        return newest_valid(file_times) or newest_valid([build])

    def _header_dimensions(
        self, reader: BinaryReader, source: ArchiveSource
    ) -> tuple[int, int] | None:
        """Read a header intro and validate its counts against the file.

        A header that fits in the file but exceeds ``MAX_HEADER_ALLOC_BYTES``
        or ``MAX_ARCHIVE_ENTRIES`` is a size limit, not corruption.

        Args:
            reader: Reader positioned at the header magic.
            source: The archive, named in the log message.

        Returns:
            ``(nindex, hsize)``, or ``None`` if the header is over the limits.

        Raises:
            CorruptArchiveError: If the magic is wrong or the header extends
                past the end of the file.
        """
        magic, nindex, hsize = reader.unpack(">3s5xII")
        if magic != self._HEADER_MAGIC:
            raise CorruptArchiveError("bad RPM header magic")
        if 16 * nindex + hsize > reader.size - reader.tell():
            raise CorruptArchiveError(f"RPM header sizes {nindex}/{hsize} past EOF")
        if (
            nindex > MAX_ARCHIVE_ENTRIES
            or 16 * nindex > MAX_HEADER_ALLOC_BYTES
            or hsize > MAX_HEADER_ALLOC_BYTES
        ):
            logger.debug(
                "RPM header %d/%d over the size limit, skipping %s",
                nindex,
                hsize,
                source.path,
            )
            return None
        return nindex, hsize

    def _newest_chunks(self, values: memoryview) -> Iterator[float | None]:
        """Yield the newest valid value of each batch of big-endian ints."""
        step = 4 * self._BATCH
        for begin in range(0, len(values), step):
            batch = values[begin : begin + step]
            yield newest_valid(float(v) for (v,) in struct.iter_unpack(">I", batch))


# --- cpio -------------------------------------------------------------------

_HEX8: Final[re.Pattern[bytes]] = re.compile(rb"[0-9A-Fa-f]{8}")
_OCT6: Final[re.Pattern[bytes]] = re.compile(rb"[0-7]{6}")
_OCT11: Final[re.Pattern[bytes]] = re.compile(rb"[0-7]{11}")
_CPIO_ASCII_MAGICS: Final[tuple[bytes, ...]] = (b"070701", b"070702", b"070707")
_CPIO_BINARY_MAGICS: Final[tuple[bytes, ...]] = (b"\xc7\x71", b"\x71\xc7")
_CPIO_MAX_NAME: Final[int] = 64 * 1024
_CPIO_TRAILER: Final[bytes] = b"TRAILER!!!"


def _number(field: bytes, pattern: re.Pattern[bytes], base: int) -> int:
    """Parse a strict fixed-width ASCII number.

    Raises:
        CorruptArchiveError: If the field does not match ``pattern``.
    """
    if pattern.fullmatch(field) is None:
        raise CorruptArchiveError(f"bad cpio numeric field {field!r}")
    return int(field, base)


@REGISTRY.register
class CpioHandler(StreamHandler):
    """Handler for cpio archives (newc, crc, odc and binary, both byte orders).

    The stream is read strictly sequentially, so it may be a decompressor. An
    archive that ends without the ``TRAILER!!!`` entry is corrupt.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.CPIO})
    stream_priority: ClassVar[int] = 50

    def matches_stream(self, head: bytes) -> bool:
        """Return whether ``head`` starts with a cpio magic.

        Args:
            head: The first 512 bytes of the stream.
        """
        if head.startswith(_CPIO_ASCII_MAGICS):
            return len(head) >= 76
        return head.startswith(_CPIO_BINARY_MAGICS) and len(head) >= 26

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest entry mtime.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if no entry has a valid mtime.

        Raises:
            CorruptArchiveError: If the structure is bad or truncated.
            OSError: If the file cannot be read.
        """
        with source.path.open("rb") as stream:
            return self.newest_from_stream(stream)

    def newest_from_stream(self, stream: BinaryIO) -> float | None:
        """Return the newest entry mtime of a cpio read from ``stream``.

        Args:
            stream: Binary stream positioned at the start of the archive.

        Returns:
            POSIX seconds, or ``None`` if no entry has a valid mtime.

        Raises:
            CorruptArchiveError: If the structure is bad or truncated.
        """
        mtimes: list[float | None] = []
        for _ in range(MAX_ARCHIVE_ENTRIES):
            mtime, name = self._read_entry(stream)
            if name == _CPIO_TRAILER:
                return newest_valid(mtimes)
            mtimes.append(float(mtime))
        logger.debug("cpio entry limit reached; stopping the walk")
        return newest_valid(mtimes)

    def _read_entry(self, stream: BinaryIO) -> tuple[int, bytes]:
        """Read one entry header and skip its data.

        Args:
            stream: Stream positioned at an entry boundary.

        Returns:
            ``(mtime, name)`` with the name cut at its NUL.

        Raises:
            CorruptArchiveError: On bad or truncated structure.
        """
        magic = _read_stream(stream, 2, "cpio header")
        if magic in _CPIO_BINARY_MAGICS:
            return self._read_binary(stream, magic)
        magic += _read_stream(stream, 4, "cpio header")
        if magic in (b"070701", b"070702"):
            return self._read_newc(stream)
        if magic == b"070707":
            return self._read_odc(stream)
        raise CorruptArchiveError(f"bad cpio magic {magic!r}")

    @staticmethod
    def _read_name(stream: BinaryIO, namesize: int) -> bytes:
        """Read a name of ``namesize`` bytes (cap applies) and cut at NUL."""
        if not 1 <= namesize <= _CPIO_MAX_NAME:
            raise CorruptArchiveError(f"cpio name size {namesize} out of range")
        return _read_stream(stream, namesize, "cpio name").split(b"\0", 1)[0]

    def _read_newc(self, stream: BinaryIO) -> tuple[int, bytes]:
        raw = _read_stream(stream, 104, "cpio header")
        mtime = _number(raw[40:48], _HEX8, 16)
        filesize = _number(raw[48:56], _HEX8, 16)
        namesize = _number(raw[88:96], _HEX8, 16)
        name = self._read_name(stream, namesize)
        _skip_stream(stream, -(110 + namesize) % 4, "cpio padding")
        _skip_stream(stream, filesize + -filesize % 4, "cpio data")
        return mtime, name

    def _read_odc(self, stream: BinaryIO) -> tuple[int, bytes]:
        raw = _read_stream(stream, 70, "cpio header")
        mtime = _number(raw[42:53], _OCT11, 8)
        namesize = _number(raw[53:59], _OCT6, 8)
        filesize = _number(raw[59:70], _OCT11, 8)
        name = self._read_name(stream, namesize)
        _skip_stream(stream, filesize, "cpio data")
        return mtime, name

    def _read_binary(self, stream: BinaryIO, magic: bytes) -> tuple[int, bytes]:
        order = "<" if magic == b"\xc7\x71" else ">"
        fields = struct.unpack(f"{order}12H", _read_stream(stream, 24, "cpio header"))
        mtime = (fields[7] << 16) | fields[8]
        namesize = fields[9]
        filesize = (fields[10] << 16) | fields[11]
        name = self._read_name(stream, namesize)
        _skip_stream(stream, namesize % 2, "cpio padding")
        _skip_stream(stream, filesize + filesize % 2, "cpio data")
        return mtime, name


# --- xar --------------------------------------------------------------------


@REGISTRY.register
class XarHandler(ArchiveHandler):
    """Handler for xar archives (``.xar``, ``.pkg``, ``.xip``).

    The zlib-compressed XML table of contents is expanded under the
    ``MAX_HEADER_ALLOC_BYTES`` cap. Each ``<file>`` contributes its ``<mtime>``,
    or its ``<ctime>`` when there is no mtime; the ``<creation-time>`` of the TOC
    is used only when no file has a usable time. A TOC with a DTD or entity
    declaration is rejected. ``pkg_mtime.xar`` and ``pkg_no_time.xar`` are real
    libarchive test samples (BSD licence); the creation-time-only case is
    covered by a synthetic builder in the tests.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.XAR})

    _HEADER: ClassVar[str] = ">4sHHQQI"

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest timestamp recorded in the table of contents.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if none is available.

        A TOC that fits in the file but whose compressed or declared
        uncompressed length exceeds ``MAX_HEADER_ALLOC_BYTES`` returns ``None``.

        Raises:
            CorruptArchiveError: If the TOC is bad or truncated.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            magic, header_size, _, comp_len, uncomp_len, _ = reader.unpack(self._HEADER)
            if (
                magic != b"xar!"
                or header_size < struct.calcsize(self._HEADER)
                or header_size > reader.size
                or comp_len > reader.size - header_size
            ):
                raise CorruptArchiveError("bad xar header")
            if comp_len > MAX_HEADER_ALLOC_BYTES or uncomp_len > MAX_HEADER_ALLOC_BYTES:
                logger.debug("xar TOC over the size limit, skipping %s", source.path)
                return None
            reader.seek(header_size)
            compressed = reader.read_exact(comp_len)
        toc = self._inflate(compressed, uncomp_len)
        root = parse_xml(toc)
        del toc
        table = root.find("toc")
        if root.tag != "xar" or table is None:
            raise CorruptArchiveError("xar TOC has no <toc> element")
        candidates: list[float | None] = []
        for count, element in enumerate(table.iter("file")):
            if count >= MAX_ARCHIVE_ENTRIES:
                break
            text = element.findtext("mtime") or element.findtext("ctime")
            candidates.append(parse_iso_datetime(text) if text else None)
        newest = newest_valid(candidates)
        if newest is not None:
            return newest
        created = table.findtext("creation-time")
        return newest_valid([parse_iso_datetime(created) if created else None])

    @staticmethod
    def _inflate(compressed: bytes, declared: int) -> bytearray:
        """Decompress the TOC, never producing more than ``declared`` bytes.

        Output is produced in bounded pieces and abandoned as soon as it
        exceeds the declared length (which the caller has already bounded by
        ``MAX_HEADER_ALLOC_BYTES``), so a zlib bomb allocates almost nothing.

        Args:
            compressed: The zlib stream.
            declared: ``toc_uncompressed_len`` from the header.

        Raises:
            CorruptArchiveError: On a zlib error, a truncated stream, or output
                beyond the declared length.
        """
        decoder = zlib.decompressobj()
        out = bytearray()
        pending = compressed
        try:
            while not decoder.eof:
                piece = decoder.decompress(pending, _CHUNK)
                pending = decoder.unconsumed_tail
                if not piece and not pending and not decoder.eof:
                    raise CorruptArchiveError("truncated xar TOC")
                out += piece
                if len(out) > declared:
                    raise CorruptArchiveError("xar TOC exceeds its declared size")
        except zlib.error as exc:
            raise CorruptArchiveError(f"bad xar TOC: {exc}") from exc
        return out
