"""Legacy archiver handlers: LZH/LHA, ARJ, ACE, ARC, ZOO, StuffIt and ALZ.

Each handler walks the archive's headers with a ``BinaryReader`` and never
decompresses member data. A clean end marker, or end of file exactly at an
entry boundary, ends a walk normally; any other short read or bad structure
raises ``CorruptArchiveError``, even after some entries were read.

Volume boundaries: in the sequential formats (LZH, ARJ, ACE, ARC, classic
StuffIt, ALZ), a member whose header parsed completely but whose data runs
past the end of the file is taken as the end of a split archive's volume. The
walk ends normally and keeps that member's date. The trade-off: a file
truncated inside member data cannot be told apart from a first volume, so it
is not reported as corrupt. A truncated header is always corrupt.
"""

from __future__ import annotations

import logging
import struct
from abc import abstractmethod
from dataclasses import dataclass, field
from typing import ClassVar, Final

from touch_archive.binary import BinaryReader
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, ArchiveHandler
from touch_archive.models import MAX_ARCHIVE_ENTRIES, ArchiveSource, FileType
from touch_archive.timestamps import (
    dos_datetime_to_timestamp,
    dos_u32_to_timestamp,
    mac_hfs_to_timestamp,
    newest_valid,
)

logger: Final[logging.Logger] = logging.getLogger("touch_archive")


@dataclass(slots=True)
class ScanResult:
    """Timestamps collected by a header walk.

    Attributes:
        entries: One timestamp per member (``None`` where absent or invalid).
        archive: Archive-level dates, used only if no member date is valid.
    """

    entries: list[float | None] = field(default_factory=list)
    archive: list[float | None] = field(default_factory=list)

    def newest(self) -> float | None:
        """Return the newest valid member date, else the newest archive date."""
        result = newest_valid(self.entries)
        return result if result is not None else newest_valid(self.archive)


class HeaderWalkHandler(ArchiveHandler):
    """Base class for handlers that walk headers with a ``BinaryReader``."""

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest member timestamp.

        Args:
            source: The detected archive.

        Returns:
            POSIX seconds, or ``None`` if no valid date is stored.

        Raises:
            CorruptArchiveError: If the header structure is corrupt or truncated.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            result = self.scan(reader)
        return result.newest()

    @abstractmethod
    def scan(self, reader: BinaryReader) -> ScanResult:
        """Walk the archive and collect its dates.

        Args:
            reader: Reader over the whole archive.

        Returns:
            The member and archive dates found.

        Raises:
            CorruptArchiveError: If the header structure is corrupt or truncated.
        """


def _past_eof(reader: BinaryReader, end: int) -> bool:
    """Return whether member data ending at ``end`` runs past the file.

    Callers treat this as a split-archive volume boundary and end the walk.
    """
    return end > reader.size


def _unix_time(value: int) -> float | None:
    """Return Unix seconds as a float, or ``None`` for zero."""
    return float(value) if value else None


def _u16le(data: bytes, offset: int) -> int:
    """Read an unsigned little-endian 16-bit value from ``data``."""
    value: int = struct.unpack_from("<H", data, offset)[0]
    return value


def _u32le(data: bytes, offset: int) -> int:
    """Read an unsigned little-endian 32-bit value from ``data``."""
    value: int = struct.unpack_from("<I", data, offset)[0]
    return value


def _u32be(data: bytes, offset: int) -> int:
    """Read an unsigned big-endian 32-bit value from ``data``."""
    value: int = struct.unpack_from(">I", data, offset)[0]
    return value


@REGISTRY.register
class LzhHandler(HeaderWalkHandler):
    """LHa / LHArc archives (header levels 0 to 3).

    Every header starts with the same 21 bytes: method ``-xxx-`` at 2,
    packed size ``u32le`` at 7, time ``u32le`` at 15 and level at 20.

    * Level 0: header length ``hdr[0]`` (excluding the first two bytes);
      the time is DOS local. If the area after the name and CRC is exactly
      12 bytes starting with ``U`` (LHa for UNIX), its ``u32le`` at +2 is the
      Unix mtime and is used instead. Next header at
      ``pos + hdr[0] + 2 + packed``.
    * Level 1: as level 0 for the base header; the first extended-header size
      is ``u16le`` at ``pos + hdr[0]`` and the chain starts at
      ``pos + hdr[0] + 2``. Each extended header is ``type``, data, then the
      next size; type ``0x54`` holds a Unix mtime that replaces the DOS
      time. The packed size counts the extended headers.
    * Level 2: total header size ``u16le`` at 0; time is Unix UTC.
    * Level 3: ``u16le`` at 0 is 4, total header size ``u32le`` at 24; time
      is Unix UTC.

    Corrections to the spec, from the libarchive ``header0`` sample and its
    test (which asserts 86401 for every level): the level-0 ``U`` extension
    and the exact position of the level-1 chain. A level-0 header may also
    lack the CRC16 (``total == 22 + name length``; LArc ``-lzs-``/``-lz4-``/
    ``-lz5-`` and early LHarc), as LHa for UNIX and libarchive accept. A zero
    first byte is the end marker.

    Volume boundary: if a member's header is complete but its data runs past
    the end of the file, the walk ends normally with that member's date (the
    first volume of a split archive). A file truncated inside member data is
    therefore not reported as corrupt; a truncated header still is.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.LZH})

    def scan(self, reader: BinaryReader) -> ScanResult:
        """Walk LZH headers.

        Args:
            reader: Reader over the whole archive.

        Returns:
            Per-entry times.

        Raises:
            CorruptArchiveError: If a header is malformed or truncated.
        """
        result = ScanResult()
        pos = 0
        for _ in range(MAX_ARCHIVE_ENTRIES):
            if pos == reader.size:
                break
            reader.seek(pos)
            if reader.read_exact(1)[0] == 0:
                break
            reader.seek(pos)
            head = reader.read_exact(21)
            if head[2] != 0x2D or head[6] != 0x2D:
                raise CorruptArchiveError(f"bad LZH method at {pos}")
            packed = _u32le(head, 7)
            stamp = _u32le(head, 15)
            level = head[20]
            if level == 0:
                total = head[0] + 2
                result.entries.append(self._level0_time(reader, pos, total, stamp))
            elif level == 1:
                total = head[0] + 2
                result.entries.append(
                    self._level1_time(reader, pos, total, packed, stamp)
                )
            elif level == 2:
                total = _u16le(head, 0)
                if total < 26:
                    raise CorruptArchiveError(f"LZH level-2 header too short at {pos}")
                result.entries.append(_unix_time(stamp))
            elif level == 3:
                if _u16le(head, 0) != 4:
                    raise CorruptArchiveError(f"bad LZH level-3 word size at {pos}")
                reader.seek(pos + 24)
                total = reader.unpack("<I")[0]
                if total < 32:
                    raise CorruptArchiveError(f"LZH level-3 header too short at {pos}")
                result.entries.append(_unix_time(stamp))
            else:
                raise CorruptArchiveError(f"unknown LZH header level {level}")
            next_pos = pos + total + packed
            if _past_eof(reader, next_pos):
                break
            reader.advance_to(next_pos, current=pos)
            pos = next_pos
        return result

    @staticmethod
    def _level0_time(
        reader: BinaryReader, pos: int, total: int, stamp: int
    ) -> float | None:
        """Return a level-0 entry time, preferring the LHa for UNIX extension."""
        reader.seek(pos)
        header = reader.read_exact(total)
        if total < 22 or total < 22 + header[21]:
            raise CorruptArchiveError(f"LZH level-0 header too short at {pos}")
        ext = header[24 + header[21] :]  # empty when there is no CRC16
        if len(ext) == 12 and ext[0] == ord("U"):
            return _unix_time(_u32le(ext, 2))
        return dos_u32_to_timestamp(stamp)

    @staticmethod
    def _level1_time(
        reader: BinaryReader, pos: int, total: int, packed: int, stamp: int
    ) -> float | None:
        """Return a level-1 entry time, preferring an ``0x54`` extended header."""
        if total < 27:
            raise CorruptArchiveError(f"LZH level-1 header too short at {pos}")
        reader.seek(pos + total - 2)
        size = reader.unpack("<H")[0]
        cursor = pos + total
        limit = pos + total + packed
        unix: float | None = None
        for _ in range(MAX_ARCHIVE_ENTRIES):
            if size == 0:
                break
            if size < 3 or cursor + size > limit:
                raise CorruptArchiveError(f"bad LZH extended header at {cursor}")
            ext = reader.read_exact(size)
            if ext[0] == 0x54 and size >= 7:
                unix = _unix_time(_u32le(ext, 1))
            cursor += size
            size = _u16le(ext, size - 2)
        return unix if unix is not None else dos_u32_to_timestamp(stamp)


_ARJ_MAGIC: Final[bytes] = b"\x60\xea"
_ARJ_MAX_BASIC: Final[int] = 2600
_ARJ_UNIX_HOSTS: Final[frozenset[int]] = frozenset({2, 8})


@REGISTRY.register
class ArjHandler(HeaderWalkHandler):
    """ARJ archives.

    Every header is ``60 EA``, ``basic_hdr_size`` (``u16le``, 0 ends the
    archive), the basic header, a CRC32 and a chain of extended headers
    (``u16le`` size, data, CRC32; size 0 ends it). In the basic header the
    host OS is at 3 and the modification time ``u32le`` at 8; a file header
    has its compressed size ``u32le`` at 12 and its data follows the chain.
    The main header's creation and modification times (8 and 12) are used
    only when no file header has a valid date.

    Correction to the spec, from ``arj`` 3.10 and its ``hello.arj`` output:
    when the host OS is UNIX (2) the time is Unix seconds, not DOS. 7-Zip
    decodes these as DOS and shows wrong dates; ``arj v`` decodes them as
    Unix. NeXT (8) is treated the same by ARJ convention; this is unverified
    against a sample.

    Volume boundary: if a member's header is complete but its data runs past
    the end of the file, the walk ends normally with that member's date (the
    first volume of a split archive). A file truncated inside member data is
    therefore not reported as corrupt; a truncated header still is.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.ARJ})

    def scan(self, reader: BinaryReader) -> ScanResult:
        """Walk ARJ headers.

        Args:
            reader: Reader over the whole archive.

        Returns:
            File dates, plus the main header dates as a fallback.

        Raises:
            CorruptArchiveError: If a header is malformed or truncated.
        """
        result = ScanResult()
        main = self._read_header(reader)
        if main is None:
            return result
        if len(main) < 16:
            raise CorruptArchiveError("ARJ main header too short")
        host = main[3]
        result.archive.append(self._time(host, _u32le(main, 8)))
        result.archive.append(self._time(host, _u32le(main, 12)))
        for _ in range(MAX_ARCHIVE_ENTRIES):
            if reader.tell() == reader.size:
                break
            basic = self._read_header(reader)
            if basic is None:
                break
            if len(basic) < 16:
                raise CorruptArchiveError("ARJ file header too short")
            result.entries.append(self._time(basic[3], _u32le(basic, 8)))
            packed = _u32le(basic, 12)
            if _past_eof(reader, reader.tell() + packed):
                break
            reader.skip(packed)
        return result

    @staticmethod
    def _read_header(reader: BinaryReader) -> bytes | None:
        """Read one header and its extended chain; ``None`` at the end marker."""
        magic, size = reader.unpack("<2sH")
        if magic != _ARJ_MAGIC:
            raise CorruptArchiveError(f"bad ARJ header magic at {reader.tell() - 4}")
        if size == 0:
            return None
        if size > _ARJ_MAX_BASIC:
            raise CorruptArchiveError(f"ARJ basic header size {size} too large")
        basic = reader.read_exact(size)
        reader.skip(4)
        for _ in range(MAX_ARCHIVE_ENTRIES):
            ext_size = reader.unpack("<H")[0]
            if ext_size == 0:
                break
            reader.skip(ext_size + 4)
        return basic

    @staticmethod
    def _time(host: int, value: int) -> float | None:
        """Decode an ARJ timestamp for the given host OS."""
        if host in _ARJ_UNIX_HOSTS:
            return _unix_time(value)
        return dos_u32_to_timestamp(value)


_ACE_MAGIC: Final[bytes] = b"**ACE**"
_ACE_FLAG_ADDSIZE: Final[int] = 0x0001
_ACE_FLAG_64BIT: Final[int] = 0x0004
_ACE_MAIN: Final[int] = 0
_ACE_FILE_TYPES: Final[frozenset[int]] = frozenset({1, 3})


@REGISTRY.register
class AceHandler(HeaderWalkHandler):
    """ACE archives.

    Each block is ``head_crc`` and ``head_size`` (``u16le``), then
    ``head_size`` bytes starting with type (``u8``) and flags (``u16le``).
    With ``ADDSIZE`` (0x0001) an add size follows at +7: ``u32le``, or
    ``u64le`` when ``64BIT`` (0x0004) is set. The next block is at
    ``pos + 4 + head_size + add_size``. The main header (type 0, first block)
    holds its DOS creation time at +18; file headers hold the DOS time after
    the packed and original sizes, at +15 (32-bit) or +23 (64-bit).

    Corrections to the spec, from ``acefile``'s parser: type 2 is a recovery
    record, not a file; type 3 is a 64-bit file header with 8-byte sizes.
    A ``head_size`` below 3 cannot hold type and flags and is corrupt.

    Volume boundary: if a member's header is complete but its data runs past
    the end of the file, the walk ends normally with that member's date (the
    first volume of a split archive). A file truncated inside member data is
    therefore not reported as corrupt; a truncated header still is.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.ACE})

    def scan(self, reader: BinaryReader) -> ScanResult:
        """Walk ACE blocks.

        Args:
            reader: Reader over the whole archive.

        Returns:
            File dates, plus the main header date as a fallback.

        Raises:
            CorruptArchiveError: If a block is malformed or truncated.
        """
        result = ScanResult()
        pos = 0
        for _ in range(MAX_ARCHIVE_ENTRIES):
            if pos == reader.size:
                break
            reader.seek(pos)
            head_size = reader.unpack("<HH")[1]
            if head_size < 3:
                raise CorruptArchiveError(f"ACE head_size {head_size} at {pos}")
            body = reader.read_exact(head_size)
            block_type = body[0]
            flags = _u16le(body, 1)
            if pos == 0:
                if block_type != _ACE_MAIN or body[3:10] != _ACE_MAGIC:
                    raise CorruptArchiveError("ACE main header missing")
                if flags & _ACE_FLAG_ADDSIZE or len(body) < 18:
                    raise CorruptArchiveError("bad ACE main header")
                result.archive.append(dos_u32_to_timestamp(_u32le(body, 14)))
            add_size = 0
            width = 8 if flags & _ACE_FLAG_64BIT else 4
            if flags & _ACE_FLAG_ADDSIZE:
                if len(body) < 3 + width:
                    raise CorruptArchiveError(f"ACE block too short at {pos}")
                add_size = int.from_bytes(body[3 : 3 + width], "little")
            if block_type in _ACE_FILE_TYPES:
                time_at = 3 + 2 * width
                if len(body) < time_at + 4:
                    raise CorruptArchiveError(f"ACE file header too short at {pos}")
                result.entries.append(dos_u32_to_timestamp(_u32le(body, time_at)))
            next_pos = pos + 4 + head_size + add_size
            if _past_eof(reader, next_pos):
                break
            reader.advance_to(next_pos, current=pos)
            pos = next_pos
        return result


_ARC_MARKER: Final[int] = 0x1A


@REGISTRY.register
class ArcHandler(HeaderWalkHandler):
    """SEA ARC archives.

    Each entry is ``1A``, method, a 13-byte name, compressed size ``u32le``
    at 15 and DOS date and time ``u16le`` at 19 and 21. Method 1 (old,
    stored) uses a 25-byte header; every other method adds the original
    size for 29 bytes. Method 0 ends the archive. Confirmed against the
    unblob ``fruits.arc``/``fruits.old.arc`` samples and the unarc-rs field
    list; no correction to the spec.

    Volume boundary: if a member's header is complete but its data runs past
    the end of the file, the walk ends normally with that member's date (the
    first volume of a split archive). A file truncated inside member data is
    therefore not reported as corrupt; a truncated header still is.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.ARC})

    def scan(self, reader: BinaryReader) -> ScanResult:
        """Walk ARC entries.

        Args:
            reader: Reader over the whole archive.

        Returns:
            Per-entry DOS times.

        Raises:
            CorruptArchiveError: If an entry is malformed or truncated.
        """
        result = ScanResult()
        pos = 0
        for _ in range(MAX_ARCHIVE_ENTRIES):
            if pos == reader.size:
                break
            reader.seek(pos)
            marker, method = reader.unpack("<BB")
            if marker != _ARC_MARKER:
                raise CorruptArchiveError(f"bad ARC marker at {pos}")
            if method == 0:
                break
            header_size = 25 if method == 1 else 29
            reader.seek(pos)
            header = reader.read_exact(header_size)
            size, date, clock = struct.unpack_from("<IHH", header, 15)
            result.entries.append(dos_datetime_to_timestamp(date, clock))
            next_pos = pos + header_size + size
            if _past_eof(reader, next_pos):
                break
            reader.advance_to(next_pos, current=pos)
            pos = next_pos
        return result


_ZOO_TAG: Final[int] = 0xFDC4A7DC


@REGISTRY.register
class ZooHandler(HeaderWalkHandler):
    """ZOO archives.

    The archive header holds the tag at 20, ``zoo_start`` (``u32le``) at 24
    and ``zoo_minus`` (``i32le``) at 28; the two must sum to zero. Directory
    entries form a linked list from ``zoo_start``: tag at 0, ``next`` at 6,
    DOS date and time at 14 and 16, ``deleted`` at 30. An entry with
    ``next == 0`` is the dummy end entry and may be shorter than a full
    entry, so only its first 10 bytes are read. Deleted entries are skipped.
    A repeated offset is a cycle and is corrupt.

    Corrections to the spec, from unarc-rs: the short dummy end entry and
    the ``zoo_start + zoo_minus == 0`` consistency check. A mismatch is only
    logged at debug level, as the reference ``zoo`` tool only warns.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.ZOO})

    def scan(self, reader: BinaryReader) -> ScanResult:
        """Walk the ZOO directory chain.

        Args:
            reader: Reader over the whole archive.

        Returns:
            Dates of live (not deleted) entries.

        Raises:
            CorruptArchiveError: If the chain is malformed, truncated or cyclic.
        """
        result = ScanResult()
        header = reader.read_exact(32)
        tag, start, minus = struct.unpack_from("<IIi", header, 20)
        if tag != _ZOO_TAG:
            raise CorruptArchiveError("bad ZOO archive header")
        if start + minus != 0:
            logger.debug("ZOO zoo_start %d and zoo_minus %d disagree", start, minus)
        visited: set[int] = set()
        pos = start
        for _ in range(MAX_ARCHIVE_ENTRIES):
            if pos in visited:
                raise CorruptArchiveError(f"ZOO directory cycle at {pos}")
            visited.add(pos)
            reader.seek(pos)
            entry_tag, _kind, _method, next_pos = reader.unpack("<IBBI")
            if entry_tag != _ZOO_TAG:
                raise CorruptArchiveError(f"bad ZOO entry tag at {pos}")
            if next_pos == 0:
                break
            rest = reader.read_exact(21)
            date, clock = struct.unpack_from("<HH", rest, 4)
            if rest[20] == 0:
                result.entries.append(dos_datetime_to_timestamp(date, clock))
            pos = next_pos
        return result


_SIT5_MAGIC: Final[bytes] = b"StuffIt (c)1997-"
_SIT_CLASSIC_SIG2: Final[bytes] = b"rLau"
_SIT_ENTRY_SIZE: Final[int] = 112
_SIT_FOLDER_MASK: Final[int] = 0x6F
_SIT_FOLDER_MARKERS: Final[frozenset[int]] = frozenset({0x20, 0x21})
_SIT5_ENTRY_ID: Final[int] = 0xA5A5A5A5
_SIT5_DIRECTORY: Final[int] = 0x40
_SIT5_FOLDER_END: Final[int] = 0xFFFFFFFF
_SIT5_NO_CHILD: Final[frozenset[int]] = frozenset({0, _SIT5_FOLDER_END})


def _mac_date(modified: int, created: int) -> float | None:
    """Return the modification date, falling back to the creation date."""
    result = mac_hfs_to_timestamp(modified)
    return result if result is not None else mac_hfs_to_timestamp(created)


@REGISTRY.register
class StuffItHandler(HeaderWalkHandler):
    """StuffIt archives, classic (``SIT!`` and relatives) and StuffIt 5.

    Dates are Mac 1904-epoch seconds. StuffIt stores them in the creator's
    local time, but there is no zone to apply, so they are read as UTC (up
    to a few hours off). Each entry yields its modification date, or its
    creation date if that is zero.

    Classic: a 22-byte header with archive length ``u32be`` at 6 and
    ``rLau`` at 10, then 112-byte entries up to the archive length: methods
    at 0 and 1 (resource, data), dates ``u32be`` at 76 (created) and 80
    (modified), compressed fork lengths at 92 and 96. A method masked with
    ``0x6F`` (dropping the encrypted and contains-encrypted bits) of 0x20 or
    0x21 starts or ends a folder and has no fork data.

    StuffIt 5, layout confirmed on ``stuffit7_win.sit`` (has a folder) and
    ``stuffit651_mac9.sit`` against XADMaster's ``XADStuffIt5Parser`` field
    list: archive header root-entry count ``u16be`` at 92 and first entry
    offset ``u32be`` at 94. Entry: id ``A5A5A5A5`` at 0, header size
    ``u16be`` at 6, flags at 9 (0x40 = folder), created and modified
    ``u32be`` at 10 and 14, previous, next and parent offsets at 18, 22 and
    26, and for a folder the first-child offset ``u32be`` at 34
    (``0xFFFFFFFF`` marks the folder-end pseudo-entry that follows each
    folder's last child; its ``next`` is not followed, since it can repeat
    the folder's own ``next``). Sibling and child links are walked with a
    visited set; a repeated offset is a cycle and is corrupt.

    Classic volume boundary: if an entry's header is complete but its fork
    data runs past the end of the file, the walk ends normally with that
    entry's date. A file truncated inside fork data is therefore not reported
    as corrupt; a truncated header still is. StuffIt 5 walks offsets, so it
    has no such rule.

    Corrections to the spec: the first-child offset is at 34, not 46 (46
    holds the child count); the first entry offset is read at 94 (the spec's
    88 holds a value equal to it in every sample seen).
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.SIT})

    def scan(self, reader: BinaryReader) -> ScanResult:
        """Walk StuffIt entries.

        Args:
            reader: Reader over the whole archive.

        Returns:
            Per-entry dates.

        Raises:
            CorruptArchiveError: If an entry is malformed, truncated or cyclic.
        """
        head = reader.read_exact(min(reader.size, 100))
        if head.startswith(_SIT5_MAGIC):
            return self._scan_v5(reader, head)
        return self._scan_classic(reader, head)

    @staticmethod
    def _scan_classic(reader: BinaryReader, head: bytes) -> ScanResult:
        """Walk classic StuffIt entries up to the archive length."""
        if len(head) < 22 or head[10:14] != _SIT_CLASSIC_SIG2:
            raise CorruptArchiveError("bad StuffIt header")
        total = _u32be(head, 6)
        result = ScanResult()
        pos = 22
        for _ in range(MAX_ARCHIVE_ENTRIES):
            if pos + _SIT_ENTRY_SIZE > total or pos == reader.size:
                break
            reader.seek(pos)
            entry = reader.read_exact(_SIT_ENTRY_SIZE)
            created, modified = struct.unpack_from(">II", entry, 76)
            result.entries.append(_mac_date(modified, created))
            methods = {entry[0] & _SIT_FOLDER_MASK, entry[1] & _SIT_FOLDER_MASK}
            next_pos = pos + _SIT_ENTRY_SIZE
            if not methods & _SIT_FOLDER_MARKERS:
                rsrc, data = struct.unpack_from(">II", entry, 92)
                next_pos += rsrc + data
            if next_pos > total:
                raise CorruptArchiveError(f"StuffIt entry overruns archive at {pos}")
            if _past_eof(reader, next_pos):
                break
            reader.advance_to(next_pos, current=pos)
            pos = next_pos
        return result

    @staticmethod
    def _scan_v5(reader: BinaryReader, head: bytes) -> ScanResult:
        """Walk StuffIt 5 entries through sibling and child links."""
        if len(head) < 100:
            raise CorruptArchiveError("StuffIt 5 header truncated")
        result = ScanResult()
        if struct.unpack_from(">H", head, 92)[0] == 0:
            return result
        pending = [_u32be(head, 94)]
        visited: set[int] = set()
        while pending and len(visited) < MAX_ARCHIVE_ENTRIES:
            pos = pending.pop()
            if pos in visited:
                raise CorruptArchiveError(f"StuffIt 5 entry cycle at {pos}")
            visited.add(pos)
            reader.seek(pos)
            entry = reader.read_exact(38)
            if _u32be(entry, 0) != _SIT5_ENTRY_ID:
                raise CorruptArchiveError(f"bad StuffIt 5 entry id at {pos}")
            created, modified = struct.unpack_from(">II", entry, 10)
            result.entries.append(_mac_date(modified, created))
            next_pos = _u32be(entry, 22)
            child = _u32be(entry, 34)
            is_folder = bool(entry[9] & _SIT5_DIRECTORY)
            if next_pos and not (is_folder and child == _SIT5_FOLDER_END):
                pending.append(next_pos)
            if is_folder and child not in _SIT5_NO_CHILD:
                pending.append(child)
        return result


_ALZ_MAGIC: Final[bytes] = b"ALZ\x01"
_ALZ_ENTRY: Final[bytes] = b"BLZ\x01"
_ALZ_STOP: Final[frozenset[bytes]] = frozenset(
    {b"CLZ\x01", b"CLZ\x02", b"CLZ\x03", b"ELZ\x01"}
)
_ALZ_WIDTHS: Final[dict[int, int]] = {0x00: 0, 0x10: 1, 0x20: 2, 0x40: 4, 0x80: 8}
_ALZ_ENCRYPTED: Final[int] = 0x01
_ALZ_CRYPT_HEADER: Final[int] = 12


@REGISTRY.register
class AlzHandler(HeaderWalkHandler):
    r"""ALZip archives.

    ``ALZ\x01`` plus 4 header bytes, then records. A ``BLZ\x01`` local file
    header is name length ``u16le``, attribute, DOS time ``u32le`` (date in
    the high word), descriptor and one unknown byte. The descriptor's high
    nibble gives the size-field width (0, 1, 2, 4 or 8). When the width is
    not 0, method, an unknown byte, CRC32 and the compressed and original
    sizes follow. Then the name, a 12-byte encryption header if descriptor
    bit 0 is set, and the compressed data. ``CLZ\x01``/``\x02``/``\x03``
    or ``ELZ\x01`` stops the walk.

    Corrections to the spec, from alkegi/unalz ``src/archive.rs`` and the
    ``dir_tree.alz`` sample: a width-0 entry has no method, CRC or size
    fields at all; the encryption header comes after the name and is not
    counted in the compressed size.

    Volume boundary: if a member's header is complete but its data runs past
    the end of the file, the walk ends normally with that member's date (the
    first volume of a split archive). A file truncated inside member data is
    therefore not reported as corrupt; a truncated header still is.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.ALZ})

    def scan(self, reader: BinaryReader) -> ScanResult:
        """Walk ALZ records.

        Args:
            reader: Reader over the whole archive.

        Returns:
            Per-entry DOS times.

        Raises:
            CorruptArchiveError: If a record is malformed or truncated.
        """
        result = ScanResult()
        if reader.read_exact(4) != _ALZ_MAGIC:
            raise CorruptArchiveError("bad ALZ magic")
        reader.skip(4)
        for _ in range(MAX_ARCHIVE_ENTRIES):
            if reader.tell() == reader.size:
                break
            signature = reader.read_exact(4)
            if signature == _ALZ_MAGIC:
                reader.skip(4)
                continue
            if signature in _ALZ_STOP:
                break
            if signature != _ALZ_ENTRY:
                raise CorruptArchiveError(f"bad ALZ record at {reader.tell() - 4}")
            stamp, packed = self._read_entry(reader)
            result.entries.append(stamp)
            if _past_eof(reader, reader.tell() + packed):
                break
            reader.skip(packed)
        return result

    @staticmethod
    def _read_entry(reader: BinaryReader) -> tuple[float | None, int]:
        """Read one local file header; return its time and data length."""
        name_length, _attr, stamp, descriptor, _unknown = reader.unpack("<HBIBB")
        width = _ALZ_WIDTHS.get(descriptor & 0xF0)
        if width is None or name_length == 0:
            raise CorruptArchiveError("bad ALZ local file header")
        packed = 0
        if width:
            reader.skip(6)
            packed = int.from_bytes(reader.read_exact(width), "little")
            reader.skip(width)
        reader.skip(name_length)
        if descriptor & _ALZ_ENCRYPTED:
            reader.skip(_ALZ_CRYPT_HEADER)
        return dos_u32_to_timestamp(stamp), packed
