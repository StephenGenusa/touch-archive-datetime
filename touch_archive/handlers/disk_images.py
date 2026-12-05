"""Disk image handlers: ISO 9660, UDF, SquashFS, WIM, VHD and DMG.

Layouts were checked against real images and independent readers
(``isoinfo -l``, ``7z l -slt``, ``unsquashfs -s``, ``qemu-img info``).
Corrections to the spec (``ADDITIONAL_FORMATS.md`` section 4.7):

* UDF File Entry modification time is at offset 84 (72 is the access time);
  Extended File Entry modification time is at 92 (80 is the access time).
* SquashFS is parsed for major version 4 (``hsqs``/``sqsh``) only; other
  majors and vendor magics are detected but return ``None``.
* A pipable WIM (``WLPWM``) returns ``None``. The 7-Zip WIM XML resource has
  flags ``0x02`` (metadata), so only bit ``0x04`` means compressed.
* HFS+ ``createDate`` is local time, so only ``modifyDate`` is used.

Of these extensions only ``.squashfs``, ``.wim`` and ``.swm`` are flaggable
(``.iso``, ``.udf``, ``.sfs``, ``.snap``, ``.esd``, ``.vhd`` and ``.dmg`` are
not). A valid image that uses a feature not parsed here returns ``None`` (or,
for UDF, the volume recording time) and is never reported corrupt;
``CorruptArchiveError`` is kept for truncation and impossible values in the
structures that are parsed.
"""

from __future__ import annotations

import bz2
import logging
import plistlib
import struct
import xml.parsers.expat
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import ClassVar, Final, Protocol
from xml.etree import ElementTree

from isoparser import iso as iso_module
from isoparser import source as iso_source

from touch_archive.binary import BinaryReader
from touch_archive.detect import SQUASHFS_MAGICS
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers._udf import UdfVolume
from touch_archive.handlers.base import REGISTRY, ArchiveHandler
from touch_archive.models import (
    MAX_ARCHIVE_ENTRIES,
    MAX_HEADER_ALLOC_BYTES,
    ArchiveSource,
    FileType,
)
from touch_archive.timestamps import (
    mac_hfs_to_timestamp,
    newest_valid,
    vhd_epoch_to_timestamp,
    windows_filetime_to_timestamp,
)
from touch_archive.xmlsafe import parse_xml

logger: Final[logging.Logger] = logging.getLogger("touch_archive")

# --- ISO 9660 ---------------------------------------------------------------

_ISO_SECTOR: Final[int] = 2048
_ISO_MAX_DESCRIPTORS: Final[int] = 32
# Errors isoparser raises on malformed input. It asserts on record lengths,
# indexes the descriptor dict, and builds datetimes from raw bytes.
_ISOPARSER_ERRORS: Final[tuple[type[Exception], ...]] = (
    iso_source.SourceError,
    AssertionError,
    struct.error,
    KeyError,
    IndexError,
    ValueError,
    OverflowError,
)


class IsoRecord(Protocol):
    """The parts of an ``isoparser`` directory record the walk uses."""

    @property
    def location(self) -> int:
        """First sector of the record's extent."""

    @property
    def length(self) -> int:
        """Extent length in bytes."""

    @property
    def datetime(self) -> object:
        """Recording time as ``isoparser`` renders it (local-time text)."""

    @property
    def is_directory(self) -> bool:
        """Whether the record is a directory."""

    @property
    def children(self) -> Sequence[IsoRecord]:
        """Records in the directory's extent."""


def iso_newest_record(root: IsoRecord) -> float | None:
    """Return the newest record time below an ``isoparser`` root record.

    The walk is iterative, visits each directory extent once (a crafted image
    can point a directory at itself or an ancestor), refuses directory
    extents above ``MAX_HEADER_ALLOC_BYTES`` and stops after
    ``MAX_ARCHIVE_ENTRIES`` records.

    Args:
        root: The root directory record (``.children``, ``.location``).

    Returns:
        The newest valid record time, or ``None``.
    """
    visited: set[int] = {root.location}
    stack: list[IsoRecord] = [root]
    candidates: list[float | None] = []
    count = 0
    while stack:
        directory = stack.pop()
        if directory.length > MAX_HEADER_ALLOC_BYTES:
            continue
        for record in directory.children:
            count += 1
            if count > MAX_ARCHIVE_ENTRIES:
                return newest_valid(candidates)
            candidates.append(_iso_record_time(record.datetime))
            if record.is_directory and record.location not in visited:
                visited.add(record.location)
                stack.append(record)
    return newest_valid(candidates)


def _iso_record_time(text: object) -> float | None:
    """Decode ``isoparser``'s record time, a local-time ``str``."""
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").timestamp()
    except (ValueError, OverflowError):
        return None


@REGISTRY.register
class IsoHandler(ArchiveHandler):
    """Handler for ISO 9660 images, with a UDF fallback for hybrid discs.

    Fixtures: ``disk_iso9660.iso`` (``genisoimage``; ``isoinfo -l``) and
    ``disk_hybrid_udf.iso.gz`` (``genisoimage -udf``; ``7z l -slt -tudf``).
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.ISO})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest record time, falling back to the UDF walk.

        Args:
            source: The detected image.

        Returns:
            POSIX seconds, or ``None``.

        Raises:
            CorruptArchiveError: If the UDF structures are bad or truncated.
            OSError: If the file cannot be read.
        """
        found = self._iso9660(source.path)
        if found is not None:
            return found
        with BinaryReader.open(source.path) as reader:
            if not UdfVolume.has_recognition_sequence(reader):
                return None
            return UdfVolume(reader).newest_timestamp()

    @staticmethod
    def _iso9660(path: Path) -> float | None:
        with BinaryReader.open(path) as reader:
            if not IsoHandler._sizes_are_sane(reader):
                return None
        src = iso_source.FileSource(str(path), cache_content=False, min_fetch=16)
        try:
            image = iso_module.ISO(src)
            return iso_newest_record(image.root)
        except _ISOPARSER_ERRORS:
            return None
        finally:
            src.close()

    @staticmethod
    def _sizes_are_sane(reader: BinaryReader) -> bool:
        """Refuse path tables and root extents ``isoparser`` would over-read.

        Checks every primary volume descriptor before the set terminator and
        refuses a set with no terminator in the first 32 descriptors.
        """
        for sector in range(16, 16 + _ISO_MAX_DESCRIPTORS):
            offset = sector * _ISO_SECTOR
            if offset + 190 > reader.size:
                return False
            reader.seek(offset)
            vd = reader.read_exact(190)
            if vd[1:6] != b"CD001" or vd[0] == 255:
                return True
            if vd[0] != 1:
                continue
            path_table: int = struct.unpack_from("<I", vd, 132)[0]
            root_length: int = struct.unpack_from("<I", vd, 156 + 10)[0]
            if max(path_table, root_length) > MAX_HEADER_ALLOC_BYTES:
                return False
        return False  # no terminator within the window: leave it unchecked


# --- UDF --------------------------------------------------------------------


@REGISTRY.register
class UdfHandler(ArchiveHandler):
    """Handler for UDF (ECMA-167) images without an ISO 9660 bridge.

    Fixtures: ``disk_hybrid_udf.iso.gz`` (``genisoimage -udf``) read through
    its UDF structures, also with the ISO 9660 descriptors blanked, oracle
    ``7z l -slt -tudf``; offset-pinning cases are synthetic.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.UDF})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest file-entry modification time.

        Args:
            source: The detected image.

        Returns:
            POSIX seconds, or ``None``.

        Raises:
            CorruptArchiveError: If a parsed structure is bad or truncated.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            return UdfVolume(reader).newest_timestamp()


# --- SquashFS ---------------------------------------------------------------


@REGISTRY.register
class SquashFsHandler(ArchiveHandler):
    """Handler for SquashFS 4 images and AppImage type 2 payloads.

    The superblock ``modification_time`` (u32 at 8) is the result. For an
    AppImage the superblock follows the ELF section header table; failing
    that, the first 1 MiB is scanned for ``hsqs`` with major version 4.
    Only ``hsqs``/``sqsh`` major 4 is parsed; older majors (1-3) and vendor
    magics (``shsq``, ``qshs``, ``hsqt``, ``tqsh``, ``sqlz``) return ``None``.
    Fixture: ``disk_squashfs.squashfs`` (``mksquashfs``; ``unsquashfs -s``).
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.SQUASHFS})

    _SUPERBLOCK: ClassVar[int] = 96
    _SCAN_BYTES: ClassVar[int] = 1024 * 1024
    _PARSED_MAGICS: ClassVar[dict[bytes, str]] = {b"hsqs": "<", b"sqsh": ">"}

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the superblock modification time.

        Args:
            source: The detected image.

        Returns:
            POSIX seconds, or ``None`` for major versions other than 4 and
            for vendor magics that are recognised but not parsed.

        Raises:
            CorruptArchiveError: If the superblock is bad or truncated.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            head = reader.read_exact(min(64, reader.size))
            offset = (
                self._appimage_offset(reader, head) if head[:4] == b"\x7fELF" else 0
            )
            reader.seek(offset)
            sb = reader.read_exact(min(self._SUPERBLOCK, max(reader.size - offset, 0)))
        if sb[:4] not in SQUASHFS_MAGICS:
            raise CorruptArchiveError("bad SquashFS magic")
        if sb[:4] not in self._PARSED_MAGICS or len(sb) < 30:
            logger.debug("SquashFS variant %r not supported: %s", sb[:4], source.path)
            return None
        end = self._PARSED_MAGICS[sb[:4]]
        major: int = struct.unpack_from(f"{end}H", sb, 28)[0]
        if major != 4:
            return None
        if len(sb) < self._SUPERBLOCK:
            raise CorruptArchiveError("SquashFS superblock truncated")
        mtime, block_size = struct.unpack_from(f"{end}II", sb, 8)
        block_log: int = struct.unpack_from(f"{end}H", sb, 22)[0]
        bytes_used: int = struct.unpack_from(f"{end}Q", sb, 40)[0]
        if not 12 <= block_log <= 20 or block_size != 1 << block_log:
            raise CorruptArchiveError("impossible SquashFS block size")
        if bytes_used > source.size - offset:
            raise CorruptArchiveError("SquashFS image truncated")
        return newest_valid([float(mtime)])

    @classmethod
    def _is_v4(cls, data: bytes, at: int) -> bool:
        return (
            data[at : at + 4] == b"hsqs"
            and len(data) >= at + 30
            and struct.unpack_from("<H", data, at + 28)[0] == 4
        )

    @classmethod
    def _appimage_offset(cls, reader: BinaryReader, head: bytes) -> int:
        """Locate the SquashFS superblock appended to an ELF runtime."""
        if len(head) == 64 and head[4] in (1, 2) and head[5] in (1, 2):
            end = ">" if head[5] == 2 else "<"
            if head[4] == 2:
                shoff: int = struct.unpack_from(f"{end}Q", head, 40)[0]
                entsize, count = struct.unpack_from(f"{end}HH", head, 58)
            else:
                shoff = struct.unpack_from(f"{end}I", head, 32)[0]
                entsize, count = struct.unpack_from(f"{end}HH", head, 46)
            offset = shoff + entsize * count
            if offset + 30 <= reader.size:
                reader.seek(offset)
                if cls._is_v4(reader.read_exact(30), 0):
                    return int(offset)
        reader.seek(0)
        window = reader.read_exact(min(cls._SCAN_BYTES, reader.size))
        pos = window.find(b"hsqs")
        while pos != -1:
            if cls._is_v4(window, pos):
                return pos
            pos = window.find(b"hsqs", pos + 1)
        raise CorruptArchiveError("no SquashFS superblock after the ELF runtime")


# --- WIM --------------------------------------------------------------------


@REGISTRY.register
class WimHandler(ArchiveHandler):
    """Handler for WIM, ESD and SWM images (UTF-16LE XML image table).

    The 208-byte header is little-endian; the XML resource header is at
    ``0x48``. Fixture: ``disk_7z.wim`` (``7z a -twim``; ``7z l -slt``).
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.WIM})

    _COMPRESSED: ClassVar[int] = 0x04
    _TIME_TAGS: ClassVar[tuple[str, ...]] = ("CREATIONTIME", "LASTMODIFICATIONTIME")

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest image creation or modification time.

        Args:
            source: The detected image.

        Returns:
            POSIX seconds, or ``None`` for pipable or compressed-XML images.

        Raises:
            CorruptArchiveError: If the header or XML is bad or truncated.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            header = reader.read_exact(min(208, reader.size))
            if header[:8] == b"WLPWM\0\0\0":
                return None
            if header[:8] != b"MSWIM\0\0\0" or len(header) < 208:
                raise CorruptArchiveError("bad WIM header")
            size_flags, offset, _ = struct.unpack_from("<QQQ", header, 0x48)
            size = size_flags & 0x00FFFFFFFFFFFFFF
            if (size_flags >> 56) & self._COMPRESSED:
                return None
            if size == 0:
                return None
            if size > MAX_HEADER_ALLOC_BYTES or offset + size > reader.size:
                raise CorruptArchiveError("WIM XML resource outside the file")
            reader.seek(offset)
            xml = reader.read_exact(size)
        if not xml.startswith(b"\xff\xfe") and xml[1:2] == b"\0":
            xml = b"\xff\xfe" + xml
        root = parse_xml(xml)
        candidates: list[float | None] = []
        for image in root.iter("IMAGE"):
            for tag in self._TIME_TAGS:
                element = image.find(tag)
                if element is not None:
                    candidates.append(self._filetime(element))
        return newest_valid(candidates)

    @staticmethod
    def _filetime(element: ElementTree.Element) -> float | None:
        high = element.findtext("HIGHPART")
        low = element.findtext("LOWPART")
        if high is None or low is None:
            return None
        try:
            high_value, low_value = int(high, 16), int(low, 16)
        except ValueError as exc:
            raise CorruptArchiveError(f"bad WIM time: {exc}") from exc
        if not (0 <= high_value <= 0xFFFFFFFF and 0 <= low_value <= 0xFFFFFFFF):
            raise CorruptArchiveError("WIM time part out of range")
        return windows_filetime_to_timestamp((high_value << 32) | low_value)


# --- VHD --------------------------------------------------------------------


@REGISTRY.register
class VhdHandler(ArchiveHandler):
    """Handler for Virtual PC / Hyper-V VHD images.

    The footer (cookie ``conectix``, big-endian) is the last 512 bytes, or the
    last 511 bytes for some old tools; dynamic images also keep a copy at
    offset 0. A footer is trusted only if its checksum (u32 at 64) matches;
    when no candidate has a valid checksum the image is treated as corrupt.
    Fixtures: ``disk_dynamic.vhd`` and ``disk_fixed.vhd.gz``
    (``qemu-img create -f vpc``; ``qemu-img info`` and ``7z l -slt``).
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.VHD})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the footer creation time (seconds since 2000-01-01 UTC).

        Args:
            source: The detected image.

        Returns:
            POSIX seconds, or ``None`` if the time is zero or out of range.

        Raises:
            CorruptArchiveError: If no valid footer exists.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            size = reader.size
            for offset, length in ((size - 512, 512), (size - 511, 511), (0, 512)):
                if offset < 0 or offset + length > size:
                    continue
                reader.seek(offset)
                footer = reader.read_exact(length)
                if footer[:8] == b"conectix" and self._checksum_ok(footer):
                    stamp: int = struct.unpack_from(">I", footer, 24)[0]
                    return newest_valid([vhd_epoch_to_timestamp(stamp)])
        raise CorruptArchiveError("no valid VHD footer")

    @staticmethod
    def _checksum_ok(footer: bytes) -> bool:
        stored: int = struct.unpack_from(">I", footer, 64)[0]
        total = sum(footer[:64]) + sum(footer[68:])
        return (~total & 0xFFFFFFFF) == stored


# --- DMG --------------------------------------------------------------------


class _DmgUnsupportedError(Exception):
    """Internal: a chunk codec this handler does not decode."""


@dataclass(frozen=True, slots=True)
class _Chunk:
    kind: int
    sector: int
    count: int
    offset: int
    length: int


@REGISTRY.register
class DmgHandler(ArchiveHandler):
    """Handler for Apple UDIF disk images holding an HFS+ volume.

    The 512-byte ``koly`` trailer (big-endian) points at an XML plist whose
    ``resource-fork``/``blkx`` entries each carry a ``mish`` block: a 204-byte
    header (``mish``, version, first sector, sector count, data offset, ...,
    chunk count at 200) and 40-byte chunks (type, comment, sector, sector
    count, compressed offset, compressed length). Only the chunk(s) covering
    partition sectors 2-3 (the HFS+ volume header) are decoded. APFS, ADC,
    LZFSE and LZMA return ``None``.

    Fixtures: ``dmg_hfsplus_zlib.dmg``, ``dmg_fat_bzip2.dmg`` and
    ``dmg_fat_lzfse.dmg`` are real images from node-udif (MIT), checked with
    ``7z l -slt``. HFS+ in bzip2/raw chunks, HFSX and APFS cases are synthetic,
    built to the layout confirmed on those images.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.DMG})

    _SECTOR: ClassVar[int] = 512
    _ZERO_KINDS: ClassVar[frozenset[int]] = frozenset({0x00000000, 0x00000002})
    _SKIP_KINDS: ClassVar[frozenset[int]] = frozenset({0x7FFFFFFE, 0xFFFFFFFF})
    _RAW: ClassVar[int] = 0x00000001
    _ZLIB: ClassVar[int] = 0x80000005
    _BZIP2: ClassVar[int] = 0x80000006
    _PIECE: ClassVar[int] = 64 * 1024
    _MAX_PARTITIONS: ClassVar[int] = 64
    _PLIST_ERRORS: ClassVar[tuple[type[Exception], ...]] = (
        plistlib.InvalidFileException,
        ValueError,
        xml.parsers.expat.ExpatError,
        IndexError,
        AttributeError,
        TypeError,
        KeyError,
    )

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the HFS+ volume ``modifyDate``.

        At most 64 partitions are examined, and each chunk is decoded at most
        once per call.

        Args:
            source: The detected image.

        Returns:
            POSIX seconds, or ``None`` if no HFS+ volume header is readable.

        Raises:
            CorruptArchiveError: If the trailer, plist or chunk table is bad.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            if reader.size < 512:
                raise CorruptArchiveError("DMG too small for a koly trailer")
            reader.seek(reader.size - 512)
            koly = reader.read_exact(512)
            if koly[:4] != b"koly":
                raise CorruptArchiveError("bad koly trailer")
            if struct.unpack_from(">I", koly, 4)[0] != 4:
                return None
            data_fork: int = struct.unpack_from(">Q", koly, 24)[0]
            xml_offset, xml_length = struct.unpack_from(">QQ", koly, 216)
            if xml_length == 0:
                return None
            if (
                xml_length > MAX_HEADER_ALLOC_BYTES
                or xml_offset + xml_length > reader.size
            ):
                raise CorruptArchiveError("DMG plist outside the file")
            reader.seek(xml_offset)
            partitions = self._partitions(reader.read_exact(xml_length))
            if len(partitions) > self._MAX_PARTITIONS:
                logger.debug("DMG partition limit reached; checking the first 64")
            cache: dict[tuple[int, int], bytes] = {}
            for mish in partitions[: self._MAX_PARTITIONS]:
                chunks, base = self._parse_mish(mish)
                try:
                    header = self._read_sectors(reader, data_fork + base, chunks, cache)
                except _DmgUnsupportedError:
                    continue
                if header is not None and header[:2] in (b"H+", b"HX"):
                    modify: int = struct.unpack_from(">I", header, 20)[0]
                    return newest_valid([mac_hfs_to_timestamp(modify)])
        return None

    def _partitions(self, xml_data: bytes) -> list[bytes]:
        """Return ``mish`` blocks, HFS-named partitions first."""
        named: list[bytes] = []
        others: list[bytes] = []
        try:
            plist = plistlib.loads(xml_data, fmt=plistlib.FMT_XML)
            fork = plist.get("resource-fork")
            if fork is None:
                return []
            blkx = fork["blkx"]
            if not isinstance(blkx, list):
                raise TypeError("blkx is not an array")
            for entry in blkx:
                data = entry["Data"]
                name = entry.get("Name", "")
                if not isinstance(data, bytes) or not isinstance(name, str):
                    raise TypeError("blkx entry has wrong types")
                (named if "hfs" in name.lower() else others).append(data)
        except self._PLIST_ERRORS as exc:
            raise CorruptArchiveError(f"bad DMG plist: {exc}") from exc
        return named + others

    @staticmethod
    def _parse_mish(data: bytes) -> tuple[list[_Chunk], int]:
        """Return the chunk table and data offset of a ``mish`` block."""
        if len(data) < 204 or data[:4] != b"mish":
            raise CorruptArchiveError("bad mish block")
        base: int = struct.unpack_from(">Q", data, 24)[0]
        count: int = struct.unpack_from(">I", data, 200)[0]
        if len(data) < 204 + 40 * count:
            raise CorruptArchiveError("mish chunk table truncated")
        chunks = [
            _Chunk(kind, sector, sectors, offset, length)
            for kind, _, sector, sectors, offset, length in (
                struct.unpack_from(">IIQQQQ", data, 204 + 40 * i) for i in range(count)
            )
        ]
        return chunks, base

    def _read_sectors(
        self,
        reader: BinaryReader,
        base: int,
        chunks: list[_Chunk],
        cache: dict[tuple[int, int], bytes],
    ) -> bytes | None:
        """Return partition sectors 2-3 (the HFS+ volume header), or ``None``."""
        out = bytearray()
        sector, stop = 2, 4
        while sector < stop:
            chunk = next(
                (
                    c
                    for c in chunks
                    if c.kind not in self._SKIP_KINDS
                    and c.sector <= sector < c.sector + c.count
                ),
                None,
            )
            if chunk is None:
                return None
            upto = min(stop, chunk.sector + chunk.count) - chunk.sector
            need = upto * self._SECTOR
            key = (base + chunk.offset, chunk.length)
            data = cache.get(key, b"")
            if len(data) < need:
                data = self._decode(reader, base, chunk, need)
                cache[key] = data
            rel = sector - chunk.sector
            out += data[rel * self._SECTOR : need]
            sector = chunk.sector + upto
        return bytes(out)

    def _decode(
        self, reader: BinaryReader, base: int, chunk: _Chunk, need: int
    ) -> bytes:
        """Decode the first ``need`` bytes of a chunk with bounded output."""
        if chunk.kind in self._ZERO_KINDS:
            return bytes(need)
        start = base + chunk.offset
        if chunk.kind == self._RAW:
            if need > chunk.length or start + chunk.length > reader.size:
                raise CorruptArchiveError("raw DMG chunk outside the file")
            reader.seek(start)
            return reader.read_exact(need)
        if chunk.kind not in (self._ZLIB, self._BZIP2):
            raise _DmgUnsupportedError(f"chunk type {chunk.kind:#x}")
        if (
            chunk.count * self._SECTOR > MAX_HEADER_ALLOC_BYTES
            or chunk.length > MAX_HEADER_ALLOC_BYTES
            or start + chunk.length > reader.size
        ):
            raise CorruptArchiveError("DMG chunk outside the file or too large")
        reader.seek(start)
        if chunk.kind == self._ZLIB:
            data = self._inflate(reader, chunk.length, need)
        else:
            data = self._bunzip(reader, chunk.length, need)
        if len(data) < need:
            raise CorruptArchiveError("DMG chunk decompressed short")
        return data

    def _inflate(self, reader: BinaryReader, length: int, need: int) -> bytes:
        """Inflate from the reader in 64 KiB pieces until ``need`` bytes exist."""
        decompressor = zlib.decompressobj()
        out = bytearray()
        consumed = 0
        pending = b""
        while len(out) < need and not decompressor.eof:
            if not pending:
                if consumed >= length:
                    break
                pending = reader.read_exact(min(self._PIECE, length - consumed))
                consumed += len(pending)
            before = (len(out), len(pending))
            try:
                out += decompressor.decompress(pending, need - len(out))
            except zlib.error as exc:
                raise CorruptArchiveError(f"bad DMG zlib chunk: {exc}") from exc
            pending = decompressor.unconsumed_tail
            if (len(out), len(pending)) == before:
                break
        return bytes(out)

    def _bunzip(self, reader: BinaryReader, length: int, need: int) -> bytes:
        """Decompress bzip2 from the reader in 64 KiB pieces until ``need`` bytes."""
        decompressor = bz2.BZ2Decompressor()
        out = bytearray()
        consumed = 0
        while len(out) < need and not decompressor.eof:
            piece = b""
            if decompressor.needs_input:
                if consumed >= length:
                    break
                piece = reader.read_exact(min(self._PIECE, length - consumed))
                consumed += len(piece)
            try:
                # No file I/O inside: bz2 signals invalid data with OSError.
                produced = decompressor.decompress(piece, max_length=need - len(out))
            except (OSError, EOFError, ValueError) as exc:
                raise CorruptArchiveError(f"bad DMG bzip2 chunk: {exc}") from exc
            if not produced and not piece:
                break
            out += produced
        return bytes(out)
