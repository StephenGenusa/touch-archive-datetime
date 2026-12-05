"""Disk image handlers: ISO 9660, UDF, SquashFS, WIM, VHD and DMG.

Layouts were checked against real images and independent readers
(``isoinfo -l``, ``7z l -slt``, ``unsquashfs -s``, ``qemu-img info``).
Corrections to the spec (``ADDITIONAL_FORMATS.md`` section 4.7):

* UDF File Entry modification time is at offset 84 (72 is the access time);
  Extended File Entry modification time is at 92 (80 is the access time).
* SquashFS is parsed for major version 4 only; other majors return ``None``.
* A pipable WIM (``WLPWM``) returns ``None``. The 7-Zip WIM XML resource has
  flags ``0x02`` (metadata), so only bit ``0x04`` means compressed.
* HFS+ ``createDate`` is local time, so only ``modifyDate`` is used.

These are disk images and none of their extensions is flaggable, so a valid
image that uses a feature not parsed here returns ``None`` (or, for UDF, the
volume recording time); ``CorruptArchiveError`` is kept for truncation and
impossible values in the structures that are parsed.
"""

from __future__ import annotations

import bz2
import plistlib
import struct
import xml.parsers.expat
import zlib
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import ClassVar, Final, Protocol
from xml.etree import ElementTree

from isoparser import iso as iso_module
from isoparser import source as iso_source

from touch_archive.binary import BinaryReader
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, ArchiveHandler
from touch_archive.models import (
    MAX_ARCHIVE_ENTRIES,
    MAX_HEADER_ALLOC_BYTES,
    ArchiveSource,
    FileType,
)
from touch_archive.timestamps import (
    ecma167_to_timestamp,
    mac_hfs_to_timestamp,
    newest_valid,
    vhd_epoch_to_timestamp,
    windows_filetime_to_timestamp,
)
from touch_archive.xmlsafe import parse_xml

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

        Checks every primary volume descriptor before the set terminator.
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
        return True


# --- UDF --------------------------------------------------------------------


class _UdfUnsupportedError(Exception):
    """Internal: the volume uses a UDF feature this walker does not follow."""


@dataclass(frozen=True, slots=True)
class _Partition:
    start: int
    length: int


class UdfVolume:
    """Bounded ECMA-167 / UDF reader shared by the ISO and UDF handlers.

    Finds the anchor at sector 256 (2048-byte, then 512-byte sectors),
    validates every descriptor tag (identifier and checksum), reads the Main
    Volume Descriptor Sequence, resolves the File Set Descriptor through the
    Logical Volume Descriptor and walks directories from the root ICB.
    """

    _VRS_START: ClassVar[int] = 32768
    _VRS_COUNT: ClassVar[int] = 9
    _ANCHOR_SECTOR: ClassVar[int] = 256
    _MAX_VDS_SECTORS: ClassVar[int] = 4096
    _ENTRY_TAGS: ClassVar[frozenset[int]] = frozenset({261, 266})

    def __init__(self, reader: BinaryReader) -> None:
        """Wrap an open image.

        Args:
            reader: Reader over the whole image.
        """
        self._reader = reader
        self._sector = 2048
        self._partitions: dict[int, _Partition] = {}
        self._maps: list[int | None] = []

    @classmethod
    def has_recognition_sequence(cls, reader: BinaryReader) -> bool:
        """Return whether a ``BEA01`` plus ``NSR02``/``NSR03`` sequence exists.

        Args:
            reader: Reader over the image.
        """
        seen: set[bytes] = set()
        for index in range(cls._VRS_COUNT):
            offset = cls._VRS_START + index * 2048 + 1
            if offset + 5 > reader.size:
                break
            reader.seek(offset)
            seen.add(reader.read_exact(5))
        return b"BEA01" in seen and bool(seen & {b"NSR02", b"NSR03"})

    def newest_timestamp(self) -> float | None:
        """Return the newest file-entry modification time.

        Falls back to the Primary Volume Descriptor recording time when the
        walk is unavailable or finds nothing.

        Returns:
            POSIX seconds, or ``None``.

        Raises:
            CorruptArchiveError: If a parsed structure is bad or truncated.
        """
        anchor = self._find_anchor()
        if anchor is None:
            return None
        length, location = struct.unpack_from("<II", anchor, 16)
        recorded, lvd = self._scan_vds(location, length)
        try:
            walked = self._walk(lvd) if lvd is not None else None
        except _UdfUnsupportedError:
            walked = None
        return walked if walked is not None else newest_valid([recorded])

    @staticmethod
    def _tag_id(block: bytes) -> int | None:
        """Return the tag identifier if the 16-byte tag checksum is valid."""
        if len(block) < 16:
            return None
        if (sum(block[0:4]) + sum(block[5:16])) & 0xFF != block[4]:
            return None
        ident: int = struct.unpack_from("<H", block, 0)[0]
        return ident

    def _find_anchor(self) -> bytes | None:
        for sector in (2048, 512):
            offset = self._ANCHOR_SECTOR * sector
            if offset + sector > self._reader.size:
                continue
            self._reader.seek(offset)
            block = self._reader.read_exact(sector)
            if self._tag_id(block) == 2:
                self._sector = sector
                return block
        return None

    def _scan_vds(
        self, location: int, length: int
    ) -> tuple[float | None, bytes | None]:
        """Read the PVD time, partitions and the first LVD from the VDS."""
        sector = self._sector
        count = min(length // sector, self._MAX_VDS_SECTORS)
        if location * sector + count * sector > self._reader.size:
            raise CorruptArchiveError("UDF volume descriptor sequence truncated")
        recorded: float | None = None
        lvd: bytes | None = None
        for index in range(count):
            self._reader.seek((location + index) * sector)
            block = self._reader.read_exact(sector)
            ident = self._tag_id(block)
            if ident == 8:
                break
            if ident == 1 and recorded is None:
                recorded = ecma167_to_timestamp(block[376:388])
            elif ident == 5:
                number: int = struct.unpack_from("<H", block, 22)[0]
                start, plen = struct.unpack_from("<II", block, 188)
                self._partitions.setdefault(number, _Partition(start, plen))
            elif ident == 6 and lvd is None:
                lvd = block
        return recorded, lvd

    def _parse_maps(self, lvd: bytes) -> None:
        """Map partition reference numbers to partition numbers.

        Type 1 maps and sparable type 2 maps are readable; metadata and
        virtual maps are recorded as ``None`` (unsupported).
        """
        table_len, count = struct.unpack_from("<II", lvd, 264)
        if 440 + table_len > len(lvd) or count > table_len:
            raise CorruptArchiveError("UDF partition map table overruns the LVD")
        pos = 440
        end = 440 + table_len
        for _ in range(count):
            if pos + 2 > end:
                raise CorruptArchiveError("UDF partition map truncated")
            map_type, map_len = lvd[pos], lvd[pos + 1]
            if map_len < 6 or pos + map_len > end:
                raise CorruptArchiveError("bad UDF partition map length")
            if map_type == 1:
                self._maps.append(struct.unpack_from("<H", lvd, pos + 4)[0])
            elif (
                map_len >= 40 and lvd[pos + 5 : pos + 28] == b"*UDF Sparable Partition"
            ):
                self._maps.append(struct.unpack_from("<H", lvd, pos + 38)[0])
            else:
                self._maps.append(None)
            pos += map_len

    def _block_offset(self, ref: int, lbn: int) -> int:
        """Return the byte offset of logical block ``lbn`` in partition ``ref``."""
        if self._maps:
            if ref >= len(self._maps):
                raise CorruptArchiveError(f"UDF partition reference {ref} unknown")
            number = self._maps[ref]
            if number is None:
                raise _UdfUnsupportedError("metadata or virtual partition")
        elif len(self._partitions) == 1 and ref == 0:
            number = next(iter(self._partitions))
        else:
            raise _UdfUnsupportedError("no partition map")
        partition = self._partitions.get(number)
        if partition is None:
            raise CorruptArchiveError(f"UDF partition {number} has no descriptor")
        if lbn >= partition.length:
            raise CorruptArchiveError(f"UDF block {lbn} outside its partition")
        return (partition.start + lbn) * self._sector

    def _read_descriptor(self, ref: int, lbn: int, idents: frozenset[int]) -> bytes:
        offset = self._block_offset(ref, lbn)
        if offset + self._sector > self._reader.size:
            raise CorruptArchiveError("UDF descriptor beyond end of image")
        self._reader.seek(offset)
        block = self._reader.read_exact(self._sector)
        if self._tag_id(block) not in idents:
            raise CorruptArchiveError(f"bad UDF descriptor tag at block {lbn}")
        return block

    def _walk(self, lvd: bytes) -> float | None:
        block_size: int = struct.unpack_from("<I", lvd, 212)[0]
        if block_size != self._sector:
            raise _UdfUnsupportedError("logical block size differs from sector size")
        self._parse_maps(lvd)
        _, fsd_lbn, fsd_ref = struct.unpack_from("<IIH", lvd, 248)
        fsd = self._read_descriptor(fsd_ref, fsd_lbn, frozenset({256}))
        _, root_lbn, root_ref = struct.unpack_from("<IIH", fsd, 400)
        root = (root_ref, root_lbn)
        visited: set[tuple[int, int]] = {root}
        stack = [root]
        candidates: list[float | None] = []
        count = 0
        while stack:
            ref, lbn = stack.pop()
            entry = self._read_descriptor(ref, lbn, self._ENTRY_TAGS)
            for chars, child in self._fids(self._directory_data(entry, ref)):
                count += 1
                if count > MAX_ARCHIVE_ENTRIES:
                    return newest_valid(candidates)
                child_entry = self._read_descriptor(*child, self._ENTRY_TAGS)
                candidates.append(self._modification_time(child_entry))
                if chars & 0x02 and child not in visited:
                    visited.add(child)
                    stack.append(child)
        return newest_valid(candidates)

    @staticmethod
    def _modification_time(entry: bytes) -> float | None:
        offset = 84 if struct.unpack_from("<H", entry, 0)[0] == 261 else 92
        return ecma167_to_timestamp(entry[offset : offset + 12])

    def _directory_data(self, entry: bytes, ref: int) -> bytes:
        """Return a directory's data (its File Identifier Descriptors)."""
        strategy: int = struct.unpack_from("<H", entry, 20)[0]
        if strategy != 4:
            raise _UdfUnsupportedError(f"ICB strategy {strategy}")
        ad_type = struct.unpack_from("<H", entry, 34)[0] & 0x07
        info_len: int = struct.unpack_from("<Q", entry, 56)[0]
        if struct.unpack_from("<H", entry, 0)[0] == 261:
            ea_len, ad_len = struct.unpack_from("<II", entry, 168)
            start = 176 + ea_len
        else:
            ea_len, ad_len = struct.unpack_from("<II", entry, 208)
            start = 216 + ea_len
        if start + ad_len > len(entry):
            raise CorruptArchiveError("UDF allocation descriptors overrun the ICB")
        ads = entry[start : start + ad_len]
        if ad_type == 3:
            if info_len > ad_len:
                raise CorruptArchiveError("UDF embedded data shorter than its length")
            return ads[:info_len]
        if info_len > MAX_HEADER_ALLOC_BYTES:
            raise _UdfUnsupportedError("directory larger than the allocation cap")
        if ad_type not in (0, 1):
            raise _UdfUnsupportedError(f"allocation descriptor type {ad_type}")
        return self._read_extents(ads, ad_type, ref, info_len)

    def _read_extents(self, ads: bytes, ad_type: int, ref: int, info_len: int) -> bytes:
        size = 8 if ad_type == 0 else 16
        parts: list[bytes] = []
        remaining = info_len
        for pos in range(0, len(ads) - size + 1, size):
            if remaining <= 0:
                break
            raw_len, lbn = struct.unpack_from("<II", ads, pos)
            ext_ref = ref if ad_type == 0 else struct.unpack_from("<H", ads, pos + 8)[0]
            extent_len = raw_len & 0x3FFFFFFF
            if extent_len == 0:
                break
            if raw_len >> 30 != 0:
                raise _UdfUnsupportedError("unrecorded or continuation extent")
            offset = self._block_offset(ext_ref, lbn)
            take = min(extent_len, remaining)
            self._reader.seek(offset)
            parts.append(self._reader.read_exact(take))
            remaining -= take
        if remaining > 0:
            raise CorruptArchiveError("UDF directory extents shorter than its length")
        return b"".join(parts)

    def _fids(self, data: bytes) -> Iterator[tuple[int, tuple[int, int]]]:
        """Yield ``(characteristics, (ref, lbn))`` for live child FIDs."""
        pos = 0
        while pos + 38 <= len(data):
            if self._tag_id(data[pos : pos + 16]) != 257:
                raise CorruptArchiveError(f"bad UDF file identifier at {pos}")
            chars, fi_len = data[pos + 18], data[pos + 19]
            lbn, ref = struct.unpack_from("<IH", data, pos + 24)
            iu_len: int = struct.unpack_from("<H", data, pos + 36)[0]
            if not chars & 0x0C:  # skip deleted (0x04) and parent (0x08)
                yield chars, (ref, lbn)
            pos += (38 + iu_len + fi_len + 3) & ~3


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
    Fixture: ``disk_squashfs.squashfs`` (``mksquashfs``; ``unsquashfs -s``).
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.SQUASHFS})

    _SUPERBLOCK: ClassVar[int] = 96
    _SCAN_BYTES: ClassVar[int] = 1024 * 1024

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the superblock modification time.

        Args:
            source: The detected image.

        Returns:
            POSIX seconds, or ``None`` for major versions other than 4.

        Raises:
            CorruptArchiveError: If the superblock is bad or truncated.
            OSError: If the file cannot be read.
        """
        with BinaryReader.open(source.path) as reader:
            head = reader.read_exact(min(64, reader.size))
            offset = (
                self._appimage_offset(reader, head) if head[:4] == b"\x7fELF" else 0
            )
            if offset + self._SUPERBLOCK > reader.size:
                raise CorruptArchiveError("SquashFS superblock truncated")
            reader.seek(offset)
            sb = reader.read_exact(self._SUPERBLOCK)
        if sb[:4] == b"hsqs":
            end = "<"
        elif sb[:4] == b"sqsh":
            end = ">"
        else:
            raise CorruptArchiveError("bad SquashFS magic")
        major: int = struct.unpack_from(f"{end}H", sb, 28)[0]
        if major != 4:
            return None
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
    offset 0. A footer is trusted only if its checksum (u32 at 64) matches.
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
    _PLIST_ERRORS: ClassVar[tuple[type[Exception], ...]] = (
        plistlib.InvalidFileException,
        ValueError,
        xml.parsers.expat.ExpatError,
    )

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the HFS+ volume ``modifyDate``.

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
            for mish in partitions:
                chunks, base = self._parse_mish(mish)
                try:
                    header = self._read_sectors(reader, data_fork + base, chunks, 2, 2)
                except _DmgUnsupportedError:
                    continue
                if header is not None and header[:2] in (b"H+", b"HX"):
                    modify: int = struct.unpack_from(">I", header, 20)[0]
                    return newest_valid([mac_hfs_to_timestamp(modify)])
        return None

    def _partitions(self, xml_data: bytes) -> list[bytes]:
        """Return ``mish`` blocks, HFS-named partitions first."""
        try:
            plist = plistlib.loads(xml_data, fmt=plistlib.FMT_XML)
        except self._PLIST_ERRORS as exc:
            raise CorruptArchiveError(f"bad DMG plist: {exc}") from exc
        fork = plist.get("resource-fork") if isinstance(plist, dict) else None
        if fork is None:
            return []
        blkx = fork.get("blkx") if isinstance(fork, dict) else None
        if not isinstance(blkx, list) or len(blkx) > MAX_ARCHIVE_ENTRIES:
            raise CorruptArchiveError("bad DMG blkx list")
        named: list[bytes] = []
        others: list[bytes] = []
        for entry in blkx:
            if not isinstance(entry, dict) or not isinstance(entry.get("Data"), bytes):
                raise CorruptArchiveError("bad DMG blkx entry")
            name = entry.get("Name", "")
            target = (
                named if isinstance(name, str) and "hfs" in name.lower() else others
            )
            target.append(entry["Data"])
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
        first: int,
        count: int,
    ) -> bytes | None:
        """Return partition sectors ``first..first+count``, or ``None`` if unmapped."""
        out = bytearray()
        sector = first
        stop = first + count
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
            data = self._decode(reader, base, chunk, upto * self._SECTOR)
            rel = sector - chunk.sector
            out += data[rel * self._SECTOR : upto * self._SECTOR]
            sector = chunk.sector + upto
        return bytes(out)

    def _decode(
        self, reader: BinaryReader, base: int, chunk: _Chunk, need: int
    ) -> bytes:
        """Decode the first ``need`` bytes of a chunk with bounded output."""
        if chunk.kind in self._ZERO_KINDS:
            return bytes(need)
        if chunk.kind not in (self._RAW, self._ZLIB, self._BZIP2):
            raise _DmgUnsupportedError(f"chunk type {chunk.kind:#x}")
        start = base + chunk.offset
        if (
            chunk.count * self._SECTOR > MAX_HEADER_ALLOC_BYTES
            or chunk.length > MAX_HEADER_ALLOC_BYTES
            or start + chunk.length > reader.size
        ):
            raise CorruptArchiveError("DMG chunk outside the file or too large")
        reader.seek(start)
        if chunk.kind == self._RAW:
            if need > chunk.length:
                raise CorruptArchiveError("raw DMG chunk shorter than its sectors")
            return reader.read_exact(need)
        packed = reader.read_exact(chunk.length)
        try:
            if chunk.kind == self._ZLIB:
                data = zlib.decompressobj().decompress(packed, need)
            else:
                data = bz2.BZ2Decompressor().decompress(packed, max_length=need)
        # The input is already in memory, so bz2's OSError means bad data here.
        except (zlib.error, OSError, EOFError, ValueError) as exc:
            raise CorruptArchiveError(f"bad DMG chunk: {exc}") from exc
        if len(data) < need:
            raise CorruptArchiveError("DMG chunk decompressed short")
        return data
